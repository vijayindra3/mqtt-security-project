"""WP3 MQTT application-level delivery benchmark for a local Docker lab.

Requires: paho-mqtt >= 2.0 (already installed in the course dashboard image).
Use only against your own course lab; it publishes test-tagged data on a permitted
sensor topic. CSV contains message timings, not MQTT credentials.
"""

import argparse
import csv
import os
from pathlib import Path
import statistics
import threading
import time
import uuid

import paho.mqtt.client as mqtt

TOPIC = "home/livingroom/temperature"


def load_secrets(file_path):
    result = {}
    if not file_path:
        return result
    with open(file_path, encoding="utf-8") as stream:
        for raw_line in stream:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, value = line.split("=", 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            result[name.strip()] = value
    return result


def main():
    parser = argparse.ArgumentParser(description="Repeatable QoS 1 MQTT delivery measurement")
    parser.add_argument("--mode", required=True, choices=("baseline", "secured"))
    parser.add_argument("--output", required=True)
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--interval-ms", type=float, default=30)
    parser.add_argument("--secrets", default="")
    parser.add_argument("--ca", default="/certs/ca.crt")
    args = parser.parse_args()
    if not 1 <= args.count <= 1000 or not 0 <= args.interval_ms <= 5000:
        parser.error("Use count 1-1000 and interval-ms 0-5000")

    secure = args.mode == "secured"
    secrets = load_secrets(args.secrets) if secure else {}
    if secure:
        for name in ("SENSOR_MQTT_PASSWORD", "MONITOR_MQTT_PASSWORD"):
            if not secrets.get(name):
                raise RuntimeError(f"Missing {name} in the local secrets file")
        if not Path(args.ca).is_file():
            raise RuntimeError("Missing trusted CA certificate")

    run_id = uuid.uuid4().hex[:10]
    marker = f"WP3BENCH|{run_id}|"
    subscribed = threading.Event()
    published_connected = threading.Event()
    completed = threading.Event()
    problem = []
    arrival_times = {}
    latency_ms = {}
    sent_lengths = {}
    lock = threading.Lock()

    def subscriber_connected(client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            problem.append(f"Subscriber connection rejected: {reason_code}")
            subscribed.set()
        else:
            result, _mid = client.subscribe(TOPIC, qos=1)
            if result != mqtt.MQTT_ERR_SUCCESS:
                problem.append(f"Subscription could not be requested: {result}")
                subscribed.set()

    def on_subscribe(client, userdata, mid, reason_codes, properties):
        if any(getattr(code, "is_failure", False) for code in reason_codes):
            problem.append(f"Subscriber ACL blocked topic: {reason_codes}")
        subscribed.set()

    def publisher_connected(client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            problem.append(f"Publisher connection rejected: {reason_code}")
        published_connected.set()

    def on_message(client, userdata, msg):
        nonlocal arrival_times
        try:
            payload = msg.payload.decode("ascii")
            if not payload.startswith(marker):
                return  # Ignore the normal sensor readings on this same topic.
            _, message_run, index, sent_ns = payload.split("|", 3)
            if message_run != run_id:
                return
            idx = int(index)
            arrival_ns = time.perf_counter_ns()
            delta_ms = (arrival_ns - int(sent_ns)) / 1_000_000
        except (UnicodeError, ValueError):
            return
        with lock:
            if idx not in arrival_times:
                arrival_times[idx] = arrival_ns
                latency_ms[idx] = delta_ms
                if len(arrival_times) >= args.count:
                    completed.set()

    # Two independent MQTT clients in the same process share a monotonic clock,
    # so delivery time is measured from publish() to the subscriber callback.
    subscriber = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"wp3-sub-{run_id}",
        protocol=mqtt.MQTTv5,
    )
    publisher = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"wp3-pub-{run_id}",
        protocol=mqtt.MQTTv5,
    )
    if secure:
        subscriber.username_pw_set("monitor", secrets["MONITOR_MQTT_PASSWORD"])
        publisher.username_pw_set("sensor_hub", secrets["SENSOR_MQTT_PASSWORD"])
        subscriber.tls_set(ca_certs=args.ca)
        publisher.tls_set(ca_certs=args.ca)
    subscriber.on_connect = subscriber_connected
    subscriber.on_subscribe = on_subscribe
    subscriber.on_message = on_message
    publisher.on_connect = publisher_connected
    port = 8883 if secure else 1883
    try:
        subscriber.connect("broker", port, keepalive=30)
        subscriber.loop_start()
        if not subscribed.wait(10) or problem:
            raise RuntimeError("Subscriber could not subscribe: " + "; ".join(problem))
        publisher.connect("broker", port, keepalive=30)
        publisher.loop_start()
        if not published_connected.wait(10) or problem:
            raise RuntimeError("Publisher could not connect: " + "; ".join(problem))

        publish_start = time.perf_counter_ns()
        for i in range(args.count):
            sent_ns = time.perf_counter_ns()
            msg = f"{marker}{i}|{sent_ns}"
            sent_lengths[i] = len(msg.encode("ascii"))
            info = publisher.publish(TOPIC, msg, qos=1)
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                raise RuntimeError(f"Publish request failed for message {i}: {info.rc}")
            if args.interval_ms:
                time.sleep(args.interval_ms / 1000)

        # Allow enough time for slow delivery while keeping errors finite.
        completed.wait(max(10.0, args.count * 0.1))
        with lock:
            observed = dict(latency_ms)
            received_at = dict(arrival_times)
        missing = args.count - len(observed)
        if missing:
            raise RuntimeError(
                f"Only {len(observed)}/{args.count} tagged messages received. "
                "Check the MQTT ACL and broker/dashboard logs; do not report this run as complete."
            )
        values = [observed[i] for i in sorted(observed)]
        elapsed = (max(received_at.values()) - publish_start) / 1_000_000_000
        mean = statistics.mean(values)
        median = statistics.median(values)
        p95 = sorted(values)[min(len(values) - 1, int(0.95 * (len(values) - 1)))]
        # Achieved delivery rate under a fixed client pacing rate, not peak broker capacity.
        delivered_per_sec = args.count / elapsed if elapsed else float("nan")

        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", newline="", encoding="utf-8") as output:
            writer = csv.writer(output)
            writer.writerow(["mode", "run_id", "message_index", "qos", "payload_bytes", "delivery_latency_ms"])
            for i in sorted(observed):
                writer.writerow([args.mode, run_id, i, 1, sent_lengths[i], f"{observed[i]:.4f}"])
        print(f"Mode: {args.mode} | MQTT port: {port} | QoS: 1")
        print(f"Received: {args.count}/{args.count} benchmark messages")
        print(f"Mean delivery latency: {mean:.3f} ms")
        print(f"Median delivery latency: {median:.3f} ms")
        print(f"Approximate p95 delivery latency: {p95:.3f} ms")
        print(f"Achieved delivery rate with {args.interval_ms:g} ms pacing: {delivered_per_sec:.2f} msg/s")
        print(f"Saved CSV: {out_path}")
        print("Note: Application-level delivery time includes Python scheduling, not just network delay.")
    finally:
        for client in (publisher, subscriber):
            try:
                client.disconnect()
                client.loop_stop()
            except Exception:
                pass


if __name__ == "__main__":
    main()
