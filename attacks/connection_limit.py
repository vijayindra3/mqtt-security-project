"""Local-only mutual-TLS connection-limit verification.

Run from the project root with paho-mqtt >= 2.0.
Does not modify project configuration or publish application messages.
"""

import ssl
import time
import threading
from pathlib import Path
import paho.mqtt.client as mqtt

HOST, PORT, COUNT = "127.0.0.1", 8883, 25
ROOT = Path.cwd()
CERT_DIR = ROOT / "mosquitto" / "hardened" / "certs"
CA = CERT_DIR / "ca.crt"
CERT = CERT_DIR / "clients" / "sensor_hub.crt"
KEY = CERT_DIR / "clients" / "sensor_hub.key"

for f in (CA, CERT, KEY):
    if not f.is_file():
        raise SystemExit(f"Missing certificate file: {f}")

context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(CA))
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.maximum_version = ssl.TLSVersion.TLSv1_2  # [GROUP-MOD] A, 3 Dec: pin TLS 1.2 for newer Python/OpenSSL clients
context.load_cert_chain(certfile=str(CERT), keyfile=str(KEY))

lock = threading.Lock()
states = {}  # ID -> pending / accepted / rejected / disconnected / error
clients = []

def on_connect(client, userdata, flags, reason_code, properties):
    idx = userdata
    ok = not reason_code.is_failure
    with lock:
        states[idx] = "accepted" if ok else f"rejected CONNACK: {reason_code}"

def on_disconnect(client, userdata, disconnect_flags, reason_code, properties):
    idx = userdata
    with lock:
        if states.get(idx) == "accepted":
            states[idx] = "disconnected"
        elif states.get(idx) == "pending":
            states[idx] = f"closed before CONNACK: {reason_code}"

try:
    print(f"Testing at most {COUNT} clients against {HOST}:{PORT} using mTLS")
    print("Only successful MQTT CONNACK messages count as accepted.")
    for idx in range(COUNT):
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                             client_id=f"wp3-verify-limit-{idx}", userdata=idx,
                             protocol=mqtt.MQTTv311, reconnect_on_failure=False)
        client.tls_set_context(context)
        client.on_connect = on_connect
        client.on_disconnect = on_disconnect
        with lock:
            states[idx] = "pending"
        clients.append(client)
        try:
            rc = client.connect(HOST, PORT, keepalive=60)
            if rc != mqtt.MQTT_ERR_SUCCESS:
                with lock:
                    states[idx] = f"connect returned error code {rc}"
                continue
            client.loop_start()
        except (OSError, ssl.SSLError) as exc:
            with lock:
                states[idx] = f"error before CONNACK: {type(exc).__name__}: {exc}"
        time.sleep(0.12)

    time.sleep(3)
    with lock:
        snapshot = dict(states)
    for idx in range(COUNT):
        print(f"Client {idx:02d}: {snapshot.get(idx, 'unknown')}")
    accepted = sum(status == "accepted" for status in snapshot.values())
    others = COUNT - accepted
    print(f"Accepted and still connected: {accepted}")
    print(f"Not accepted / disconnected / unresolved: {others}")
    print("Note: Existing sensor/monitor connections also consume broker slots.")
    print("Confirm connection-limit denials in the broker logs before reporting PASS.")
finally:
    for client in clients:
        try:
            client.disconnect()
            client.loop_stop()
        except Exception:
            pass
