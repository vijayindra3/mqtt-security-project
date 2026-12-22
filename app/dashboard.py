"""
Monitoring dashboard for the MQTT IoT Security Lab.

Subscribes to every topic under home/ and logs each reading, representing the
legitimate user of the smart-home data. View it with:

    docker logs -f mqtt-dashboard

Uses the same environment variables as sensors.py.
"""

import json
import logging
import os
import time

import paho.mqtt.client as mqtt

BROKER_HOST = os.getenv("BROKER_HOST", "localhost")
BROKER_PORT = int(os.getenv("BROKER_PORT", "1883"))
USERNAME = os.getenv("MQTT_USERNAME")
PASSWORD = os.getenv("MQTT_PASSWORD")
TLS_CA = os.getenv("MQTT_TLS_CA")
# [GROUP-MOD] A, 2 Dec: mutual TLS -- client certificate, needed once the
# broker set require_certificate true (see mosquitto/hardened/mosquitto.conf)
TLS_CERT = os.getenv("MQTT_TLS_CERT")
TLS_KEY = os.getenv("MQTT_TLS_KEY")

SUBSCRIPTION = "home/#"

logging.basicConfig(level=logging.INFO, format="%(asctime)s [dashboard] %(message)s",
                    datefmt="%H:%M:%S")
log = logging.getLogger(__name__)


def describe(payload):
    """Turn a JSON payload into a short human-readable summary."""
    try:
        data = json.loads(payload)
    except (json.JSONDecodeError, TypeError):
        return payload
    if not isinstance(data, dict):
        return payload
    if "value" in data:
        return f"{data['value']} {data.get('unit', '')}".strip()
    if "brightness" in data:
        return f"{data.get('state')} (brightness {data['brightness']}%)"
    if "state" in data:
        return str(data["state"])
    return payload


def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code.is_failure:
        log.error("connection refused: %s", reason_code)
        return
    log.info("connected to %s:%s, subscribing to %s", BROKER_HOST, BROKER_PORT, SUBSCRIPTION)
    client.subscribe(SUBSCRIPTION)


def on_message(client, userdata, msg):
    log.info("%-30s %s", msg.topic, describe(msg.payload.decode(errors="replace")))


def main():
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="dashboard")
    if USERNAME:
        client.username_pw_set(USERNAME, PASSWORD)
    if TLS_CA:
        client.tls_set(ca_certs=TLS_CA, certfile=TLS_CERT, keyfile=TLS_KEY)
    client.on_connect = on_connect
    client.on_message = on_message

    while True:
        try:
            client.connect(BROKER_HOST, BROKER_PORT, keepalive=60)
            break
        except OSError as exc:
            log.info("broker not reachable (%s), retrying in 2 s", exc)
            time.sleep(2)

    client.loop_forever()


if __name__ == "__main__":
    main()
