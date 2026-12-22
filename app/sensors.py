"""
Simulated smart-home devices for the MQTT IoT Security Lab.

Devices and topics
------------------
Temperature sensor  publishes  home/livingroom/temperature
Smart light         publishes  home/livingroom/light
Door lock           publishes  home/frontdoor/lock          (retained)
                    listens    home/frontdoor/lock/set      ("lock" / "unlock")

All payloads are JSON. The door lock acts on any command it receives, so in the
baseline deployment any client on the network can unlock it.

Configuration (environment variables)
-------------------------------------
BROKER_HOST       broker hostname             default: localhost
BROKER_PORT       broker port                 default: 1883
PUBLISH_INTERVAL  seconds between readings    default: 5
MQTT_USERNAME     username (hardened setup)   default: unset
MQTT_PASSWORD     password (hardened setup)   default: unset
MQTT_TLS_CA       CA certificate path; enables TLS when set
MQTT_TLS_CERT     client certificate path (mutual TLS, added 2 Dec)
MQTT_TLS_KEY      client private key path (mutual TLS, added 2 Dec)
"""

import json
import logging
import os
import random
import signal
import time

import paho.mqtt.client as mqtt

BROKER_HOST = os.getenv("BROKER_HOST", "localhost")
BROKER_PORT = int(os.getenv("BROKER_PORT", "1883"))
PUBLISH_INTERVAL = float(os.getenv("PUBLISH_INTERVAL", "5"))
USERNAME = os.getenv("MQTT_USERNAME")
PASSWORD = os.getenv("MQTT_PASSWORD")
TLS_CA = os.getenv("MQTT_TLS_CA")
# [GROUP-MOD] A, 2 Dec: mutual TLS -- client certificate, needed once the
# broker set require_certificate true (see mosquitto/hardened/mosquitto.conf)
TLS_CERT = os.getenv("MQTT_TLS_CERT")
TLS_KEY = os.getenv("MQTT_TLS_KEY")

TOPIC_TEMPERATURE = "home/livingroom/temperature"
TOPIC_LIGHT = "home/livingroom/light"
TOPIC_LOCK = "home/frontdoor/lock"
TOPIC_LOCK_SET = "home/frontdoor/lock/set"

logging.basicConfig(level=logging.INFO, format="%(asctime)s [sensors] %(message)s",
                    datefmt="%H:%M:%S")
log = logging.getLogger(__name__)


class TemperatureSensor:
    def __init__(self, device_id="temp-sensor-01", start=21.0):
        self.device_id = device_id
        self.value = start

    def read(self):
        # Small random drift, kept within a realistic indoor range
        self.value = round(min(26.0, max(17.0, self.value + random.uniform(-0.3, 0.3))), 1)
        return {"device": self.device_id, "value": self.value, "unit": "C", "ts": time.time()}


class SmartLight:
    def __init__(self, device_id="smart-light-01"):
        self.device_id = device_id
        self.on = False
        self.brightness = 0

    def read(self):
        # Occasionally toggles, as if someone switched it
        if random.random() < 0.2:
            self.on = not self.on
            self.brightness = random.randint(40, 100) if self.on else 0
        return {"device": self.device_id, "state": "on" if self.on else "off",
                "brightness": self.brightness, "ts": time.time()}


class DoorLock:
    def __init__(self, device_id="door-lock-01"):
        self.device_id = device_id
        self.locked = True

    def handle_command(self, command):
        command = command.strip().lower()
        if command not in ("lock", "unlock"):
            log.warning("door lock ignored unknown command: %r", command)
            return False
        self.locked = command == "lock"
        log.info("door lock command received: %s", command)
        return True

    def read(self):
        return {"device": self.device_id, "state": "locked" if self.locked else "unlocked",
                "ts": time.time()}


def build_client(client_id):
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
    if USERNAME:
        client.username_pw_set(USERNAME, PASSWORD)
    if TLS_CA:
        client.tls_set(ca_certs=TLS_CA, certfile=TLS_CERT, keyfile=TLS_KEY)
    return client


def connect_with_retry(client):
    while True:
        try:
            client.connect(BROKER_HOST, BROKER_PORT, keepalive=60)
            return
        except OSError as exc:
            log.info("broker not reachable (%s), retrying in 2 s", exc)
            time.sleep(2)


def main():
    temperature = TemperatureSensor()
    light = SmartLight()
    lock = DoorLock()

    client = build_client("sensor-hub")

    def publish_lock_state():
        client.publish(TOPIC_LOCK, json.dumps(lock.read()), qos=1, retain=True)

    def on_connect(client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            log.error("connection refused: %s", reason_code)
            return
        log.info("connected to %s:%s", BROKER_HOST, BROKER_PORT)
        client.subscribe(TOPIC_LOCK_SET, qos=1)

    def on_message(client, userdata, msg):
        if msg.topic == TOPIC_LOCK_SET:
            if lock.handle_command(msg.payload.decode(errors="replace")):
                publish_lock_state()

    client.on_connect = on_connect
    client.on_message = on_message

    running = True

    def stop(signum, frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    connect_with_retry(client)
    client.loop_start()

    while running:
        client.publish(TOPIC_TEMPERATURE, json.dumps(temperature.read()))
        client.publish(TOPIC_LIGHT, json.dumps(light.read()))
        publish_lock_state()
        time.sleep(PUBLISH_INTERVAL)

    client.loop_stop()
    client.disconnect()
    log.info("stopped")


if __name__ == "__main__":
    main()
