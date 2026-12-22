import ssl
import time
import os
import paho.mqtt.client as mqtt
from pathlib import Path

HOST = "127.0.0.1"
PORT = 8883
CA = Path("mosquitto/hardened/certs/ca.crt")
TOPIC = "home/frontdoor/lock/set"
PAYLOAD = "unlock"

# read monitor's password from .env (created by setup_hardened.sh)
env = {}
for line in Path(".env").read_text().splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
MONITOR_PW = env.get("MONITOR_MQTT_PASSWORD")
if not MONITOR_PW:
    raise SystemExit("MONITOR_MQTT_PASSWORD not found in .env -- run from the project root")

result = {}

def on_connect(client, userdata, flags, reason_code, properties=None):
    print(f"[CONNECT] monitor login: {reason_code}")
    client.publish(TOPIC, PAYLOAD, qos=1)

def on_publish(client, userdata, mid, reason_code=None, properties=None):
    result["code"] = reason_code
    print(f"[RESULT] PUBACK for '{TOPIC}' <- '{PAYLOAD}': {reason_code}")
    if reason_code is not None and str(reason_code) != "0" and "Success" not in str(reason_code):
        print("[RESULT] attack BLOCKED -- monitor could not inject the unlock command")
    else:
        print("[RESULT] attack would SUCCEED -- publish accepted")

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, protocol=mqtt.MQTTv5)
client.username_pw_set("monitor", MONITOR_PW)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.load_verify_locations(cafile=str(CA))
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.maximum_version = ssl.TLSVersion.TLSv1_2
# [GROUP-MOD] A, 2 Dec: present monitor's client certificate (mutual TLS)
context.load_cert_chain(
    certfile="mosquitto/hardened/certs/clients/monitor.crt",
    keyfile="mosquitto/hardened/certs/clients/monitor.key",
)
client.tls_set_context(context)

client.on_connect = on_connect
client.on_publish = on_publish

print(f"Connecting as 'monitor' and attempting to publish '{PAYLOAD}' to '{TOPIC}' ...")
try:
    client.connect(HOST, PORT, keepalive=10)
except (OSError, ssl.SSLError) as exc:
    print(f"[RESULT] connection failed before CONNACK: {exc} -- run setup_hardened.sh first "
          f"if mosquitto/hardened/certs/clients/monitor.crt is missing")
    raise SystemExit(0)
client.loop_start()
time.sleep(4)
client.loop_stop()
client.disconnect()
print("Done.")
