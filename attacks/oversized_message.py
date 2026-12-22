import json
import ssl
import time
from pathlib import Path

import paho.mqtt.client as mqtt

HOST = "127.0.0.1"
PORT = 8883
CA = Path("mosquitto/hardened/certs/ca.crt")

env = {}
for line in Path(".env").read_text().splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
SENSOR_PW = env.get("SENSOR_MQTT_PASSWORD")

disconnect_info = {}

def on_disconnect(client, userdata, flags, reason_code, properties=None):
    disconnect_info["reason"] = reason_code
    print(f"[EVENT] client disconnected by broker: {reason_code}")

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.load_verify_locations(cafile=str(CA))
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.maximum_version = ssl.TLSVersion.TLSv1_2
# [GROUP-MOD] A, 2 Dec: mutual TLS -- present sensor_hub's client cert so this
# connects the same way it did before (as sensor_hub), keeping this a test of
# the packet-size limit, not of whether a cert is present at all.
context.load_cert_chain(
    certfile="mosquitto/hardened/certs/clients/sensor_hub.crt",
    keyfile="mosquitto/hardened/certs/clients/sensor_hub.key",
)

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="oversize-test")
client.username_pw_set("sensor_hub", SENSOR_PW)
client.tls_set_context(context)
client.on_disconnect = on_disconnect
try:
    client.connect(HOST, PORT, keepalive=60)
except (OSError, ssl.SSLError) as exc:
    raise SystemExit(f"connection failed before CONNACK: {exc} -- run setup_hardened.sh "
                      f"first if mosquitto/hardened/certs/clients/sensor_hub.crt is missing")
client.loop_start()
time.sleep(1)

under_limit = "X" * 8000      # under the 8192 cap
over_limit = "X" * 20000      # well over the 8192 cap

r1 = client.publish("home/livingroom/temperature", under_limit, qos=1)
r1.wait_for_publish(timeout=5)
print(json.dumps({"test": "under_limit", "bytes": len(under_limit), "published_ok": r1.is_published()}))

time.sleep(1)

r2 = client.publish("home/livingroom/temperature", over_limit, qos=1)
try:
    r2.wait_for_publish(timeout=5)
    published_ok = r2.is_published()
except Exception as exc:
    published_ok = f"error: {exc}"
print(json.dumps({"test": "over_limit", "bytes": len(over_limit), "published_ok": published_ok}))

time.sleep(2)
print(json.dumps({"disconnect_event": str(disconnect_info.get("reason", "none -- connection stayed open"))}))

client.loop_stop()
try:
    client.disconnect()
except Exception:
    pass
