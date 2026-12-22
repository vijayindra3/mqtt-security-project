import ssl
import time
import paho.mqtt.client as mqtt
from pathlib import Path

HOST = "127.0.0.1"
PORT = 8883
CA = Path("mosquitto/hardened/certs/ca.crt")

def on_connect(client, userdata, flags, reason_code, properties=None):
    if reason_code == 0 or (hasattr(reason_code, "is_failure") and not reason_code.is_failure):
        print(f"[RESULT] CONNECTED anonymously (reason_code={reason_code}) -- attack would SUCCEED")
    else:
        print(f"[RESULT] CONNECTION REFUSED (reason_code={reason_code}) -- attack BLOCKED")

def on_message(client, userdata, msg):
    print(f"[LEAK] {msg.topic}: {msg.payload}")

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, protocol=mqtt.MQTTv5)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.load_verify_locations(cafile=str(CA))
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.maximum_version = ssl.TLSVersion.TLSv1_2
client.tls_set_context(context)

client.on_connect = on_connect
client.on_message = on_message

print(f"Attempting anonymous TLS connection to {HOST}:{PORT} and subscribing to '#' ...")
try:
    client.connect(HOST, PORT, keepalive=10)
except (OSError, ssl.SSLError) as exc:
    print(f"[RESULT] connection failed before CONNACK: {exc} -- attack BLOCKED")
    raise SystemExit(0)

client.subscribe("#")
client.loop_start()
time.sleep(4)
client.loop_stop()
client.disconnect()
print("Done.")
