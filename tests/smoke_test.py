"""Smoke test: is the hardened MQTT broker up and enforcing its controls?

Run on the host after `docker compose -f docker-compose.hardened.yml up -d`.
Reads the passwords from .env and trusts mosquitto/hardened/certs/ca.crt.
Only talks to your own lab broker on 127.0.0.1.

    python3 tests/smoke_test.py
"""

import os
import socket
import ssl
import sys
import threading
from pathlib import Path

import paho.mqtt.client as mqtt

HOST = "127.0.0.1"
TLS_PORT = int(os.environ.get("MQTT_TLS_PORT", "8883"))
PLAIN_PORT = int(os.environ.get("MQTT_PLAIN_PORT", "1883"))
ROOT = Path(os.environ.get("LAB_ROOT", "."))
CA = ROOT / "mosquitto/hardened/certs/ca.crt"
TIMEOUT = 6


def read_env(path):
    values = {}
    for line in Path(path).read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


CLIENT_CERTS = ROOT / "mosquitto/hardened/certs/clients"


def connect(username=None, password=None, cert_cn=None):
    """Return (client, outcome). outcome is 'ok' or a short failure description.

    cert_cn: [GROUP-MOD] A, 2 Dec -- name of a client cert under
    mosquitto/hardened/certs/clients/<cert_cn>.{crt,key} to present for mutual
    TLS. The broker now sets require_certificate true, so a connection with no
    cert (cert_cn=None) is expected to fail at the TLS handshake itself, before
    on_connect ever fires -- username/password are kept as arguments for
    backward-compatible calls below but are no longer checked by the broker
    for this listener (use_identity_as_username derives identity from the
    certificate's CN instead; see mosquitto.conf).
    """
    done = threading.Event()
    result = []

    def on_connect(client, userdata, flags, reason_code, properties):
        result.append("ok" if not reason_code.is_failure else f"refused: {reason_code}")
        done.set()

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, protocol=mqtt.MQTTv5)
    if username:
        client.username_pw_set(username, password)
    # Pinned to TLS 1.2: a newer OpenSSL client negotiating TLS 1.3 can send
    # ClientHello extensions an older Mosquitto/OpenSSL build cannot parse,
    # which surfaces as "tlsv1 alert decode error" before any credential is checked.
    # Pinned to TLS 1.2 via a modern SSLContext: a newer OpenSSL client negotiating
    # TLS 1.3 can send ClientHello extensions an older Mosquitto/OpenSSL build cannot
    # parse, which surfaces as "tlsv1 alert decode error" before any credential check.
    # (ssl.PROTOCOL_TLSv1_2 was removed in newer Python, hence the context form.)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(CA))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    if cert_cn:
        context.load_cert_chain(
            certfile=str(CLIENT_CERTS / f"{cert_cn}.crt"),
            keyfile=str(CLIENT_CERTS / f"{cert_cn}.key"),
        )
    client.tls_set_context(context)
    client.on_connect = on_connect
    try:
        client.connect(HOST, TLS_PORT, keepalive=20)
    except (OSError, ssl.SSLError) as exc:
        return client, f"connection failed: {exc}"
    client.loop_start()
    if not done.wait(TIMEOUT):
        return client, "no response"
    return client, result[0]


def close(client):
    try:
        client.disconnect()
        client.loop_stop()
    except Exception:
        pass


def publish_result(client, topic):
    done = threading.Event()
    result = []

    def on_publish(client, userdata, mid, reason_code, properties):
        result.append(str(reason_code))
        done.set()

    client.on_publish = on_publish
    client.publish(topic, "SMOKE_TEST_ONLY", qos=1)
    return result[0] if done.wait(TIMEOUT) else "no acknowledgement"


def subscribe_result(client, topic):
    done = threading.Event()
    result = []

    def on_subscribe(client, userdata, mid, reason_codes, properties):
        result.append(", ".join(str(code) for code in reason_codes))
        done.set()

    client.on_subscribe = on_subscribe
    client.subscribe(topic, qos=1)
    return result[0] if done.wait(TIMEOUT) else "no acknowledgement"


def main():
    # env/.env passwords are no longer checked by the broker for this listener
    # (use_identity_as_username), but reading them still confirms the file
    # exists -- setup_hardened.sh still writes it for defense-in-depth / any
    # tooling that assumes it's there.
    env = read_env(ROOT / ".env")
    failures = 0

    def check(name, passed, detail=""):
        nonlocal failures
        failures += 0 if passed else 1
        print(f"[{'PASS' if passed else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))

    # [GROUP-MOD] A, 2 Dec: mutual TLS -- these two now present a client cert
    # (cert_cn=...) instead of a username/password; identity comes from the
    # cert's CN, which is why the usernames below still match the ACL file.
    sensor, outcome = connect(cert_cn="sensor_hub")
    check("TLS connection with valid sensor_hub certificate", outcome == "ok", outcome)
    close(sensor)

    monitor, outcome = connect(cert_cn="monitor")
    check("TLS connection with valid monitor certificate", outcome == "ok", outcome)

    if outcome == "ok":
        ack = publish_result(monitor, "home/frontdoor/lock/set")
        check("monitor cannot publish to home/frontdoor/lock/set (ACL)",
              "not authorized" in ack.lower() or "135" in ack, f"PUBACK: {ack}")
        ack = subscribe_result(monitor, "#")
        print(f"[INFO] monitor subscribe to '#': SUBACK {ack}")
    close(monitor)

    # [GROUP-MOD] A, 2 Dec: with require_certificate true, a client with no
    # cert at all now fails at the TLS handshake itself (before on_connect),
    # which is a *stronger* result than the old "anonymous login refused" --
    # same check, earlier and harder rejection point.
    anon, outcome = connect()
    check("connection with no client certificate is rejected", outcome != "ok", outcome)
    close(anon)

    # [GROUP-MOD] A, 2 Dec: replaces the old "wrong password is rejected"
    # check, which no longer applies once passwords are bypassed for this
    # listener -- the equivalent mutual-TLS check is an untrusted certificate
    # (self-signed, not issued by our CA; generated by setup_hardened.sh).
    bad, outcome = connect(cert_cn="untrusted")
    check("untrusted (non-CA-signed) certificate is rejected", outcome != "ok", outcome)
    close(bad)

    try:
        socket.create_connection((HOST, PLAIN_PORT), timeout=3).close()
        check(f"plaintext port {PLAIN_PORT} is closed", False, "connection accepted")
    except OSError:
        check(f"plaintext port {PLAIN_PORT} is closed", True, "connection refused")

    print("\nAll checks passed." if not failures else f"\n{failures} check(s) failed.")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
