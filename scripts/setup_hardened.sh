#!/usr/bin/env bash
# setup_hardened.sh - regenerate the secrets that are deliberately NOT shared
#
# The WP3 handover leaves out the TLS private key, the Mosquitto password file and
# the .env passwords (secrets must not travel in zips or git). This script creates
# a fresh, matching set so the hardened environment can be rebuilt locally.
#
# Run it from the project folder (the one containing docker-compose.hardened.yml):
#     bash scripts/setup_hardened.sh            # create secrets
#     bash scripts/setup_hardened.sh --force    # replace existing secrets
#
# Needs: openssl, and mosquitto_passwd (Mac: brew install mosquitto) or Docker.
# On Windows run it in Git Bash or WSL.
#
# Creates:
#   mosquitto/hardened/certs/ca.crt       test CA certificate (public; clients trust it)
#   mosquitto/hardened/certs/server.crt   broker certificate (CN=broker, SAN: broker, localhost, 127.0.0.1)
#   mosquitto/hardened/certs/server.key   broker private key (secret)
#   mosquitto/hardened/passwd             hashed passwords for sensor_hub and monitor (secret)
#   .env                                  the same two passwords for docker compose (secret)
#
# The CA private key is created in a temporary folder and deleted after signing.
# Every person who runs this gets different keys and passwords; the setup behaves
# identically. These are throwaway lab credentials.

set -euo pipefail

HARD=mosquitto/hardened
CERTS=$HARD/certs
DAYS=365

if [ ! -f docker-compose.hardened.yml ] || [ ! -d "$HARD" ]; then
  echo "Run this from the project folder (the one containing docker-compose.hardened.yml)." >&2
  exit 1
fi
command -v openssl >/dev/null 2>&1 || { echo "openssl not found." >&2; exit 1; }

if [ -e "$CERTS/server.key" ] || [ -e "$HARD/passwd" ] || [ -e .env ]; then
  if [ "${1:-}" != "--force" ]; then
    echo "Secrets already exist. Re-run with --force to replace them." >&2
    exit 1
  fi
fi

mkdir -p "$CERTS"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# ---- 1. Test certificate authority (key stays in $TMP and is deleted on exit) ----
openssl genrsa -out "$TMP/ca.key" 2048 2>/dev/null
openssl req -new -key "$TMP/ca.key" -subj "/CN=MQTT-Lab-Test-CA" -out "$TMP/ca.csr"
printf '%s\n' \
  "basicConstraints=critical,CA:TRUE" \
  "keyUsage=critical,keyCertSign,cRLSign" \
  "subjectKeyIdentifier=hash" > "$TMP/ca.ext"
openssl x509 -req -in "$TMP/ca.csr" -signkey "$TMP/ca.key" -sha256 -days "$DAYS" \
  -extfile "$TMP/ca.ext" -out "$CERTS/ca.crt" 2>/dev/null

# ---- 2. Broker key and certificate, signed by that CA ----
openssl genrsa -out "$CERTS/server.key" 2048 2>/dev/null
openssl req -new -key "$CERTS/server.key" -subj "/CN=broker" -out "$TMP/server.csr"
printf '%s\n' \
  "basicConstraints=CA:FALSE" \
  "keyUsage=digitalSignature,keyEncipherment" \
  "extendedKeyUsage=serverAuth" \
  "subjectAltName=DNS:broker,DNS:localhost,IP:127.0.0.1" \
  "subjectKeyIdentifier=hash" \
  "authorityKeyIdentifier=keyid" > "$TMP/server.ext"
openssl x509 -req -in "$TMP/server.csr" -CA "$CERTS/ca.crt" -CAkey "$TMP/ca.key" \
  -CAserial "$TMP/ca.srl" -CAcreateserial -sha256 -days "$DAYS" \
  -extfile "$TMP/server.ext" -out "$CERTS/server.crt" 2>/dev/null

# ---- 2b. Mutual TLS (2 Dec): client certs for sensor_hub and monitor, signed by
# the same CA. The broker now requires every client to present one of these
# (require_certificate + use_identity_as_username in mosquitto.conf) -- the
# Common Name IS the MQTT username, so these CNs must match the existing ACL's
# "user sensor_hub" / "user monitor" entries exactly, which is why the ACL file
# itself needed no changes.
mkdir -p "$CERTS/clients"
gen_client_cert() {   # gen_client_cert <common-name>
  local cn="$1"
  openssl genrsa -out "$CERTS/clients/$cn.key" 2048 2>/dev/null
  openssl req -new -key "$CERTS/clients/$cn.key" -subj "/CN=$cn" -out "$TMP/$cn.csr"
  printf '%s\n' \
    "basicConstraints=CA:FALSE" \
    "keyUsage=digitalSignature,keyEncipherment" \
    "extendedKeyUsage=clientAuth" > "$TMP/$cn.ext"
  openssl x509 -req -in "$TMP/$cn.csr" -CA "$CERTS/ca.crt" -CAkey "$TMP/ca.key" \
    -CAserial "$TMP/ca.srl" -CAcreateserial -sha256 -days "$DAYS" \
    -extfile "$TMP/$cn.ext" -out "$CERTS/clients/$cn.crt" 2>/dev/null
}
gen_client_cert sensor_hub
gen_client_cert monitor

# An untrusted client cert (self-signed, NOT signed by our CA) for the smoke
# test's "untrusted certificate is rejected" check.
openssl genrsa -out "$CERTS/clients/untrusted.key" 2048 2>/dev/null
openssl req -x509 -new -nodes -key "$CERTS/clients/untrusted.key" -sha256 -days "$DAYS" \
  -subj "/CN=untrusted-test-client" -out "$CERTS/clients/untrusted.crt"

# ---- 3. Random passwords (letters and digits only, safe in .env) ----
SENSOR_PW=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-24)
MONITOR_PW=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-24)

# ---- 4. Mosquitto password file (hashed) ----
rm -f "$HARD/passwd"
add_user() {   # add_user <user> <password> [create]
  if command -v mosquitto_passwd >/dev/null 2>&1; then
    mosquitto_passwd -b ${3:+-c} "$HARD/passwd" "$1" "$2"
  else
    # Fallback via the lab's own broker image (not tested on every platform)
    MSYS_NO_PATHCONV=1 docker run --rm -v "$PWD/$HARD:/work" eclipse-mosquitto:2.0.18 \
      mosquitto_passwd -b ${3:+-c} /work/passwd "$1" "$2"
  fi
}
add_user sensor_hub "$SENSOR_PW" create
add_user monitor "$MONITOR_PW"

# ---- 5. .env for docker compose (and for benchmarks/latency.py --secrets .env) ----
printf 'SENSOR_MQTT_PASSWORD=%s\nMONITOR_MQTT_PASSWORD=%s\n' "$SENSOR_PW" "$MONITOR_PW" > .env

# ---- 6. Permissions ----
# The broker runs as a different user inside the container and must be able to read
# the bind-mounted files, so key and passwd are not 0600. They are lab-only and git-ignored.
chmod 644 "$CERTS/ca.crt" "$CERTS/server.crt" "$CERTS/server.key" "$HARD/passwd"
chmod 644 "$CERTS/clients"/*.key "$CERTS/clients"/*.crt
chmod 600 .env

# ---- 7. Keep secrets out of git ----
touch .gitignore
for pattern in ".env" "mosquitto/hardened/passwd" "mosquitto/hardened/certs/"; do
  grep -qxF "$pattern" .gitignore || echo "$pattern" >> .gitignore
done

echo "Secrets created:"
echo "  $CERTS/ca.crt, server.crt, server.key"
echo "  $CERTS/clients/{sensor_hub,monitor}.{crt,key}   (required now -- mutual TLS, 2 Dec)"
echo "  $HARD/passwd   (users: sensor_hub, monitor)"
echo "  .env           (SENSOR_MQTT_PASSWORD, MONITOR_MQTT_PASSWORD)"
echo
echo "Start the hardened environment:"
echo "  docker compose -f docker-compose.hardened.yml up --build -d"
echo "Then check it:"
echo "  python3 tests/smoke_test.py"
