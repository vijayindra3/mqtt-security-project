# MQTT Security Lab

A simulated smart home that shows how an insecure MQTT broker can be attacked, and how to stop it. The same attacks run against two versions of the system: a **baseline** broker with no protection and a **hardened** one.

![The dashboard shows the hardened broker rejecting a fake door-unlock command](docs/images/dashboard-hardened.png)

## Results

| Attack | Baseline broker | Hardened broker |
|---|---|---|
| Read every topic without logging in | Topics leaked | Blocked: no client certificate |
| Send a fake "unlock" command to the door | Door unlocks | Blocked: not authorised |
| Open 35 connections at once | 35 accepted | 18 accepted, 17 refused |
| Send an oversized message | 50,000 bytes accepted | 32,768 bytes rejected |

These results come from the live dashboard, running against real Mosquitto 2.0.18 brokers.

## How it is protected

- **Mutual TLS:** the broker and every client must prove their identity with a certificate
- **Topic permissions:** each client can only read or write the topics it needs
- **Limits:** at most 20 connections and 8 KB per packet
- **No plaintext:** port 1883 is closed

```mermaid
flowchart LR
    S[Simulated sensors<br>and door lock] -->|TLS + certificate| B[Mosquitto broker]
    B -->|TLS + certificate| D[Monitoring dashboard]
    A[Attacker] -.->|blocked| B
```

## Setup

You need Docker, Python 3.10 or newer, and OpenSSL. On Windows, run the setup script in Git Bash or WSL.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Run it

Run all commands from the project folder. Only one version can run at a time.

**Baseline (insecure on purpose)**

```bash
docker compose up --build -d
docker compose down              # stop it
```

**Hardened**

```bash
bash scripts/setup_hardened.sh   # creates new certificates and passwords
docker compose -f docker-compose.hardened.yml up --build -d
python tests/smoke_test.py       # six security checks
```

**Live dashboard**

```bash
python live_dashboard/dashboard_live.py
```

Open http://localhost:5050 to switch between the two brokers, launch attacks and watch the traffic.

The scripts in `attacks/` run single attacks against the hardened broker, for example `python attacks/command_injection.py`.

## Effect on speed

| | Baseline | Secured |
|---|---|---|
| Messages delivered | 300 of 300 | 300 of 300 |
| Median delivery time | 0.612 ms | 0.650 ms |
| 95th percentile | 0.897 ms | 1.015 ms |

The secured figures were measured with TLS and passwords, before client certificates were added. The raw data is in `benchmarks/results/`.

## Project structure

```
app/              Simulated devices and a text dashboard
attacks/          Attack scripts for the hardened broker
benchmarks/       Delivery-time test and its results
live_dashboard/   Web dashboard that runs the attacks
mosquitto/        Broker settings: default/ and hardened/
scripts/          Creates certificates and passwords
tests/            Security checks
```

## Limitations

- `benchmarks/latency.py` does not send a client certificate, so it cannot measure the current hardened broker.
- The queue limit of 100 messages is set but has not been tested under load.
- The monitoring account can read all device topics.
- This is a local lab, not a production setup. Only run the attacks against your own system.

## About

Coursework by a team of four at the University of East Anglia, 2026.

**My part (Vijayindra H P), environment lead:**

- set up and maintained the Docker lab and its two versions
- added mutual TLS, the setup script and the security checks
- built the live dashboard with a teammate

My teammates produced the original attack evidence, the first authentication, permission, TLS and limit settings, and the speed measurements.

**AI use:** the team used Claude (Anthropic) to generate base code for the Docker files, simulated devices and text dashboard, and for planning and code review. The team then changed and extended it. Changes marked `[GROUP-MOD]` in the code are the team's.
