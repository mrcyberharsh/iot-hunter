<div align="center">

<img src="frontend/assets/logo.png" alt="MR CYBER PULSE" width="380" />

<br />

#  IoT Hunter

**Next-Gen Defensive IoT Security & Network Reconnaissance Toolkit**

[![Version](https://img.shields.io/badge/Version-v3.1--Preview-00E5FF?style=flat-square&logo=semver&logoColor=0A0A0A)](https://github.com/mrcyberharsh/iot-hunter)
[![Python](https://img.shields.io/badge/Python-3.11+-3B82F6?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-AGPL--3.0-3B82F6?style=flat-square&logo=gnu&logoColor=white)](LICENSE)
[![Stars](https://img.shields.io/github/stars/mrcyberharsh/iot-hunter?style=flat-square&logo=github&color=00E5FF)](https://github.com/mrcyberharsh/iot-hunter/stargazers)
[![Issues](https://img.shields.io/github/issues/mrcyberharsh/iot-hunter?style=flat-square&logo=github&color=FF3B3B)](https://github.com/mrcyberharsh/iot-hunter/issues)
[![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-8B5CF6?style=flat-square&logo=git&logoColor=white)](https://github.com/mrcyberharsh/iot-hunter/pulls)

[Features](#-core-capabilities) • [Quick Start](#-quick-start) • [v4 Web Dashboard](#-v40-web-dashboard-preview) • [Architecture](#-architecture) • [Safety](#-safety--authorization)

</div>

---

> ** Security Notice:** IoT Hunter is strictly a **defensive auditing tool** for networks you own or have explicit written authorization to assess. Findings represent *leads for review*, not proof of exploitability.

## ⚡ Core Capabilities

| Module | Capability | Description |
| :--- | :--- | :--- |
|  **Discovery** | Active ARP & Subnet Scan | Rapidly inventories live hosts on private IPv4 segments (`/24` max). |
|  **Fingerprinting** | Service, Banner & OUI | Identifies hardware vendors via MAC OUI and extracts service banners. |
|  **Vuln Lookup** | CVE Intelligence | Maps detected services and versions against known CVE advisories. |
|  **TLS Hygiene** **(Planned)**| Certificate & Cipher Audit | Flags expired, self-signed, or weak-cipher TLS endpoints. |
|  **Protocol Audit** | IoT Traffic Inspection | Reviews configurations across common IoT communication protocols. |
|  **Drift Tracking** | Snapshot History | Tracks new, missing, and modified devices across the last 50 scans. |
|  **Reporting** | Automated Exports | Generates clean PDF and JSON audit reports with remediation guidance. |

Firmware scanning accepts input files up to 256 MiB. Tar extraction is limited to
10,000 entries, 256 MiB per file, and 512 MiB total expanded data. Reports redact
common credential fields and recognizable secret patterns, and local report files
are created with owner-only permissions. Review reports before sharing because no
automatic redaction can identify every possible secret. Optional `binwalk` and
`unsquashfs` extraction runs in a bubblewrap sandbox with a size-limited temporary
filesystem and live file/entry checks. Install `bubblewrap` to enable external
extractors; when it is unavailable, external extraction is skipped with a warning
and raw firmware string scanning remains available.

---

##  Quick Start

### 1. Clone & Setup

```bash
git clone https://github.com/mrcyberharsh/iot-hunter.git
cd iot-hunter
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements-dev.txt
PYTHONPATH=backend python -m pytest -q tests
```

> ℹ️ **Testing note:** the suite runs under **pytest** (`tests/` contains pytest-style tests). If you previously followed docs suggesting `unittest discover`, use the command above instead.

### 2. Platform Prerequisites

<details>
<summary><b>🐧 Linux (Debian / Ubuntu)</b></summary>
<br>

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-dev python3-tk libpcap-dev
sudo env PYTHONPATH=backend python3 backend/iothunter.py
```
</details>

<details>
<summary><b> Windows (Requires Npcap + Admin)</b></summary>
<br>

1. Install **Python 3.11+** (check *"Add python.exe to PATH"*).
2. Install **[Npcap](https://npcap.com/#download)** with **"WinPcap API-compatible Mode"** enabled.
3. Open **PowerShell as Administrator** and run:
```powershell
python backend/iothunter.py
```
</details>

<details>
<summary><b>🍎 macOS (Homebrew)</b></summary>
<br>

```bash
brew install python libpcap
sudo env PYTHONPATH=backend python3 backend/iothunter.py
```
</details>

### 3. Launch Modes

```bash
# Interactive CLI Scanner
sudo env PYTHONPATH=backend python3 backend/iothunter.py

# Desktop GUI (Tkinter)
sudo python3 backend/gui.py
```

<details>
<summary><b>📟 View Sample CLI Output</b></summary>
<br>

```text
DISCLAIMER: Only scan networks and devices you own or are
explicitly authorized to test. Unauthorized scanning may be illegal.
Type YES to confirm you are authorized to scan this network: YES

Select an option:
  1) Full scan (discovery + fingerprint + inventory history + protocol + anomaly + report)
  2) Discovery only
  3) Protocol scan only
  4) Anomaly monitor only
  5) Exit

Choice: 2
[*] Interface: Wi-Fi  IP: 192.0.2.10  Subnet: 192.0.2.0/24
[*] Running ARP discovery on the active local subnet...
```
</details>

---

## 🌐 v4.0 Web Dashboard (Preview)

The v4 dashboard wraps the existing scanning engine in a **FastAPI dark-mode web dashboard** while keeping CLI and Tkinter modes intact.

The dashboard opens on a compact asset overview with inventory-backed device, vendor,
port, and heuristic-risk summaries. Asset Discovery, Device Fingerprinting, Network
Map, Risk Intelligence, Reports & Exports, Scheduled Scans, scan history, team access,
API keys, audit history, and application settings use the existing API and SQLite
storage. Risk labels are local indicators, not CVSS scores.

### 🐳 Docker Deployment

```bash
cp .env.example .env
# Set a random value of at least 32 characters for IOT_HUNTER_ADMIN_SECRET in .env
docker compose --env-file .env -f docker/docker-compose.yml up --build
```
Access the dashboard at **`http://127.0.0.1:8080`** *(OpenAPI docs at `/docs`)*.

The compose file builds from the repository root. Persistent data and report directories are mounted from `./data` and `./reports`.

### One-command Linux install

**Read [`install.sh`](./install.sh) first and inspect what it does before running it.** The installer never invokes `sudo` or prints the admin secret. It binds the dashboard to `127.0.0.1`, preserves an existing `.env`, and creates `data/` and `reports/` owned by the current user.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh)
```

By default it uses Docker Compose when `docker compose` is available; otherwise it creates a Python virtual environment. Choose a mode or customize the location and port explicitly:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh) --docker
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh) --venv --dir "$HOME/.local/share/iot-hunter" --port 8080
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh) --venv --service
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh) --uninstall
```

The optional systemd user service does not use `sudo`; an active user systemd manager is required. The installer prints the dashboard URL and `.env` path, never the secret itself. Use `--uninstall` to stop/remove the managed app and service while preserving `.env`, `data/`, and `reports/`. On Ubuntu 24.04+, if dependencies are missing, the script prints the exact apt command; install them yourself and rerun it.

The API refuses to start unless `IOT_HUNTER_ADMIN_SECRET` is set to at least 32 characters. Use a randomly generated value, keep it private, and do not use the example placeholder.

To persist Telegram or webhook credentials, also set `IOT_HUNTER_ENCRYPTION_KEY`
to a Fernet key generated with:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Keep this key outside the database and back it up securely. Without it, alert secrets
cannot be saved. Telegram and webhooks are optional; delivery failures do not change
scan results. Webhooks require HTTPS on port 443, resolve only to public IP addresses,
are pinned to the validated IP for delivery, do not follow redirects, and use an
`X-IoT-Hunter-Signature` HMAC header with a timestamp that receivers should validate
to limit replay. The signing secret is shown only when first configured; save it
securely.

Role-bound API keys are stored as salted PBKDF2-HMAC-SHA256 verifiers (600,000
iterations). API keys created by earlier pre-release builds that stored plain
SHA-256 digests are revoked during database initialization and must be reissued.

### Local Web Dashboard

```bash
python -m pip install -r backend/requirements.txt
IOT_HUNTER_ADMIN_SECRET="$(openssl rand -hex 24)" PYTHONPATH=backend \
  python -m uvicorn webapp:app --app-dir backend --host 127.0.0.1 --port 8080
```

### 🔌 REST API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Dark-mode single-page web dashboard |
| `POST` | `/api/auth/token` | Issue Bearer token via the bootstrap `X-Admin-Secret` or a role-bound `X-API-Key` |
| `POST` | `/api/scan` | Trigger an explicitly authorized subnet scan |
| `GET` | `/api/scan/{id}/status` | Poll active scan progress and state |
| `GET` | `/api/devices` | Retrieve discovered device inventory |
| `GET` | `/api/scans` | Paginated scan history |
| `GET` | `/api/scans/trends` | Aggregated persisted scan counts by day |
| `POST` | `/api/schedule` | Configure cron-based recurring scans |
| `GET` | `/api/schedule` | List configured schedules and last execution status |
| `DELETE` | `/api/schedule/{id}` | Remove a scheduled scan |
| `GET` | `/api/alerts` | Paginated alert history |
| `GET` / `POST` | `/api/alerts/config` | Read delivery status or save encrypted alert settings |
| `POST` | `/api/alerts/test` | Send a test notification to configured channels |
| `GET` / `PUT` | `/api/settings` | Read or update safe application defaults |
| `GET` / `POST` | `/api/team/users` | List or add role-bound team members |
| `PATCH` / `DELETE` | `/api/team/users/{id}` | Update or disable a team member |
| `GET` / `POST` | `/api/api-keys` | List or create one-time API keys |
| `DELETE` | `/api/api-keys/{id}` | Revoke a key and its active sessions |
| `GET` | `/api/audit-log` | Paginated redacted management audit history |
| `GET` | `/api/report/{id}/pdf` | Download generated PDF audit report |

> **v4 Preview Caveats:** Scheduled scans are persisted in SQLite and restored on startup; the API does not expose a next-run timestamp. Scan progress is reported by completed subnet, not per host. Email delivery and Redis-backed scan queues are not implemented. Do not expose port `8080` directly to the public internet without a TLS reverse proxy and hardened access controls.

### Verify changes

Run these commands from the repository root:

```bash
python3 -m pytest -q
PYTHONPATH=backend python3 -m unittest discover -s tests -p 'test_*.py'
ruff check tests
python3 -m compileall -q backend tests
bandit -r backend -ll
shellcheck install.sh
```

CI also runs a clean Ubuntu installer smoke test that checks the dashboard response and authenticated/unauthenticated API behavior. The local Docker build requires Docker Engine and the Compose plugin.

---

## 📂 Architecture

```text
iot-hunter/
├── backend/
│   ├── iothunter.py      # Core CLI entry point
│   ├── gui.py            # Tkinter desktop interface
│   ├── webapp.py         # FastAPI application
│   ├── config.yaml       # Scanner configuration & thresholds
│   ├── requirements.txt
│   └── modules/          # Scanner and analysis modules
├── frontend/
│   ├── index.html        # Responsive web dashboard
│   └── assets/
├── docker/
│   ├── Dockerfile
│   └── docker-compose.yml
├── tests/
├── requirements-dev.txt
├── data/                 # Local SQLite & inventory snapshots (gitignored)
├── reports/              # Generated audit reports
└── logs/                 # Execution logs
```

---

##  Safety & Authorization

IoT Hunter is engineered with strict defensive guardrails:
- **Explicit Consent Gate:** Requires manual `YES` confirmation (or API authorization flag) before transmitting packets.
- **Scope Enforcement:** Strictly restricted to private IPv4 ranges (up to `/24` per subnet).
- **Zero Bruteforce:** No default credential guessing or intrusive exploitation is performed.
- **Local Privacy:** Inventory history (`data/inventory-history.json`, capped at 50 snapshots) stays strictly local. Review reports before sharing externally.

---

## 🤝 Contributing & License

Contributions, bug reports, and feature ideas are welcome! Check **[CONTRIBUTING.md](CONTRIBUTING.md)** and **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** before opening a PR. *(Never include real internal IPs, PCAPs, or credentials in public issues.)*

- **Browse beginner tasks:** [`good first issue`](https://github.com/mrcyberharsh/iot-hunter/labels/good%20first%20issue)
- **Author:** Harsh Saini · [MR Cyber Pulse](https://github.com/mrcyberharsh) (`cyber.h4rsh@zohomail.in`)
  **License:** Dual-licensed under **AGPL-3.0** (for open source) and a **Commercial License** (for proprietary/SaaS use). See [LICENSE](LICENSE) and [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) for details.
