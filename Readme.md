<div align="center">

<img src="frontend/assets/logo.png" alt="IoT Hunter Logo" width="140" />

# IoT Hunter

**See your network. Understand your exposure. Secure your devices.**

*An open-source, defensive toolkit for discovering and reviewing IoT assets on networks you own or are explicitly authorized to assess.*

---

[![Python](https://img.shields.io/badge/Python-3.11%2B-22D3EE?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-AGPL--3.0-A855F7?style=for-the-badge&logo=gnu&logoColor=white)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/mrcyberharsh/iot-hunter?style=for-the-badge&logo=github&color=22D3EE)](https://github.com/mrcyberharsh/iot-hunter/stargazers)
[![Open issues](https://img.shields.io/github/issues/mrcyberharsh/iot-hunter?style=for-the-badge&logo=github&color=A855F7)](https://github.com/mrcyberharsh/iot-hunter/issues)
[![Docker Pulls](https://img.shields.io/docker/pulls/mrcyberharsh/iot-hunter?style=for-the-badge&logo=docker&color=2496ED)](https://hub.docker.com/r/mrcyberharsh/iot-hunter)
[![Discord](https://img.shields.io/badge/Discord-Join%20Community-7289DA?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/iot-hunter)

<a href="https://opensourcesecurityindex.io/" target="_blank" rel="noopener">
  <img
    style="width: 282px; height: 56px"
    src="https://opensourcesecurityindex.io/badge.svg"
    alt="Open Source Security Index - Fastest Growing Open Source Security Projects"
    width="282"
    height="56"
  />
</a>

</div>

---

## 🛡️ Quick Summary

| | |
|---|---|
| **Purpose** | Defensive IoT asset discovery & vulnerability context |
| **Scope** | Private IPv4 networks (max `/24` per scan) |
| **Interfaces** | Web Dashboard · CLI · Tkinter Desktop |
| **Backend** | FastAPI + SQLite · Persistent snapshots |
| **License** | AGPL-3.0 (dual-licensed for commercial) |

> **⚠️ Authorized use only.** IoT Hunter is a defensive auditing tool. Scan only networks and devices you own or have explicit permission to assess. Findings are indicators for investigation, not proof of exploitability.

---

## ✨ Features at a Glance

<div align="center">

| 🔍 **Asset Discovery** | 🏷️ **Device Fingerprinting** | 🔐 **Vulnerability Context** |
|:---:|:---:|:---:|
| Live hosts on private IPv4<br>Max scan scope: `/24` | MAC vendor, service, port,<br>banner enumeration | CVE references for detected<br>services & versions |

| 🗺️ **Network Overview** | ⚠️ **Risk Intelligence** | 📊 **Change Tracking** |
|:---:|:---:|:---:|
| Device inventory & topology<br>No inferred relationships | Local heuristic risk indicators<br>Not CVSS scores | New, missing, changed devices<br>Up to 50 snapshots |

| 📦 **Firmware Review** | 📄 **Reporting** | ⚙️ **Operations** |
|:---:|:---:|:---:|
| Bounded extraction & analysis<br>Sandboxed external extractors | PDF & JSON reports<br>Secret patterns redacted | Scan history, schedules,<br>team roles, API keys, audit log |

</div>

---

## 🚀 Quick Start

### Docker Compose (Recommended)

```bash
# 1. Clone & enter
git clone https://github.com/mrcyberharsh/iot-hunter.git
cd iot-hunter

# 2. Configure
cp .env.example .env
# Edit .env → set IOT_HUNTER_ADMIN_SECRET (min 32 chars)

# 3. Launch
docker compose --env-file .env -f docker/docker-compose.yml up --build
```

🎯 **Open:** `http://127.0.0.1:8080` · **API Docs:** `http://127.0.0.1:8080/docs`

---

### Local Python Environment

```bash
# Install dependencies
pip install -r backend/requirements.txt

# Generate secure admin secret
export IOT_HUNTER_ADMIN_SECRET="$(openssl rand -hex 24)"

# Run dashboard
PYTHONPATH=backend python3 -m uvicorn webapp:app \
  --app-dir backend --host 127.0.0.1 --port 8080
```

> 🔒 **Security note:** Dashboard binds to localhost by default. For remote access, use a TLS reverse proxy (nginx/Traefik) with proper auth.

---

### One-Command Installer (Linux)

```bash
# Review first, then run
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh)

# Options:
# --docker              Docker Compose mode
# --venv --dir ~/path --port 8080    Python venv mode
# --venv --service       Systemd user service
# --uninstall            Clean removal
```

---

## 💻 CLI & Desktop Interfaces

<details>
<summary><strong>CLI Scanner</strong></summary>

```bash
# Install dev requirements
pip install -r requirements-dev.txt

# Run scanner (needs root for packet capture)
sudo env PYTHONPATH=backend python3 backend/iothunter.py
```

<details>
<summary>Example interactive flow</summary>

```text
DISCLAIMER: Only scan networks and devices you own or are
explicitly authorized to test.
Type YES to confirm you are authorized to scan this network: YES

Select an option:
  1) Full scan
  2) Discovery only
  3) Protocol scan only
  4) Anomaly monitor only
  5) Exit
```
</details>
</details>

<details>
<summary><strong>Tkinter Desktop GUI</strong></summary>

```bash
sudo python3 backend/gui.py
```
</details>

> 📦 **Windows:** Install Python 3.11+ and [Npcap](https://npcap.com/#download) with WinPcap API-compatible mode. Run PowerShell as Administrator: `python backend/iothunter.py`

---

## 🌐 Web Dashboard

The dashboard uses FastAPI + SQLite with a responsive, mobile-friendly UI.

### Sections

| Section | Description |
|---------|-------------|
| **📊 Overview** | Inventory-backed device & risk summaries |
| **🔍 Discovery & Inventory** | Authorized scans, device details, filtering, CSV/JSON export |
| **🗺️ Network Map** | Category-based topology (no inferred relationships) |
| **⚠️ Risk Intelligence** | Heuristic risk distribution & vulnerability summaries |
| **📄 Reports & History** | Generated PDF/JSON reports, persisted scan history |
| **⏰ Schedules & Alerts** | Recurring scans, Telegram/webhook notifications |
| **👥 Management** | Team access, role-bound API keys, settings, audit log |

---

## 📡 API Reference

| Area | Endpoints |
|------|-----------|
| **Auth** | `GET /`, `POST /api/auth/token` |
| **Scanning** | `POST /api/scan`, `GET /api/scan/{id}/status`, `GET /api/devices` |
| **History** | `GET /api/scans`, `GET /api/scans/trends` |
| **Schedules** | `GET/POST /api/schedule`, `DELETE /api/schedule/{id}` |
| **Alerts** | `GET /api/alerts`, `GET/POST /api/alerts/config`, `POST /api/alerts/test` |
| **Settings** | `GET/PUT /api/settings` |
| **Team & API Keys** | `/api/team/users`, `/api/api-keys` |
| **Audit & Reports** | `GET /api/audit-log`, `GET /api/report/{id}/pdf` |

### Authentication

```bash
# Get bearer token
curl -X POST http://127.0.0.1:8080/api/auth/token \
  -H "X-Admin-Secret: YOUR_ADMIN_SECRET"

# Use token for protected routes
curl -H "Authorization: Bearer TOKEN" http://127.0.0.1:8080/api/devices
```

- **Admin Secret:** `X-Admin-Secret` header (bootstrap)
- **API Keys:** `X-API-Key` header (role-bound, PBKDF2-SHA256, 600k iterations)

---

## ⚙️ Configuration

### Required

```env
# .env - REQUIRED
IOT_HUNTER_ADMIN_SECRET=your-random-secret-at-least-32-chars
```

```bash
# Generate secure secret
openssl rand -hex 24
```

### Optional: Encrypted Secrets (Telegram/Webhooks)

```bash
# Generate Fernet key
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# Add to .env
IOT_HUNTER_ENCRYPTION_KEY=your-fernet-key
```

### Webhook Security

- HTTPS only (port 443)
- Pinned to validated IP, no redirects
- HMAC signature: `X-IoT-Hunter-Signature` + timestamp
- Validate timestamp to prevent replay

---

## 📦 Firmware Analysis

| Limit | Value |
|-------|-------|
| Max file size | 256 MiB |
| Tar entries | 10,000 |
| Max file (extracted) | 256 MiB |
| Total expanded | 512 MiB |

**External extractors** (optional): `binwalk`, `unsquashfs` run in `bubblewrap` sandbox with size-limited tmpfs. Install `bubblewrap` to enable.

---

## 📄 Reporting

- **Formats:** PDF, JSON
- **Redaction:** Common credential fields & secret patterns auto-redacted
- **Permissions:** Owner-only on generated files
- **Retention:** 50 inventory snapshots max (in `data/`)

> ⚠️ Review reports before sharing. Redaction catches common patterns but not everything.

---

## 🛠 Development

```bash
# Install dev deps
pip install -r requirements-dev.txt

# Run tests
PYTHONPATH=backend python3 -m pytest -q

# Lint & quality
ruff check tests
python3 -m compileall -q backend tests
bandit -r backend -ll
shellcheck install.sh
```

**CI runs:** Ubuntu installer smoke test · Dashboard/API checks · Docker validation

---

## 📂 Project Structure

```text
iot-hunter/
├── backend/
│   ├── iothunter.py       # CLI scanner
│   ├── gui.py             # Tkinter desktop interface
│   ├── webapp.py          # FastAPI dashboard & API
│   ├── config.yaml        # Scanner settings
│   └── modules/           # Discovery & analysis modules
├── frontend/
│   ├── index.html         # Responsive web dashboard
│   └── assets/            # Logo, icons, styles
├── docker/                # Docker Compose & Dockerfiles
├── tests/                 # Unit & integration tests
├── data/                  # SQLite DB & inventory (gitignored)
├── reports/               # Generated PDF/JSON reports
└── logs/                  # Execution logs
```

---

## 🤝 Contributing

We welcome bug reports, improvements, and PRs! Please read:

- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Guidelines & workflow
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — Community standards

> ⚠️ **Do not include** real internal IPs, packet captures, or credentials in issues.

- [Good first issues](https://github.com/mrcyberharsh/iot-hunter/labels/good%20first%20issue)
- [Open an issue](https://github.com/mrcyberharsh/iot-hunter/issues)
- [Browse PRs](https://github.com/mrcyberharsh/iot-hunter/pulls)

---

## 📜 License & Credits

**Created by:** [Harsh Saini](https://github.com/mrcyberharsh) · [MR CYBER PULSE](https://github.com/mrcyberharsh)

**License:** Dual-licensed — **AGPL-3.0** for open-source use · Commercial license for proprietary/SaaS use

See [`LICENSE`](LICENSE) and [`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md) for details.

---

<div align="center">

---

<a href="https://opensourcesecurityindex.io/" target="_blank" rel="noopener">
  <img
    style="width: 282px; height: 56px"
    src="https://opensourcesecurityindex.io/badge.svg"
    alt="Open Source Security Index - Fastest Growing Open Source Security Projects"
    width="282"
    height="56"
  />
</a>

---

**Built for responsible IoT security research.**

</div>