<div align="center">

<img src="frontend/assets/logo.png" alt="MR CYBER PULSE" width="120" />

# IoT Hunter

**See your network. Understand your exposure. Secure your devices.**

An open-source, defensive toolkit for discovering and reviewing IoT assets on
networks you own or are explicitly authorized to assess.

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0D1117?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-0D1117?style=flat-square&logo=gnu&logoColor=white)](LICENSE)
[![Stars](https://img.shields.io/github/stars/mrcyberharsh/iot-hunter?style=flat-square&logo=github&labelColor=0D1117&color=2F81F7)](https://github.com/mrcyberharsh/iot-hunter/stargazers)
[![Forks](https://img.shields.io/github/forks/mrcyberharsh/iot-hunter?style=flat-square&logo=github&labelColor=0D1117&color=2F81F7)](https://github.com/mrcyberharsh/iot-hunter/forks)
[![Issues](https://img.shields.io/github/issues/mrcyberharsh/iot-hunter?style=flat-square&logo=github&labelColor=0D1117&color=2F81F7)](https://github.com/mrcyberharsh/iot-hunter/issues)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub_Sponsors-ea4aaa?style=flat-square&logo=github)](https://github.com/sponsors/mrcyberharsh)

<a href="https://opensourcesecurityindex.io/" target="_blank" rel="noopener">
  <img src="https://opensourcesecurityindex.io/badge.svg" alt="Open Source Security Index" width="200" />
</a>

[Features](#-what-it-does) · [Quick start](#-quick-start) · [Dashboard](#-run-the-web-dashboard) · [CLI](#-cli-and-desktop-modes) · [API](#api-reference) · [Security](#-configuration-and-data-protection) · [Contributing](#contributing) · [Sponsor](#-sponsor)

</div>

---

> [!WARNING]
> **Authorized use only.** IoT Hunter is a defensive auditing tool. Scan only
> networks and devices you own or have explicit permission to assess. Findings
> are indicators for investigation, not proof that a device is exploitable.

## ✦ What it does

| Capability | What you can review |
|---|---|
| **Asset discovery** | Live hosts on private IPv4 networks, with a maximum scan scope of `/24` |
| **Device fingerprinting** | Available MAC vendor, service, port, and banner information |
| **Vulnerability context** | CVE references associated with detected services and versions |
| **Network overview** | Device inventory and category-based topology view. Relationships are not inferred |
| **Risk intelligence** | Local heuristic risk indicators and device-level findings; these are not CVSS scores |
| **Change tracking** | New, missing, and changed devices across up to 50 local inventory snapshots |
| **Firmware review** | Bounded archive extraction and string analysis, with optional sandboxed external extractors |
| **Reporting** | PDF and JSON audit reports with common secret patterns redacted. Review reports before sharing |
| **Operations** | Scan history, persisted schedules, team roles, API keys, and redacted audit history |

The browser dashboard complements the existing CLI scanner and Tkinter interface;
it does not replace the scanning engine.

## ⚡ Quick start

**Linux, one command:**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh)
```

Then open **http://127.0.0.1:8080**

> [!NOTE]
> Read [`install.sh`](./install.sh) and inspect what it does before running it.
> The installer does not invoke `sudo`, reveal the admin secret, or overwrite an
> existing `.env`. It binds the dashboard to `127.0.0.1` and preserves `.env`,
> `data/`, and `reports/` during uninstall.

<details>
<summary><strong>Installer options</strong></summary>

```bash
# Docker Compose
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh) --docker

# Python virtual environment, custom location and port
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh) --venv --dir "$HOME/.local/share/iot-hunter" --port 8080

# Optional systemd user service / uninstall
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh) --venv --service
bash <(curl -fsSL https://raw.githubusercontent.com/mrcyberharsh/iot-hunter/main/install.sh) --uninstall
```

The service option requires an active user systemd manager. On Ubuntu 24.04+
with missing dependencies, the installer prints the required `apt` command for
you to run.

</details>

## ◈ Run the web dashboard

### Docker Compose

Inspect the Compose configuration and `.env.example`, then create a local
environment file and set a private admin secret of at least 32 characters:

```bash
cp .env.example .env
# Set IOT_HUNTER_ADMIN_SECRET in .env to a random value of at least 32 characters.
docker compose --env-file .env -f docker/docker-compose.yml up --build
```

Open **http://127.0.0.1:8080**. Interactive API documentation is available at
**http://127.0.0.1:8080/docs**. Persistent application data and reports are
stored in `./data` and `./reports`.

### Local Python environment

```bash
python3 -m pip install -r backend/requirements.txt
export IOT_HUNTER_ADMIN_SECRET="$(openssl rand -hex 24)"
PYTHONPATH=backend python3 -m uvicorn webapp:app \
  --app-dir backend --host 127.0.0.1 --port 8080
```

> [!CAUTION]
> The dashboard binds to localhost in this example. Do not expose it directly to
> the public internet; use a TLS reverse proxy and hardened access controls if
> remote access is required.

### Debian/Ubuntu package

Signed `.deb` packages are attached to
[GitHub releases](https://github.com/mrcyberharsh/iot-hunter/releases). Pick the
package matching your distribution and architecture, verify it as described in
[`docs/packaging.md`](docs/packaging.md), then install it:

```bash
sudo apt install ./iot-hunter_4.0.0-1~bookworm_amd64.deb
```

The package provides the `iot-hunter` CLI, `iot-hunter-web` and
`iot-hunter-gui` launchers, a desktop entry, and a systemd service on
`127.0.0.1:8080`. See [`docs/packaging.md`](docs/packaging.md) for supported
platforms, the package layout, build commands, and `SHA256SUMS` and GPG
signature verification.

## ⌘ CLI and desktop modes

Install the development requirements and run the scanner:

```bash
python3 -m pip install -r requirements-dev.txt
sudo env PYTHONPATH=backend python3 backend/iothunter.py
```

On Windows, install Python 3.11+ and [Npcap](https://npcap.com/#download) with
WinPcap API-compatible mode. Run PowerShell as Administrator:

```powershell
python backend/iothunter.py
```

The desktop interface is built with Tkinter:

```bash
sudo python3 backend/gui.py
```

Packet discovery may require elevated privileges and platform-specific packet
capture dependencies. Confirm authorization in the scanner before proceeding.

<details>
<summary><strong>Example CLI flow</strong></summary>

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

## ◉ Dashboard capabilities

The dashboard uses the existing FastAPI backend and SQLite data. Its sections cover:

- **Overview:** inventory-backed device and risk summaries
- **Discovery and inventory:** authorized scans, device details, filtering, and exports
- **Network map:** device categories without invented network relationships
- **Risk intelligence:** heuristic risk distribution and vulnerability summaries
- **Reports and history:** generated reports and persisted scan history
- **Schedules and alerts:** recurring scans and optional Telegram/webhook configuration
- **Management:** team access, role-bound API keys, application settings, and audit history

### API reference

| Area | Routes |
|---|---|
| Dashboard and authentication | `GET /`, `POST /api/auth/token` |
| Scanning and devices | `POST /api/scan`, `GET /api/scan/{id}/status`, `GET /api/devices` |
| Scan history | `GET /api/scans`, `GET /api/scans/trends` |
| Schedules | `GET, POST /api/schedule`, `DELETE /api/schedule/{id}` |
| Alerts | `GET /api/alerts`, `GET, POST /api/alerts/config`, `POST /api/alerts/test` |
| Settings | `GET, PUT /api/settings` |
| Team and API keys | `/api/team/users`, `/api/api-keys` |
| Audit and reports | `GET /api/audit-log`, `GET /api/report/{id}/pdf` |

Authenticate with the bootstrap `X-Admin-Secret` or a role-bound `X-API-Key` at
`POST /api/auth/token`; use the returned bearer token for protected routes.
New API keys are stored as salted PBKDF2-HMAC-SHA256 verifiers using 600,000
iterations. Keys issued by pre-release builds that stored plain SHA-256 digests
are revoked at database initialization and must be reissued.

### Current limitations

- Risk labels are locally derived indicators, not CVSS scores
- Schedule records persist across restarts, but the API does not expose a next-run timestamp
- Scan progress is reported by completed subnet, not per host
- Email delivery and Redis-backed scan queues are not implemented
- Telegram and webhooks are optional; delivery failures do not change scan results

## ⚿ Configuration and data protection

The API requires `IOT_HUNTER_ADMIN_SECRET` set to a random value of at least
32 characters. Keep it private and do not use the example placeholder.

To save Telegram or webhook credentials, configure
`IOT_HUNTER_ENCRYPTION_KEY` with a Fernet key:

```bash
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Keep the encryption key outside the database and back it up securely. Without
it, alert secrets cannot be saved. Webhooks require HTTPS on port 443, resolve
only to public IP addresses, are pinned to the validated IP, and do not follow
redirects. Requests include an `X-IoT-Hunter-Signature` HMAC header and timestamp;
receivers should validate the timestamp to limit replay. A webhook signing
secret is shown only when first configured.

Firmware scanning accepts files up to 256 MiB. Tar extraction is limited to
10,000 entries, 256 MiB per file, and 512 MiB total expanded data. Optional
`binwalk` and `unsquashfs` extraction runs in a bubblewrap sandbox with a
size-limited temporary filesystem and live file/entry checks. Install
`bubblewrap` to enable those extractors; otherwise external extraction is
skipped with a warning and raw firmware string scanning remains available.

Reports redact common credential fields and recognizable secret patterns.
Generated local report files use owner-only permissions, but redaction cannot
identify every possible secret. Review reports before sharing. Local inventory
history is stored in `data/` and capped at 50 snapshots.

## ⛭ Development and tests

```bash
python3 -m pip install -r requirements-dev.txt
PYTHONPATH=backend python3 -m pytest -q
ruff check tests
python3 -m compileall -q backend tests
bandit -r backend -ll
shellcheck install.sh
```

CI also runs an Ubuntu installer smoke test, including dashboard and
authenticated/unauthenticated API checks. Docker validation requires Docker
Engine and the Compose plugin.

## ⌂ Project structure

```text
iot-hunter/
├── backend/
│   ├── iothunter.py       # CLI scanner
│   ├── gui.py             # Tkinter desktop interface
│   ├── webapp.py          # FastAPI dashboard and API
│   ├── config.yaml        # Scanner settings
│   └── modules/           # Discovery and analysis modules
├── frontend/
│   ├── index.html         # Responsive web dashboard
│   └── assets/
├── docker/                # Docker deployment
├── tests/
├── data/                  # Local database and inventory (gitignored)
├── reports/               # Generated reports
└── logs/                  # Execution logs
```

## Contributing

Bug reports, improvements, and pull requests are welcome. Please read
[`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) first. Do not include real internal
IP addresses, packet captures, or credentials in public issues.

- [Good first issues](https://github.com/mrcyberharsh/iot-hunter/labels/good%20first%20issue)
- [Open an issue](https://github.com/mrcyberharsh/iot-hunter/issues)
- [Browse pull requests](https://github.com/mrcyberharsh/iot-hunter/pulls)

## ❤️ Sponsor

**IoT Hunter** is maintained by **MR. Cyber Pulse** — a solo founder building
defensive IoT security tools for Indian SMBs (CERT-In, DPDP compliance).

If you find IoT Hunter valuable, please consider sponsoring its development:

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub_Sponsors-ea4aaa?style=for-the-badge&logo=github)](https://github.com/sponsors/mrcyberharsh)
[![Sponsor Details](https://img.shields.io/badge/View-SPONSORS.md-0D1117?style=for-the-badge)](SPONSORS.md)

### Sponsorship Tiers

| Tier | Monthly | Benefits |
|------|---------|----------|
| ☕ **Coffee** | $5 | Thanks in README, Discord role |
| 🛡️ **Defender** | $25 | Early access, priority triage, monthly updates |
| 🏢 **Guardian** | $100 | Logo in README, direct maintainer access |
| 🌟 **Patron** | $500 | Feature voting, custom integration support |

**Corporate plans** available — contact `manager.prachi@zohomail.in`

### Other Ways to Support

- ⭐ Star the repo
- 🐛 Report bugs
- 📝 Improve docs
- 🔀 Submit PRs
- 🗣️ Share with others

---

## License and credits

Created by **Harsh Saini · [MR. CYBER PULSE](https://github.com/mrcyberharsh)**.
IoT Hunter is dual-licensed under **AGPL-3.0** for open-source use and a
commercial license for proprietary/SaaS use. See [`LICENSE`](LICENSE) and
[`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md) for details.

---

<div align="center">

**Built for responsible IoT security research.**

</div>