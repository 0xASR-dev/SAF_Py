# SAF-Py: Security Automation Framework

![Python](https://img.shields.io/badge/Python-3.11-blue)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688)
![Vue](https://img.shields.io/badge/UI-Vue%203-42b883)
[![Website](https://img.shields.io/badge/site-live-1a4be0)](https://0xasr-dev.github.io/SAF_Py/)

A Python toolkit that automates routine security checks: port scanning, log threat detection, ML anomaly detection, alerting and report generation. You can use it from a **command line** or from a **web dashboard** (FastAPI backend + Vue 3 frontend). Both use the same engine modules.

**Website:** https://0xasr-dev.github.io/SAF_Py/ (the landing page only; the dashboard runs on your own machine).

[![SAF-Py landing page: self-hosted network security scanner, with a port scan and its findings](docs/images/landing.jpg)](https://0xasr-dev.github.io/SAF_Py/)

> **Legal:** only scan systems you own or have written permission to test. Port scanning can trigger alarms on monitored networks.

---

## What works today

| Area | Status | Notes |
|---|---|---|
| TCP port scan | ✅ | Socket connect scan with a thread pool. No SYN or UDP scanning |
| Service detection | ✅ | Port-number lookup plus banner fingerprinting for OpenSSH, Apache, nginx, IIS, vsftpd, ProFTPD, Exim, MySQL and MariaDB versions |
| Vulnerability scan | ✅ | Exposure rules per service, plus **CVE lookup in the NVD** for detected versions (CVSS-scored, top 10 per service) and **SSL/TLS checks** (expired, expiring, self-signed, hostname mismatch, weak key, weak cipher, old protocol) |
| Log parsing | ✅ | auth, syslog, Apache and Nginx formats, auto-detected |
| Log threat detection | ✅ | Regex rules (brute force, SQL injection, XSS, privilege escalation...) plus per-IP failure counts |
| ML anomaly detection | ✅ | Isolation Forest + z-score on per-line log features (message length, failures, status, size, path length, requests per IP). Web: tick *Also run ML anomaly detection* on a log-analysis scan. CLI: `--ml`. Reported as LOW/MEDIUM with the log line quoted: hints to investigate, never alerts |
| Network monitor | 🟡 | Inspects the machine SAF-Py runs on (connections, listeners on known backdoor ports). No packet capture |
| Alerts | ✅ | Web: scans with HIGH/CRITICAL findings raise an alert. CLI: console + `data/alerts.log` |
| Reports | ✅ | HTML, JSON (CLI and web), CSV (web). Reports page lists every completed scan with generate and download buttons. No PDF |
| Scheduled scans | ✅ | Cron expressions, run by an in-process scheduler |
| Accounts | ✅ | Register / login with JWT (PyJWT). Passwords 8 characters to 72 bytes. 5 failed logins per IP and username lock that pair for 15 minutes. Each user sees only their own scans, alerts and schedules |
| Email alerts | ⬜ | Sender exists (`saf_py/modules/alerting/email_sender.py`) but is not connected yet |
| Packet capture | ⬜ | Not included; the network monitor reads live connections only |

Full audit, backlog and known issues: [docs/PROJECT_ANALYSIS.md](docs/PROJECT_ANALYSIS.md).

---

## Architecture

```
          CLI (main.py)                  Vue 3 dashboard (frontend/)
                 │                                 │  axios, JWT
                 │                                 ▼
                 │                     FastAPI (api/)  ── SQLite / PostgreSQL
                 │                       │  auth, scans, alerts, reports,
                 │                       │  scheduled scans, dashboard
                 ▼                       ▼
        saf_py/modules: scanner · log_analyzer · ml_engine ·
                        network_monitor · alerting · reporting
```

Scans started from the web app run in a background worker thread. Findings, alerts and schedules are stored in the database. Reports are written to `data/reports/`.

---

## Setup

Requires Python 3.11 and (for the dashboard) Node.js 22 (or 20.19+).

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env      # then edit it, see "Configuration"
```

### Run the CLI

```bash
python main.py demo                                   # scans localhost, analyses data/sample_logs
python main.py scan --target 127.0.0.1 --ports 1-1000 --report data/reports/scan
python main.py scan --target 192.168.1.10 --ports 22,80,443 --enrich   # + versions, CVEs, TLS
python main.py analyze-logs --path data/sample_logs/auth.log --ml --report data/reports/logs
python main.py network-check
python main.py full-scan --target 127.0.0.1 --logs data/sample_logs/auth.log --output data/reports/full
```

### Run the web app

```bash
# terminal 1: API on http://localhost:8000  (interactive docs at /docs)
python -m uvicorn api.main:app --port 8000

# terminal 2: dashboard on http://localhost:5173 (proxies /api to :8000)
cd frontend
npm ci
npm run dev
```

Open http://localhost:5173, register an account and start a scan. On Windows, if the console is not UTF-8, set `PYTHONIOENCODING=utf-8`.

Run **one** API worker. The scheduler lives inside the API process, so several workers would each run every scheduled scan.

---

## Docker demo

With Docker Desktop or Docker Engine running, and a `.env` next to `docker-compose.yml` that sets `SECRET_KEY` (and optionally `NVD_API_KEY`):

```bash
docker compose up --build
```

Open http://localhost:3000. The API is available at http://localhost:3000/api and
its interactive documentation is at http://localhost:3000/docs. Application
data is stored in the `saf-py-data` Docker volume.

Inside the container, `127.0.0.1` is the API container itself, not your computer. To scan a machine on your network, use its private IP address (it must be in `api.allowed_scan_networks`).

Stop the demo with `docker compose down`. Add `-v` to the command to also remove
the demo database and reports.

---

## Configuration

### `.env`

| Variable | Required | Purpose |
|---|---|---|
| `SECRET_KEY` | **yes** | Signs login tokens. The API refuses to start without it or with the example value. Generate one: `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `DATABASE_URL` | no | Default in `.env.example` is PostgreSQL; `sqlite:///data/saf_py.db` works for local use |
| `ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES` | no | JWT settings (HS256, 30 minutes) |
| `API_HOST`, `API_PORT`, `DEBUG` | no | Used by `python -m api.main`; `DEBUG` defaults to off |
| `SCHEDULER_ENABLED` | no | `false` disables scheduled scans (default `true`) |
| `NVD_API_KEY` | no | Free key from nvd.nist.gov; raises the NVD rate limit from 5 to 50 requests per 30 s (lookups are spaced 6 s apart without it) |
| `SMTP_*`, `ALERT_EMAIL_TO` | no | For email alerts, which are not connected yet |

### Scan target allowlist (`config.yaml`, `api:` section)

The web app only accepts scan targets from these lists, so an account cannot make the server read arbitrary files or scan other networks:

```yaml
api:
  allowed_log_dirs:          # log analysis: files must be inside these folders
    - "data/sample_logs"
    - "data/logs"
  allowed_scan_networks:     # port / vulnerability / full scans: target must resolve here
    - "127.0.0.0/8"
    - "10.0.0.0/8"
    - "172.16.0.0/12"
    - "192.168.0.0/16"
```

Put your own log files in `data/logs/`. The CLI is not restricted: it runs with your own permissions.

### CVE lookup and TLS checks (`config.yaml`, `scanner:` section)

Vulnerability and full scans read the banner of each open port, work out the product version, and ask the [NVD API](https://nvd.nist.gov/developers/vulnerabilities) for CVEs affecting that version. This needs internet access from the machine running SAF-Py; only the product name and version are sent. Matches are based on the version the service reports, so a Linux distribution may already have backported a fix; each CVE finding says so. Set `cve_lookup: false` to turn this off, `max_cves_per_service` to change how many are listed, and `tls_ports` to choose which ports get certificate and protocol checks.

Other module settings (port ranges, timeouts, thread count, ML contamination) are in the rest of `config.yaml`.

---

## Tests

```bash
python -m pytest tests -q
```

Covers the scanner, CVE/TLS enrichment (NVD mocked, TLS against a local test server), log analyzer, ML engine, alerting, and the API routes (severity handling, ownership checks, target allowlist, report escaping, scheduler). CI runs the tests and the frontend build on every push (`.github/workflows/ci.yml`).

---

## Project structure

```
api/                 FastAPI app and routes
frontend/            Vue 3 + Vite + Tailwind dashboard
saf_py/
  config/            config.yaml loader
  core/              base module class, logging
  database/          SQLAlchemy models and CRUD
  modules/           scanner, log_analyzer, ml_engine, network_monitor, alerting, reporting
  scheduler/         APScheduler wrapper for scheduled scans
  utils/             helpers (port parsing, target allowlist)
data/sample_logs/    sample auth and access logs
docs/                project analysis and backlog
tests/               pytest suite
main.py              CLI entry point
config.yaml          module and API settings
```

---

## Known limitations

- No admin UI: every registered account is a normal user. Registration is open.
- Database tables are created at startup (`create_all`); there are no migrations. A schema change means resetting the local database.
- Cancelling a scan keeps it marked cancelled and discards its results, but does not stop a scan that is already running.
- Login tokens are stored in the browser's `localStorage`; there is no refresh token.
- Login rate limiting is kept in the API process's memory: it resets on restart and is not shared between several API workers.
- Scans run inside the API process; one worker is required (see above).

### Not built (future work)

- PDF reports, email alerts (sender code exists, not connected), packet capture.
- An admin role with a UI; an editable Settings page.
- A time window for the brute-force rule (`log_analyzer.time_window_minutes` is not applied yet).

---

## License

MIT. See [LICENSE](LICENSE).
