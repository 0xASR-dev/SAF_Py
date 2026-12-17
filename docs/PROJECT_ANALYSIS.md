# SAF-Py Project Analysis

Audit date: 2026-12-16. Auditor: Claude (read-only analysis; no project code changed).

Legend: **verified** = I ran it. **read** = I read the code but did not run that path. **inferred** = a conclusion from reading, not tested.

---

## 1. Executive summary

- **What it is.** SAF-Py is a Python security-automation toolkit with two front doors: a CLI (`main.py`) and a web app (FastAPI in `api/` plus a Vue 3 dashboard in `frontend/`). Both use the same engine modules in `saf_py/modules/` (port scanner, log analyzer, network monitor, ML anomaly detector, alerting, reporting).
- **How complete it really is: about 55%.** The engine modules work from the CLI (`python main.py demo` runs end to end, verified). The web app's core flow works: register, log in, create a scan, view its results. But the dashboard statistics endpoints crash with HTTP 500, alerts can never be created, scheduled scans never run, and about a third of the backend code (SSL analyzer, CVE lookup, PCAP analyzer, email sender, config validator, scheduler) is never called. Several PRD features (PDF reports, IP reputation, packet capture) are missing or stubbed.
- **Top 3 risks.**
  1. **Broken authorization.** Any logged-in user can list, edit and delete every other user's scheduled scans and every alert (verified: user "bob" deleted user "alice"'s schedule, HTTP 204). Registration is open to anyone.
  2. **Arbitrary file read and server-side scanning.** A `log_analysis` scan accepts any file path on the server, and port scans accept any host (verified: a scan on `README.md` was accepted and completed). Anyone who can register can make the server read its files or scan other networks.
  3. **Severity enum bug.** The code uses `Severity.critical`, but the enum members are uppercase (`Severity.CRITICAL`). Result: dashboard stats return 500, creating an alert returns 400, every stored finding is saved as `info`, and severity filters are ignored (all verified).
- **Top 3 opportunities.**
  1. Fixing the enum bug (about 1 hour) makes the dashboard, alerts and filters work at once. It is the biggest visible gain for the least work.
  2. The SSL/TLS analyzer and the NVD CVE lookup are already written but not connected. Connecting them to the vulnerability scan would make it a real vulnerability scanner, not "port open means vulnerable". This is a strong standout feature for a portfolio.
  3. The project is not a git repository and has no `.gitignore`, while `.env` holds real SMTP credentials. Setting up git safely, adding CI and an honest README is cheap and is the first thing a recruiter sees.

---

## 2. How to run it (verified 2026-12-16 on Windows 11, Python 3.11.9)

The existing `.venv` already has the Python dependencies installed.

```powershell
# Tests: 31 passed, 3 failed (see B5)
.venv\Scripts\python.exe -m pytest tests -q

# CLI demo: works (scans localhost common ports, analyses data/sample_logs, network check)
$env:PYTHONIOENCODING="utf-8"; .venv\Scripts\python.exe main.py demo

# API: needs PYTHONIOENCODING=utf-8 on Windows when stdout is not a UTF-8 console (see B6)
$env:PYTHONIOENCODING="utf-8"; .venv\Scripts\python.exe -m uvicorn api.main:app --port 8000

# Frontend (run by me with user approval): npm ci + build succeeded
cd frontend; npm ci; npm run build     # or: npm run dev  (proxies /api to :8000)
```

**Environment variables read by the code** (names only):

| Variable | Read in | In `.env.example`? |
|---|---|---|
| DATABASE_URL | `saf_py/database/connection.py:24` | Yes (example is PostgreSQL; the local `.env` uses SQLite) |
| SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES | `api/routes/auth.py:27-29` | Yes |
| API_HOST, API_PORT, DEBUG | `api/main.py:91-93` | Yes |
| SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM, ALERT_EMAIL_TO | `saf_py/modules/alerting/email_sender.py` | Yes (only used by dead code) |
| NVD_API_KEY | `saf_py/modules/scanner/cve_lookup.py:44` | Yes (only used by dead code) |
| SCHEDULER_ENABLED | nowhere | Documented but never read |

**Known blockers and caveats**
- `psutil` is not in `requirements.txt` and not installed. The network monitor silently returns no connection data (verified: log line "psutil not available").
- Nmap is optional in the README, but `python-nmap` is never imported. The scanner uses plain sockets.
- There is no seed admin user. Every account registers with `is_admin=False`, and no route can make a user an admin.

---

## 3. Architecture overview

```mermaid
flowchart LR
  subgraph Clients
    CLI[main.py CLI]
    VUE[Vue 3 SPA<br/>frontend/src]
  end
  VUE -- "axios /api (Vite proxy :5173 -> :8000)<br/>JWT Bearer in localStorage" --> API
  subgraph API[FastAPI api/main.py]
    AUTH[routes/auth.py]
    SCANS[routes/scans.py<br/>BackgroundTasks execute_scan]
    ALERTS[routes/alerts.py]
    REPORTS[routes/reports.py]
    SCHED[routes/scheduled.py]
    DASH[routes/dashboard.py]
  end
  API --> CRUD[saf_py/database/crud.py] --> DB[(SQLite data/saf_py.db<br/>or PostgreSQL)]
  SCANS --> ENGINE
  REPORTS --> RG
  CLI --> ENGINE
  subgraph ENGINE[saf_py/modules]
    PS[scanner/port_scanner]
    VM[scanner/vulnerability_mapper]
    LP[log_analyzer/parser]
    TD[log_analyzer/detector]
    TA[network_monitor/traffic_analyzer]
    ML[ml_engine/anomaly_detector<br/>CLI only]
    AM[alerting/alert_manager<br/>CLI only, in-memory + data/alerts.log]
    RG[reporting/report_generator]
  end
  subgraph DEAD[Written but never called]
    SSL[scanner/ssl_analyzer]
    CVE[scanner/cve_lookup]
    PCAP[network_monitor/pcap_analyzer]
    EMAIL[alerting/email_sender]
    SCHEDULER[scheduler/scheduler]
    VAL[config/validator]
    SVC[port_scanner.ServiceScanner]
  end
```

- **Communication.** REST/JSON only. There are no websockets, and the UI does not poll, so a running scan's status only updates when the user clicks Refresh.
- **State.** All persistent state is in SQL through SQLAlchemy (`create_all` at startup, `api/main.py:29`; Alembic is listed in requirements but not set up). The CLI keeps alerts in memory and appends them to `data/alerts.log`. Reports are files in `data/reports/`, found by glob (`api/routes/reports.py:178`).
- **Auth flow.** `POST /api/auth/login` (OAuth2 form) checks the bcrypt hash and returns an HS256 JWT (`sub`=username, 30 min). The SPA stores it in `localStorage` (`frontend/src/stores/auth.js:21`), and an axios interceptor adds it to each request (`frontend/src/api/index.js:14-20`). `get_current_user` decodes the token and loads the user by username (`api/routes/auth.py:120-153`). There is no refresh token and no logout on the server.
- **Background execution.** `BackgroundTasks` runs the `async def execute_scan` function. It calls synchronous, blocking scanner code (thread pools, `socket.connect_ex`) directly, so a long port scan blocks the event loop for every user (inferred from `api/routes/scans.py:84-160`).

---

## 4. Data model (`saf_py/database/models.py`)

| Entity | Key fields | Relationships | Notes |
|---|---|---|---|
| User | email (unique), username (unique), hashed_password, is_active, is_admin | 1-N Scan | Admin cannot be granted through the API |
| Scan | name, scan_type (enum), status (enum), target, config (JSON), per-severity counts, risk_score, timestamps | N-1 User, 1-N Finding (cascade delete), N-1 ScheduledScan | `scheduled_scan_id` is never set (scheduler.py:249 omits it) |
| Finding | title, description, severity (enum), category, evidence, recommendation, extra_data (JSON), cve_id, cvss_score, target, port, service | N-1 Scan | `cve_id`/`cvss_score` are never filled; `port`/`service`/`extra_data` are lost for vulnerability findings (B4) |
| Alert | title, message, severity, category, source, acknowledged(+by, at), email_sent(+at), extra_data | optional FK to Finding, Scan | **No `user_id`**, so alerts are global to all users |
| ScheduledScan | name, scan_type, target, config, cron_expression, is_active, last/next_run, run_count | N-1 User (FK only), 1-N Scan | The API never filters by `user_id` |
| ScanReport | name, format, file_path, file_size | FK Scan | **Never written or read.** Reports are found by filename glob instead |

Enums: `ScanStatus`, `ScanType` and `Severity` have **UPPERCASE member names with lowercase values** (`Severity.CRITICAL = "critical"`). The API code is inconsistent about this (see B1).

Validation: Pydantic validates only types. Nothing validates `target` (host or path), `config.ports`, cron fields (only the count of 5 parts is checked, `api/routes/scheduled.py:78`), password strength, or string lengths. The CLI's `ConfigValidator` (`saf_py/config/validator.py`) is never called.

---

## 5. Core flows traced

1. **Register, log in, view dashboard.** `Register.vue` → `POST /api/auth/register` (`auth.py:168`) → `UserCRUD.create`. `Login.vue` → `POST /api/auth/login` → JWT → `GET /api/auth/me`. `Dashboard.vue:143` calls four `/api/dashboard/*` endpoints. **Breaks:** `/stats` and `/severity-distribution` return 500 (`AttributeError: critical`, `dashboard.py:96,178`) once the user has any scan (verified). The dashboard's `Promise.all` then fails and the page shows empty stats.
2. **Create a scan and view findings.** `NewScanModal.vue` → `POST /api/scans/` (`scans.py:226`) → `BackgroundTasks(execute_scan)` → `run_port_scan`/`run_log_analysis` → `FindingCRUD.create` for each finding → `update_results`. `ScanDetails.vue` → `GET /scans/{id}` + `/findings`. **Works (verified)**, with these defects: every finding is saved as `info` (B1), the summary counts disagree with it (scan 1 showed 15 HIGH + 15 MEDIUM in counts but all 30 findings stored as `info`), vulnerability findings have no port or service (B4), the status shows "pending" until manual refresh, and the server-side severity filter does nothing (the client-side filter compares against `info` only).
3. **Generate and download a report.** `ScanDetails.vue:141` → `POST /reports/generate` → `ReportGenerator` writes `data/reports/scan_{id}_{ts}.html` → `GET /reports/download/{id}/{fmt}` globs the newest file. **Works for html, json and csv (verified html).** PDF returns 400 even though the PRD and `models.py:234` advertise it. The HTML is rendered without autoescaping, so it is an XSS vector (S3, verified).
4. **Alerts.** `Alerts.vue` → `GET /api/alerts`. Nothing in the API flow creates alerts: `execute_scan` never calls `AlertCRUD`, and `AlertManager` is used only by the CLI. Manual `POST /api/alerts` returns 400 for every valid severity (verified, B1). **Result: the Alerts page is always empty.**
5. **Scheduled scans.** `ScheduledScans.vue` → CRUD on `/api/scheduled`. The rows are stored, but `scheduler.start()` and `load_scheduled_scans()` are never called (grep: only definitions in `saf_py/scheduler/`). **Scheduled scans never run.** The list endpoint returns every user's schedules (verified).

---

## 6. Feature inventory

Status key: ✅ Complete · 🟡 Partial · 🎭 Fake/Mocked · ❌ Broken · ⬜ Missing

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| TCP connect port scan | ✅ | `port_scanner.py:143-222`; verified via API on 127.0.0.1 | Socket connect scan only. `config.yaml scan_type: SYN` is ignored. No UDP |
| Service detection | 🎭 | `port_scanner.py:224-234` | Port-number lookup table only. `ServiceScanner` (banner/version) exists at :250 but is never used |
| Vulnerability mapping | 🎭 | `vulnerability_mapper.py:16-123,182-207` | "Port 3306 open" becomes "CRITICAL MySQL exposed". No version or CVE matching. README/PRD claim "known vulnerability mapping" |
| CVE lookup (NVD) | ⬜ (dead) | `cve_lookup.py` | Fully written, never imported. `Finding.cve_id` is never set |
| SSL/TLS analysis | ⬜ (dead) | `ssl_analyzer.py` | Written, never called. PRD 6.2 lists it |
| Insecure HTTP header checks, weak auth checks | ⬜ | PRD 6.2 | No code |
| Log parsing (auth/apache/nginx/syslog) | ✅ | `parser.py`; verified via CLI demo and API | 30/30 sample lines parsed |
| Rule-based threat detection | ✅ | `detector.py:191-222` | Works when given a real DataFrame |
| Frequency / brute-force detection | 🟡 | `detector.py:224-263` | Counts any line containing "fail/error" per IP. There is no time window, although `config.yaml time_window_minutes` claims one |
| Detector with no DataFrame | ❌ | `detector.py:163`; 3 failing tests | `dataframe=None` raises AttributeError |
| ML anomaly detection (Isolation Forest + z-score) | 🟡 | `anomaly_detector.py`; tests pass | CLI only (`main.py:188`); not exposed in the API or UI. The features include `line_number` (`:174`), which is meaningless. The model is refit on every run and never saved |
| Network monitor (live connections) | 🟡 | `traffic_analyzer.py:176-206` | Needs `psutil`, which is not in requirements and not installed, so it returns nothing. It inspects the **API server's own** connections, not the scan target |
| Suspicious local listener check | ✅ | `traffic_analyzer.py:208-250` | Connects to 127.0.0.1 on 4 ports |
| IP reputation | 🎭 | `traffic_analyzer.py:285-301` | Returns a hard-coded `'unknown'` |
| Packet capture / PCAP analysis | ⬜ (dead) | `pcap_analyzer.py` | Never called. `scapy` is in requirements but never imported |
| Alerting (CLI: console + file) | ✅ | `alert_manager.py`; `main.py:62` | In-memory only |
| Alerting (API/UI) | ❌ | `alerts.py:77`; verified 400 | Severity lookup is broken and nothing generates alerts |
| Email alerts | ⬜ (dead) | `email_sender.py` | Never called |
| HTML/JSON reports | ✅ | `report_generator.py`; verified | XSS (S3) |
| CSV report | ✅ | `reports.py:116-145` | |
| PDF report | ⬜ | `reports.py:147`; verified 400 | PRD 6.7 + `reportlab` in requirements |
| Auth (register/login/JWT) | ✅ | `auth.py`; verified | No rate limit, no password policy, weak default secret |
| Change password / update profile | 🟡 | `auth.py:231-266` | Takes secrets as **query parameters**. No UI |
| Admin role | 🟡 | `auth.py:156` | `get_current_admin` is never used. No way to create an admin |
| Scan CRUD + per-user isolation | ✅ | `scans.py:318-432`; verified | `cancel` has no ownership check (`:435-458`) |
| Scan cancel | ❌ | `scans.py:456` vs `:147` | Only flips the status. The task keeps running and then overwrites it to COMPLETED |
| Scan list status filter | ❌ | `scans.py:286-293`; verified | Parsed, then ignored |
| Findings severity filter | ❌ | `scans.py:384`; verified | `Severity['critical']` raises KeyError, which is caught and ignored |
| Dashboard stats / severity chart | ❌ | `dashboard.py:96,178`; verified 500 | |
| Dashboard recent scans / trends | ✅ | `dashboard.py:139-234` | Trends make one query per day |
| Scheduled scans CRUD | 🟡 | `scheduled.py` | No owner checks (verified IDOR) |
| Scheduled scan execution | ❌ | never started | Dead scheduler |
| Reports page (UI) | 🎭 | `frontend/src/views/Reports.vue` | Static text plus a link |
| Settings page (UI) | 🎭 | `Settings.vue:37-41` | Hard-coded sample SMTP lines, read-only |
| Live scan status in UI | ⬜ | no polling anywhere in `frontend/src` | |
| Docker support | ⬜ | PRD 7.4 lists it as future scope | |
| Config file (`config.yaml`) | 🟡 | `settings.py` | Read by the modules. The validator is never run |

---

## 7. Findings by category

Format: **ID. Title**: evidence · impact · effort.

### A. Unfinished
- **A1. Scheduler never started.** `saf_py/scheduler/scheduler.py:66,274` are defined but never called from `api/main.py` lifespan. · Advertised feature does nothing. · Effort 2.
- **A2. Scans never produce alerts.** `api/routes/scans.py:84-153` has no `AlertCRUD` call; `AlertManager` is CLI-only. · Alerts page is permanently empty. · Effort 2.
- **A3. Dead modules:** `ssl_analyzer.py`, `cve_lookup.py`, `pcap_analyzer.py`, `email_sender.py`, `config/validator.py`, `ServiceScanner` (`port_scanner.py:250`), `get_current_admin` (`auth.py:156`), `ScanReport` model, `exceptions.py` helpers. · About 1,400 lines that look finished but are not connected. · Effort 1 (delete) to 3 (connect).
- **A4. ML is CLI-only.** `anomaly_detector` is imported in `api/routes/scans.py:26` but never used. · The headline "ML-driven" feature is invisible in the web app. · Effort 2.
- **A5. PDF export missing.** `reports.py:147`. · PRD gap. · Effort 2.
- **A6. Cancel is cosmetic.** `scans.py:456` sets CANCELLED, then `execute_scan` sets COMPLETED (`:147`). · Effort 2.
- **A7. No live status in UI.** There is no polling in `frontend/src`. · Effort 1.
- **A8. Placeholder UI pages.** `Reports.vue`, `Settings.vue`. · Effort 2.

### B. Broken
- **B1. Severity enum case mismatch** (verified). `dashboard.py:96-198`, `alerts.py:77,127,196-200`, `scans.py:115,384` use lowercase member names (`Severity.critical`, `Severity[x.lower()]`); the members are uppercase (`models.py:39-45`). Effects: dashboard 500, alert create 400, all findings stored as `info`, filters ignored, alert stats always 0. · Impact 5. · Effort 1.
- **B2. Scan list status filter ignored** (verified). `scans.py:286-293`. · Effort 1.
- **B3. Risk score saturates.** `scans.py:137-143` and `vulnerability_mapper.py:242-248` sum the weights and cap at 10, so one CRITICAL finding (or 20 INFO findings) already scores 10/10. Verified: scan 1 risk = 10.0. · The score means nothing. · Effort 1.
- **B4. Vulnerability finding context lost** (verified). `Finding.to_dict()` puts port/service/target under `metadata` (`base_module.py:143-153`), but `execute_scan` reads them from the top level and reads `extra_data`, not `metadata` (`scans.py:128-131`). Stored rows: port, service and target are NULL for vulnerability and log findings. · Effort 1.
- **B5. 3 failing tests** (verified). `detector.py:160-163`: `log_data.get('dataframe', DataFrame())` returns `None` when the key exists with value `None` (tests `test_log_analyzer.py:83,101,120`). · Effort 1.
- **B6. API crashes at startup on a non-UTF-8 Windows console** (verified: `UnicodeEncodeError` on the emoji `print` at `api/main.py:28`). · Effort 1.
- **B7. Blocking work in the event loop.** `async def execute_scan` runs synchronous scans (`scans.py:84,156-204`). · One scan freezes the API for everyone (inferred). · Effort 1.
- **B8. `change-password` and `PUT /me` take secrets as query parameters** (`auth.py:231-266`), so passwords end up in access logs. · Effort 1.

### C. Missing essentials

| Essential | Status | Evidence |
|---|---|---|
| Input validation / error handling | Partial | Pydantic types only. No validation of target, ports or cron. Scan errors are `print`ed (`scans.py:150`) and the error is not stored |
| AuthN/AuthZ correctness | **Absent for schedules and alerts** | `scheduled.py` and `alerts.py` have no `user_id` checks (verified IDOR); `scans.py:435` cancel has no owner check |
| Security basics | Partial | bcrypt ✅. CORS limited to localhost ✅. Default JWT secret fallback (`auth.py:27`). No rate limit on login. Open registration. Arbitrary path and host targets (S2). Report XSS (S3). JWT in localStorage |
| UI loading / empty / error states | Partial | Loading/empty text exists. Errors only go to `console.error`; the user never sees them |
| Responsive / a11y | Partial (read) | Tailwind responsive classes present. Labels are not tied to inputs (`<label>` without `for`) |
| Tests for core logic | Partial | 34 unit tests for scanner, log, ML, alerting modules. **0 tests** for API, database/CRUD, reporting, scheduler, network monitor, frontend |
| Logging / error messages | Partial | Good module logger (`core/logger.py`). The API uses `print`. 4 bare `except:` blocks |
| Setup docs < 10 min | Partial | README covers only the CLI. No API or frontend instructions. References a `LICENSE` file that does not exist |
| .env.example / seed / reproducible setup | Partial | `.env.example` present. No seed admin. No lock file for Python. `psutil` missing |
| Deployment readiness | Absent | No Dockerfile, no CI, `DEBUG` defaults to True (reload), `create_all` instead of migrations, `/health` exists |
| Performance | Minor | `alerts/stats` loads 10,000 rows into Python (`alerts.py:191`). Dashboard runs 5 count queries plus an id list (`dashboard.py:74-121`). Trends run one query per day |
| Version control | **Absent** | Not a git repository. No `.gitignore`, while `.env` contains real SMTP credentials and `data/saf_py.db` holds user hashes |

### S. Security (dedicated pass)
- **S1. IDOR on scheduled scans and alerts** (verified: bob listed and deleted alice's schedule). `scheduled.py:111-256`, `alerts.py:114-285`, `scans.py:435-458`. Impact 5.
- **S2. Server-side arbitrary file read and network scanning.** `scan.target` is passed directly to `LogParser.run(log_path=...)` (`scans.py:187-197`) and to `PortScanner` (`scans.py:156-160`) with no allowlist. Verified: a `README.md` path was accepted. Findings echo log lines into `evidence`, which leaks file content. Combined with open registration, anyone can use the server to read its files and to scan internal networks (SSRF-style). Impact 5.
- **S3. Stored XSS in HTML reports** (verified: `<script>alert(1)</script>` rendered verbatim). `report_generator.py:313` builds `Environment(loader=BaseLoader())` without `autoescape`. Log content is attacker-controlled (user agents, usernames), so opening a report runs injected script. Impact 4.
- **S4. Weak secrets handling.** `SECRET_KEY` falls back to a public string (`auth.py:27`), and the `.env.example` value is also a placeholder that people tend to keep. Impact 4.
- **S5. No login rate limiting or account lockout.** This is ironic for a tool whose detector flags brute force. Impact 3.
- **S6. Dependency advisories.** `npm audit` reports high-severity issues in axios, @vue/server-renderer and browserslist, plus moderate ones in esbuild and follow-redirects. Python dependencies were not audited because `pip-audit` is not installed. Impact 3.

### D. Enhancements (chosen for a portfolio reviewer)
- **D1. Real vulnerability scan:** banner grab with `ServiceScanner`, then version, then NVD CVE lookup (`cve_lookup.py`), then store `cve_id`/`cvss_score`; add the SSL/TLS analyzer for 443/8443. Every piece except the glue already exists. This is the standout feature.
- **D2. Anomaly detection in the web app:** a "log_analysis + ML" option that stores anomalies as findings with a confidence score. It shows the ML claim working in the UI.
- **D3. Live scan progress:** polling (simple) or server-sent events.
- **D4. Dockerfile + docker-compose** (API + built SPA) for a one-command demo, plus a hosted demo link in the README.
- **D5. GitHub Actions CI:** pytest, ruff, and `npm run build`, with a badge in the README.
- **D6. README overhaul:** architecture diagram, screenshots, honest feature matrix, API docs link (`/docs`), and the legal notice.
- **D7. PDF export** with reportlab (already in requirements).

### E. Contradictions and integrity issues
- **E1.** The README describes only the CLI. The API/dashboard (the bigger part of the codebase) is not documented. The README links a `LICENSE` that does not exist.
- **E2.** `config.yaml` (`scan_type: SYN`, `time_window_minutes`, `anomaly_threshold`, `SCHEDULER_ENABLED` in `.env`) promises behaviour the code never applies.
- **E3.** Requirements list `python-nmap`, `scapy`, `reportlab`, `alembic` and `psycopg2-binary`, none of which is imported. `psutil` is used but missing.
- **E4.** Two `Severity` enums: `alerting/alert_manager.py:25` (INFO/WARNING/CRITICAL) and `database/models.py:39` (5 levels). Two risk-score formulas (`scans.py:137`, `report_generator.py:424`, `vulnerability_mapper.py:224`).
- **E5.** The API version is 2.0.0 (`api/main.py:42`) but `config.yaml` says 1.0.0.
- **E6.** `ScanReport` table exists, but reports are found by globbing filenames.
- **E7.** The CLI demo ends with "Check the generated reports in data/reports/", but the demo writes no report (verified: file mtimes unchanged).
- **E8.** Generated artifacts are committed at the repo root (`fullreport.html/json`) and in `data/reports/`.
- **E9.** `traffic_analyzer.py` comments say "simulated for MVP", and `check_ip_reputation` is a stub. Neither is mentioned in the docs.

---

## 8. Prioritised backlog

Score = (Impact × Urgency) ÷ Effort. Tiers: Must ≥ 5 or any security/data-loss item; Should 2–5; Could < 2.

| # | Item | I | U | E | Score | Tier | Depends on |
|---|---|---|---|---|---|---|---|
| 1 | B1 Fix Severity enum usage (dashboard 500, alerts 400, findings all `info`, filters) | 5 | 5 | 1 | 25.0 | Must | – |
| 2 | git init + `.gitignore` (.env, .venv, *.db, node_modules, dist, data/reports) | 4 | 5 | 1 | 20.0 | Must (secrets) | – |
| 3 | S3 Autoescape HTML reports | 5 | 4 | 1 | 20.0 | Must (security) | – |
| 4 | B4 Map finding metadata to port/service/target/extra_data | 4 | 4 | 1 | 16.0 | Must | – |
| 5 | B5 Fix detector None DataFrame (3 failing tests) | 3 | 5 | 1 | 15.0 | Must | – |
| 6 | E1/D6 Honest README (API + UI setup, feature matrix, remove LICENSE link or add file) | 3 | 5 | 1 | 15.0 | Must | 1–9 for accurate claims |
| 7 | S1 Owner checks: scheduled scans, alerts (add `user_id`), scan cancel | 5 | 5 | 2 | 12.5 | Must (security) | 1 |
| 8 | S4 Require SECRET_KEY (fail fast), DEBUG default False | 4 | 3 | 1 | 12.0 | Must (security) | – |
| 9 | B6 Remove emoji prints / use logger in API | 3 | 4 | 1 | 12.0 | Must | – |
| 10 | B7 Run blocking scans off the event loop (`def` task or `run_in_threadpool`) | 4 | 3 | 1 | 12.0 | Must | – |
| 11 | A7/D3 Poll scan status in Scans/ScanDetails | 3 | 4 | 1 | 12.0 | Must | – |
| 12 | Add `psutil` to requirements | 3 | 4 | 1 | 12.0 | Must | – |
| 13 | D5 CI (pytest + build) | 3 | 4 | 1 | 12.0 | Must | 2, 5 |
| 14 | S2 Target allowlist: restrict log paths to a configured dir; host/CIDR allowlist for scans | 5 | 4 | 2 | 10.0 | Must (security) | – |
| 15 | ✅ DONE 2026-12-17 · B3 Meaningful risk score (e.g. max severity + diminishing sum) and one shared function | 3 | 3 | 1 | 9.0 | Must | 1 |
| 16 | A1 Start scheduler in lifespan; sync jobs on create/update/toggle/delete; set `scheduled_scan_id` | 4 | 4 | 2 | 8.0 | Must | 7 |
| 17 | A2 Create Alerts from HIGH/CRITICAL findings (optionally email via existing sender) | 4 | 4 | 2 | 8.0 | Must | 1, 7 |
| 18 | B2 Apply status filter in list_scans | 2 | 3 | 1 | 6.0 | Must | – |
| 19 | B8 Move change-password/profile to JSON body | 3 | 2 | 1 | 6.0 | Must (security) | – |
| 20 | E3 Clean requirements (remove unused, pin) | 2 | 3 | 1 | 6.0 | Must | 12 |
| 21 | ✅ DONE 2026-12-17 · S6 `npm audit fix` (non-breaking) + pip-audit | 3 | 2 | 1 | 6.0 | Must (security) | – |
| 40 | ✅ DONE 2026-12-17 · (found in #21) Upgrade Vite 5 to 6.4.6+ (major) to clear the last 2 dev-server advisories | 3 | 2 | 2 | 3.0 | Should (security) | 21 |
| 41 | ✅ DONE 2026-12-17 · (found in #40) A scan that fails partway keeps the findings it already saved (each finding commits on its own); roll back or delete them on failure | 2 | 2 | 1 | 4.0 | Should | – |
| 42 | ✅ DONE 2026-12-17 · (found in #40) Register/Login inputs have visible labels that are not linked to the inputs (`<label for>`), so screen readers announce them unnamed; sidebar shows app navigation while logged out | 2 | 2 | 1 | 4.0 | Should (a11y) | – |
| 22 | API test suite (FastAPI TestClient; needs `httpx` dev dependency) | 4 | 4 | 3 | 5.3 | Must | 1, 7 |
| 23 | ✅ DONE 2026-12-17 · A6 Real cancel (check status between steps, don't overwrite CANCELLED) | 3 | 3 | 2 | 4.5 | Should | 10 |
| 24 | D1 CVE + SSL enrichment for vulnerability_scan (standout) | 4 | 3 | 3 | 4.0 | Should | 4, 10 |
| 25 | ✅ DONE 2026-12-17 · D4 Dockerfile + compose | 3 | 3 | 2 | 4.5 | Should | 8, 20 |
| 26 | ✅ DONE 2026-12-17 · D2 ML anomaly option in API/UI | 4 | 3 | 3 | 4.0 | Should | 4 |
| 27 | ✅ DONE 2026-12-17 · S5 Login rate limit | 3 | 2 | 2 | 3.0 | Should (security) | – |
| 28 | ✅ DONE 2026-12-17 · UI error toasts instead of console.error | 2 | 3 | 2 | 3.0 | Should | – |
| 29 | ✅ DONE 2026-12-17 · A8 Real Reports page (list + download per scan) | 2 | 3 | 2 | 3.0 | Should | – |
| 30 | ✅ DONE 2026-12-17 · ML features: drop `line_number`, add per-IP rate / time features | 3 | 2 | 2 | 3.0 | Should | 26 |
| 31 | ✅ DONE 2026-12-17 · A3 Delete or connect remaining dead code (pcap, validator, admin, ScanReport) | 2 | 2 | 2 | 2.0 | Should | 24 |
| 32 | A5/D7 PDF export | 2 | 2 | 2 | 2.0 | Should | – |
| 33 | Dashboard/alert-stats query efficiency (GROUP BY) | 2 | 1 | 1 | 2.0 | Should | 1 |
| 34 | Brute-force time window per `config.yaml` | 2 | 2 | 2 | 2.0 | Should | – |
| 35 | Remove committed artifacts (fullreport.*, data/reports samples) | 1 | 2 | 1 | 2.0 | Should | 2 |
| 36 | Settings page editable | 1 | 1 | 2 | 0.5 | Could | – |
| 37 | ✅ DONE 2026-12-17 · (found in #3) Passwords over 72 bytes: `get_password_hash` truncates but `verify_password` does not, so such passwords may fail to log in (`auth.py` get_password_hash). Add `max_length=72` or truncate in both | 2 | 2 | 1 | 4.0 | Should (security) | – |
| 38 | ✅ DONE 2026-12-17 (by user, verified ≥ 32 chars) · Local `.env` `SECRET_KEY` was shorter than 32 characters | 3 | 2 | 1 | 6.0 | Must (security, user action) | – |
| 39 | (found in #3) Document the scan target allowlist (`config.yaml` `api:`) in the README | 2 | 4 | 1 | 8.0 | Must | #6 README |
| W1 | Alembic migrations / PostgreSQL | – | – | – | – | Won't (now) | SQLite is fine for a demo |
| W2 | Real packet capture (scapy/pyshark) in API | – | – | – | – | Won't (now) | Needs admin rights; poor demo value |
| W3 | Refresh tokens / httpOnly cookies | – | – | – | – | Won't (now) | Note it as a known limitation in the README |
| W4 | SIEM / cloud scanning | – | – | – | – | Won't | PRD future scope |

---

## 9. Recommended next 5 items

### 1. Version control baseline (backlog #2) — DONE 2026-12-16 (repo initialised on `main`, `.gitignore` added, 84 files staged, verified no `.env`/`*.db`/venv/node_modules/report files staged; first commit `ab59785`)
- **Goal:** put the project under git without leaking secrets.
- **Files:** new `.gitignore`. Consider moving `fullreport.*` out of the root.
- **Approach:** `git init`. Ignore `.env`, `.venv/`, `__pycache__/`, `*.db`, `frontend/node_modules/`, `frontend/dist/`, `data/reports/*` and `data/alerts.log`. Check `git status` before the first commit.
- **Done when:** `git status` shows no `.env`, database or virtualenv files, and the first commit contains only source, docs and sample logs.
- **Risks:** the credentials in `.env` were never committed, so there is nothing to rotate. Rotate them anyway if they were ever shared.

### 2. Severity enum fix (backlog #1, #18) — DONE 2026-12-16 (lookups by value in `alerts.py`, `dashboard.py`, `scans.py`; status filter via `ScanCRUD.get_user_scans(status=...)`; 9 tests in `tests/test_api_severity.py` call routes directly, so no `httpx` needed; HTTP smoke test: dashboard 200, alert create 201, findings stored as high/medium, filters work)
- **Goal:** dashboard stats work, alerts can be created, findings keep their real severity, filters work.
- **Files:** `api/routes/dashboard.py`, `api/routes/alerts.py`, `api/routes/scans.py`.
- **Approach:** convert by value (`Severity(s.lower())`), which accepts "critical"/"CRITICAL", and replace `Severity.critical` with `Severity.CRITICAL`. Apply `scan_status` in `list_scans` through `ScanCRUD`.
- **Done when:** `/api/dashboard/stats` and `/severity-distribution` return 200 for a user with scans. `POST /api/alerts` with `"high"` returns 201. Scan findings show HIGH/MEDIUM in the UI. `?severity=critical` and `?status=failed` filter correctly.
- **Tests:** API tests for each endpoint (needs `httpx`); a unit test that `execute_scan` stores the right severity.
- **Risks:** existing rows in `data/saf_py.db` stay as `info` (historical data). Re-run scans to refresh them.

### 3. Security hardening pack (backlog #3, #7, #8, #14, #19) — DONE 2026-12-16
- Done: report autoescape; `Alert.user_id` + owner checks on alerts, scheduled scans and scan cancel (403 for others, admins exempt); dashboard alert counts scoped; `require_secret_key()` refuses missing/example `SECRET_KEY`; `DEBUG` defaults to False; password change and profile update take JSON bodies (new password min 8 chars); target allowlist in `config.yaml` `api:` (log files in `data/sample_logs` or `data/logs`; hosts in 127/8, 10/8, 172.16/12, 192.168/16), applied to scans and scheduled scans (create and update), including `full_scan` `config.log_path`.
- Decision: allowed log folders narrowed from "anything under `data/`" to `data/sample_logs` and `data/logs`, because `data/` also holds the database (password hashes), `alerts.log` and reports, which log analysis would echo back as evidence.
- Local DB reset: old file kept as `data/saf_py.backup-20261216.db` (5 users, 3 scans, 31 findings, 0 alerts, 0 schedules). New DB created with the `alerts.user_id` column.
- Verified: 26 tests in `tests/test_api_security.py` (+ `tests/conftest.py` test env defaults); HTTP smoke test (public IP 400, `../` traversal 400, other user's alert/schedule/cancel 403, password change via body 200); API starts with the real `.env`; build passes.
- Original plan, kept for reference:
- **Goal:** close the holes a security-minded reviewer would find within minutes.
- **Files:** `report_generator.py` (`autoescape=True`); `models.py` (add `Alert.user_id`); `scheduled.py`, `alerts.py`, `scans.py` (owner checks, matching the pattern in `scans.py:333`); `auth.py` (require `SECRET_KEY`; JSON body for password change); `scans.py` + `config.yaml` (allowed log directory and allowed target networks).
- **Done when:** a second user gets 403/404 on another user's schedules, alerts and cancel. The `<script>` payload in a report renders as text. A log scan outside `data/` is rejected with 400. The API refuses to start without `SECRET_KEY`.
- **Tests:** API tests with two users; a reporting unit test with an XSS payload.
- **Risks:** adding `Alert.user_id` changes the schema. With `create_all` and no migrations, the local SQLite database needs a reset (decision needed, see open questions).

### 4. Make the advertised automation real (backlog #16, #17, #10, #11) — DONE 2026-12-17
- Done: `execute_scan` and the `run_*` helpers are plain `def` (FastAPI runs them in a worker thread; `/health` stayed at 4-45 ms during a live port scan). Scheduler starts in the API lifespan (`SCHEDULER_ENABLED`, default true), loads active schedules, and stays in sync on create/update/toggle/delete. Scheduled runs create scans linked through `scheduled_scan_id`, bump `run_count`, and store `next_run_at` as UTC. Cron expressions are validated (400 for e.g. `99 * * * *`). A finished scan with HIGH/CRITICAL findings creates one summary alert (per scan, not per finding) owned by the scan's user. A scan cancelled while running keeps CANCELLED and its results are discarded (this also covers part of backlog #23). Scans and ScanDetails refresh every 3 s while pending or running. Also fixed: emoji `print` at startup (B6), pending-job crash in `get_jobs`.
- Decision: one alert per scan, not per finding, so a log with 15 HIGH lines gives one alert.
- Verified: `tests/test_automation.py` (12 tests); full suite 77+ passed, only the 3 old detector failures remain; live run on a scratch DB: a `* * * * *` schedule produced 2 completed scans, 2 alerts, `run_count` 2.
- Limits: the scheduler is in-process, so run a single API worker (with several, every worker runs every job). Jobs wait in memory and are reloaded from the DB on restart. Real cancellation now stops further port/vulnerability work; log/network stages also check cancellation between runs but cannot interrupt an already-running third-party/module call. Polling has no UI test (build only).
- Observed, not fixed: port scans are slow on closed Windows localhost ports (1-3000 took over 75 s at 10 threads); consider raising `scanner.max_threads` or lowering timeouts.
- Original plan, kept for reference:
- **Goal:** scheduled scans run; HIGH/CRITICAL findings raise alerts; the UI shows progress.
- **Files:** `api/main.py` lifespan (start scheduler, `load_scheduled_scans`); `api/routes/scheduled.py` (add/remove jobs); `scheduler.py` (set `scheduled_scan_id`); `api/routes/scans.py` (make `execute_scan` a plain `def`, create alerts); `Scans.vue`/`ScanDetails.vue` (poll every 3 s while status is pending or running).
- **Done when:** a `* * * * *` schedule creates a scan within about 60 s. A scan with a HIGH finding produces an alert on the Alerts page. The scan status changes without a manual refresh.
- **Tests:** a scheduler unit test with a fake session factory; an API test that a HIGH finding creates an alert.
- **Risks:** with `uvicorn --reload` or multiple workers, the in-process scheduler could run twice. Document a single-worker setup.

### 5. Proof for reviewers: tests, CI, README (backlog #5, #6, #13, #22) — DONE 2026-12-17
- Done: `ThreatDetector.run` builds a DataFrame from `entries` when none is passed (fixes the 3 failing tests and lets frequency/IP checks run). `requirements.txt`: added `psutil`, `email-validator` (needed by `EmailStr`), pinned `bcrypt<5` (passlib 1.7.4 breaks on bcrypt 5) and `apscheduler<4` (v4 API differs); removed unused `python-nmap`, `scapy`, `reportlab`, `alembic` (also covers backlog #12, #20). `.github/workflows/ci.yml` runs pytest (Python 3.11) and the frontend build (Node 20). README rewritten: honest feature table, CLI and web setup, env vars, target allowlist, single-worker note, known limitations; the broken LICENSE link and MIT claim were removed.
- Verified: full suite 81 passed, 0 failed (local venv). All requirements satisfied by the local venv except `psutil`, which is not installed there yet.
- Not verified: CI has not run (no remote). The new requirement pins were checked against the local venv only, not a fresh install.
- Original plan, kept for reference:
- **Goal:** tests green, an API test suite, CI badge, and a README that matches reality.
- **Files:** `detector.py:160`; `tests/test_api.py` (new); `.github/workflows/ci.yml` (new); `README.md`; `requirements.txt` (+ `psutil`, + `httpx` as a dev dependency).
- **Done when:** `pytest` reports 0 failures, CI passes on push, and the README covers CLI, API and UI setup with an honest feature matrix.
- **Risks:** none significant.

**After these:** D1 (CVE + SSL enrichment) is the recommended standout feature.

### 6. D1 CVE + SSL enrichment (backlog #24) — DONE 2026-12-17
- Done: new `saf_py/modules/scanner/enrichment.py` fingerprints banners (OpenSSH, Apache, nginx, IIS, vsftpd, ProFTPD, Exim, MariaDB, MySQL), queries the NVD by CPE (`virtualMatchString`, `noRejected`), and turns the matches into CVE findings with `cve_id`, `cvss_score`, port and service (top `max_cves_per_service` by CVSS, plus a summary finding). TLS ports (`scanner.tls_ports`) go through `SSLAnalyzer`. Used by `vulnerability_scan` and `full_scan` in the API, and by `main.py scan --enrich` in the CLI. `CVELookup` now throttles requests (6 s without key, 0.6 s with `NVD_API_KEY`), caches per CPE, and returns None when the NVD is unavailable so the scan reports "CVE lookup unavailable" instead of a false "no CVEs".
- Found and fixed while doing it: NVD's partial-CPE match also returns old CVEs marked "all versions" with no bounds (a live query for OpenSSH 8.9 gave 50 results, mostly 1999-2003, and cut off newer ones). CVEs are now kept only if NVD gives a version range or the exact version; all results are fetched (`resultsPerPage=2000`). Live result after the fix: 19 CVEs for OpenSSH 8.9, including CVE-2024-6387 and CVE-2023-38408. SSL analyzer: IP-address certificates no longer flagged as hostname mismatch; an expired certificate is no longer also reported as "expiring soon"; uses timezone-aware certificate dates. Old bug B4 fixed: port, service, target and metadata from module findings are now stored.
- Removed: the hard-coded `SERVICE_CVE_MAP` in `cve_lookup.py`, which listed a libssh CVE for every SSH server.
- Verified: `tests/test_vuln_enrichment.py` (23 tests; NVD mocked, TLS against a local server with generated certificates); full suite 104 passed; two live NVD requests; live `main.py scan --enrich` on localhost.
- Limits: version matching cannot see distro backports (each CVE finding says so); NVD's own data still includes a few old CVEs with wide version ranges; HTTPS servers are not fingerprinted (TLS ports get certificate/protocol checks only); TLS protocol check reports only the negotiated version, not every version the server accepts.

---

## 10. Assumptions and decisions log

| # | Item | Source |
|---|---|---|
| 1 | Goal: portfolio / internship demo | User (Checkpoint 1) |
| 2 | Time available: 2+ weeks, so Should items like D1 and D2 are in reach | User |
| 3 | CLI and web dashboard are equally important; fix shared modules first | User |
| 4 | Allowed `npm ci` + `npm run build` in `frontend/` (node_modules and dist now exist locally) | User |
| 5 | No "do not change" list given, so I assumed the stack (FastAPI + Vue + SQLite) stays | Assumption |
| 6 | Smoke tests ran against a throwaway SQLite database in my scratch folder, never `data/saf_py.db`. One report file my test wrote to `data/reports/` was deleted afterwards | Decision |
| 7 | The port scan smoke test targeted only 127.0.0.1 ports 8760-8770 (my own test server) | Decision |
| 8 | The UI was verified at build level plus the API calls it makes. I did not click through it in a browser, because that needs a launch config file in the project (not allowed before approval) | Limitation |
| 9 | Python dependencies were not CVE-audited (`pip-audit` is not installed; installing it was not requested) | Limitation |
| 10 | The 55% completion estimate weights: engine modules ~75% (work, but are shallow or stubbed in places), API ~55% (core CRUD works; dashboard/alerts/scheduler broken; authz holes), UI ~60% (builds; 2 placeholder pages; depends on broken endpoints), PRD coverage ~45% (no PDF, SSL, CVE, headers, email, pcap in use) | Judgement |

## 11. Open questions

1. Which backlog items should I plan in detail and implement first? (Recommendation: the 5 above, in order.)
2. Schema changes (`Alert.user_id`): may I reset the local `data/saf_py.db`, or should I add Alembic migrations so the current data survives?
3. Registration: keep it open for the demo, or make the first registered user the admin and close registration after that?
4. Scan targets: what should the default allowlist be? Suggestion: log files under `data/` only, and port scans limited to private ranges (127.0.0.0/8, 10/8, 172.16/12, 192.168/16) unless an admin overrides.
5. Dev dependencies: may I add `httpx` (API tests) and `ruff` (lint) to the project?

### 7. B3 risk score (backlog #15) — DONE 2026-12-17
- Done: one shared `risk_score()` / `risk_level()` in `saf_py/utils/helpers.py`, used by the API scan runner, `ReportGenerator` and `VulnerabilityMapper` (three different formulas removed). The worst severity sets the band (one CRITICAL 8.5, HIGH 6.5, MEDIUM 4.5, LOW 2.5; INFO-only 0); further findings add 0.5 / 0.3 / 0.1 / 0.05 each but never reach the next band (CRITICAL caps at 10). `ReportGenerator.run` now also returns `risk_score` and `risk_level`.
- Before: one CRITICAL, or 20 open ports, already scored 10/10.
- Verified: `tests/test_risk_score.py` (20 tests); full suite 124 passed. Scores stored for earlier scans are not recalculated.
- Also this session: MIT `LICENSE` added (README links it); user replaced `SECRET_KEY` (verified ≥ 32 chars and accepted by the startup check) and set `NVD_API_KEY` (verified: NVD answers HTTP 200, request spacing now 0.6 s); `psutil` installed in `.venv`.

### 8. S6 npm audit fix (backlog #21) — PARTLY DONE 2026-12-17
- Done: `npm audit fix` without `--force`; only `frontend/package-lock.json` changed. 15 advisories (1 critical, 10 high, 4 moderate) down to 2. Now: vue 3.5.47, axios 1.22.0, follow-redirects 1.16.3, postcss 8.5.35, rollup 4.71.1.
- Left: `vite` 5.4.21 (critical) and its bundled `esbuild` 0.21.5 (moderate). All of them affect the **development server** (`npm run dev`): path traversal, cross-origin requests, and remote code execution when the dev server is exposed on the network. They do not affect the built files in `dist/`. Fixing needs a major Vite upgrade (npm suggests 8.x; the listed ranges end at 6.4.6), which may need `@vitejs/plugin-vue` and config changes. Until then, do not run `npm run dev -- --host`.
- Verified: `npm run build` passes after the fix. `pip-audit` for Python dependencies not run yet.

### 9. Vite upgrade (backlog #40) — DONE 2026-12-17
- Done: `vite` 5.4.21 → 8.4.4 and `@vitejs/plugin-vue` 5.2.4 → 6.1.1 (`npm audit`: 0 vulnerabilities). `vite.config.js` uses `import.meta.url` instead of `__dirname` (Vite 8 warning). CI frontend job moved to Node 22 (Vite 8 needs Node 20.19+ or 22.12+; Node 20 is end-of-life).
- Verified in a real browser (built-in browser, API + Vite dev server on a scratch database): register, log in, dashboard, rejected public-IP scan shows the allowlist message, log-analysis scan completes and the page updates without refresh, alert appears, scheduled scan created.
- Bugs found by that UI run and fixed:
  - **Scans failed when the UI polled during a scan** ("cannot commit - no transaction is active"). `connection.py` used one shared SQLite connection (`StaticPool`) for every session; since scans moved to a worker thread (#4), the scan's writes and the 3-second polling collided. File-based SQLite now gets a normal connection pool with a 30 s busy timeout; only in-memory SQLite keeps `StaticPool`. Regression test `tests/test_db_concurrency.py` (the old setup errors under the same load).
  - **Alerts page list, Scheduled Scans list and schedule creation returned 404** in the UI since before this audit. The API serves them at `/api/alerts/` and `/api/scheduled/` with `redirect_slashes=False`; the frontend called them without the trailing slash. Fixed in `frontend/src/api/index.js`. My earlier API tests and smoke scripts used the slash, so they missed it.
- New backlog: #41 partial findings kept on failed scans, #42 unlinked form labels.

### 10. Backlog #41 and #42 — DONE 2026-12-17
- #41: when a scan fails, `execute_scan` now deletes the findings and alerts it already saved and resets the scan's counts and risk score to 0 before marking it FAILED. Test: `test_scan_failing_while_saving_keeps_no_partial_findings` (fails on the third saved finding; old code left 2 behind).
- #42: every form label is linked to its field with `for`/`id` (Login, Register, New Scan, New Schedule). Logged-out pages no longer show the app navigation or the New Scan button. The log-out icon has an accessible name ("Log out"), and logging out now goes to the login page.
- Verified: full suite passes; in the browser, Register fields are announced as Email / Username / Full Name / Password, labels resolve on Login, nav and New Scan are hidden when logged out and back after login, and log out lands on /login.

### 11. Docker demo and real cancel (backlog #25, #23) — DONE 2026-12-17 (built by the user, reviewed)
- User's work: `Dockerfile` (API), `frontend/Dockerfile` + `nginx.conf` (built SPA, proxies `/api`, `/docs`, `/openapi.json`), `docker-compose.yml` (named volume `saf-py-data`, health check), README "Docker demo" section. Cancel: `PortScanner` takes a `cancel_check`, stops submitting ports and cancels pending ones; each scan stage checks for cancellation.
- Review findings, fixed:
  - The new port-scanner cancel test passed without testing anything: it replaced a method with a 3-argument function, so every port raised inside the thread pool, 0 ports were checked and cancel never triggered. Fixed (method signature + a realistic per-port delay); added `test_cancel_stops_a_running_port_scan` end to end through `execute_scan`.
  - `_call_with_cancel_check` inspected function signatures so test fakes without `cancel_check` still worked. Removed; the runners are always called with `cancel_check` and the fakes accept it.
  - The cancel check refreshed the scan from the database for every port (about 2,000 queries for a 1,000-port scan). Now at most twice a second.
  - CVE/TLS enrichment ignored cancel (each NVD lookup can take seconds). It now stops between ports.
  - `docker-compose.yml` had a fixed `SECRET_KEY` committed in the file, so anyone could forge logins on any copy of the demo. It now reads `SECRET_KEY` (required) and `NVD_API_KEY` from `.env`.
  - `.dockerignore` did not exclude `.env`, `data/alerts.log` or `data/reports/`; the last two were copied into the image. Now excluded.
  - README: Docker needs `.env` with `SECRET_KEY`; `127.0.0.1` inside the container is the container itself.
- Verified: 130 tests pass; `docker compose config` valid and fails clearly without `SECRET_KEY`; API image rebuilt under a separate project name, contains no `.env`, reports or alert log, starts with health 200 and returns 401 without a token. The user's running `saf_py` stack was not touched.

### 12. Finishing pass (backlog #21, #26-#31, #37) — DONE 2026-12-17
- **Passwords (#37):** the backlog entry was wrong: long passwords did log in (passlib truncates at 72 bytes on both hash and check). The real problem was that bcrypt ignores everything after 72 bytes, so two passwords differing only there were the same. Registration and password change now require 8 characters to 72 bytes; `get_password_hash` refuses longer input instead of slicing characters.
- **Login rate limit (#27):** 5 failed logins per (client IP, username) within 15 minutes returns 429 with `Retry-After`; success clears the count. In-process memory (single worker, resets on restart).
- **ML in the web app (#26, #30):** log-analysis scans take `config.ml`; New Scan form has a checkbox. Features: message length, failure flag, status, size, path length, requests per IP (line number removed). One finding per log line quoting the line, methods listed, severity capped at MEDIUM so anomalies never raise alerts.
- **UI (#28, #29):** every API failure shows a dismissable message (`notify.js`, `Toasts.vue`), with FastAPI 422 lists turned into readable text; polling failures stay silent. Alerts acknowledge/delete failures are shown. Reports page lists completed scans with New HTML/JSON/CSV and download buttons; ScanDetails shares the download helper.
- **Found and fixed while testing the Reports page:** report files were matched by `scan_<id>_*` only, so a scan whose id was reused (database reset, or deleting the newest scan) listed and served another scan's old reports, possibly another user's. Files older than the scan are now ignored, deleting a scan deletes its reports, and the download format must be html, json or csv (it was passed into a file pattern).
- **Cleanup (#31):** removed `pcap_analyzer.py`, `config/validator.py`, `core/exceptions.py` (never imported), `get_current_admin` and the `ScanReport` model (never used), and the unused `pyshark`, `pydantic-settings` and `pyOpenSSL` dependencies.
- **Dependencies (#21):** `pip-audit` found 3 advisories in `python-jose` and its `ecdsa` dependency with no fixed version. Switched to PyJWT; `pip-audit` now reports no known vulnerabilities and `npm audit` 0.
- **Verified:** 155 tests pass; frontend builds; in the browser: ML scan of `access.log` shows rule hits plus LOW anomalies quoting lines 1, 2 and 30; Reports page generates and downloads; invalid cron shows the error message. API Docker image rebuilt with PyJWT: register 201, login, `/me` 200.
- **Not built (documented in README as future work):** PDF reports (#32), email alerts, packet capture, admin UI, editable Settings (#36), brute-force time window (#34), dashboard query tuning (#33).
