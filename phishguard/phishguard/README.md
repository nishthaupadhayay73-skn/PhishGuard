# PhishGuard

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Tests](https://img.shields.io/badge/tests-pytest-brightgreen)
![CI](https://img.shields.io/badge/CI-GitHub%20Actions-blue)
![Status](https://img.shields.io/badge/status-demo%20ready-success)
![Use](https://img.shields.io/badge/use-defensive%20only-informational)

> **Stop phishing before it starts — multi-layer email and URL analysis with ML confidence scoring.**

PhishGuard scores any URL or email **0–100**, labels it **Safe / Suspicious / Phishing**, and explains
every flag in plain language — all offline, without ever opening a link or downloading anything.

---

## Features

| Layer | What it checks |
|-------|---------------|
| **URL rules (9)** | IP-as-host, `@` trick, excessive length, too many subdomains, plain HTTP, suspicious keywords, URL shorteners, punycode lookalikes, risky TLDs (`.zip`, `.top`, …) |
| **Email rules (7 + per-link URL checks)** | Urgent/threatening language, credential requests (password/OTP/CVV), From vs Reply-To mismatch, risky attachment types, double-extension files (invoice.pdf.exe), link-text vs real-destination mismatch |
| **ML classifier** | Random Forest trained on 1 200-row synthetic dataset — provides a *supplementary* confidence score alongside the rule engine. Heuristic fallback if scikit-learn is absent. |
| **Explainability** | Every flag includes: title, severity, points, plain-words reason, specific advice, and the exact evidence extracted from the input |
| **SOC Dashboard** | KPI cards, severity donut chart, Rule vs ML bar chart, live activity feed with search/filter, finding-detail drawer with remediation guidance |
| **CLI & JSON API** | Full-featured CLI and REST API for scripting, automation, and SIEM integration |

---

## Architecture

```mermaid
flowchart LR
  A[CLI / Web UI / Simulator] --> B[validation.py\ntype · size · scheme]
  B --> C{Type?}
  C -->|URL| D[url_checks.py\n9 rules]
  C -->|Email| E[email_checks.py\n7 rules + attachments]
  E -->|each link| D
  D --> F[Score 0-100 + Level]
  E --> F
  F --> G[ml_engine.py\nRandom Forest / heuristic]
  F --> H[report.py\ntext/JSON defanged]
  G --> I[webapp.py\nJSON API]
  H --> I
  I --> J[Dashboard web/\nKPIs · charts · feed · drawer]
```

```mermaid
sequenceDiagram
  participant U as User / Simulator
  participant W as Web API
  participant V as Validation
  participant R as Rule Engine
  participant ML as ML Engine
  participant UI as Dashboard
  U->>W: POST /api/analyze/email
  W->>V: size · type · scheme checks
  V-->>W: clean text
  W->>R: parse headers · body · attachments
  R->>R: run URL rules on every link
  R-->>W: findings · score · level
  W->>ML: extract features · predict
  ML-->>W: label · confidence · ml_score
  W-->>U: JSON {score, level, ml, findings, links}
  UI->>W: GET /api/history (every 2 s)
  W-->>UI: updated KPIs · charts · feed
```

---

## Tech Stack

| Component | Choice | Why |
|-----------|--------|-----|
| Language | Python 3.10+ (std-lib only for core) | No install dependencies, easy to explain, fast startup |
| Email parsing | `email`, `html.parser`, `re` | Robust, built-in, no external parser needed |
| URL parsing | `urllib.parse` | Standard, well-tested, safe |
| Web server | `http.server.ThreadingHTTPServer` | Zero dependencies, starts in one command |
| Frontend | Vanilla HTML / CSS / JS | No build step, works offline, CSP-friendly |
| ML | scikit-learn Random Forest (optional) | Explainable, fast, small model (<500 KB) |
| Tests / CI | pytest, GitHub Actions | Industry standard, recruiter-friendly |
| Containers | Docker + docker-compose | Non-root, read-only, healthcheck |

---

## Quickstart

### Local (venv)

```bash
# Clone
git clone https://github.com/<you>/phishguard.git && cd phishguard

# Python 3.10+
python -m venv .venv
source .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1

# Install
pip install -r requirements-dev.txt
pip install -e .

# Optional: ML model (requires scikit-learn)
pip install scikit-learn
python scripts/train_model.py    # generates data/model.pkl

# Start dashboard
python -m phishguard serve       # → http://127.0.0.1:8000
```

### Docker

```bash
docker compose up --build        # → http://127.0.0.1:8000
docker compose ps                # STATUS should become "healthy"
```

---

## Usage

### Web UI
Open **http://127.0.0.1:8000** → paste a URL or email → click **Analyze**.
Switch to the **Dashboard** tab to see KPI cards, charts, and the live feed.
Click **Run Demo** to replay all sample inputs automatically.

### CLI

```bash
# Analyze a URL
phishguard url "http://paypal.com@192.0.2.45/login"

# Analyze a URL, output JSON, save report
phishguard url "https://bit.ly/3AbCdEf" --json --out report.json

# Analyze an .eml file
phishguard email --file samples/emails/phishing_account_suspended.eml

# Analyze raw text
phishguard email --text "Act now! Enter your password."

# Run all samples
phishguard samples
```

### API

```bash
# Analyze a URL
curl -s -X POST http://localhost:8000/api/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url":"http://192.0.2.45/login"}' | python -m json.tool

# History
curl -s http://localhost:8000/api/history | python -m json.tool

# ML engine status
curl -s http://localhost:8000/api/ml_status
```

API endpoints: `GET /api/health`, `/api/samples`, `/api/history`, `/api/ml_status`;
`POST /api/analyze/url`, `/api/analyze/email`, `/api/demo`, `/api/reset`.
Errors return `{"error": "..."}` with appropriate HTTP status (400 / 403 / 404 / 413 / 415).

---

## Screenshots

> Capture and save as described in [`docs/screenshots/README.md`](docs/screenshots/README.md)

| Screenshot | File |
|------------|------|
| Fresh dashboard (Analyze tab) | `docs/screenshots/01-analyze-empty.png` |
| URL High-risk result with gauge | `docs/screenshots/02-url-high.png` |
| Email phishing result with findings | `docs/screenshots/03-email-phishing.png` |
| Finding detail drawer open | `docs/screenshots/04-finding-drawer.png` |
| Dashboard tab: KPIs + charts + feed | `docs/screenshots/05-dashboard-full.png` |
| CLI terminal output | `docs/screenshots/06-cli-output.png` |

---

## Testing

```bash
pytest -q                        # all tests (60+ expected)
pytest -q -k test_web_api        # API tests only
pytest -q -k test_email_checks   # email rule tests only
pytest -q -k test_ml_engine      # ML engine tests only
```

### Expected output

```
..............................................................  60 passed in 2.1s
```

---

## Roadmap

### v1.1
- Configurable rule-weight file (JSON/TOML) for tuning without code changes
- SPF / DKIM / DMARC header validation
- CSV batch mode (`phishguard batch --file urls.csv`)
- Syslog / webhook output for SIEM integration

### v2.0
- Live blocklist lookups (VirusTotal, PhishTank, SURBL — opt-in, API key required)
- Domain age / WHOIS lookup
- NLP model (DistilBERT / TF-IDF + SVM) for email body classification
- Persistent storage (SQLite) with multi-session history
- Browser extension (Chrome / Firefox)

---

## Ethical Use & Legal Disclaimer

> PhishGuard is designed **exclusively for education, defensive research, and authorised lab use**.
> All sample data uses reserved fake domains (`example.test`, `192.0.2.x` per RFC 5737 / RFC 2606).
> Do not use this tool to build, train, or test attacks against people or systems you do not own
> or have explicit written permission to test. Provided "as is" without warranty of any kind.

---

## Documentation

[Executive Summary](docs/EXECUTIVE_SUMMARY.md) ·
[Architecture](docs/ARCHITECTURE.md) ·
[Threat Model](docs/THREAT_MODEL.md) ·
[Setup Guide](docs/SETUP.md) ·
[Demo Kit](docs/DEMO.md) ·
[GitHub Publishing](docs/PUBLISHING.md) ·
[Security Policy](SECURITY.md) ·
[Contributing](CONTRIBUTING.md) ·
[Changelog](CHANGELOG.md)
