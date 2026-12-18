# PhishGuard – Executive Summary

## Project Tagline
**"Stop phishing before it starts: multi-layer email and URL analysis with ML confidence scoring."**

## Elevator Pitch (30 seconds)
PhishGuard analyzes any URL or email against 16 security rules and an ML classifier in under a second.
It scores the input 0-100, labels it Safe / Suspicious / Phishing, and shows a plain-words explanation
for every flag — without ever opening a link or downloading anything.  It runs entirely offline on your
machine, so it is safe, private, and demo-ready in one command.

---

## Problem Statement

Phishing is the entry point for over 90% of data breaches. Attackers send fraudulent emails that impersonate
banks, HR teams, universities, and cloud platforms to steal credentials, OTPs, and payment details.

Three real-world gaps that PhishGuard closes:

| Gap | Why it matters | PhishGuard's approach |
|-----|---------------|-----------------------|
| Traditional spam filters miss targeted attacks | Rule-only blacklists and keyword filters fail on new domains and well-crafted spear-phishing | Multi-layer heuristic rules + ML classifier |
| Users cannot evaluate URLs or email headers | A link to `paypal.com@192.0.2.45/login` looks legitimate at a glance | Explainable, plain-language reasons for every flag |
| Security tools require cloud connectivity | Enterprise tools are unavailable in labs, offline demos, or low-budget setups | 100% local, zero runtime dependencies |

## Why it matters today (2026 context)
- Phishing-as-a-Service kits let non-technical criminals launch campaigns in minutes.
- GenAI tools produce grammatically perfect spear-phishing emails, defeating "look for typos" advice.
- 83% of organizations report receiving email-based phishing attacks (Verizon DBIR 2024).
- Average cost of a phishing-led breach: USD 4.9 million (IBM Cost of a Data Breach 2024).

---

## Target Users

| User | Use case |
|------|----------|
| **Security students / researchers** | Learn what makes a URL or email suspicious; understand MITRE ATT&CK T1566 |
| **SOC Tier-1 analysts** | Quickly triage suspicious emails forwarded by users |
| **Security awareness trainers** | Live demo during phishing-awareness training sessions |
| **AppSec / DevSecOps engineers** | Integrate the JSON API into CI pipelines or mail-gateway scripts |
| **Academic evaluators / faculty** | Assess a complete, production-grade cybersecurity project |

---

## v1.0 Scope (MVP — what IS included)

### Detection capabilities
- **9 URL rules:** IP-as-host, @ symbol trick, excessive length, too many subdomains, plain HTTP,
  suspicious keywords (login/verify/bank/…), URL shorteners, punycode lookalikes, risky TLDs (.zip/.top/…)
- **7 email rules:** Urgent/threatening language, credential requests (password/OTP/CVV), From vs Reply-To
  mismatch, risky attachment types, double-extension attachments (invoice.pdf.exe), link-text vs real-URL
  mismatch, worst embedded link risk rolled up into the email score
- **ML classifier:** Random Forest (12 features, trained on 1 200-row synthetic dataset).  Optional; heuristic
  fallback if scikit-learn not installed.  ML score shown alongside the rule score.
- **Scoring:** Sum of rule points, capped at 100.  Low 0–29, Medium 30–59, High 60–100.

### Interface
- Dark SOC web dashboard with KPI cards, severity donut chart, Rule vs ML bar chart, type split,
  live activity feed with search/filter, finding-detail drawer with advice, demo simulator button.
- CLI (`phishguard url` / `phishguard email`) with text and JSON output, defanged URLs.
- JSON REST API (`/api/analyze/url`, `/api/analyze/email`, `/api/history`, `/api/ml_status`, …).
- One-command demo simulator (`python scripts/demo_simulator.py`).

### DevSecOps
- 60+ automated pytest tests (unit + integration + security edge cases).
- GitHub Actions CI: ruff lint, pytest, bandit SAST, pip-audit dependency scan.
- Non-root, read-only, capability-dropped Docker container with healthcheck.
- Secure server: loopback bind, Origin/Host checks, CSP, `textContent`-only UI, size limits.

---

## Explicit Out of Scope (Future Roadmap)

| Feature | Why deferred | Target version |
|---------|-------------|----------------|
| Live blocklist / PhishTank lookups | Requires network, API key, privacy tradeoffs | v1.1 |
| SPF / DKIM / DMARC header validation | Requires DNS resolver, adds latency | v1.1 |
| Domain age / WHOIS lookup | Requires external API | v1.1 |
| Redirect / shortened URL expansion | Requires visiting the link (unsafe for a defence tool) | v2.0 |
| NLP model (transformer / BERT) | Needs GPU / large download; overkill for MVP | v2.0 |
| SIEM webhook / syslog output | Useful for enterprise; not needed for local demo | v1.1 |
| Browser extension | Different delivery model; separate project | v2.0 |
| Multi-user / persistent database | In-memory history is sufficient for MVP | v2.0 |
| Attachment content scanning | Safety risk; file parsing increases attack surface | v2.0 |
