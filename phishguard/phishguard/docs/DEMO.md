# Demo Kit

## Pre-Demo Checklist (10 minutes before)

- [ ] `pytest -q` is green.
- [ ] `python -m phishguard serve` starts and the browser shows the dashboard at http://127.0.0.1:8000.
- [ ] Click **Reset** so the feed is empty and counters are zero.
- [ ] Browser zoom 110–125%, dark terminal, font large enough to see from the back of the room.
- [ ] Second terminal ready in the project root with the venv active.
- [ ] **Backup plan files ready:** screenshots in `docs/screenshots/`, `phishguard samples` output saved.
- [ ] Laptop plugged in. Network not required (fully offline).

---

## 8-Minute Live Demo Script

| Time | View | Action | What to say |
|------|------|--------|-------------|
| **0:00** | Slide 1–2 | — | *"Phishing is behind 90% of data breaches. Users can't tell a real email from a fake. PhishGuard scores any URL or email 0–100 and explains why — without ever opening it."* |
| **1:00** | Terminal | `phishguard url "http://paypal.com@192.0.2.45/login"` | *"Score 61 — High. IP address instead of domain, an @ trick, and no HTTPS. Each flag has a plain-words explanation."* |
| **2:00** | Terminal | `phishguard url "https://www.example.com" --json` | *"Clean URL — score 0, Low. JSON output is for automation and SIEM pipelines."* |
| **3:00** | Terminal | `phishguard email --file samples/emails/phishing_account_suspended.eml` | *"Multiple flags: urgent language, password request, Reply-To mismatch, link-text lies, risky IP link. All URLs are defanged in the report so you can safely share it."* |
| **4:00** | Browser | Open http://127.0.0.1:8000, click **Run Demo** | *"Watch the dashboard update live. KPI cards, the donut chart, and the Rule vs ML bar chart all respond in real time."* |
| **5:30** | Browser (Analyze tab) | Click a High-risk row in the feed after switching to Dashboard → click a row | *"Click any row to jump back to the Analyze view and see the full result."* |
| **6:00** | Browser (drawer) | Click a finding button | *"The finding drawer shows the rule ID, severity, the plain-language reason, what to do, and the exact evidence extracted from the email."* |
| **6:45** | Browser (Dashboard) | Switch to Dashboard, filter Level = High, type "bit.ly" in search | *"Search and filter let you triage. In a real SOC you'd hook this JSON API to a Splunk or Elastic SIEM."* |
| **7:30** | Code | Show `url_checks.py` lines 29–47 | *"Standard library only. Every rule is a function. Input is validated before it touches the rules. Links are never visited."* |
| **8:00** | Slide 9 | Limits slide | *"It can miss new attacks — targeted spear phishing, clean domains, image-only email. Here's the roadmap for blocklists, domain age, and an NLP model."* |

---

## Backup Plan

| Problem | Fix |
|---------|-----|
| Server won't start | Use CLI only: `phishguard samples` and `phishguard url` commands |
| Port in use | `python -m phishguard serve --port 8001` |
| Browser crashes | Show screenshots from `docs/screenshots/` |
| Laptop fails | Use Docker image on another machine; or show screenshots and talk through the code |
| `pytest` fails | Show the test file; explain what each test checks |
| Offline / no terminal | Show slide deck and talk through the architecture diagram |

---

## Interviewer / Evaluator Q&A

**1. Why rules and not pure ML?**
Rules are explainable, offline, and need no training data. The ML layer supplements with a confidence
score. A rule-only baseline also makes false-positive/negative analysis deterministic — I can point to
exactly which rule fired and why. ML is on the roadmap to catch new patterns the rules miss.

**2. How do you handle false positives?**
Every result shows the reason. Marketing emails trigger `EMAIL_URGENT` for words like "limited time";
mailing lists trigger `EMAIL_REPLYTO_MISMATCH`. The score is a guide, not a verdict. Users read the
reasons. Weights are tunable (future: JSON config file) without touching code.

**3. How could an attacker evade this?**
Clean-looking domains with no suspicious TLDs, compromised legitimate sites, image-only emails (no
text to scan), new TLDs not yet in the list, redirects behind a shortener. Mitigation: live blocklists,
domain-age checks, page-content sandboxing (all in the roadmap).

**4. Why does the tool never open links?**
Safety and trust. Opening a link could expose the analyser to exploits, run tracking pixels, or trigger
server-side logic. A defence tool that is itself a phishing victim is useless.

**5. How would this scale to a real SOC?**
The rule engine is stateless — wrap each call in a queue worker (Celery, Redis). Replace the in-memory
deque with a PostgreSQL or Elasticsearch backend. Add a webhook/syslog output for SIEM. The JSON API
shape stays the same.

**6. How is the tool itself secured?**
Input validation (type, size, scheme, control characters), loopback bind, Origin and Host header checks,
JSON-only POST, CSP `default-src 'self'`, `textContent` UI (no innerHTML), defanged URLs in reports,
no secrets in code, non-root read-only Docker container, CI runs bandit and pip-audit.

**7. Privacy and compliance?**
Nothing leaves the machine. No network calls. No persistent storage on disk by default. Reports are
user-initiated. The tool is a local processor, not a data controller.

**8. What does the ML score add beyond the rules?**
The rule engine gives an interpretable breakdown; the ML score gives a holistic view across all 12
features simultaneously. When they diverge (e.g., rule score = 0 but ML score = 65), it's a signal
to look more carefully — the ML may catch a subtle combination the rules don't individually trigger.

**9. What was your biggest design challenge?**
Making the UI safe. Email bodies can contain `<script>`, injected HTML, and hostile Unicode. All dynamic
content goes through `textContent`, never `innerHTML`. URLs are defanged (hxxp, [.]) before display.
CSP blocks external loads. The rule engine never opens a URL.

**10. Why vanilla HTML/CSS/JS instead of React?**
No build step means the dashboard loads from the first `python -m phishguard serve`. No npm, no
webpack, no node_modules. It works offline and the entire frontend is 3 files. For a demo-first
project this is the right trade-off. React or Svelte would be appropriate for a production SaaS.

---

## Slide Deck Outline (8–10 slides)

1. **Title** — PhishGuard, tagline, your name, date.
2. **Problem** — Phishing stats, users can't evaluate emails/URLs, blacklists miss new attacks.
3. **Solution overview** — Multi-layer: rules + ML + explainability; demo-ready, offline.
4. **Features** — 9 URL rules, 7 email rules, ML scorer, 0–100 score, finding drawer.
5. **Architecture** — Mermaid flowchart (from README).
6. **Live demo** — (actual demo here — 4 minutes).
7. **Secure design** — Input validation, never opens links, CSP, defanging, hardened server.
8. **Testing & CI** — pytest suite, GitHub Actions (ruff, bandit, pip-audit), Docker.
9. **Limits & roadmap** — False negatives on new attacks; v1.1 blocklists, v2.0 NLP.
10. **Q&A** — Contact info / GitHub link.

---

## GitHub Publishing Checklist

```bash
# 1. Init repo
cd phishguard
git init -b main
git add .
git status          # confirm .env, data/model.pkl, __pycache__ are NOT listed

# 2. First commit
git commit -m "feat: initial release of PhishGuard 1.0.0"

# 3. Push
git remote add origin https://github.com/<you>/phishguard.git
git push -u origin main

# 4. Tag
git tag v1.0.0 && git push --tags
```

**Repo description:** `Defence-only phishing checker: scores URLs and emails 0-100 with ML confidence and plain-language reasons. Never opens links.`

**Topics to add:** `phishing` `cybersecurity` `blue-team` `python` `email-security` `url-analysis` `mitre-attack` `machine-learning` `random-forest` `defensive-security` `pytest` `docker`

### Resume Bullets

- Built **PhishGuard**, a Python phishing analyser with 16 explainable detection rules and an ML classifier (Random Forest) for URLs and emails, scoring 0–100 with plain-language reasons.
- Designed a hardened local SOC web dashboard (Origin/Host checks, CSP, size limits, `textContent`-only UI) with 60+ pytest tests and GitHub Actions CI (ruff, bandit, pip-audit).
- Containerised as a non-root, read-only Docker service; mapped detection capabilities to MITRE ATT&CK T1566 and NIST CSF 2.0 DE.AE.

### LinkedIn Post Draft

> I built **PhishGuard** — a defence-only tool that checks any URL or email against 16 security rules and
> an ML classifier, gives a 0–100 risk score, and explains every flag in plain words. It runs entirely
> offline, never opens a link, and ships with a dark SOC dashboard, CLI, JSON API, Docker, and 60+ tests.
> Happy to answer questions about the design. GitHub: `<link>` #cybersecurity #python #blueteam #phishing
