# Architecture

```
 Input                 Validate            Rule engine              Output
 -----                 --------            -----------              ------
 CLI arg / .eml  ---+                   +-> url_checks.py  --+
 Web form (JSON) ---+--> validation.py -+                     +--> scoring (sum, cap 100) --> level
 Simulator (HTTP) --+    (type, size,   +-> email_checks.py -+          |
                          scheme, ext)       (headers, body,            +--> report.py  (text/JSON, defanged)
                                              attachment names,         +--> webapp.py  (JSON API + dashboard)
                                              links -> url_checks)      +--> in-memory history (deque)
```
```mermaid
flowchart LR
  A[CLI / Web UI / Simulator] --> B[validation.py]
  B --> C{Type?}
  C -->|URL| D[url_checks.py]
  C -->|Email| E[email_checks.py]
  E -->|each link| D
  D --> F[Score 0-100 + Level]
  E --> F
  F --> G[report.py text/JSON]
  F --> H[webapp.py API]
  H --> I[Dashboard web/]
```
```mermaid
sequenceDiagram
  participant S as Simulator / User
  participant W as Web API
  participant V as Validation
  participant R as Rule engine
  participant UI as Dashboard
  S->>W: POST /api/analyze/email
  W->>V: size, type, headers
  V-->>W: clean text
  W->>R: parse headers, body, attachment names
  R->>R: run URL rules on every link
  R-->>W: findings, score, level
  W-->>S: JSON result
  UI->>W: GET /api/history (every 2 s)
  W-->>UI: new row + updated KPIs
```
## Why this stack
- Python standard library only: nothing to install, easy to explain, small attack surface.
- `urllib.parse`, `email`, `html.parser`: robust parsers, so no fragile hand-written parsing.
- `http.server`: zero-dependency local dashboard that starts in one command (ideal for demos).
- Plain HTML/CSS/JS: no build step, works offline, CSP-friendly.
- pytest + GitHub Actions: standard, recruiter-friendly quality gates.
- Granite via Ollama: local and offline; used only as a developer helper, never in detection.
