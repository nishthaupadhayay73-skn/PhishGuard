# Threat model, mapping and limits

## Assets and boundaries
Assets: the user's decision (click or not), the analysis host, report files. Trust boundary: all input text
(URLs, emails, .eml files, HTTP requests) is untrusted. Threat actors: phishers (evade rules), a malicious email
author (attacks the analyser), a local/LAN attacker (attacks the dashboard).

## STRIDE for PhishGuard itself
| Threat | Example | Control |
|---|---|---|
| Spoofing | Cross-site page posts to local API | Origin + Host checks, loopback bind |
| Tampering | Path traversal to read files | Static allow-list, `.eml`/`.txt`/`.json` only |
| Repudiation | No trace of requests | Access logging via `logging` |
| Information disclosure | Stack traces, secrets | Safe errors, env config, no secrets in code |
| Denial of service | Huge email, regex bombs | Size limits, link cap, simple bounded regexes |
| Elevation / XSS | `<script>` in subject | `textContent` only + CSP |

## Framework mapping (what PhishGuard helps detect)
- MITRE ATT&CK: T1566 Phishing (T1566.001 attachment, T1566.002 link), T1598 Phishing for Information, T1204 User Execution.
- NIST CSF 2.0: DE.AE (adverse event analysis), PR.AT (awareness and training).
- CIS Controls v8: 9 (Email and Web Browser Protections), 14 (Security Awareness).
- Tool hardening: CWE-20 (input validation), CWE-22 (path traversal), CWE-79 (XSS), CWE-400 (resource use); OWASP Top 10 A03, A05.

## Scoring
Points are summed and capped at 100. Low 0-29, Medium 30-59, High 60-100. An email's score also includes
60% of its worst link score. Weights are in the rule files and are a judgement call, not a trained model.

## Limits (honest view)
- Rules only: new tricks and well-written targeted emails (spear phishing) can score Low (false negative).
- Legit mail can score higher: marketing mail with urgent words, mailing lists with a different Reply-To,
  `.xyz` sites, short links (false positives). Tune: edit word lists and weights, and always read the reasons.
- Subdomain count is simple (it does not use the public-suffix list, so `a.b.co.uk` counts one extra).
- No live blocklists, no domain age, no page content, no sender authentication (SPF/DKIM/DMARC); these are future scope.
- It never opens links, so it cannot see redirects behind a shortener.
