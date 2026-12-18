# GitHub publishing checklist
```bash
git init -b main
git add . && git status          # confirm .env is NOT listed
git commit -m "feat: initial release of PhishGuard 1.0.0"
git remote add origin https://github.com/<you>/phishguard.git
git push -u origin main
```
Commit style: `feat:`, `fix:`, `docs:`, `test:`, `chore:`. Tag the release: `git tag v1.0.0 && git push --tags`.
**Description:** Defence-only phishing checker: scores URLs and emails 0-100 with plain-language reasons. Never opens links.
**Topics:** phishing, cybersecurity, blue-team, python, email-security, url-analysis, mitre-attack, defensive-security, pytest, docker
Add screenshots from `docs/screenshots/` and a demo GIF to the README, then enable Dependabot and secret scanning.

## Resume bullets
- Built PhishGuard, a Python phishing analyser with 16 explainable detection rules for URLs and emails, scored 0-100.
- Designed a hardened local web dashboard and API (Origin/Host checks, CSP, size limits) with 50+ pytest tests and GitHub Actions CI (ruff, bandit, pip-audit).
- Containerised as a non-root, read-only Docker service; used a local IBM Granite model via Ollama only for code review.

## LinkedIn draft
I built PhishGuard, a small defence-only tool that checks a URL or email against clear phishing rules, gives a 0-100 risk
score and explains each warning in plain words. It never opens links, runs offline, and ships with tests, Docker and CI.
It is rule-based, so I documented its false positives and limits honestly. Code: <link>. #cybersecurity #python #blueteam
