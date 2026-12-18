# Security Policy

## Supported versions
Only the latest release (1.x) receives fixes.

## Reporting a vulnerability
Please do not open a public issue. Use GitHub's "Report a vulnerability" (Security tab) or email the maintainer
listed on the repository profile. Include steps to reproduce. Expect an acknowledgement within 7 days.

## Hardening built into PhishGuard
- Never opens, fetches or downloads links or attachments; it only reads text.
- Input validation: type, size, scheme and control-character checks; only `.eml` files, size-limited.
- Web server binds to 127.0.0.1 by default; Host and Origin checks; JSON-only POST; body size limit.
- Static files from a fixed allow-list (no path traversal); strict CSP and security headers.
- UI uses `textContent` only (no `innerHTML`), so hostile email text cannot run as script.
- Defanged URLs in reports; no secrets in code; config through environment variables.
- Safe error messages (no stack traces to users); report files are not overwritten without `--force`.
- Non-root, read-only, capability-dropped Docker container; CI runs lint, tests, bandit and pip-audit.
