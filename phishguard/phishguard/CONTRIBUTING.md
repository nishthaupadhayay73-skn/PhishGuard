# Contributing

1. Fork the repo and create a branch: `git checkout -b feat/short-name`.
2. Set up: `python -m venv .venv`, activate it, then `pip install -r requirements-dev.txt && pip install -e .`.
3. Make your change. New rules need: a plain-words explanation, advice, and tests for both a hit and a non-hit.
4. Run `ruff check src tests scripts` and `pytest -q`. Both must pass.
5. Commit with Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`) and open a pull request.
Only fake or reserved domains (`example.test`, `192.0.2.x`) may be used in samples. Never add real phishing data.
