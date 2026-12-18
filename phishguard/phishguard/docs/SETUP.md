# Setup and verification

Requirements: Python 3.10+ (no other runtime packages). Docker is optional.

## Linux / macOS
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt && pip install -e .
pytest -q
python -m phishguard serve          # open http://127.0.0.1:8000
```
## Windows (PowerShell)
```powershell
py -3 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt; pip install -e .
pytest -q
python -m phishguard serve
```
If scripts are blocked: `Set-ExecutionPolicy -Scope Process Bypass`.

## Docker
```bash
docker compose up --build          # open http://127.0.0.1:8000
docker compose ps                  # STATUS should become "healthy"
```
## Verify
- `phishguard url http://paypal.com@192.0.2.45/login` shows HIGH.
- `phishguard samples` lists 12 samples (Low/Medium/High mix).
- `python scripts/demo_simulator.py` fills the dashboard live.

## Troubleshooting
| Problem | Fix |
|---|---|
| `No module named phishguard` | Activate the venv and run `pip install -e .` (or set `PYTHONPATH=src`). |
| `Address already in use` | Use `--port 8001` or set `PHISHGUARD_PORT`. |
| Page says "server unreachable" | Server stopped; restart `phishguard serve`. |
| 403 "Host not allowed" | Open via `127.0.0.1` or `localhost`, not another name. |
| Simulator cannot connect | Start the server first; match `--base` to its port. |
| Granite script says GRANITE_MODEL not set | Run `ollama list`, put the exact tag in `.env`. |
