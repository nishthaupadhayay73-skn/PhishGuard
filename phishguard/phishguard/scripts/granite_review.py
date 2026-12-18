#!/usr/bin/env python3
"""Ask a LOCAL IBM Granite model (through Ollama) to review code or help troubleshoot.

This is a developer helper only. PhishGuard's detection never uses it.
The model tag is one setting (GRANITE_MODEL). Find yours with:  ollama list
If Ollama or the model is not available, this script says so and prints nothing invented.

Examples:
  python scripts/granite_review.py review src/phishguard/url_checks.py
  python scripts/granite_review.py troubleshoot "ModuleNotFoundError: No module named phishguard"
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from phishguard.config import load_settings

REVIEW_PROMPT = (
    "You are a careful secure-code reviewer. Review this Python file for security issues "
    "(input validation, unsafe parsing, resource limits), bugs and readability. "
    "Give a short numbered list with line hints. Do not rewrite the whole file.\n\n"
)
HELP_PROMPT = "You are a helpful Python troubleshooting assistant. Explain the likely cause and give exact fix steps.\n\n"
MAX_CHARS = 20_000


def ask(url: str, model: str, prompt: str) -> str:
    body = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode()
    req = urllib.request.Request(url + "/api/generate", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.loads(resp.read()).get("response", "").strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    sub.add_parser("review").add_argument("file")
    sub.add_parser("troubleshoot").add_argument("error_text")
    args = ap.parse_args()
    s = load_settings()
    if not s.granite_model:
        print("GRANITE_MODEL is not set. Run `ollama list`, then set GRANITE_MODEL to your Granite tag in .env.", file=sys.stderr)
        return 2
    if args.mode == "review":
        path = Path(args.file)
        if path.suffix != ".py" or not path.is_file():
            print("Please give an existing .py file.", file=sys.stderr)
            return 2
        prompt = REVIEW_PROMPT + path.read_text(encoding="utf-8")[:MAX_CHARS]
    else:
        prompt = HELP_PROMPT + args.error_text[:MAX_CHARS]
    try:
        print(ask(s.ollama_url, s.granite_model, prompt) or "(The model returned no text.)")
    except (urllib.error.URLError, OSError, ValueError):
        print(f"Could not get an answer from Ollama at {s.ollama_url} using model '{s.granite_model}'. "
              "Check that Ollama is running and the model tag appears in `ollama list`.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
