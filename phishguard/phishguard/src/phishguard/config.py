"""Central configuration. All settings come from environment variables.

Why: secrets and deployment choices must never be hard-coded. A tiny .env loader is
included so the project needs no third-party package (python-dotenv).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load_dotenv(path: Path) -> None:
    """Load KEY=VALUE lines from .env without overriding real environment variables."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _int(name: str, default: int, low: int, high: int) -> int:
    """Read an integer setting and clamp it so a bad value cannot break the app."""
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        return default
    return max(low, min(high, value))


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    max_input_chars: int
    max_body_bytes: int
    history_size: int
    web_dir: Path
    samples_dir: Path
    granite_model: str
    ollama_url: str


def load_settings() -> Settings:
    _load_dotenv(ROOT / ".env")
    return Settings(
        # Default to loopback so the demo UI is not exposed to the network by accident.
        host=os.environ.get("PHISHGUARD_HOST", "127.0.0.1"),
        port=_int("PHISHGUARD_PORT", 8000, 0, 65535),
        max_input_chars=_int("PHISHGUARD_MAX_INPUT_CHARS", 200_000, 1_000, 2_000_000),
        max_body_bytes=_int("PHISHGUARD_MAX_BODY_BYTES", 1_000_000, 1_000, 5_000_000),
        history_size=_int("PHISHGUARD_HISTORY_SIZE", 200, 10, 5_000),
        web_dir=Path(os.environ.get("PHISHGUARD_WEB_DIR", ROOT / "web")),
        samples_dir=Path(os.environ.get("PHISHGUARD_SAMPLES_DIR", ROOT / "samples")),
        # Granite model tag is a single setting. Check yours with `ollama list`.
        granite_model=os.environ.get("GRANITE_MODEL", "").strip(),
        ollama_url=os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/"),
    )
