"""Loads the safe, fake sample data shipped in samples/. Used by the web UI, CLI and simulator."""
from __future__ import annotations

from pathlib import Path


def load_samples(samples_dir: Path) -> list[dict]:
    """Return [{name, kind, label, content}]. URL file format: label|url per line."""
    items: list[dict] = []
    urls = samples_dir / "urls.txt"
    if urls.is_file():
        for line in urls.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "|" not in line:
                continue
            label, _, url = line.partition("|")
            items.append({"name": f"url:{url}", "kind": "url", "label": f"{label.strip()} URL", "content": url.strip()})
    email_dir = samples_dir / "emails"
    if email_dir.is_dir():
        for path in sorted(email_dir.glob("*.eml")):
            if path.stat().st_size <= 256_000:
                items.append({"name": f"email:{path.name}", "kind": "email", "label": path.stem.replace("_", " "),
                              "content": path.read_text(encoding="utf-8", errors="replace")})
    return items
