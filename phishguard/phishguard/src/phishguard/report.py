"""Report export (text or JSON). Links in text reports are defanged so they cannot be clicked."""
from __future__ import annotations

import json
from pathlib import Path

from phishguard.models import Analysis, defang
from phishguard.validation import ValidationError


def to_json(analysis: Analysis) -> str:
    return json.dumps(analysis.to_dict(), indent=2, ensure_ascii=False)


def _bar(score: int, width: int = 30) -> str:
    filled = round(width * score / 100)
    return "[" + "#" * filled + "-" * (width - filled) + f"] {score}/100"


def to_text(analysis: Analysis) -> str:
    target = defang(analysis.target) if analysis.kind == "url" else analysis.target
    lines = [
        "PhishGuard report",
        "=" * 60,
        f"Type   : {analysis.kind}",
        f"Target : {target}",
        f"Risk   : {analysis.level.upper()}  {_bar(analysis.score)}",
        "",
    ]
    if not analysis.findings:
        lines.append("No warning signs found by the rules. This does not prove the message is safe.")
    for i, f in enumerate(analysis.findings, 1):
        lines += [f"{i}. [{f.severity.upper()}] {f.title} (+{f.points})",
                  f"   Why   : {f.explanation}",
                  f"   Do    : {f.advice}"]
        if f.evidence:
            lines.append(f"   Seen  : {defang(f.evidence) if analysis.kind == 'url' else f.evidence}")
    if analysis.links:
        lines += ["", f"Links found in the email ({len(analysis.links)}):"]
        for link in analysis.links:
            lines.append(f"  - {defang(link.target)}  ->  {link.level} ({link.score}/100)")
    for note in analysis.notes:
        lines.append(f"Note: {note}")
    lines += ["", "Rule-based result only. It can miss new attacks and can raise false alarms."]
    return "\n".join(lines) + "\n"


def write_report(analysis: Analysis, path: str, overwrite: bool = False) -> Path:
    """Write a .txt or .json report. Refuses to overwrite unless asked (avoids data loss)."""
    p = Path(path)
    suffix = p.suffix.lower()
    if suffix not in (".txt", ".json"):
        raise ValidationError("Report file name must end with .txt or .json.")
    if not p.parent.is_dir():
        raise ValidationError("The folder for the report does not exist.")
    if p.exists() and not overwrite:
        raise ValidationError("The report file already exists. Use --force to replace it.")
    p.write_text(to_json(analysis) + "\n" if suffix == ".json" else to_text(analysis), encoding="utf-8")
    return p
