"""Single entry point that picks the right rule set for a URL or an email."""
from __future__ import annotations

from phishguard.email_checks import analyze_email
from phishguard.models import Analysis
from phishguard.url_checks import analyze_url
from phishguard.validation import ValidationError


def analyze(kind: str, value: object, max_chars: int = 200_000) -> Analysis:
    if kind == "url":
        return analyze_url(value)  # type: ignore[arg-type]
    if kind == "email":
        return analyze_email(value, max_chars)  # type: ignore[arg-type]
    raise ValidationError("Type must be 'url' or 'email'.")
