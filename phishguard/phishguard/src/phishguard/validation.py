"""Input validation. Every entry point (CLI, web API) must pass through here first.

Why: untrusted text is the only thing PhishGuard handles, so limits on size, characters
and file type protect against crashes and resource exhaustion (CWE-20, CWE-400).
"""
from __future__ import annotations

import re
from pathlib import Path

MAX_URL_LENGTH = 2048
MAX_EML_BYTES = 2_000_000
_BLOCKED_SCHEMES = ("javascript", "data", "vbscript", "file", "ftp", "mailto")
_HAS_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")
_CONTROL = re.compile(r"[\x00-\x1f\x7f\s]")
_HEADER_LIKE = re.compile(r"^[A-Za-z][A-Za-z0-9\-]*:\s")


class ValidationError(ValueError):
    """Raised with a safe, user-friendly message (never a stack trace)."""


def validate_url(raw: object) -> tuple[str, bool]:
    """Return (clean_url, scheme_was_assumed). Only http/https text is accepted."""
    if not isinstance(raw, str):
        raise ValidationError("The URL must be text.")
    url = raw.strip()
    if not url:
        raise ValidationError("Please enter a URL.")
    if len(url) > MAX_URL_LENGTH:
        raise ValidationError(f"The URL is too long (limit {MAX_URL_LENGTH} characters).")
    if _CONTROL.search(url):
        raise ValidationError("The URL contains spaces or hidden control characters.")
    if _HAS_SCHEME.match(url):
        scheme = url.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise ValidationError("Only http and https URLs can be analysed.")
        return url, False
    lowered = url.lower()
    if any(lowered.startswith(s + ":") for s in _BLOCKED_SCHEMES):
        raise ValidationError("Only http and https URLs can be analysed.")
    return "http://" + url, True


def validate_email_text(raw: object, max_chars: int = 200_000) -> str:
    """Return email text ready for parsing. Headerless text is wrapped so it parses as a body."""
    if not isinstance(raw, str):
        raise ValidationError("The email must be text.")
    text = raw.replace("\r\n", "\n").replace("\x00", "")
    if not text.strip():
        raise ValidationError("Please paste the email text or choose an .eml file.")
    if len(text) > max_chars:
        raise ValidationError(f"The email is too large (limit {max_chars} characters).")
    if not _HEADER_LIKE.match(text.lstrip()):
        text = "Subject: (no subject)\n\n" + text
    return text


def read_eml_file(path: str) -> str:
    """Read a saved .eml file safely: must exist, be a regular .eml file, and be small."""
    p = Path(path)
    if p.suffix.lower() != ".eml":
        raise ValidationError("Only .eml files are supported.")
    if not p.is_file():
        raise ValidationError("The .eml file was not found.")
    if p.stat().st_size > MAX_EML_BYTES:
        raise ValidationError("The .eml file is too large (limit 2 MB).")
    return p.read_bytes().decode("utf-8", errors="replace")
