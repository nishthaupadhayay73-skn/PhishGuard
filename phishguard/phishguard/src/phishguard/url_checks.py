"""Rule-based URL analysis. The URL is parsed as text only and is never visited."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from phishguard.models import Analysis, Finding
from phishguard.validation import ValidationError, validate_url

SUSPICIOUS_WORDS = ("login", "signin", "verify", "update", "secure", "bank", "account", "password")
SHORTENERS = (
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc",
)
RISKY_TLDS = ("zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "loan")
LONG_URL = 75
_NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]+|\d+)$")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_NUMERIC_HOST.match(host))  # e.g. http://3232235777/ is also an IP


def analyze_url(raw: str) -> Analysis:
    """Check one URL against the phishing rules and return an Analysis."""
    url, assumed = validate_url(raw)
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError as exc:
        raise ValidationError("The URL is malformed and could not be read.") from exc
    if not host:
        raise ValidationError("The URL has no host name.")

    result = Analysis(kind="url", target=url)
    add = result.findings.append
    if assumed:
        result.notes.append("No scheme was given, so http:// was assumed for parsing.")

    ip_host = _is_ip(host)
    if ip_host:
        add(Finding("URL_IP_HOST", "IP address instead of a domain name", 25,
                    "Real companies use names like example.com. Attackers often use a raw IP address to hide who owns the site.",
                    "Do not open it. Ask the sender through a different channel.", host))

    if "@" in url:
        add(Finding("URL_AT_SYMBOL", "@ symbol in the URL", 20,
                    "Everything before @ is ignored by the browser, so a fake name can hide the real destination.",
                    "Do not open it. The real site is the part after the @.", url[:120]))

    if len(url) > LONG_URL:
        add(Finding("URL_LONG", "Very long URL", 10,
                    f"The URL is {len(url)} characters long. Long URLs are used to hide the real domain or carry tracking tokens.",
                    "Look only at the domain name right after https://.", f"{len(url)} characters"))

    labels = host.split(".")
    if not ip_host and len(labels) - 2 >= 3:
        add(Finding("URL_SUBDOMAINS", "Too many subdomains", 12,
                    "Many dots are used to put a trusted name at the start (like bank.login.evil.test) while the real domain is at the end.",
                    "Read the domain from right to left. The last two parts are the real owner.", host))

    if parts.scheme.lower() == "http" and not assumed:
        add(Finding("URL_NO_HTTPS", "Not using HTTPS", 10,
                    "The connection is not encrypted, so anything typed on the page can be read on the way.",
                    "Never enter passwords or card details on a page without HTTPS.", "http://"))

    haystack = (host + (parts.path or "") + ("?" + parts.query if parts.query else "")).lower()
    words = [w for w in SUSPICIOUS_WORDS if w in haystack]
    if words:
        add(Finding("URL_SUSPICIOUS_WORDS", "Suspicious words", min(18, 6 * len(words)),
                    "Words like login or verify are common in fake pages that try to make you enter private details.",
                    "Go to the official website by typing its address yourself.", ", ".join(words)))

    if any(host == s or host.endswith("." + s) for s in SHORTENERS):
        add(Finding("URL_SHORTENER", "URL shortener", 15,
                    "A short link hides the real destination, so you cannot judge it before clicking.",
                    "Use a link-expander service or ask the sender for the full address.", host))

    if any(label.startswith("xn--") for label in labels) or not host.isascii():
        add(Finding("URL_PUNYCODE", "Lookalike (punycode) domain", 20,
                    "Special characters can make a domain look like a real brand (for example with a different letter).",
                    "Do not trust the look of the name. Type the official address yourself.", host))

    if labels[-1] in RISKY_TLDS and not ip_host:
        add(Finding("URL_RISKY_TLD", "Risky domain ending", 15,
                    f"The ending .{labels[-1]} is cheap or often abused for scams, though some owners are honest.",
                    "Be extra careful and verify the sender first.", "." + labels[-1]))

    return result
