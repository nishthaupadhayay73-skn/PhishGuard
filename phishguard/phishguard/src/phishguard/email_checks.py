"""Rule-based email analysis. Parses headers, body and attachment NAMES only.

Attachments are never opened or saved. Links are never visited; each one is run
through the URL rules and the worst result feeds into the email score.
"""
from __future__ import annotations

import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

from phishguard.models import Analysis, Finding
from phishguard.url_checks import analyze_url
from phishguard.validation import ValidationError, validate_email_text

URGENT_PHRASES = (
    "act now", "urgent", "immediately", "account suspended", "has been suspended",
    "verify your account", "within 24 hours", "final notice", "will be closed",
    "unusual activity", "action required", "limited time",
)

# ── Text-label classifier signals ────────────────────────────────────────────
# Each entry is (regex_pattern, weight).  Weights sum into a phishing-likelihood
# score used ONLY for the text_label — they do not affect the rule-based score.
# This runs on the full visible body text (plain + stripped HTML), not just headers.
#
# Design: each pattern fires at most once per email (re.search, not findall).
# A single HIGH-weight credential pattern (≥30) already crosses the "Phishing"
# threshold of 30 on its own — intentional, because ANY unsolicited request for
# a password, ATM PIN or card number in an email is an immediate red flag.
_TL_SIGNALS: tuple[tuple[re.Pattern, int], ...] = (
    # ── Account-state threats (30 each) ────────────────────────────────────
    (re.compile(r"\b(?:your\s+account\s+(?:has\s+been\s+)?suspended|account\s+will\s+be\s+(?:closed|locked|terminated))\b", re.I), 30),
    (re.compile(r"\b(?:verify\s+your\s+(?:account|identity|email|password)|confirm\s+your\s+(?:details|account|identity))\b", re.I), 25),

    # ── Password / login credentials (35 — highest weight) ─────────────────
    # Broad pattern: verb + password anywhere within 60 chars, OR just bare "password" near a request
    (re.compile(
        r"\b(?:enter|send|provide|reply\s+with|confirm|share|reveal|type|submit|give|tell\s+us|disclose|forward)\b"
        r"[^.\n]{0,60}?\b(?:password|passcode|login\s+password|user\s+id|username|user\s+name)\b",
        re.I), 35),
    # Also catch bare "your password" / "your user ID" without a leading verb
    (re.compile(r"\b(?:your\s+(?:password|user\s*id|username|login\s+id|account\s+password))\b", re.I), 25),

    # ── OTP / verification codes (35) ───────────────────────────────────────
    (re.compile(
        r"\b(?:one[- ]time\s+(?:password|code|pin)|otp|enter\s+(?:your\s+)?(?:otp|code)|"
        r"verification\s+code|security\s+code|6[- ]digit\s+code|4[- ]digit\s+code)\b",
        re.I), 35),

    # ── ATM / debit card PIN (35) ────────────────────────────────────────────
    (re.compile(
        r"\b(?:atm\s+pin|debit\s+(?:card\s+)?pin|your\s+pin|enter\s+(?:your\s+)?pin|"
        r"pin\s+number|provide\s+(?:your\s+)?pin|confirm\s+(?:your\s+)?pin)\b",
        re.I), 35),

    # ── Credit / debit card numbers (35) ────────────────────────────────────
    (re.compile(
        r"\b(?:credit\s+card\s+(?:number|no\.?|details)|card\s+number|"
        r"debit\s+card\s+(?:number|no\.?|details)|16[- ]digit|card\s+details)\b",
        re.I), 35),

    # ── CVV / CVC / expiry (30) ─────────────────────────────────────────────
    (re.compile(r"\b(?:cvv|cvc|cvv2|cvc2|card\s+verification|expiry\s+date|expiration\s+date)\b", re.I), 30),

    # ── Banking / financial data (30) ───────────────────────────────────────
    (re.compile(
        r"\b(?:bank\s+account\s+(?:number|no\.?|details)|routing\s+number|"
        r"ifsc|swift\s+code|iban|wire\s+transfer|billing\s+information)\b",
        re.I), 30),

    # ── Government / identity numbers (30) ──────────────────────────────────
    (re.compile(r"\b(?:social\s+security(?:\s+number)?|ssn|national\s+id|aadhar|aadhaar|pan\s+(?:card|number))\b", re.I), 30),

    # ── Urgency / threat language (15) ──────────────────────────────────────
    (re.compile(r"\b(?:act\s+(?:now|immediately)|immediate\s+action\s+required|click\s+(?:here\s+)?(?:now|immediately))\b", re.I), 15),
    (re.compile(r"\b(?:your\s+account\s+(?:will\s+be\s+)?(?:compromised|at\s+risk)|security\s+(?:breach|alert|warning|threat))\b", re.I), 20),
    (re.compile(r"\b(?:failure\s+to\s+(?:respond|verify|confirm)|if\s+you\s+do\s+not\s+(?:respond|verify|confirm))\b", re.I), 15),
    (re.compile(r"\b(?:last\s+(?:chance|warning|notice)|final\s+(?:notice|warning|reminder))\b", re.I), 15),

    # ── Prize / gift / money scams (20) ─────────────────────────────────────
    (re.compile(r"\b(?:you\s+have\s+(?:won|been\s+selected)|congratulations.*prize|claim\s+your\s+reward)\b", re.I), 20),
    (re.compile(r"\b(?:gift\s+card|bitcoin|crypto\s+payment|send\s+money)\b", re.I), 15),

    # ── Impersonation openers (10) ──────────────────────────────────────────
    (re.compile(r"\b(?:dear\s+(?:customer|user|client|member|valued\s+customer)|dear\s+account\s+holder)\b", re.I), 10),

    # ── Suspicious links in body (25) ───────────────────────────────────────
    (re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}", re.I), 25),  # raw IP in body
    (re.compile(r"https?://[^\s]{0,80}@[^\s]{0,60}", re.I), 25),  # @ trick in body

    # ── Suspicious activity (15) ─────────────────────────────────────────────
    (re.compile(r"\b(?:unusual\s+(?:sign-?in|login|activity|access)|suspicious\s+(?:login|activity))\b", re.I), 15),
    (re.compile(r"\b(?:update\s+your\s+(?:billing|payment)|re-?verify)\b", re.I), 10),

    # ── Benign-signal discounts ──────────────────────────────────────────────
    # These reduce the score when normal newsletter / transactional signals are present.
    (re.compile(r"\b(?:unsubscribe|manage\s+preferences|view\s+in\s+browser|privacy\s+policy)\b", re.I), -10),
    (re.compile(r"\b(?:meeting\s+notes|agenda|standup|sprint|pull\s+request|code\s+review|deployment)\b", re.I), -15),
    (re.compile(r"\b(?:your\s+order\s+(?:has\s+shipped|is\s+confirmed|was\s+placed)|tracking\s+number)\b", re.I), -10),
)

# Phishing threshold lowered to 30 so that ANY single high-weight credential
# signal (≥30 pts) is immediately classified as Phishing, not just Suspicious.
_TL_THRESHOLDS = (
    (30, "Phishing"),
    (15, "Suspicious"),
    (0,  "Safe"),
)


def _text_classify(visible_body: str) -> str:
    """Score the visible email body text with weighted signal patterns.

    Returns one of "Phishing", "Suspicious", or "Safe".

    Design rationale:
    - Any email that asks for a password, ATM PIN, card number, OTP or similar
      credential scores ≥30 (the Phishing threshold) on its own — these are
      unconditionally high-risk requests that no legitimate service ever makes.
    - Secondary signals (urgency, impersonation openers, suspicious links) add
      weight on top; discounts apply when normal transactional/newsletter signals
      are present to reduce false positives on marketing mail.
    - The classifier runs on the FULL visible body (plain + stripped HTML),
      capped at 50 000 chars, and is entirely offline.
    """
    text = visible_body[:50_000]
    total = sum(weight for pattern, weight in _TL_SIGNALS if pattern.search(text))
    for threshold, label in _TL_THRESHOLDS:
        if total >= threshold:
            return label
    return "Safe"


RISKY_EXTENSIONS = (
    ".exe", ".js", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".jar", ".msi", ".com",
    ".pif", ".lnk", ".hta", ".docm", ".xlsm",
)
_DOC_EXT = r"(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf)"
_DOUBLE_EXT = re.compile(rf"\.{_DOC_EXT}\.[a-z0-9]{{2,4}}$", re.IGNORECASE)
# _CREDENTIAL: verb + credential term (action-based request).
# Broad action-verb list covers phrasing attackers use to sound polite.
_CREDENTIAL = re.compile(
    r"\b(?:enter|send|provide|reply\s+with|confirm|share|reveal|type|submit|give|"
    r"tell\s+us|disclose|forward|mention|fill\s+in|fill\s+out)\b"
    r"[^.\n]{0,80}?"
    r"\b(?:password|passcode|otp|one[- ]time\s+(?:password|code)|verification\s+code|"
    r"security\s+code|pin|atm\s+pin|debit\s+pin|cvv|cvc|card\s+number|credit\s+card|"
    r"debit\s+card|user\s+id|user\s*name|login\s+id|social\s+security|ssn|"
    r"bank\s+account\s+number|routing\s+number)\b",
    re.IGNORECASE,
)

# _SENSITIVE_BARE: bare mention of a sensitive item (no action verb required).
# Attackers sometimes phrase requests as "we need your ATM PIN" or
# "please share your credit card number" — the item itself is the red flag.
_SENSITIVE_BARE = re.compile(
    r"\b(?:atm\s+pin|your\s+pin|pin\s+number|your\s+password|your\s+user\s*id|"
    r"your\s+username|your\s+login\s+id|your\s+credit\s+card|your\s+card\s+number|"
    r"your\s+cvv|your\s+cvc|your\s+otp|your\s+one[- ]time\s+(?:code|password)|"
    r"your\s+verification\s+code|your\s+security\s+code|your\s+bank\s+account\s+number|"
    r"your\s+ssn|your\s+social\s+security)\b",
    re.IGNORECASE,
)
_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
_DOMAIN_IN_TEXT = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:/\S*)?", re.IGNORECASE)
MAX_LINKS = 20


class _HtmlReader(HTMLParser):
    """Collect visible text and (href, text) pairs. Script/style content is ignored."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.anchors: list[tuple[str, str]] = []
        self._href: str | None = None
        self._buf: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._buf = []

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.anchors.append((self._href, "".join(self._buf).strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._buf.append(data)


def _body_parts(msg) -> tuple[str, _HtmlReader]:
    plain: list[str] = []
    reader = _HtmlReader()
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            content = str(part.get_content())
        except (LookupError, UnicodeError, KeyError, ValueError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
        if ctype == "text/html":
            reader.feed(content)
        else:
            plain.append(content)
    return "\n".join(plain), reader


def _domain(header_value: str) -> str:
    return parseaddr(header_value)[1].rpartition("@")[2].lower()


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def analyze_email(raw: str, max_chars: int = 200_000) -> Analysis:
    """Analyse raw email text (headers + body). Raises ValidationError on bad input."""
    text = validate_email_text(raw, max_chars)
    msg = Parser(policy=policy.default).parsestr(text)
    subject = " ".join(str(msg.get("Subject", "")).split())[:100] or "(no subject)"
    result = Analysis(kind="email", target=subject)
    add = result.findings.append

    plain, reader = _body_parts(msg)
    visible = (plain + "\n" + " ".join(reader.text)).lower()

    phrases = [p for p in URGENT_PHRASES if p in visible] + [p for p in URGENT_PHRASES if p in subject.lower() and p not in visible]
    if phrases:
        add(Finding("EMAIL_URGENT", "Urgent or threatening language", min(24, 8 * len(phrases)),
                    "Scammers create panic so you act before thinking. Real companies rarely threaten you by email.",
                    "Slow down. Contact the company using the phone number or website you already trust.", ", ".join(phrases[:4])))

    cred = _CREDENTIAL.search(visible)
    if cred:
        # Raised from 20 → 35: an explicit "action + credential" phrase is a
        # direct solicitation — immediately High-risk on its own (score ≥35 → Medium,
        # but combined with URGENT it clears 60 for High).
        add(Finding("EMAIL_CREDENTIAL_REQUEST",
                    "Directly requests a password, OTP, PIN or card detail",
                    35,
                    "No legitimate company ever asks you to send your password, ATM PIN, OTP "
                    "or card number by email. This is a defining trait of phishing.",
                    "Never share these. Report the email to your IT or security team immediately.",
                    cred.group(0)[:120]))

    # Separate rule for bare sensitive-data mentions without an explicit action verb.
    # e.g. "please send us your ATM PIN", "we need your credit card number".
    # Only fires if _CREDENTIAL did NOT already fire (avoids double-counting).
    elif _SENSITIVE_BARE.search(visible):
        m = _SENSITIVE_BARE.search(visible)
        add(Finding("EMAIL_SENSITIVE_DATA",
                    "Contains your password, PIN or card number — high-risk request",
                    35,
                    "The email references a sensitive credential (ATM PIN, user ID, password, "
                    "card number, CVV, OTP). Legitimate services never ask for these by email.",
                    "Do not reply with any such details. Contact the sender through a known, "
                    "trusted channel (e.g. official website or customer service phone number).",
                    (m.group(0) if m else "")[:120]))

    from_dom, reply_dom = _domain(str(msg.get("From", ""))), _domain(str(msg.get("Reply-To", "")))
    if from_dom and reply_dom and from_dom != reply_dom:
        add(Finding("EMAIL_REPLYTO_MISMATCH", "'From' and 'Reply-To' do not match", 20,
                    "Your reply would go to a different domain than the one that appears to have sent the email.",
                    "Do not reply. Contact the sender using a trusted address.", f"From {from_dom} / Reply-To {reply_dom}"))

    for part in msg.walk():
        name = part.get_filename()
        if not name:
            continue
        safe = name[:80]
        if _DOUBLE_EXT.search(name) and name.lower().endswith(RISKY_EXTENSIONS):
            add(Finding("EMAIL_DOUBLE_EXTENSION", "Attachment with a double extension", 45,
                        "A name like invoice.pdf.exe looks like a document but is really a program.",
                        "Do not open it. Delete the email or report it.", safe))
        elif name.lower().endswith(RISKY_EXTENSIONS):
            add(Finding("EMAIL_RISKY_ATTACHMENT", "Risky attachment type", 25,
                        "Programs and scripts can install malware as soon as they are opened.",
                        "Do not open it unless you confirmed it with the sender in person or by phone.", safe))

    links: list[str] = []
    for href, label in reader.anchors:
        if href.lower().startswith(("http://", "https://")):
            links.append(href)
            shown = _DOMAIN_IN_TEXT.search(label)
            if shown and shown.group(1).lower().removeprefix("www.") != _host(href):
                add(Finding("EMAIL_LINK_MISMATCH", "Link text shows one address but points to another", 25,
                            "The words you see suggest one website, but clicking goes somewhere else.",
                            "Do not click. Hover to read the real address, or type the website yourself.",
                            f"shows {shown.group(1)[:50]} -> goes to {_host(href)[:60]}"))
    links += _URL_IN_TEXT.findall(plain)
    unique: list[str] = []
    for link in (u.rstrip(".,;:") for u in links):
        if link not in unique:
            unique.append(link)
    if len(unique) > MAX_LINKS:
        result.notes.append(f"Only the first {MAX_LINKS} of {len(unique)} links were checked.")
    for link in unique[:MAX_LINKS]:
        try:
            result.links.append(analyze_url(link))
        except ValidationError:
            result.notes.append("One link could not be read and was skipped.")

    if result.links:
        worst = max(result.links, key=lambda a: a.score)
        if worst.score >= 30:
            add(Finding("EMAIL_RISKY_LINK", "A link in the email looks risky", round(worst.score * 0.6),
                        f"The most suspicious link scored {worst.score}/100 on the URL rules ({worst.level}).",
                        "Do not click links in this email.", worst.target[:100]))

    # Text-based label — classifies the visible body independently of the rule score.
    # Uses weighted phrase matching over the full plain+HTML body text so evaluators
    # can see what the email language itself signals ("Phishing" / "Suspicious" / "Safe").
    result.text_label = _text_classify(visible)
    return result
