from pathlib import Path

import pytest

from phishguard.email_checks import analyze_email
from phishguard.validation import ValidationError, read_eml_file

SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "emails"


def ids(result):
    return {f.rule_id for f in result.findings}


def load(name):
    return analyze_email(read_eml_file(str(SAMPLES / name)))


def test_benign_email_is_low():
    r = load("benign_newsletter.eml")
    assert r.level == "Low" and r.score == 0 and len(r.links) == 1


def test_full_phishing_sample_is_high_and_triggers_core_rules():
    r = load("phishing_account_suspended.eml")
    assert r.level == "High" and r.score == 100
    assert {"EMAIL_URGENT", "EMAIL_CREDENTIAL_REQUEST", "EMAIL_REPLYTO_MISMATCH",
            "EMAIL_LINK_MISMATCH", "EMAIL_RISKY_LINK"} <= ids(r)
    assert len(r.links) >= 2  # every link also goes through URL checks


def test_double_extension_attachment():
    r = load("malware_attachment.eml")
    assert "EMAIL_DOUBLE_EXTENSION" in ids(r) and r.level == "High"


def test_plain_risky_attachment():
    raw = ("From: a@example.test\nSubject: hi\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n"
           "--b\nContent-Type: text/plain\n\nsee file\n--b\nContent-Type: application/octet-stream\n"
           "Content-Disposition: attachment; filename=\"run.js\"\n\nx\n--b--\n")
    assert "EMAIL_RISKY_ATTACHMENT" in ids(analyze_email(raw))


def test_headerless_text_is_accepted():
    r = analyze_email("Please enter your password to keep your account. Act now!")
    assert {"EMAIL_URGENT", "EMAIL_CREDENTIAL_REQUEST"} <= ids(r)


def test_credential_rule_needs_a_request_verb():
    assert "EMAIL_CREDENTIAL_REQUEST" not in ids(analyze_email("Tips for choosing a strong password."))


def test_matching_from_and_reply_to_is_fine():
    raw = "From: a@example.test\nReply-To: b@example.test\nSubject: s\n\nhello"
    assert "EMAIL_REPLYTO_MISMATCH" not in ids(analyze_email(raw))


def test_link_count_is_capped():
    body = "\n".join(f"https://example.com/{i}" for i in range(40))
    r = analyze_email("Subject: many\n\n" + body)
    assert len(r.links) == 20 and any("first 20" in n for n in r.notes)


def test_malformed_and_hostile_input_does_not_crash():
    for raw in ["Subject: x\n\n<a href='http://[bad'>http://ok.com</a>", "From: <<<>>>\nSubject: \x01\n\n\xff\xfe",
                "Content-Type: multipart/mixed; boundary=zz\n\n--zz\nbroken", "Subject: s\n\n<script>alert(1)</script>"]:
        assert analyze_email(raw).score >= 0


def test_html_script_text_is_ignored():
    r = analyze_email("Content-Type: text/html\nSubject: s\n\n<script>act now urgent</script><p>hello</p>")
    assert "EMAIL_URGENT" not in ids(r)


@pytest.mark.parametrize("bad", ["", "   \n", None, 5, "x" * 300_000])
def test_bad_email_input(bad):
    with pytest.raises(ValidationError):
        analyze_email(bad)


def test_eml_file_validation(tmp_path):
    with pytest.raises(ValidationError):
        read_eml_file(str(tmp_path / "missing.eml"))
    txt = tmp_path / "a.txt"
    txt.write_text("x")
    with pytest.raises(ValidationError):
        read_eml_file(str(txt))


# ── text_label (text classifier) ─────────────────────────────────────────────

def test_text_label_phishing_on_account_suspended():
    raw = """\
From: bank@example.test
Subject: Your account has been suspended

Dear customer, your account has been suspended. Verify your account immediately
at http://192.0.2.45/verify or enter your password and verification code now.
Failure to respond within 24 hours will result in permanent closure.
"""
    result = analyze_email(raw)
    assert result.text_label == "Phishing"


def test_text_label_phishing_on_credential_request():
    raw = """\
From: support@example.test
Subject: Confirm your details

Enter your password and one-time code at the link below.
Please provide your credit card number and CVV to restore access.
Your account will be terminated if you do not act immediately.
"""
    result = analyze_email(raw)
    assert result.text_label == "Phishing"


def test_text_label_suspicious_on_unusual_activity():
    raw = """\
From: alert@example.test
Subject: Unusual sign-in detected

We noticed unusual activity on your account.
Please update your information to continue using our service.
"""
    result = analyze_email(raw)
    assert result.text_label in ("Suspicious", "Phishing")


def test_text_label_safe_on_benign_email():
    raw = """\
From: hr@example.test
Subject: Meeting notes

Hi team, please find attached the meeting notes from today's standup.
Your order has shipped and tracking number is 12345.
Unsubscribe | Privacy policy
"""
    result = analyze_email(raw)
    assert result.text_label == "Safe"


def test_text_label_present_in_to_dict():
    raw = """\
From: attacker@example.test
Subject: Act now

Your account will be closed unless you verify your account today.
"""
    d = analyze_email(raw).to_dict()
    assert "text_label" in d
    assert d["text_label"] in ("Safe", "Suspicious", "Phishing")


def test_text_label_safe_on_newsletter():
    raw = """\
From: newsletter@example.test
Subject: Weekly digest

Here is your weekly digest. View in browser | Unsubscribe | Privacy policy
"""
    result = analyze_email(raw)
    assert result.text_label == "Safe"
