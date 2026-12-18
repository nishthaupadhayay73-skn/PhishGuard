import pytest

from phishguard.models import level_for
from phishguard.url_checks import analyze_url
from phishguard.validation import ValidationError


def ids(result):
    return {f.rule_id for f in result.findings}


def test_clean_https_url_is_low():
    r = analyze_url("https://www.example.com/docs/start")
    assert r.score == 0 and r.level == "Low" and not r.findings


def test_ip_address_host():
    assert "URL_IP_HOST" in ids(analyze_url("http://192.0.2.45/home"))


def test_numeric_ip_obfuscation():
    assert "URL_IP_HOST" in ids(analyze_url("http://3232235777/"))


def test_at_symbol():
    assert "URL_AT_SYMBOL" in ids(analyze_url("https://paypal.com@example.test/x"))


def test_long_url():
    assert "URL_LONG" in ids(analyze_url("https://example.com/" + "a" * 80))


def test_many_subdomains():
    assert "URL_SUBDOMAINS" in ids(analyze_url("https://a.b.c.example.com/"))
    assert "URL_SUBDOMAINS" not in ids(analyze_url("https://www.example.com/"))


def test_no_https_only_when_http_is_explicit():
    assert "URL_NO_HTTPS" in ids(analyze_url("http://example.com/"))
    assert "URL_NO_HTTPS" not in ids(analyze_url("example.com/"))


def test_suspicious_words_cap():
    r = analyze_url("https://example.com/login/verify/update/secure/bank")
    f = next(f for f in r.findings if f.rule_id == "URL_SUSPICIOUS_WORDS")
    assert f.points == 18


def test_shortener_and_subdomain_of_shortener():
    assert "URL_SHORTENER" in ids(analyze_url("https://bit.ly/abc"))
    assert "URL_SHORTENER" in ids(analyze_url("https://x.tinyurl.com/abc"))
    assert "URL_SHORTENER" not in ids(analyze_url("https://notbit.ly.example.com/"))


def test_punycode_and_unicode():
    assert "URL_PUNYCODE" in ids(analyze_url("https://xn--pypal-4ve.example.com/"))
    assert "URL_PUNYCODE" in ids(analyze_url("https://p\u0430ypal.example.com/"))


def test_risky_tld():
    assert "URL_RISKY_TLD" in ids(analyze_url("https://files.example.zip/"))


def test_score_is_capped_at_100():
    r = analyze_url("http://a.b.c.xn--x-9ob.top@192.0.2.1/login/verify/update/secure/bank?" + "q" * 100)
    assert r.score <= 100


def test_levels():
    assert level_for(29) == "Low" and level_for(30) == "Medium" and level_for(59) == "Medium" and level_for(60) == "High"


@pytest.mark.parametrize("bad", ["", "   ", "javascript:alert(1)", "ftp://example.com/x", "data:text/html,hi",
                                 "http://exa mple.com", "http://", "http://[::1", "a" * 3000, None, 123])
def test_bad_input_raises_safe_error(bad):
    with pytest.raises(ValidationError):
        analyze_url(bad)
