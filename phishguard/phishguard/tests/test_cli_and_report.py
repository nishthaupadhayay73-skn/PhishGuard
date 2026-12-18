import contextlib
import io
import json
import os
import tempfile
from pathlib import Path

from phishguard.cli import main
from phishguard.models import defang

SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "emails"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def test_url_text_report_is_defanged():
    code, out, _ = run("url", "http://paypal.com@192.0.2.45/login")
    assert code == 0 and "HIGH" in out and "hxxp://" in out and "http://" not in out


def test_url_json_output_is_valid():
    code, out, _ = run("url", "https://www.example.com", "--json")
    data = json.loads(out)
    assert code == 0 and data["score"] == 0 and data["level"] == "Low"


def test_bad_url_gives_safe_error_and_exit_2():
    code, _out, err = run("url", "javascript:alert(1)")
    assert code == 2 and "Traceback" not in err and "Input problem" in err


def test_email_file():
    code, out, _ = run("email", "--file", str(SAMPLES / "phishing_account_suspended.eml"))
    assert code == 0 and "HIGH" in out


def test_report_export_and_overwrite_protection():
    with tempfile.TemporaryDirectory() as d:
        target = os.path.join(d, "r.json")
        assert run("url", "http://example.com/login", "--out", target)[0] == 0
        assert json.loads(Path(target).read_text())["kind"] == "url"
        code, _, err = run("url", "http://example.com/login", "--out", target)
        assert code == 2 and "already exists" in err
        assert run("url", "http://example.com/login", "--out", target, "--force")[0] == 0
        assert run("url", "http://example.com", "--out", os.path.join(d, "r.exe"))[0] == 2


def test_samples_command():
    code, out, _ = run("samples")
    assert code == 0 and "High" in out and "Low" in out


def test_defang():
    assert defang("https://a.example.com") == "hxxps://a[.]example[.]com"
