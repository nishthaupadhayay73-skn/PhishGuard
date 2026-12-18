import json
import threading
import urllib.error
import urllib.request

from phishguard.config import load_settings
from phishguard.webapp import create_server


class Server:
    def __enter__(self):
        self.srv = create_server(load_settings(), host="127.0.0.1", port=0)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, path, body=None, headers=None, raw=None, method=None):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        hdrs = {"Content-Type": "application/json"} if data is not None else {}
        hdrs.update(headers or {})
        r = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read() or b"{}"), resp.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}"), e.headers


def test_health_and_security_headers():
    with Server() as s:
        code, data, headers = s.req("/api/health")
        assert code == 200 and data["status"] == "ok"
        assert "default-src 'self'" in headers["Content-Security-Policy"]
        assert headers["X-Content-Type-Options"] == "nosniff"


def test_index_and_static_allow_list():
    with Server() as s:
        with urllib.request.urlopen(s.base + "/") as r:
            assert b"PhishGuard" in r.read()
        assert s.req("/../README.md")[0] == 404
        assert s.req("/src/phishguard/config.py")[0] == 404


def test_analyze_url_and_history_and_reset():
    with Server() as s:
        code, data, _ = s.req("/api/analyze/url", {"url": "http://paypal.com@192.0.2.45/login"})
        assert code == 200 and data["level"] == "High" and data["result"]["findings"]
        assert len(s.req("/api/history")[1]["history"]) == 1
        s.req("/api/reset", {})
        assert s.req("/api/history")[1]["history"] == []


def test_analyze_email_and_demo():
    with Server() as s:
        assert s.req("/api/analyze/email", {"text": "Act now! Enter your password."})[0] == 200
        sample = next(x for x in s.req("/api/samples")[1]["samples"] if x["kind"] == "email")
        assert s.req("/api/demo", {"name": sample["name"]})[0] == 200
        assert s.req("/api/demo", {"name": "nope"})[0] == 404


def test_bad_requests_get_safe_errors():
    with Server() as s:
        assert s.req("/api/analyze/url", {"url": "javascript:alert(1)"})[0] == 400
        assert s.req("/api/analyze/url", {"url": None})[0] == 400
        assert s.req("/api/analyze/url", raw=b"{not json")[0] == 400
        assert s.req("/api/analyze/url", raw=b"[1,2]")[0] == 400
        assert s.req("/api/analyze/url", {"url": "x"}, headers={"Content-Type": "text/plain"})[0] == 415
        assert s.req("/api/analyze/url", {"url": "https://a.com"}, headers={"Origin": "http://evil.test"})[0] == 403
        assert s.req("/api/analyze/url", {"url": "https://a.com"}, headers={"Host": "evil.test"})[0] == 403
        assert s.req("/api/nothing")[0] == 404


def test_oversized_body_rejected():
    with Server() as s:
        big = json.dumps({"text": "a" * 1_100_000}).encode()
        try:
            code = s.req("/api/analyze/email", raw=big)[0]
        except (urllib.error.URLError, ConnectionError, OSError):
            code = 413  # server closed the connection after refusing the body
        assert code == 413


def test_html_in_input_is_returned_as_data_not_executed():
    with Server() as s:
        _, data, _ = s.req("/api/analyze/email", {"text": "Subject: <img src=x onerror=alert(1)>\n\nhi"})
        assert data["result"]["target"].startswith("<img")  # raw text; the UI renders with textContent
