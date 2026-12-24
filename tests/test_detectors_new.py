"""Offline smoke coverage for the expanded detector surface."""
import httpx
import pytest

from webproof.http_client import ScopeGuard
from webproof.models import InjectionPoint
from webproof.scanner import Detector


IP = InjectionPoint("http://test.local/api", "GET", "value", {"value": "x"}, "test")


def _run(check, handler, monkeypatch=None):
    guard = ScopeGuard(["test.local"], 1000, transport=httpx.MockTransport(handler), sleep=lambda _: None)
    if monkeypatch:
        monkeypatch.setattr("webproof.scanner.secrets.token_hex", lambda *_: "fixed")
    try:
        return getattr(Detector(guard, [check]), f"_detect_{check.replace('-', '_')}")(IP)
    finally:
        guard.close()


@pytest.mark.parametrize("check,positive", [
    ("ssrf", lambda r: httpx.Response(200, text="ami-id: i-test")),
    ("cors", lambda r: httpx.Response(200, headers={"access-control-allow-origin": r.headers.get("origin", "")})),
    ("crlf", lambda r: httpx.Response(200, headers={"x-crlf-fixed": "true"})),
    ("host-header", lambda r: httpx.Response(200, text="wp-fixed.example")),
    ("jwt", lambda r: httpx.Response(200, text="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig")),
    ("nosqli", lambda r: httpx.Response(200, text="changed response body")),
    ("deserialization", lambda r: httpx.Response(200, text="ClassNotFoundException")),
    ("http-smuggling", lambda r: httpx.Response(500, text="parser error")),
    ("websocket", lambda r: httpx.Response(101)),
])
def test_expanded_detector_positive(check, positive, monkeypatch):
    calls = {"n": 0}
    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1 and check in {"ssrf", "host-header", "nosqli", "deserialization"}:
            return httpx.Response(200, text="clean")
        return positive(request)
    findings = _run(check, handler, monkeypatch)
    assert findings and findings[0].check_id == check


@pytest.mark.parametrize("check", ["ssrf", "cors", "crlf", "host-header", "jwt", "nosqli", "deserialization", "http-smuggling", "websocket"])
def test_expanded_detector_negative(check):
    findings = _run(check, lambda request: httpx.Response(200, text="clean"))
    assert findings == []


@pytest.mark.parametrize("where", ["body", "location"])
def test_host_header_marker_is_the_reflected_value(where):
    """Dấu hiệu phải là giá trị thật sự phản chiếu, nếu không trang chi tiết không tô được."""
    def handler(request):
        host = request.headers.get("x-forwarded-host", "")
        if host != "evil.com":
            return httpx.Response(200, text="ok")
        if where == "body":
            return httpx.Response(200, text=f"<a href='//{host}/'>x</a>")
        return httpx.Response(302, headers={"location": f"http://{host}/"})

    findings = _run("host-header", handler)
    assert findings[0].payload == "evil.com"
    assert findings[0].exchange["marker"] == "evil.com"
