"""Offline oracle coverage for expanded verifiers."""
import httpx
import pytest

from webproof.http_client import ScopeGuard
from webproof.models import Finding, InjectionPoint
from webproof.verifier import Verifier


IP = InjectionPoint("http://test.local/api", "GET", "value", {"value": "x"}, "test")


def finding(check, payload="probe", status="suspected"):
    return Finding(check, "test", check, IP.url, "GET", IP.param, payload, status, "", "evidence", "test", "2026-01-01T00:00:00Z")


def run(check, handler, payload="probe", monkeypatch=None, **verifier_kwargs):
    guard = ScopeGuard(["test.local"], 1000, transport=httpx.MockTransport(handler), sleep=lambda _: None)
    if monkeypatch:
        monkeypatch.setattr("webproof.verifier.secrets.token_hex", lambda *_: "fixed")
    try:
        f = finding(check, payload)
        return Verifier(guard, browser_factory=lambda: None, **verifier_kwargs).verify(f, IP), f
    finally:
        guard.close()


def _nosqli_verified_handler():
    calls = {"count": 0}
    def handler(request):
        calls["count"] += 1
        return httpx.Response(200, text="x" * (200 if calls["count"] == 1 else 1))
    return handler


@pytest.mark.parametrize("check,handler,expected", [
    ("ssrf", lambda r: httpx.Response(500), "verified"),
    ("cors", lambda r: httpx.Response(200, headers={"access-control-allow-origin": "http://proof-of-concept.evil.example"}), "verified"),
    ("crlf", lambda r: httpx.Response(200, headers={"x-wp-fixed": "verified"}), "verified"),
    ("host-header", lambda r: httpx.Response(200, text="wp-verify-fixed.example"), "verified"),
    ("jwt", lambda r: httpx.Response(200) if "invalid" not in str(r.url) else httpx.Response(401), "verified"),
    ("nosqli", _nosqli_verified_handler(), "verified"),
    ("deserialization", lambda r: httpx.Response(200), "unconfirmed"),
    ("http-smuggling", lambda r: httpx.Response(200), "unconfirmed"),
    ("websocket", lambda r: httpx.Response(200), "unconfirmed"),
])
def test_expanded_verifier_safe_oracle(check, handler, expected, monkeypatch):
    verdict, finding_obj = run(check, handler, monkeypatch=monkeypatch)
    assert verdict == expected
    assert finding_obj.verification is not None or verdict == "unconfirmed"


@pytest.mark.parametrize("check", ["ssrf", "cors", "crlf", "host-header", "jwt", "nosqli", "deserialization", "http-smuggling", "websocket"])
def test_expanded_verifier_unconfirmed(check):
    verdict, _ = run(check, lambda request: httpx.Response(200, text="clean"))
    assert verdict in {"unconfirmed", "observed"}


def test_websocket_observed_state_is_not_promoted():
    guard = ScopeGuard(["test.local"], 1000, transport=httpx.MockTransport(lambda request: httpx.Response(200)), sleep=lambda _: None)
    try:
        f = finding("websocket", status="observed")
        assert Verifier(guard).verify(f, IP) == "observed"
    finally:
        guard.close()


def test_unknown_check_is_unconfirmed():
    guard = ScopeGuard(["test.local"], 1000, transport=httpx.MockTransport(lambda request: httpx.Response(200)), sleep=lambda _: None)
    try:
        f = finding("unknown")
        assert Verifier(guard).verify(f, IP) == "unconfirmed"
    finally:
        guard.close()


def test_deserialization_oob_verifies(monkeypatch):
    monkeypatch.setattr("webproof.verifier.time.sleep", lambda _: None)
    class Listener:
        def generate_callback_url(self, token):
            self.token = token
            return "http://listener.local/callback/" + token
        def has_token(self, token):
            return True
    verdict, finding_obj = run("deserialization", lambda request: httpx.Response(200), oob_listener=Listener())
    assert verdict == "verified"
    assert finding_obj.verification["oracle"] == "oob-callback"


def test_http_smuggling_repeated_slow_oracle(monkeypatch):
    clock = {"value": 0}
    def tick():
        current = clock["value"]
        clock["value"] += 6
        return current
    monkeypatch.setattr("webproof.verifier.time.monotonic", tick)
    verdict, finding_obj = run("http-smuggling", lambda request: httpx.Response(200))
    assert verdict == "verified"
    assert finding_obj.verification["oracle"] == "timing-differential"
