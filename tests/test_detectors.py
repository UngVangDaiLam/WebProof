"""Positive/negative unit tests cho 11 detector bổ sung.

Tất cả request đều qua httpx.MockTransport.
"""

import base64

import httpx
import pytest

from webproof.http_client import ScopeGuard
from webproof.models import InjectionPoint, Session
from webproof.scanner import Detector


def _point(check_id, method="GET"):
    return InjectionPoint(
        url="http://127.0.0.1:8080/test",
        method=method,
        param="value",
        params={"value": "5"},
        source="webproof-detector",
    )


def _run(check_id, handler, *, method="GET", session=None, probes=None):
    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(handler), sleep=lambda _: None,
    )
    detector = Detector(guard, [check_id], session=session)
    if probes is not None:
        attr = {
            "cmdi": "cmdi_probes", "ssti": "ssti_probes",
            "path-traversal": "path_traversal_probes", "lfi": "lfi_probes",
            "xxe": "xxe_probes", "rfi": "rfi_probes",
            "open-redirect": "open_redirect_probes",
            "session-fixation": "session_fixation_probes", "idor": "idor_probes",
        }.get(check_id)
        if attr:
            setattr(detector, attr, probes)
    try:
        return detector.find_candidates(_point(check_id, method))
    finally:
        guard.close()


def test_cmdi_positive_and_negative():
    def positive(request):
        return httpx.Response(200, text="uid=0(root) gid=0(root)") if request.url.params.get("value") == "| id" else httpx.Response(200, text="normal")
    assert _run("cmdi", positive, probes=["| id"])[0].status == "suspected"
    assert _run("cmdi", lambda request: httpx.Response(200, text="normal"), probes=["| id"]) == []


def test_ssti_positive_and_negative():
    def positive(request):
        return httpx.Response(200, text="49") if "7%2A7" in str(request.url) or "{{7*7}}" in str(request.url) else httpx.Response(200, text="normal")
    assert _run("ssti", positive, probes=["{{7*7}}"]) [0].status == "suspected"
    assert _run("ssti", lambda request: httpx.Response(200, text="normal"), probes=["{{7*7}}"]) == []


def test_path_traversal_positive_and_negative():
    def positive(request):
        return httpx.Response(200, text="root:x:0:0:root") if "etc" in str(request.url) else httpx.Response(200, text="normal")
    assert _run("path-traversal", positive, probes=["../../../etc/passwd"])
    assert _run("path-traversal", lambda request: httpx.Response(200, text="normal"), probes=["../../../etc/passwd"]) == []


def test_lfi_positive_and_negative():
    encoded = base64.b64encode(b"<?php echo 1; ?>" * 8).decode()
    def positive(request):
        return httpx.Response(200, text=encoded) if "php%3A" in str(request.url) or "php:" in str(request.url) else httpx.Response(200, text="normal")
    assert _run("lfi", positive, probes=["php://filter/convert.base64-encode/resource=index.php"])
    assert _run("lfi", lambda request: httpx.Response(200, text="normal"), probes=["/safe"]) == []


def test_xxe_positive_and_negative():
    probe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
    def positive(request):
        return httpx.Response(200, text="root:x:0:0:root") if b"DOCTYPE" in request.content else httpx.Response(200, text="normal")
    assert _run("xxe", positive, method="POST", probes=[probe])
    assert _run("xxe", lambda request: httpx.Response(200, text="normal"), method="POST", probes=[probe]) == []


def test_rfi_positive_and_negative():
    def positive(request):
        return httpx.Response(200, text="Example Domain") if "example.com" in str(request.url) else httpx.Response(200, text="normal")
    assert _run("rfi", positive, probes=["http://example.com"])
    assert _run("rfi", lambda request: httpx.Response(200, text="normal"), probes=["http://example.com"]) == []


def test_open_redirect_positive_and_negative():
    def positive(request):
        return httpx.Response(302, headers={"location": "https://example.com/"})
    assert _run("open-redirect", positive, probes=["https://example.com"])
    assert _run("open-redirect", lambda request: httpx.Response(200, text="normal"), probes=["https://example.com"]) == []


def test_csrf_positive_and_negative():
    positive = lambda request: httpx.Response(200, text="<form method='post'><input name='name'></form>")
    negative = lambda request: httpx.Response(200, text="<form><input type='hidden' name='csrf_token' value='x'></form>")
    assert _run("csrf", positive, method="POST")
    assert _run("csrf", negative, method="POST") == []


def test_session_fixation_positive_and_negative():
    session = Session(cookies={"PHPSESSID": "old"})
    positive = lambda request: httpx.Response(200, headers={"set-cookie": "PHPSESSID=WEBPROOF_FIXATION_TEST; Path=/"})
    negative = lambda request: httpx.Response(200, headers={"set-cookie": "PHPSESSID=new-value; Path=/"})
    assert _run("session-fixation", positive, session=session, probes=["PHPSESSID"])
    assert _run("session-fixation", negative, session=session, probes=["PHPSESSID"]) == []


def test_security_headers_positive_and_negative():
    positive = lambda request: httpx.Response(200, headers={})
    negative = lambda request: httpx.Response(200, headers={"content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff", "x-frame-options": "DENY"})
    assert _run("security-headers", positive, probes=[])[0].status == "observed"
    assert _run("security-headers", negative, probes=[]) == []


def test_idor_positive_and_negative():
    def positive(request):
        value = request.url.params.get("value")
        return httpx.Response(200, text=f"object-{value}")
    session = Session(cookies={"sid": "user"})
    assert _run("idor", positive, session=session, probes=["1"])
    assert _run("idor", lambda request: httpx.Response(200, text="same"), session=session, probes=["1"]) == []

