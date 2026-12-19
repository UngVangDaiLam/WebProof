import base64
import re

import httpx

from webproof.http_client import ScopeGuard
from webproof.models import Finding, InjectionPoint, Session
from webproof.verifier import Verifier


def _point(method="GET"):
    return InjectionPoint(
        url="http://127.0.0.1:8080/test", method=method, param="value",
        params={"value": "5"}, source="script",
    )


def _finding(check_id, status="suspected"):
    return Finding(
        vuln_type="Test", subtype="test", check_id=check_id,
        url="http://127.0.0.1:8080/test", method="GET", param="value",
        payload="probe", status=status, severity="", evidence="", source="script",
        detected_at="2026-12-17T00:00:00+00:00",
    )


def _verify(check_id, handler, *, method="GET", session=None):
    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(handler), sleep=lambda _: None,
    )
    finding = _finding(check_id)
    try:
        return Verifier(guard, session=session).verify(finding, _point(method)), finding
    finally:
        guard.close()


def test_verify_cmdi_positive_and_negative():
    def positive(request):
        value = request.url.params.get("value", "")
        if "echo WPCMD_" in value:
            return httpx.Response(200, text=value.split("echo ", 1)[1].strip())
        return httpx.Response(200, text="normal")
    result, finding = _verify("cmdi", positive)
    assert result == "verified" and finding.verification["method"] == "echo-marker"
    result, _ = _verify("cmdi", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_ssti_positive_and_negative():
    def positive(request):
        value = request.url.params.get("value", "")
        match = re.search(r"(\d+)\*(\d+)", value)
        return httpx.Response(200, text=str(int(match.group(1)) * int(match.group(2))) if match else "normal")
    result, finding = _verify("ssti", positive)
    assert result == "verified" and finding.verification["method"] == "unique-computation"
    result, _ = _verify("ssti", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_path_traversal_positive_and_negative():
    positive = lambda request: httpx.Response(200, text="root:x:0:0:root") if "etc/passwd" in request.url.params.get("value", "") else httpx.Response(200, text="normal")
    result, finding = _verify("path-traversal", positive)
    assert result == "verified" and finding.verification["method"] == "known-file-read"
    result, _ = _verify("path-traversal", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_lfi_positive_and_negative():
    encoded = base64.b64encode(b"root:x:0:0:root" * 8).decode()
    positive = lambda request: httpx.Response(200, text=encoded) if "php://filter" in request.url.params.get("value", "") else httpx.Response(200, text="normal")
    result, finding = _verify("lfi", positive)
    assert result == "verified" and finding.verification["method"] == "php-filter-base64"
    result, _ = _verify("lfi", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_xxe_positive_and_negative():
    def positive(request):
        if request.method == "POST" and b"WPXXE_" in request.content:
            nonce = re.search(rb"WPXXE_[A-Za-z0-9]+", request.content).group(0)
            return httpx.Response(200, content=nonce + b"\nhostname")
        return httpx.Response(200, text="normal")
    result, finding = _verify("xxe", positive, method="POST")
    assert result == "verified" and finding.verification["method"] == "entity-expansion"
    result, _ = _verify("xxe", lambda request: httpx.Response(200, text="normal"), method="POST")
    assert result == "unconfirmed"


def test_verify_rfi_positive_and_negative():
    def positive(request):
        value = request.url.params.get("value", "")
        if value.startswith("data://"):
            return httpx.Response(200, text=value.rsplit(",", 1)[-1])
        return httpx.Response(200, text="normal")
    result, finding = _verify("rfi", positive)
    assert result == "verified" and finding.verification["method"] == "data-uri-marker"
    result, _ = _verify("rfi", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_open_redirect_positive_and_negative():
    def positive(request):
        match = re.search(r"(wptest-[a-f0-9]+\.example\.com)", request.url.params.get("value", ""))
        return httpx.Response(302, headers={"location": f"https://{match.group(1)}/"}) if match else httpx.Response(200)
    result, finding = _verify("open-redirect", positive)
    assert result == "verified" and finding.verification["method"] == "redirect-check"
    result, _ = _verify("open-redirect", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_idor_positive_and_negative():
    session = Session(cookies={"sid": "user"})
    def positive(request):
        return httpx.Response(200, text=f"object-{request.url.params.get('value')}")
    result, finding = _verify("idor", positive, session=session)
    assert result == "verified" and finding.verification["method"] == "id-swap"
    result, _ = _verify("idor", lambda request: httpx.Response(200, text="same"), session=session)
    assert result == "unconfirmed"


def test_verify_xxe_ssrf_via_entity():
    """Stage 2: SSRF via XXE — entity resolves internal URL."""
    def handler(request):
        if request.method == "POST" and b"WPXXE_" in request.content:
            nonce = re.search(rb"WPXXE_[A-Za-z0-9]+", request.content).group(0)
            if b"169.254.169.254" in request.content:
                return httpx.Response(200, content=nonce + b"\nami-id: i-12345")
        return httpx.Response(200, text="normal")
    result, finding = _verify("xxe", handler, method="POST")
    assert result == "verified"
    assert finding.verification["method"] == "xxe-ssrf"
    assert "169.254.169.254" in finding.verification["ssrf_target"]


def test_verify_xxe_blind_oob():
    """Stage 3: Blind XXE via OOB general entity callback."""
    class FakeOOB:
        def __init__(self):
            self._tokens = set()
        def generate_callback_url(self, token):
            self._tokens.add(token)
            return f"http://oob.test/{token}"
        def has_token(self, token):
            return token in self._tokens

    oob = FakeOOB()
    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="normal")),
        sleep=lambda _: None,
    )
    finding = _finding("xxe")
    ip = _point("POST")
    v = Verifier(guard, oob_listener=oob, session=None)
    result = v.verify(finding, ip)
    guard.close()
    assert result == "verified"
    assert finding.verification["method"] == "xxe-blind-oob"


def test_verify_xxe_param_entity_oob():
    """Stage 4: Blind XXE via parameter entity + OOB."""
    class FakeOOB:
        def __init__(self):
            self._tokens = set()
            self._call_count = 0
        def generate_callback_url(self, token):
            self._call_count += 1
            if self._call_count == 1:
                return f"http://oob.test/{token}"
            self._tokens.add(token)
            return f"http://oob.test/{token}"
        def has_token(self, token):
            return token in self._tokens

    oob = FakeOOB()
    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="normal")),
        sleep=lambda _: None,
    )
    finding = _finding("xxe")
    ip = _point("POST")
    v = Verifier(guard, oob_listener=oob, session=None)
    result = v.verify(finding, ip)
    guard.close()
    assert result == "verified"
    assert finding.verification["method"] == "xxe-blind-param-entity"


def test_detector_only_checks_keep_status():
    for check_id in ("csrf", "session-fixation", "security-headers"):
        result, finding = _verify(check_id, lambda request: httpx.Response(200, text="normal"))
        assert result == "suspected"
        assert finding.verification["method"] == "detector-only"

