import httpx
import pytest

from webproof.engine import ConsentRequiredError, Engine
from webproof.http_client import ScopeGuard
from webproof.models import Finding, InjectionPoint, ScanConfig


def _cfg():
    return ScanConfig(
        target="http://127.0.0.1:8080",
        scope_hosts=["127.0.0.1:8080"],
        enabled_checks=["xss"],
        use_llm=False,
        rate_limit=1000,
        max_pages=10,
        scan_mode="safe",
        zap={},
    )


class FakeZap:
    def __init__(self):
        self.disabled = False

    def disable_rules(self):
        self.disabled = True

    def setup_context(self, target, session, auth_config=None, context_name="webproof"):
        self.context = target
        self.auth_config = auth_config

    def crawl(self, target, session, max_pages=None, progress_fn=None, recon_seed_urls=None, defer_extraction=False, **kwargs):
        return [InjectionPoint(target + "/search", "GET", "q", {"q": "x"}, "zap-spider")]

    def surface_alerts(self, target):
        return []


class FakeDetector:
    def __init__(self, guard, enabled_checks, session=None, **kwargs):
        self.guard = guard

    def find_candidates(self, point):
        return [Finding(
            vuln_type="Cross-Site Scripting", subtype="reflected", check_id="xss",
            url=point.url, method=point.method, param=point.param, payload="marker",
            status="suspected", severity="", evidence="marker", source="script",
            detected_at="2026-12-17T00:00:00+00:00",
        )]


class FakeVerifier:
    def __init__(self, guard, session=None, **kwargs):
        pass

    def verify(self, finding, point):
        finding.status = "unconfirmed"
        return "unconfirmed"


def _guard():
    return ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(lambda request: httpx.Response(200)),
        sleep=lambda _: None,
    )


def test_engine_connects_pipeline_and_returns_scan_result():
    guard = _guard()
    result = Engine(
        _cfg(), guard=guard, zap_client=FakeZap(),
        detector_factory=FakeDetector, verifier_factory=FakeVerifier,
        consent_fn=lambda cfg: True,
    ).run()
    assert result.injection_points == 1
    detector_findings = [f for f in result.findings if f.source != "recon"]
    assert detector_findings[0].status == "unconfirmed"
    guard.close()


def test_engine_exclude_url_patterns_filters_points():
    guard = _guard()
    cfg = _cfg()
    cfg.exclude_url_patterns = ["/search"]  # FakeZap trả point ở .../search
    result = Engine(
        cfg, guard=guard, zap_client=FakeZap(),
        detector_factory=FakeDetector, verifier_factory=FakeVerifier,
        consent_fn=lambda cfg: True,
    ).run()
    assert result.injection_points == 0
    detector_findings = [f for f in result.findings if f.source != "recon"]
    assert detector_findings == []
    guard.close()


def test_engine_requires_consent():
    with pytest.raises(ConsentRequiredError):
        Engine(_cfg(), consent_fn=lambda cfg: False).run()


def test_engine_writes_checkpoint(tmp_path):
    guard = _guard()
    checkpoint = tmp_path / "checkpoint.json"
    Engine(
        _cfg(), guard=guard, zap_client=FakeZap(),
        detector_factory=FakeDetector, verifier_factory=FakeVerifier,
        consent_fn=lambda cfg: True, checkpoint_path=checkpoint,
    ).run()
    assert '"completed_injection_points": 1' in checkpoint.read_text(encoding="utf-8")
    guard.close()


# --- Scan mode tests ---


class CapturingDetector:
    """Lưu lại kwargs truyền vào __init__ để test mode flags."""
    last_kwargs: dict = {}

    def __init__(self, guard, enabled_checks, session=None, **kwargs):
        CapturingDetector.last_kwargs = dict(kwargs)

    def find_candidates(self, point):
        return []


class CapturingVerifier:
    """Lưu lại kwargs truyền vào __init__ để test mode flags."""
    last_kwargs: dict = {}

    def __init__(self, guard, **kwargs):
        CapturingVerifier.last_kwargs = dict(kwargs)

    def verify(self, finding, point):
        return "unconfirmed"


def _run_mode(mode: str):
    cfg = ScanConfig(
        target="http://127.0.0.1:8080",
        scope_hosts=["127.0.0.1:8080"],
        enabled_checks=["xss"],
        use_llm=False,
        rate_limit=1000,
        max_pages=10,
        scan_mode=mode,
        zap={},
    )
    guard = _guard()
    Engine(
        cfg, guard=guard, zap_client=FakeZap(),
        detector_factory=CapturingDetector, verifier_factory=CapturingVerifier,
        consent_fn=lambda cfg: True,
    ).run()
    guard.close()
    return CapturingDetector.last_kwargs, CapturingVerifier.last_kwargs


def test_mode_passive():
    det, ver = _run_mode("passive")
    assert det["passive_only"] is True
    assert det["use_evasion"] is False
    assert det["use_fuzzer"] is False
    assert ver["enable_time_based"] is False


def test_mode_safe():
    det, ver = _run_mode("safe")
    assert det["passive_only"] is False
    assert det["use_evasion"] is False
    assert det["use_fuzzer"] is False
    assert ver["enable_time_based"] is False


def test_mode_moderate():
    det, ver = _run_mode("moderate")
    assert det["passive_only"] is False
    assert det["use_evasion"] is True
    assert det["use_fuzzer"] is False
    assert ver["enable_time_based"] is False


def test_mode_full():
    det, ver = _run_mode("full")
    assert det["passive_only"] is False
    assert det["use_evasion"] is True
    assert det["use_fuzzer"] is True
    assert ver["enable_time_based"] is True
    assert ver["time_delay"] == 2.0


def test_mode_aggressive():
    det, ver = _run_mode("aggressive")
    assert det["passive_only"] is False
    assert det["use_evasion"] is True
    assert det["use_fuzzer"] is True
    assert det["evasion_depth"] == 10
    assert det["fuzzer_depth"] == 5
    assert ver["enable_time_based"] is True
    assert ver["time_delay"] == 3.0
    assert ver["time_repetitions"] == 3
    assert ver["boolean_repetitions"] == 3


def test_invalid_scan_mode():
    with pytest.raises(ValueError, match="scan_mode"):
        ScanConfig(
            target="http://127.0.0.1:8080",
            scope_hosts=["127.0.0.1:8080"],
            enabled_checks=["xss"],
            use_llm=False,
            rate_limit=1000,
            max_pages=10,
            scan_mode="invalid",
            zap={},
        )

