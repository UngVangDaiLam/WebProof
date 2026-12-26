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
            status="suspected", severity="", evidence="marker", source="webproof-detector",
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



# --- scan_metadata phải mang DANH SÁCH độ phủ, không chỉ con số ---------------
# urls_crawled=46 / injection_points=145 không kiểm chứng được: 46 URL nào?
# Tiêm vào tham số nào? ZAP có thật sự chạy không? Khoá lại bằng test để lần
# refactor sau không âm thầm rút về lại thành con số.

class _SpiderZap(FakeZap):
    """FakeZap có `_last_spider_urls` như ZAPClient thật."""

    _last_spider_urls = ["http://127.0.0.1:8080/", "http://127.0.0.1:8080/a.php"]

    def __init__(self):
        super().__init__()
        self._zap = None  # không có client thật → _zap_info trả về bản rỗng


def _run_with(zap):
    guard = _guard()
    try:
        return Engine(
            _cfg(), guard=guard, zap_client=zap,
            detector_factory=FakeDetector, verifier_factory=FakeVerifier,
            consent_fn=lambda cfg: True,
        ).run()
    finally:
        guard.close()


def test_metadata_carries_crawled_url_list():
    meta = _run_with(_SpiderZap()).scan_metadata
    assert meta["coverage"]["crawled_urls"] == ["http://127.0.0.1:8080/search"]


def test_metadata_carries_injection_point_details():
    points = _run_with(_SpiderZap()).scan_metadata["coverage"]["injection_points"]
    assert points == [{
        "url": "http://127.0.0.1:8080/search", "method": "GET",
        "param": "q", "source": "zap-spider", "status": "scanned",
    }]


def test_metadata_counts_points_by_source():
    meta = _run_with(_SpiderZap()).scan_metadata
    assert meta["coverage"]["points_by_source"] == {"zap-spider": 1}
    assert meta["zap"]["points_by_source"] == {"zap-spider": 1}


def test_metadata_records_spider_urls():
    meta = _run_with(_SpiderZap()).scan_metadata
    assert meta["coverage"]["spider_urls"] == [
        "http://127.0.0.1:8080/", "http://127.0.0.1:8080/a.php"]
    assert meta["zap"]["spider_urls_found"] == 2


def test_metadata_says_zap_was_used():
    meta = _run_with(_SpiderZap()).scan_metadata
    assert meta["zap"]["used"] is True


def test_counts_stay_consistent_with_lists():
    """urls_crawled / injection_points phải khớp độ dài danh sách, nếu lệch là
    báo cáo tự mâu thuẫn."""
    result = _run_with(_SpiderZap())
    cov = result.scan_metadata["coverage"]
    assert result.urls_crawled == len(cov["crawled_urls"])
    assert result.injection_points == len(cov["injection_points"])


def test_zap_without_spider_attribute_does_not_crash():
    """Adapter cũ/mock không có `_last_spider_urls` → để trống, không nổ."""
    meta = _run_with(FakeZap()).scan_metadata
    assert meta["coverage"]["spider_urls"] == []
    assert meta["zap"]["spider_urls_found"] == 0


def test_redirect_loop_on_one_page_does_not_kill_the_scan():
    """Một trang redirect vòng lặp chỉ mất chính nó, các điểm chèn khác vẫn được quét."""
    from webproof.partial import PARTIAL, SCANNED

    def handler(request):
        if request.url.path == "/loop":
            return httpx.Response(302, headers={"location": "/loop"})
        return httpx.Response(200)

    class LoopZap(FakeZap):
        def crawl(self, target, session, **kwargs):
            return [InjectionPoint(target + path, "GET", "q", {"q": "x"}, "zap-spider")
                    for path in ("/a", "/loop", "/b")]

    class RequestingDetector(FakeDetector):
        def find_candidates(self, point):
            self.guard.request("GET", point.url)
            return super().find_candidates(point)

    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(handler), sleep=lambda _: None)
    result = Engine(
        _cfg(), guard=guard, zap_client=LoopZap(),
        detector_factory=RequestingDetector, verifier_factory=FakeVerifier,
        consent_fn=lambda cfg: True,
    ).run()
    found = {f.url.rsplit("/", 1)[1] for f in result.findings if f.check_id == "xss"}
    assert found == {"a", "b"}
    points = result.scan_metadata["coverage"]["injection_points"]
    assert [p["status"] for p in points] == [SCANNED, PARTIAL, SCANNED]


def test_malformed_url_on_one_point_does_not_kill_the_scan():
    """httpx.InvalidURL không thuộc httpx.HTTPError: trước đây nó kết thúc cả lần quét."""
    from webproof.partial import PARTIAL, SCANNED

    class LoopZap(FakeZap):
        def crawl(self, target, session, **kwargs):
            return [InjectionPoint(target + p, "GET", "q", {"q": "x"}, "zap-spider")
                    for p in ("/a", "/bad", "/b")]

    class BadUrlDetector(FakeDetector):
        def find_candidates(self, point):
            if point.url.endswith("/bad"):
                raise httpx.InvalidURL("For absolute URLs, path must be empty or begin with '/'")
            return super().find_candidates(point)

    guard = _guard()
    result = Engine(
        _cfg(), guard=guard, zap_client=LoopZap(),
        detector_factory=BadUrlDetector, verifier_factory=FakeVerifier,
        consent_fn=lambda cfg: True,
    ).run()
    assert {f.url.rsplit("/", 1)[1] for f in result.findings if f.check_id == "xss"} == {"a", "b"}
    statuses = [p["status"] for p in result.scan_metadata["coverage"]["injection_points"]]
    assert statuses == [SCANNED, PARTIAL, SCANNED]
    guard.close()


def test_malformed_url_during_verify_is_isolated():
    class BadVerifier(FakeVerifier):
        def verify(self, finding, point):
            raise httpx.InvalidURL("bad url")

    guard = _guard()
    result = Engine(
        _cfg(), guard=guard, zap_client=FakeZap(),
        detector_factory=FakeDetector, verifier_factory=BadVerifier,
        consent_fn=lambda cfg: True,
    ).run()
    assert result.findings == [] or all(f.check_id != "xss" for f in result.findings)
    guard.close()


def test_detect_concurrency_comes_from_config():
    """Số luồng do config quyết định: sức của target khác nhau, không phải số nhân CPU."""
    cfg = _cfg()
    cfg.detect_concurrency = 2
    captured = {}

    class CountingZap(FakeZap):
        def crawl(self, target, session, **kwargs):
            return [InjectionPoint(target + f"/p{i}", "GET", "q", {"q": "x"}, "zap-spider")
                    for i in range(6)]

    class RecordingDetector(FakeDetector):
        def find_candidates(self, point):
            captured["limit"] = self.guard._concurrency_sem._initial_value
            return []

    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       sleep=lambda _: None, max_concurrency=cfg.detect_concurrency)
    Engine(cfg, guard=guard, zap_client=CountingZap(),
           detector_factory=RecordingDetector, verifier_factory=FakeVerifier,
           consent_fn=lambda cfg: True).run()
    assert captured["limit"] == 2
    guard.close()


@pytest.mark.parametrize("bad", [0, -1, 33])
def test_invalid_detect_concurrency_rejected(bad):
    with pytest.raises(ValueError, match="detect_concurrency"):
        ScanConfig(target="http://127.0.0.1:8080", scope_hosts=["127.0.0.1:8080"],
                   enabled_checks=["xss"], use_llm=False, rate_limit=1,
                   scan_mode="safe", zap={}, detect_concurrency=bad)


def test_engine_mo_phien_zap_moi_truoc_khi_dung_context():
    calls = []

    class SessionZap(FakeZap):
        def new_session(self, target):
            calls.append("new_session")

        def setup_context(self, *args, **kwargs):
            calls.append("setup_context")

    guard = _guard()
    Engine(_cfg(), guard=guard, zap_client=SessionZap(),
           detector_factory=FakeDetector, verifier_factory=FakeVerifier,
           consent_fn=lambda cfg: True).run()
    guard.close()
    assert calls == ["new_session", "setup_context"]
