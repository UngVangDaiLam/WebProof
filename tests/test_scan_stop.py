"""Nút "Dừng" phải thật sự dừng được lần quét.

Bug đã sửa: /api/scan/stop chỉ hạ cờ ``running`` rồi báo SSE — engine không
hề biết nên luồng quét chạy tiếp hàng chục phút sau khi giao diện báo "đã
dừng". Tệ hơn, /api/scan/start chỉ nhìn cờ đó, nên bấm "Quét mới" trong
khoảng thời gian ấy sẽ tạo lần quét thứ hai chạy song song trên cùng target.

Ba điều được canh ở đây:
  1. Engine nhận được lệnh dừng và bỏ qua các điểm chèn còn lại.
  2. Dừng giữa chừng vẫn dựng được báo cáo, và báo cáo nói rõ nó chưa chạy hết.
  3. API không nói dối: không báo "đã dừng" khi chưa dừng được, không cho
     khởi động chồng lần quét.
"""
from __future__ import annotations

import threading

import httpx
import pytest

from webproof.engine import Engine
from webproof.http_client import ScopeGuard
from webproof.models import Finding, InjectionPoint, ScanConfig

from tests.test_engine import FakeVerifier, _guard


def _cfg(mode="safe"):
    return ScanConfig(
        target="http://127.0.0.1:8080",
        scope_hosts=["127.0.0.1:8080"],
        enabled_checks=["xss"],
        use_llm=False,
        rate_limit=1000,
        max_pages=10,
        scan_mode=mode,
        zap={},
    )


class ManyPointsZap:
    """Trả về nhiều điểm chèn để thấy được phần bị bỏ qua sau khi dừng."""

    def __init__(self, count=40):
        self.count = count

    def disable_rules(self):
        pass

    def setup_context(self, target, session, auth_config=None, context_name="webproof"):
        pass

    def crawl(self, target, session, max_pages=None, progress_fn=None,
              recon_seed_urls=None, defer_extraction=False, **kwargs):
        return [
            InjectionPoint(f"{target}/p{i}", "GET", "q", {"q": "x"}, "zap-spider")
            for i in range(self.count)
        ]

    def surface_alerts(self, target):
        return []


class StopOnFirstDetector:
    """Bấm Dừng ngay ở điểm chèn đầu tiên, và đếm số điểm đã xử lý."""

    engine: Engine | None = None
    seen: list[str] = []
    lock = threading.Lock()

    def __init__(self, guard, enabled_checks, session=None, **kwargs):
        pass

    def find_candidates(self, point):
        with StopOnFirstDetector.lock:
            StopOnFirstDetector.seen.append(point.url)
            first = len(StopOnFirstDetector.seen) == 1
        if first and StopOnFirstDetector.engine is not None:
            StopOnFirstDetector.engine.request_stop()
        return [Finding(
            vuln_type="Cross-Site Scripting", subtype="reflected", check_id="xss",
            url=point.url, method=point.method, param=point.param, payload="marker",
            status="suspected", severity="", evidence="marker", source="webproof-detector",
            detected_at="2026-12-17T00:00:00+00:00",
        )]


# --- Phía engine ---

def test_request_stop_dat_co_stop_requested():
    engine = Engine(_cfg(), consent_fn=lambda cfg: True)
    assert engine.stop_requested is False
    engine.request_stop()
    assert engine.stop_requested is True


def test_request_stop_goi_nhieu_lan_khong_loi():
    """Người dùng bấm Dừng nhiều lần khi sốt ruột — không được vỡ."""
    engine = Engine(_cfg(), consent_fn=lambda cfg: True)
    engine.request_stop()
    engine.request_stop()
    assert engine.stop_requested is True


def test_dung_giua_chung_bo_qua_diem_chen_con_lai():
    StopOnFirstDetector.seen = []
    guard = _guard()
    engine = Engine(
        _cfg(), guard=guard, zap_client=ManyPointsZap(40),
        detector_factory=StopOnFirstDetector, verifier_factory=FakeVerifier,
        consent_fn=lambda cfg: True,
    )
    StopOnFirstDetector.engine = engine
    try:
        result = engine.run()
    finally:
        StopOnFirstDetector.engine = None
        guard.close()

    # Các luồng đang dở vẫn làm nốt điểm của mình, nên con số không phải là 1;
    # điều cần canh là nó không chạy hết 40 điểm.
    assert len(StopOnFirstDetector.seen) < 40
    assert len(StopOnFirstDetector.seen) >= 1


def test_dung_giua_chung_van_dung_duoc_bao_cao():
    """Dừng sau hàng giờ quét mà mất trắng kết quả thì không ai dám bấm Dừng."""
    StopOnFirstDetector.seen = []
    guard = _guard()
    engine = Engine(
        _cfg(), guard=guard, zap_client=ManyPointsZap(40),
        detector_factory=StopOnFirstDetector, verifier_factory=FakeVerifier,
        consent_fn=lambda cfg: True,
    )
    StopOnFirstDetector.engine = engine
    try:
        result = engine.run()
    finally:
        StopOnFirstDetector.engine = None
        guard.close()

    detector_findings = [f for f in result.findings if f.source != "recon"]
    assert len(detector_findings) >= 1
    assert result.finished_at  # báo cáo khép lại đàng hoàng


def test_metadata_ghi_ro_la_nguoi_dung_dung():
    StopOnFirstDetector.seen = []
    guard = _guard()
    engine = Engine(
        _cfg(), guard=guard, zap_client=ManyPointsZap(10),
        detector_factory=StopOnFirstDetector, verifier_factory=FakeVerifier,
        consent_fn=lambda cfg: True,
    )
    StopOnFirstDetector.engine = engine
    try:
        result = engine.run()
    finally:
        StopOnFirstDetector.engine = None
        guard.close()

    # Không nói rõ thì người đọc tưởng độ phủ này là đầy đủ.
    assert result.scan_metadata["stopped_by_user"] is True
    # Dừng theo ý người khác hẳn với bị target chặn — hai cờ không được lẫn.
    assert result.scan_metadata["stopped_by_block"] is False


def test_quet_binh_thuong_khong_bi_danh_dau_la_dung():
    guard = _guard()
    from tests.test_engine import FakeZap, FakeDetector
    result = Engine(
        _cfg(), guard=guard, zap_client=FakeZap(),
        detector_factory=FakeDetector, verifier_factory=FakeVerifier,
        consent_fn=lambda cfg: True,
    ).run()
    guard.close()
    assert result.scan_metadata["stopped_by_user"] is False


# --- Phía API dashboard ---

class FakeEngine:
    def __init__(self):
        self.stopped = False
        self.stop_requested = False

    def request_stop(self):
        self.stopped = True
        self.stop_requested = True


@pytest.fixture()
def client():
    from dashboard import app as dash
    dash.app.config["TESTING"] = True
    saved = dict(dash._scan_state)
    with dash.app.test_client() as c:
        yield c, dash
    dash._scan_state.clear()
    dash._scan_state.update(saved)


def test_stop_bao_cho_engine_va_khong_ha_co_running(client):
    c, dash = client
    fake = FakeEngine()
    dash._scan_state["running"] = True
    dash._scan_state["thread"] = None
    dash._scan_state["engine"] = fake

    r = c.post("/api/scan/stop")
    assert r.status_code == 200
    assert r.get_json()["status"] == "stop_requested"
    assert fake.stopped is True
    # Cờ running chỉ được hạ khi luồng thật sự kết thúc (khối finally của
    # _run_scan). Hạ ở đây là quay lại đúng cái bug cũ.
    assert dash._scan_state["running"] is True


def test_stop_khi_chua_co_engine_tra_409_not_ready(client):
    c, dash = client
    dash._scan_state["running"] = True
    dash._scan_state["thread"] = None
    dash._scan_state["engine"] = None

    r = c.post("/api/scan/stop")
    assert r.status_code == 409
    assert r.get_json()["status"] == "not_ready"


def test_stop_khi_khong_chay_tra_not_running(client):
    c, dash = client
    dash._scan_state["running"] = False
    dash._scan_state["thread"] = None
    dash._scan_state["engine"] = None

    r = c.post("/api/scan/stop")
    assert r.status_code == 200
    assert r.get_json()["status"] == "not_running"


def test_start_bi_chan_khi_luong_cu_con_song(client):
    """Cờ running đã hạ nhưng luồng còn sống — vẫn không được quét chồng."""
    c, dash = client
    stop_it = threading.Event()
    t = threading.Thread(target=stop_it.wait, daemon=True)
    t.start()
    dash._scan_state["running"] = False
    dash._scan_state["thread"] = t
    dash._scan_state["engine"] = None
    try:
        r = c.post("/api/scan/start", json={"target": "http://127.0.0.1:8080"})
        assert r.status_code == 409
    finally:
        stop_it.set()
        t.join(timeout=5)


def test_start_bao_ro_khi_lan_quet_truoc_dang_dung_do(client):
    c, dash = client
    fake = FakeEngine()
    fake.request_stop()
    dash._scan_state["running"] = True
    dash._scan_state["thread"] = None
    dash._scan_state["engine"] = fake

    r = c.post("/api/scan/start", json={"target": "http://127.0.0.1:8080"})
    assert r.status_code == 409
    assert "dừng dở" in r.get_json()["error"]


def test_trang_quet_khong_ngat_theo_doi_khi_bam_dung(client):
    """Engine còn dựng báo cáo sau khi nhận lệnh dừng; trang phải chờ kết quả."""
    c, _ = client
    html = c.get("/scan").get_data(as_text=True)
    handler = html.split("stopBtn.addEventListener('click'", 1)[1].split("});\n\n", 1)[0]
    assert "stopPolling()" not in handler
    assert "stopSSE" not in handler
    assert html.count("stopBtn.addEventListener('click'") == 1
