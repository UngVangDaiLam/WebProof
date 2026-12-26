"""Trang quét: log trực tiếp không được là lối vào XSS.

Nội dung sự kiện (detail, url, error) có thể do website mục tiêu quyết định,
nên không được đi qua innerHTML.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from dashboard import app as dash

DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard"

# Chỗ innerHTML được phép: chỉ gán chuỗi cố định của mình.
ALLOWED_INNER_HTML = {
    "tooltipEl.innerHTML",    # scan.html: bản dịch cố định trong i18n.py
    "pagination.innerHTML",   # main.js: gán chuỗi rỗng để xoá nút cũ
}


def test_inner_html_chi_con_o_cho_dung_chuoi_co_dinh():
    found = set()
    for path in [*DASHBOARD.glob("templates/*.html"),
                 *DASHBOARD.glob("static/js/*.js")]:
        for line in path.read_text(encoding="utf-8").splitlines():
            for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
                if sink in line and not line.strip().startswith("//"):
                    found.add(line.split("=")[0].strip())
    assert found <= ALLOWED_INNER_HTML, found - ALLOWED_INNER_HTML


# --- Trạng thái lần quét giữ ở máy chủ -------------------------------------

SCAN_CONFIG = {
    "target": "http://127.0.0.1:8080",
    "scope_hosts": ["127.0.0.1:8080"],
    "enabled_checks": ["xss"],
    "use_llm": False,
    "rate_limit": 10,
    "scan_mode": "safe",
}


class FakeEngine:
    """Phát đúng kiểu sự kiện của engine thật, không gửi request nào."""

    error = None

    def __init__(self, cfg, progress_fn=None, **kwargs):
        self.progress = progress_fn

    def run(self):
        finding = SimpleNamespace(check_id="xss", url="http://127.0.0.1:8080/a", param="q",
                                  status="observed", severity="low", vuln_type="XSS")
        self.progress("spider_done", "xong")
        self.progress("detect", "bắt đầu")
        self.progress("finding_new", "một", finding=finding)
        self.progress("finding_new", "hai", finding=finding)
        self.progress("screenshot", "phase ngoài thanh 5 bước")
        if self.error:
            raise RuntimeError(self.error)
        return SimpleNamespace(findings=[finding, finding], duration_sec=12.5)


@pytest.fixture
def scan(monkeypatch):
    saved = dict(dash._scan_state)
    published = []
    monkeypatch.setattr(dash.event_bus, "publish",
                        lambda kind, data: published.append((kind, data)))
    monkeypatch.setattr("webproof.engine.Engine", FakeEngine)
    monkeypatch.setattr("webproof.reporter.result_to_dict", lambda *a, **k: {})
    monkeypatch.setattr(dash, "_save_scan", lambda *a: None)
    monkeypatch.setattr(dash, "recover_partial_scan", lambda: False)
    dash._scan_state.update(running=True, error=None, started_at="2026-12-27T00:00:00+00:00",
                            phase=None, findings_count=0, result=None)
    yield published
    dash._scan_state.clear()
    dash._scan_state.update(saved)


def _status():
    return dash.app.test_client().get("/api/scan/status").get_json()


def test_status_giu_so_phat_hien_va_ket_qua(scan):
    dash._run_scan(SCAN_CONFIG)
    data = _status()
    assert data["findings_count"] == 2
    assert data["phase"] == "report"
    assert data["result"] == {"total_findings": 2, "duration_sec": 12.5}
    assert data["running"] is False and data["error"] is None
    assert [d["count"] for k, d in scan if k == "finding_new"] == [1, 2]
    # Trường cũ vẫn còn cho nơi đang dùng.
    assert {"running", "error", "started_at", "checkpoint"} <= data.keys()


def test_status_khi_loi_khong_co_result(scan, monkeypatch):
    monkeypatch.setattr(FakeEngine, "error", "ZAP không phản hồi")
    dash._run_scan(SCAN_CONFIG)
    data = _status()
    assert data["error"] == "ZAP không phản hồi"
    assert data["result"] is None
    # phase "screenshot" không thuộc bước nào nên không được ghi đè.
    assert data["phase"] == "detect"
    assert data["findings_count"] == 2


def test_quet_moi_dat_lai_trang_thai(scan, monkeypatch):
    started = []
    monkeypatch.setattr(dash.threading, "Thread", lambda **kw: SimpleNamespace(
        start=lambda: started.append(kw)))
    dash._scan_state.update(running=False, error="lỗi cũ", phase="report", findings_count=9,
                            result={"total_findings": 9, "duration_sec": 1})
    res = dash.app.test_client().post("/api/scan/start", json={
        "target": "http://127.0.0.1:8080", "consent": True})
    assert res.status_code == 200, res.get_json()
    assert len(started) == 1
    data = _status()
    assert (data["phase"], data["findings_count"], data["result"], data["error"]) == (None, 0, None, None)


def test_trang_quet_khong_tu_dong_ket_noi_khi_loi_mang():
    html = (DASHBOARD / "templates" / "scan.html").read_text(encoding="utf-8")
    handler = html.split("evtSource.onerror", 1)[1].split("};", 1)[0]
    assert "stopSSE" not in handler and ".close(" not in handler
