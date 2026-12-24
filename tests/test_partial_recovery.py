"""Bị ngắt đột ngột không được mất trắng, và báo cáo không được nhận vơ độ phủ."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from dashboard import app as dash
from tests import test_scan_stop as fx
from webproof import db
from webproof.engine import Engine
from webproof.partial import incomplete_notice, load_partial
from webproof.reporter import result_to_dict, write_html_report

_KILLED_SCAN = """
import os, sys, threading
from tests import test_scan_stop as fx
from webproof.engine import Engine
lock, seen = threading.Lock(), []
class Dies(fx.StopOnFirstDetector):
    def find_candidates(self, point):
        with lock:
            seen.append(point.url)
            if len(seen) > 12:
                os._exit(9)            # nhu docker kill: khong chay finally nao
        return super().find_candidates(point)
Engine(fx._cfg("moderate"), guard=fx._guard(), zap_client=fx.ManyPointsZap(40),
       detector_factory=Dies, verifier_factory=fx.FakeVerifier,
       consent_fn=lambda c: True, partial_path=sys.argv[1]).run()
"""


@pytest.fixture(scope="module")
def killed(tmp_path_factory):
    path = tmp_path_factory.mktemp("killed") / "partial.jsonl"
    proc = subprocess.run([sys.executable, "-c", _KILLED_SCAN, str(path)],
                          cwd=Path(__file__).parent.parent, capture_output=True, timeout=120)
    assert proc.returncode == 9, proc.stderr.decode(errors="replace")[-800:]
    return path.read_bytes()


@pytest.fixture()
def out(tmp_path, monkeypatch, killed):
    monkeypatch.setattr(dash, "PARTIAL_PATH", tmp_path / "partial.jsonl")
    monkeypatch.setattr(dash, "REPORT_PATH", tmp_path / "results.json")
    monkeypatch.setattr(dash, "DB_PATH", tmp_path / "webproof.db")
    (tmp_path / "partial.jsonl").write_bytes(killed)
    return tmp_path


@pytest.fixture(scope="module")
def stopped():
    """Quét 40 điểm, bấm Dừng ngay ở điểm đầu."""
    fx.StopOnFirstDetector.seen = []
    guard = fx._guard()
    engine = Engine(fx._cfg(), guard=guard, zap_client=fx.ManyPointsZap(40),
                    detector_factory=fx.StopOnFirstDetector, verifier_factory=fx.FakeVerifier,
                    consent_fn=lambda c: True)
    fx.StopOnFirstDetector.engine = engine
    try:
        return engine.run(), len(fx.StopOnFirstDetector.seen)
    finally:
        fx.StopOnFirstDetector.engine = None
        guard.close()


def test_bi_kill_van_dung_lai_duoc_bao_cao(out):
    assert dash.recover_partial_scan() is True
    report = json.loads((out / "results.json").read_text(encoding="utf-8"))
    meta = report["scan_metadata"]
    assert meta["interrupted"] is True
    assert meta["scan_mode"] == "moderate"
    done = meta["coverage"]["points_scanned"]
    assert 0 < done < 40
    assert len([f for f in report["findings"] if f["source"] == "webproof-detector"]) == done
    assert (out / "results.html").is_file()
    assert len(list(out.glob("results_*.json"))) == 1
    with db.open_db(out / "webproof.db") as conn:
        assert len(db.list_scans(conn)) == 1


def test_khoi_phuc_chi_mot_lan(out):
    assert dash.recover_partial_scan() is True
    assert not (out / "partial.jsonl").exists()
    assert dash.recover_partial_scan() is False


def test_dong_cuoi_ghi_do_dang_khong_lam_hong(out):
    with (out / "partial.jsonl").open("a", encoding="utf-8") as fh:
        fh.write('{"kind": "point", "i": 39, "fin')
    assert load_partial(out / "partial.jsonl") is not None


def test_file_rac_khong_lam_sap_dashboard(out):
    (out / "partial.jsonl").write_text("rác\n", encoding="utf-8")
    assert dash.recover_partial_scan() is False
    assert not (out / "results.json").exists()


def test_bao_cao_khong_nhan_diem_chua_quet_la_da_quet(stopped):
    result, seen = stopped
    cov = result.scan_metadata["coverage"]
    states = [p["status"] for p in cov["injection_points"]]
    assert states.count("scanned") == seen == cov["points_scanned"]
    assert states.count("pending") == 40 - seen
    assert list(cov["url_status"].values()).count("scanned") == seen


@pytest.mark.parametrize("surface", ["dashboard", "html"])
def test_canh_bao_va_danh_sach_hien_o_ca_hai_noi(stopped, surface, tmp_path):
    result, seen = stopped
    report = result_to_dict(result)
    if surface == "dashboard":
        with dash.app.test_request_context("/", headers={"Cookie": "webproof_lang=vi"}):
            html = dash.render_template("index.html", report=report, archived=None)
    else:
        path = write_html_report(result, tmp_path / "r.html", report=report)
        html = path.read_text(encoding="utf-8")
    assert f"dừng giữa chừng: đã quét {seen}/40" in html
    assert "/p39" in html and "Chưa quét" in html and "Có chạy ZAP" in html


def test_quet_du_thi_khong_canh_bao():
    meta = {"coverage": {"injection_points": [{}], "points_scanned": 1},
            "stopped_by_user": True}
    assert incomplete_notice(meta) == ""


def test_bao_cao_cu_khong_co_trang_thai_thi_khong_doan():
    assert incomplete_notice({"coverage": {"injection_points": [{}]}}) == ""
    assert incomplete_notice(None) == ""
