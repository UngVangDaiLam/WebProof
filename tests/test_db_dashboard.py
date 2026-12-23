"""Dashboard đọc lịch sử từ DB — và vẫn an toàn khi DB vắng mặt.

Hai rủi ro được canh ở đây:
  1. Trang lịch sử trắng trơn chỉ vì thiếu file .db.
  2. Tên file lấy từ DB đi thẳng vào ?scan= trên URL, nên nó phải không mở
     được đường đi ra ngoài output/.
"""
from __future__ import annotations

import json

import pytest

from dashboard import app as dash
from webproof import db


def _report(started="2026-12-22T13:08:00+00:00", target="http://bwapp:80", total=3):
    return {
        "target": target,
        "started_at": started,
        "finished_at": "2026-12-22T14:24:00+00:00",
        "duration_sec": 4575.0,
        "urls_crawled": 46,
        "injection_points": 145,
        "requests_sent": 122029,
        "summary": {"total": total, "verified": 1},
        "scan_metadata": {"scan_mode": "moderate"},
        "findings": [{"vuln_type": "SQLi", "url": "u", "status": "verified"}] * total,
    }


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    p = tmp_path / "webproof.db"
    monkeypatch.setattr(dash, "DB_PATH", p)
    return p


def test_lich_su_doc_tu_db(db_path, monkeypatch):
    # Nếu vẫn đọc file thì hàm này trả rỗng — output/ của tmp không có gì.
    monkeypatch.setattr(dash, "OUTPUT_DIR", db_path.parent)
    with db.open_db(db_path) as c:
        db.save_report(c, _report(), report_path="output/results_20261222_140000.json")
    hist = dash._list_scan_history()
    assert len(hist) == 1
    assert hist[0]["target"] == "http://bwapp:80"
    assert hist[0]["total_findings"] == 3
    assert hist[0]["file"] == "results_20261222_140000.json"


def test_lich_su_moi_nhat_truoc(db_path, monkeypatch):
    monkeypatch.setattr(dash, "OUTPUT_DIR", db_path.parent)
    with db.open_db(db_path) as c:
        db.save_report(c, _report(started="2026-12-20T00:00:00+00:00"))
        db.save_report(c, _report(started="2026-12-22T00:00:00+00:00"))
    assert dash._list_scan_history()[0]["started_at"].startswith("2026-12-22")


def test_bao_cao_cli_ten_tu_dat_van_mo_duoc(db_path, monkeypatch):
    # Lần quét chạy từ CLI đặt tên tự do (m2.json). Trước khi tách regex, mọi
    # tên như vậy bị quy về rỗng nên ba lần quét khác nhau cùng trỏ results.json.
    monkeypatch.setattr(dash, "OUTPUT_DIR", db_path.parent)
    with db.open_db(db_path) as c:
        db.save_report(c, _report(), report_path="output/m2.json")
    assert dash._list_scan_history()[0]["file"] == "m2.json"


def test_results_json_tra_ve_file_rong(db_path, monkeypatch):
    # Rỗng nghĩa là "lần quét đang hiển thị ở trang chủ", không cần ?scan=.
    monkeypatch.setattr(dash, "OUTPUT_DIR", db_path.parent)
    with db.open_db(db_path) as c:
        db.save_report(c, _report(), report_path="output/results.json")
    assert dash._list_scan_history()[0]["file"] == ""


def test_db_trong_thi_quay_ve_doc_file(db_path, monkeypatch, tmp_path):
    # DB chưa có gì (bản cài mới) nhưng output/ có file lưu trữ → vẫn phải hiện.
    monkeypatch.setattr(dash, "OUTPUT_DIR", tmp_path)
    (tmp_path / "results_20261222_140000.json").write_text(
        json.dumps(_report()), encoding="utf-8")
    hist = dash._list_scan_history()
    assert len(hist) == 1
    assert hist[0]["file"] == "results_20261222_140000.json"


def test_db_hong_thi_quay_ve_doc_file(monkeypatch, tmp_path):
    # Trỏ DB_PATH vào một thư mục → mở sẽ lỗi. Trang lịch sử không được vỡ.
    monkeypatch.setattr(dash, "DB_PATH", tmp_path)
    monkeypatch.setattr(dash, "OUTPUT_DIR", tmp_path)
    (tmp_path / "results_20261222_140000.json").write_text(
        json.dumps(_report()), encoding="utf-8")
    assert len(dash._list_scan_history()) == 1


@pytest.mark.parametrize("bad", [
    "../config.yaml", "../../etc/passwd", "a/b.json", "a\\b.json",
    "x.txt", "", None, "results.yaml",
])
def test_resolve_archive_chan_duong_dan_xau(bad):
    assert dash._resolve_archive(bad) is None


def test_resolve_archive_chan_ca_ten_hop_le_nhung_khong_co_that(tmp_path, monkeypatch):
    monkeypatch.setattr(dash, "OUTPUT_DIR", tmp_path)
    assert dash._resolve_archive("khong_ton_tai.json") is None


def test_resolve_archive_mo_duoc_ten_cli(tmp_path, monkeypatch):
    monkeypatch.setattr(dash, "OUTPUT_DIR", tmp_path)
    (tmp_path / "m2.json").write_text("{}", encoding="utf-8")
    assert dash._resolve_archive("m2.json") == tmp_path / "m2.json"


def test_archive_re_van_hep_de_glob_khong_vo_vet(tmp_path):
    # _ARCHIVE_RE dùng để glob thư mục. Nới nó ra là checkpoint.json lọt vào.
    assert dash._ARCHIVE_RE.match("results_20261222_140000.json")
    assert not dash._ARCHIVE_RE.match("checkpoint.json")
    assert not dash._ARCHIVE_RE.match("m2.json")


def test_db_path_nam_trong_output():
    # Ảnh và báo cáo đã được phục vụ từ output/; DB nằm cùng chỗ thì sao lưu
    # chỉ là copy một thư mục.
    assert dash.DB_PATH.parent == dash.OUTPUT_DIR
    assert dash.DB_PATH.suffix == ".db"
