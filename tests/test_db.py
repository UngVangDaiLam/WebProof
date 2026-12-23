"""Test cho webproof/db.py.

Trọng tâm không phải "SQLite có chạy không" mà là những chỗ dễ sai lặng lẽ:
ghi đè khi nhập lại, cascade khi xoá, CVSS rỗng phải là NULL chứ không phải 0,
và báo cáo thiếu field không được làm vỡ việc lưu.
"""
from __future__ import annotations

import json

import pytest

from webproof import db


def _report(**over) -> dict:
    base = {
        "target": "http://bwapp:80",
        "started_at": "2026-12-23T12:52:51+00:00",
        "finished_at": "2026-12-23T14:53:36+00:00",
        "duration_sec": 7245.0,
        "urls_crawled": 46,
        "injection_points": 137,
        "requests_sent": 99608,
        "summary": {"total": 3, "verified": 1},
        "scan_metadata": {
            "scan_mode": "moderate",
            "coverage": {
                "crawled_urls": ["http://bwapp/a.php", "http://bwapp/b.php"],
                "spider_urls": ["http://bwapp/a.php"],
                "injection_points": [
                    {"url": "http://bwapp/a.php", "method": "GET",
                     "param": "id", "source": "zap-spider"},
                ],
            },
        },
        "recon_summary": {"ips": ["172.18.0.5"]},
        "findings": [
            {
                "vuln_type": "SQL Injection", "subtype": "error-based",
                "check_id": "sqli", "url": "http://bwapp/a.php", "method": "GET",
                "param": "id", "payload": "' OR '1'='1", "status": "verified",
                "source": "script", "evidence": "SQL error",
                "detected_at": "2026-12-23T13:00:00+00:00",
                "cvss": {"score": 9.8, "severity": "Critical",
                         "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                "refs": {"cwe": "CWE-89", "wstg": "WSTG-INPV-05"},
                "impact": "Đọc được cả cơ sở dữ liệu.",
                "remediation": "Dùng prepared statement.",
                "verification": {"oracle": "error-signature", "ok": True},
                "exchange": {"request": {"url": "x"}, "response": {"status": 200}},
                "screenshot": "evidence/f0.png",
            },
            {
                "vuln_type": "Cross-Site Scripting", "check_id": "xss",
                "url": "http://bwapp/b.php", "param": "q", "status": "suspected",
            },
            {
                "vuln_type": "Information Disclosure", "check_id": "server-version",
                "url": "http://bwapp/", "status": "observed",
                "cvss": {"score": 3.1, "severity": "Low", "vector": "CVSS:3.1/..."},
            },
        ],
        "refuted": [
            {"vuln_type": "XSS", "url": "http://bwapp/c.php",
             "param": "z", "reason": "phản chiếu nhưng đã escape"},
        ],
    }
    base.update(over)
    return base


@pytest.fixture()
def conn(tmp_path):
    c = db.connect(tmp_path / "t.db")
    db.init_schema(c)
    yield c
    c.close()


def test_init_schema_ghi_phien_ban(conn):
    row = conn.execute("SELECT MAX(version) AS v FROM schema_info").fetchone()
    assert row["v"] == db.SCHEMA_VERSION


def test_init_schema_chay_lai_khong_nhan_doi(conn):
    db.init_schema(conn)
    db.init_schema(conn)
    n = conn.execute("SELECT COUNT(*) AS n FROM schema_info").fetchone()["n"]
    assert n == 1, "chạy lại init_schema không được ghi thêm dòng phiên bản"


def test_foreign_keys_bat(conn):
    # Mặc định SQLite TẮT foreign_keys; nếu quên bật thì ON DELETE CASCADE
    # sẽ im lặng không chạy.
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_luu_va_doc_lai(conn):
    sid = db.save_report(conn, _report(), report_path="output/r.json")
    scan = db.get_scan(conn, sid)
    assert scan["target"] == "http://bwapp:80"
    assert scan["requests_sent"] == 99608
    assert scan["scan_mode"] == "moderate"
    assert scan["report_path"] == "output/r.json"
    assert scan["total_findings"] == 3
    assert scan["verified_findings"] == 1


def test_metadata_va_recon_giu_nguyen(conn):
    sid = db.save_report(conn, _report())
    scan = db.get_scan(conn, sid)
    assert json.loads(scan["recon_json"])["ips"] == ["172.18.0.5"]
    assert json.loads(scan["metadata_json"])["scan_mode"] == "moderate"


def test_findings_luu_du_so_luong(conn):
    sid = db.save_report(conn, _report())
    assert len(db.get_findings(conn, sid)) == 3


def test_cvss_rong_la_null_chu_khong_phai_0(conn):
    # Phân biệt "chưa tính CVSS" với "CVSS bằng 0" — hai điều khác hẳn nhau.
    sid = db.save_report(conn, _report())
    xss = [f for f in db.get_findings(conn, sid) if f["check_id"] == "xss"][0]
    assert xss["cvss_score"] is None
    assert xss["cvss_severity"] is None


def test_sap_xep_verified_truoc_roi_diem_giam_dan(conn):
    sid = db.save_report(conn, _report())
    got = [f["status"] for f in db.get_findings(conn, sid)]
    assert got == ["verified", "observed", "suspected"]


def test_loc_theo_trang_thai(conn):
    sid = db.save_report(conn, _report())
    assert len(db.get_findings(conn, sid, status="verified")) == 1


def test_loc_theo_muc_do(conn):
    sid = db.save_report(conn, _report())
    assert len(db.get_findings(conn, sid, severity="Critical")) == 1


def test_loc_theo_loai_lo_hong(conn):
    sid = db.save_report(conn, _report())
    assert len(db.get_findings(conn, sid, vuln_type="SQL Injection")) == 1


def test_co_exchange_duoc_danh_dau(conn):
    sid = db.save_report(conn, _report())
    rows = {f["check_id"]: f["has_exchange"] for f in db.get_findings(conn, sid)}
    assert rows["sqli"] == 1
    assert rows["xss"] == 0


def test_idx_tro_dung_vi_tri_trong_file_json(conn):
    # idx là sợi dây duy nhất nối dòng DB với bằng chứng đầy đủ trong file JSON.
    sid = db.save_report(conn, _report())
    sqli = [f for f in db.get_findings(conn, sid) if f["check_id"] == "sqli"][0]
    assert sqli["idx"] == 0


def test_verification_giu_nguyen_json(conn):
    sid = db.save_report(conn, _report())
    sqli = [f for f in db.get_findings(conn, sid) if f["check_id"] == "sqli"][0]
    assert json.loads(sqli["verification_json"])["oracle"] == "error-signature"


def test_coverage_tach_spider_va_khong_spider(conn):
    sid = db.save_report(conn, _report())
    cov = db.get_coverage(conn, sid)
    assert cov["crawled_urls"] == ["http://bwapp/a.php", "http://bwapp/b.php"]
    assert cov["spider_urls"] == ["http://bwapp/a.php"]
    assert cov["injection_points"][0]["param"] == "id"


def test_refuted_duoc_luu(conn):
    sid = db.save_report(conn, _report())
    ref = db.get_refuted(conn, sid)
    assert len(ref) == 1 and "escape" in ref[0]["reason"]


def test_nhap_lai_cung_bao_cao_thi_ghi_de(conn):
    # Script nhập hàng loạt phải chạy lại được mà không làm bẩn dữ liệu.
    db.save_report(conn, _report())
    db.save_report(conn, _report())
    assert len(db.list_scans(conn)) == 1
    n = conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"]
    assert n == 3, "ghi đè phải dọn findings cũ, không được cộng dồn"


def test_hai_lan_quet_khac_thoi_diem_la_hai_dong(conn):
    db.save_report(conn, _report())
    db.save_report(conn, _report(started_at="2026-12-24T01:00:00+00:00"))
    assert len(db.list_scans(conn)) == 2


def test_xoa_lan_quet_don_sach_bang_con(conn):
    sid = db.save_report(conn, _report())
    assert db.delete_scan(conn, sid) is True
    for table in ("findings", "coverage_urls", "coverage_points", "refuted"):
        n = conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
        assert n == 0, f"{table} còn dòng mồ côi sau khi xoá lần quét"


def test_xoa_lan_quet_khong_ton_tai(conn):
    assert db.delete_scan(conn, 999) is False


def test_list_scans_moi_nhat_truoc(conn):
    db.save_report(conn, _report(started_at="2026-12-20T00:00:00+00:00"))
    db.save_report(conn, _report(started_at="2026-12-22T00:00:00+00:00"))
    got = [s["started_at"] for s in db.list_scans(conn)]
    assert got[0].startswith("2026-12-22")


def test_bao_cao_thieu_field_khong_lam_vo(conn):
    # Báo cáo cũ không có summary/coverage/refuted. Lưu được, chỉ là rỗng.
    sid = db.save_report(conn, {"target": "http://x", "started_at": "2026-01-01T00:00:00+00:00"})
    scan = db.get_scan(conn, sid)
    assert scan["total_findings"] == 0
    assert db.get_findings(conn, sid) == []
    assert db.get_coverage(conn, sid)["crawled_urls"] == []


def test_bao_cao_rong_hoan_toan(conn):
    sid = db.save_report(conn, {})
    assert db.get_scan(conn, sid)["target"] == ""


def test_findings_khong_phai_dict_bi_bo_qua_an_toan(conn):
    rep = _report()
    rep["scan_metadata"]["coverage"]["injection_points"] = [None, "rác", {"url": "u"}]
    sid = db.save_report(conn, rep)
    assert len(db.get_coverage(conn, sid)["injection_points"]) == 1


def test_trend_tra_ve_dien_bien(conn):
    db.save_report(conn, _report())
    db.save_report(conn, _report(started_at="2026-12-24T00:00:00+00:00"))
    rows = db.trend(conn, target="http://bwapp:80")
    assert len(rows) == 2
    assert rows[0]["verified_findings"] == 1


def test_trend_loc_theo_target(conn):
    db.save_report(conn, _report())
    db.save_report(conn, _report(target="http://dvwa:80"))
    assert len(db.trend(conn, target="http://dvwa:80")) == 1


def test_open_db_tu_dung_schema_va_dong_lai(tmp_path):
    with db.open_db(tmp_path / "x.db") as c:
        db.save_report(c, _report())
    with db.open_db(tmp_path / "x.db") as c:
        assert len(db.list_scans(c)) == 1


def test_open_db_tu_tao_thu_muc(tmp_path):
    with db.open_db(tmp_path / "sâu" / "hơn" / "y.db") as c:
        assert db.list_scans(c) == []


def test_giao_dich_hong_khong_de_lai_lan_quet_do(conn, monkeypatch):
    # Nếu đứt giữa chừng thì không được còn một lần quét với nửa số phát hiện.
    def no(*a, **k):
        raise RuntimeError("đứt giữa chừng")
    monkeypatch.setattr(db, "_finding_row", no)
    with pytest.raises(RuntimeError):
        db.save_report(conn, _report())
    assert db.list_scans(conn) == []
