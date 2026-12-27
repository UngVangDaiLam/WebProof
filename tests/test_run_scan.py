import json

import pytest

import run_scan
from run_scan import build_parser
from webproof import db


def test_cli_parser_defaults():
    args = build_parser().parse_args([])
    assert args.config == "config.yaml"
    assert args.output == "output/results.json"


# --- lần quét từ CLI phải lên được giao diện (lỗi #53) -----------------------

_REPORT = {
    "target": "http://bwapp:80",
    "started_at": "2026-12-27T18:00:00+00:00",
    "finished_at": "2026-12-27T18:30:00+00:00",
    "duration_sec": 1800,
    "urls_crawled": 12,
    "injection_points": 34,
    "requests_sent": 5678,
    "findings": [],
    "refuted": [],
    "summary": {"total": 0, "verified": 0, "suspected": 0, "unconfirmed": 0,
                "observed": 0, "refuted": 0, "by_status": {}, "by_severity": {},
                "by_type": {}},
    "scan_metadata": {"scan_mode": "full"},
}


@pytest.fixture()
def cli_env(tmp_path, monkeypatch):
    """Giả lập đủ để gọi _luu_vao_db mà không cần quét thật."""
    written: list = []
    monkeypatch.setattr(run_scan, "write_report",
                        lambda result, path, report=None: (written.append(path), path)[1])
    # `run_scan.db` LÀ CHÍNH module webproof.db, nên phải giữ hàm gốc lại trước khi
    # vá — vá rồi mới gọi db.open_db sẽ gọi lại chính bản vá (đệ quy vô hạn).
    goc = db.open_db
    dbfile = tmp_path / "webproof.db"
    monkeypatch.setattr(db, "open_db", lambda path=None: goc(dbfile))
    return tmp_path, written, dbfile


def test_quet_tu_cli_duoc_ghi_vao_db(cli_env):
    """RED: trước khi sửa, run_scan.py chỉ ghi JSON/HTML và KHÔNG chạm tới DB.

    Hệ quả thật: trang Lịch sử của dashboard đọc từ SQLite nên đứng im ở 24/12
    trong khi đã quét hàng chục lượt bằng scripts/scan-ba-lab.sh sau đó — mọi kết
    quả quét thật đều không hiện trên giao diện."""
    tmp_path, _written, dbfile = cli_env
    run_scan._luu_vao_db(object(), _REPORT, tmp_path / "results-bwapp.json")

    with db.open_db(dbfile) as conn:
        rows = db.list_scans(conn, limit=10)
    assert len(rows) == 1, "lần quét từ CLI phải có trong DB"
    assert rows[0]["target"] == "http://bwapp:80"
    assert rows[0]["requests_sent"] == 5678


def test_db_tro_vao_ban_luu_tru_chu_khong_phai_file_output(cli_env):
    """report_path phải trỏ vào bản lưu trữ có dấu thời gian.

    File --output (vd results-bwapp.json) bị lần quét SAU của cùng lab ghi đè, nên
    nếu DB trỏ vào đó thì mọi mục lịch sử của một lab đều chỉ về cùng một file =
    xem lần quét cũ sẽ ra dữ liệu của lần mới nhất. Tên cũng phải đúng mẫu
    results_<ngày>_<giờ>.json, vì dashboard lọc tên trước khi cho mở qua ?scan=."""
    import re
    tmp_path, _written, dbfile = cli_env
    run_scan._luu_vao_db(object(), _REPORT, tmp_path / "results-bwapp.json")

    with db.open_db(dbfile) as conn:
        rows = db.list_scans(conn, limit=10)
    name = rows[0]["report_path"].replace("\\", "/").rsplit("/", 1)[-1]
    assert name != "results-bwapp.json"
    assert re.match(r"^results_\d{8}_\d{6}\.json$", name), name


def test_loi_db_khong_lam_hong_lan_quet(cli_env, monkeypatch):
    """Hỏng DB thì mất chỗ tra cứu, nhưng KHÔNG được ném lỗi ra ngoài: báo cáo JSON
    đã ghi xong rồi, để lần quét chết ở bước này là mất trắng công quét."""
    tmp_path, _written, _dbfile = cli_env

    def no_db(path=None):
        raise RuntimeError("ổ đĩa đầy")

    monkeypatch.setattr(db, "open_db", no_db)
    run_scan._luu_vao_db(object(), _REPORT, tmp_path / "results-bwapp.json")
