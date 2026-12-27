"""Lưu kết quả quét vào SQLite.

Vì sao có file này: trước đây mỗi lần quét đẻ ra một file JSON trong ``output/``.
Muốn biết "lần quét tuần trước tìm được bao nhiêu SQL injection đã xác minh" thì
phải mở từng file và duyệt tay. Từ khi mỗi phát hiện mang theo cả cặp
request/response, file báo cáo phình lên hàng trăm MB nên việc đó càng chậm.

Ranh giới cố ý (chốt 23/12/2026): DB chỉ giữ phần **có cấu trúc và cần truy vấn**
— thông tin lần quét, danh sách phát hiện, phạm vi đã quét. Phần khối lượng lớn
— thân request/response, ảnh chụp màn hình — vẫn nằm ở file JSON và thư mục
``output/evidence/``. Mỗi lần quét lưu ``report_path``, mỗi phát hiện lưu ``idx``
là vị trí của nó trong mảng ``findings`` của file đó, nên luôn tra ngược được về
bằng chứng đầy đủ. Đánh đổi: DB nhỏ, mở nhanh, sao lưu bằng một lệnh copy; đổi
lại không thể dùng SQL để tìm trong nội dung trang.

Chọn SQLite chứ không phải PostgreSQL: không thêm container, không thêm RAM,
module ``sqlite3`` có sẵn trong Python, và sao lưu là copy một file.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

# Tăng khi đổi schema. ``init_schema`` so với giá trị đang nằm trong file DB để
# biết có phải nâng cấp hay không, thay vì đoán qua sự tồn tại của bảng.
SCHEMA_VERSION = 1

DEFAULT_DB_PATH = Path("output") / "webproof.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_info (
    version    INTEGER NOT NULL,
    applied_at TEXT    NOT NULL
);

-- Một dòng cho mỗi lần quét.
CREATE TABLE IF NOT EXISTS scans (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    target            TEXT    NOT NULL,
    scan_mode         TEXT    NOT NULL DEFAULT '',
    started_at        TEXT    NOT NULL,
    finished_at       TEXT    NOT NULL DEFAULT '',
    duration_sec      REAL    NOT NULL DEFAULT 0,
    urls_crawled      INTEGER NOT NULL DEFAULT 0,
    injection_points  INTEGER NOT NULL DEFAULT 0,
    requests_sent     INTEGER NOT NULL DEFAULT 0,
    -- Đếm sẵn để trang chủ và trang lịch sử không phải COUNT lại mỗi lần mở.
    total_findings    INTEGER NOT NULL DEFAULT 0,
    verified_findings INTEGER NOT NULL DEFAULT 0,
    -- Đường dẫn file JSON gốc: nơi duy nhất còn giữ request/response và ảnh.
    report_path       TEXT    NOT NULL DEFAULT '',
    -- Phần metadata không cần truy vấn: cờ chế độ, thông tin ZAP, cảnh báo.
    metadata_json     TEXT    NOT NULL DEFAULT '{}',
    recon_json        TEXT    NOT NULL DEFAULT '{}',
    imported_at       TEXT    NOT NULL,
    -- Một target chỉ có thể bắt đầu quét một lần tại một thời điểm, nên cặp này
    -- là khoá tự nhiên. Nhờ nó, nhập lại cùng một file báo cáo sẽ ghi đè chứ
    -- không đẻ thêm bản sao.
    UNIQUE (target, started_at)
);

CREATE TABLE IF NOT EXISTS findings (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id           INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    -- Vị trí trong mảng findings của file JSON. Đây là sợi dây duy nhất nối
    -- dòng này với bằng chứng đầy đủ không nằm trong DB.
    idx               INTEGER NOT NULL,
    vuln_type         TEXT    NOT NULL,
    subtype           TEXT    NOT NULL DEFAULT '',
    check_id          TEXT    NOT NULL DEFAULT '',
    url               TEXT    NOT NULL,
    method            TEXT    NOT NULL DEFAULT '',
    param             TEXT    NOT NULL DEFAULT '',
    payload           TEXT    NOT NULL DEFAULT '',
    status            TEXT    NOT NULL,
    source            TEXT    NOT NULL DEFAULT '',
    evidence          TEXT    NOT NULL DEFAULT '',
    detected_at       TEXT    NOT NULL DEFAULT '',
    -- NULL thật sự có nghĩa: CVSS chỉ tính cho verified và observed.
    cvss_score        REAL,
    cvss_severity     TEXT,
    cvss_vector       TEXT,
    cwe               TEXT    NOT NULL DEFAULT '',
    wstg              TEXT    NOT NULL DEFAULT '',
    impact            TEXT    NOT NULL DEFAULT '',
    remediation       TEXT    NOT NULL DEFAULT '',
    -- Kết quả oracle xác minh: dict nhỏ, vài trăm byte, nên để nguyên JSON.
    verification_json TEXT,
    -- Cờ cho biết file JSON có cặp request/response cho phát hiện này không,
    -- để giao diện biết có nên mời người dùng mở bằng chứng đầy đủ hay không.
    has_exchange      INTEGER NOT NULL DEFAULT 0,
    screenshot        TEXT    NOT NULL DEFAULT '',
    UNIQUE (scan_id, idx)
);

-- Phạm vi đã quét: các URL tìm thấy.
CREATE TABLE IF NOT EXISTS coverage_urls (
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url         TEXT    NOT NULL,
    -- 1 nếu ZAP Spider tìm ra, 0 nếu đến từ nguồn khác.
    from_spider INTEGER NOT NULL DEFAULT 0
);

-- Phạm vi đã quét: các điểm chèn payload.
CREATE TABLE IF NOT EXISTS coverage_points (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url     TEXT    NOT NULL,
    method  TEXT    NOT NULL DEFAULT '',
    param   TEXT    NOT NULL DEFAULT '',
    source  TEXT    NOT NULL DEFAULT ''
);

-- Ứng viên đã bị bộ lọc bác bỏ. Giữ lại để chứng minh tool không im lặng
-- vứt bỏ kết quả, và để dò xem bộ lọc có đang quá tay không.
CREATE TABLE IF NOT EXISTS refuted (
    scan_id   INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    vuln_type TEXT    NOT NULL DEFAULT '',
    url       TEXT    NOT NULL DEFAULT '',
    param     TEXT    NOT NULL DEFAULT '',
    reason    TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS ix_findings_scan     ON findings (scan_id);
CREATE INDEX IF NOT EXISTS ix_findings_status   ON findings (scan_id, status);
CREATE INDEX IF NOT EXISTS ix_findings_severity ON findings (scan_id, cvss_severity);
CREATE INDEX IF NOT EXISTS ix_findings_type     ON findings (vuln_type);
CREATE INDEX IF NOT EXISTS ix_findings_check    ON findings (check_id);
CREATE INDEX IF NOT EXISTS ix_cov_urls_scan     ON coverage_urls (scan_id);
CREATE INDEX IF NOT EXISTS ix_cov_points_scan   ON coverage_points (scan_id);
CREATE INDEX IF NOT EXISTS ix_refuted_scan      ON refuted (scan_id);
CREATE INDEX IF NOT EXISTS ix_scans_started     ON scans (started_at DESC);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    """Mở kết nối và áp các pragma cần thiết.

    ``foreign_keys`` mặc định TẮT trong SQLite, nên nếu không bật ở đây thì
    ``ON DELETE CASCADE`` khai báo bên trên sẽ im lặng không chạy và xoá một
    lần quét sẽ để lại findings mồ côi.
    """
    p = Path(path) if path is not None else DEFAULT_DB_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    # WAL: dashboard đọc được trong khi một lần quét đang ghi, thay vì bị khoá.
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def init_schema(conn: sqlite3.Connection) -> int:
    """Tạo bảng nếu chưa có. Trả về phiên bản schema hiện tại."""
    conn.executescript(_SCHEMA)
    row = conn.execute("SELECT MAX(version) AS v FROM schema_info").fetchone()
    current = row["v"] if row and row["v"] is not None else 0
    if current < SCHEMA_VERSION:
        conn.execute(
            "INSERT INTO schema_info (version, applied_at) VALUES (?, ?)",
            (SCHEMA_VERSION, _now()),
        )
    conn.commit()
    return SCHEMA_VERSION


@contextmanager
def open_db(path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    """Mở DB đã dựng sẵn schema, và luôn đóng lại."""
    conn = connect(path)
    try:
        init_schema(conn)
        yield conn
    finally:
        conn.close()


def _as_json(value: Any) -> str:
    try:
        return json.dumps(value if value is not None else {}, ensure_ascii=False)
    except (TypeError, ValueError):
        return "{}"


def save_report(
    conn: sqlite3.Connection,
    report: dict,
    *,
    report_path: str | Path = "",
    scan_mode: str = "",
) -> int:
    """Ghi một báo cáo vào DB và trả về ``scan_id``.

    Nhập lại cùng một báo cáo sẽ GHI ĐÈ bản cũ chứ không tạo bản sao: khoá tự
    nhiên là ``(target, started_at)``. Nhờ vậy script nhập hàng loạt có thể chạy
    lại nhiều lần mà không làm bẩn dữ liệu.

    Toàn bộ việc ghi nằm trong MỘT giao dịch. Nếu đứt giữa chừng thì không có
    lần quét nào bị lưu dở với một nửa số phát hiện.
    """
    summary = report.get("summary") or {}
    metadata = report.get("scan_metadata") or {}
    started_at = str(report.get("started_at") or "")
    target = str(report.get("target") or "")
    mode = scan_mode or str(metadata.get("scan_mode") or "")
    # Luôn lưu đường dẫn kiểu POSIX. DB này được GHI từ nhiều nơi (dashboard trong
    # container Linux, script nhập chạy trên host Windows) nhưng chỉ được ĐỌC bởi
    # dashboard trong container. Lưu 'output\\results_x.json' thì ở Linux
    # Path(...).name trả về NGUYÊN cả chuỗi (dấu \\ không phải phân cách), tên không
    # khớp mẫu file hợp lệ nên dashboard bỏ qua → mọi dòng lịch sử rơi về cùng một
    # link "/" và không mở được lần quét nào. Xem lỗi #54.
    duong_dan = str(report_path or "").replace("\\", "/")

    with conn:  # giao dịch: commit khi thoát êm, rollback khi có lỗi
        old = conn.execute(
            "SELECT id FROM scans WHERE target = ? AND started_at = ?",
            (target, started_at),
        ).fetchone()
        if old is not None:
            # Xoá bản cũ; ON DELETE CASCADE dọn luôn các bảng con.
            conn.execute("DELETE FROM scans WHERE id = ?", (old["id"],))

        cur = conn.execute(
            """INSERT INTO scans
               (target, scan_mode, started_at, finished_at, duration_sec,
                urls_crawled, injection_points, requests_sent,
                total_findings, verified_findings, report_path,
                metadata_json, recon_json, imported_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                target, mode, started_at,
                str(report.get("finished_at") or ""),
                float(report.get("duration_sec") or 0),
                int(report.get("urls_crawled") or 0),
                int(report.get("injection_points") or 0),
                int(report.get("requests_sent") or 0),
                int(summary.get("total") or 0),
                int(summary.get("verified") or 0),
                duong_dan,
                _as_json(metadata),
                _as_json(report.get("recon_summary")),
                _now(),
            ),
        )
        scan_id = int(cur.lastrowid)

        findings = report.get("findings") or []
        conn.executemany(
            """INSERT INTO findings
               (scan_id, idx, vuln_type, subtype, check_id, url, method, param,
                payload, status, source, evidence, detected_at,
                cvss_score, cvss_severity, cvss_vector, cwe, wstg,
                impact, remediation, verification_json, has_exchange, screenshot)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [_finding_row(scan_id, i, f) for i, f in enumerate(findings)],
        )

        coverage = metadata.get("coverage") or {}
        spider = set(coverage.get("spider_urls") or [])
        crawled = coverage.get("crawled_urls") or []
        if crawled:
            conn.executemany(
                "INSERT INTO coverage_urls (scan_id, url, from_spider) VALUES (?,?,?)",
                [(scan_id, str(u), 1 if u in spider else 0) for u in crawled],
            )
        points = coverage.get("injection_points") or []
        if points:
            conn.executemany(
                """INSERT INTO coverage_points (scan_id, url, method, param, source)
                   VALUES (?,?,?,?,?)""",
                [
                    (scan_id, str(p.get("url") or ""), str(p.get("method") or ""),
                     str(p.get("param") or ""), str(p.get("source") or ""))
                    for p in points if isinstance(p, dict)
                ],
            )
        refuted = report.get("refuted") or []
        if refuted:
            conn.executemany(
                """INSERT INTO refuted (scan_id, vuln_type, url, param, reason)
                   VALUES (?,?,?,?,?)""",
                [
                    (scan_id, str(r.get("vuln_type") or ""), str(r.get("url") or ""),
                     str(r.get("param") or ""), str(r.get("reason") or ""))
                    for r in refuted if isinstance(r, dict)
                ],
            )
    return scan_id


def _finding_row(scan_id: int, idx: int, f: dict) -> tuple:
    cvss = f.get("cvss") or {}
    refs = f.get("refs") or {}
    verification = f.get("verification")
    return (
        scan_id, idx,
        str(f.get("vuln_type") or ""), str(f.get("subtype") or ""),
        str(f.get("check_id") or ""), str(f.get("url") or ""),
        str(f.get("method") or ""), str(f.get("param") or ""),
        str(f.get("payload") or ""), str(f.get("status") or ""),
        str(f.get("source") or ""), str(f.get("evidence") or ""),
        str(f.get("detected_at") or ""),
        cvss.get("score"), cvss.get("severity"), cvss.get("vector"),
        str(refs.get("cwe") or ""), str(refs.get("wstg") or ""),
        str(f.get("impact") or ""), str(f.get("remediation") or ""),
        json.dumps(verification, ensure_ascii=False) if verification else None,
        1 if f.get("exchange") else 0,
        str(f.get("screenshot") or ""),
    )


# ---- đọc -------------------------------------------------------------------

def list_scans(conn: sqlite3.Connection, limit: int = 50) -> list[dict]:
    """Các lần quét, mới nhất trước."""
    rows = conn.execute(
        "SELECT * FROM scans ORDER BY started_at DESC, id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def get_scan(conn: sqlite3.Connection, scan_id: int) -> Optional[dict]:
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return dict(row) if row else None


def get_findings(
    conn: sqlite3.Connection,
    scan_id: int,
    *,
    status: str | None = None,
    severity: str | None = None,
    vuln_type: str | None = None,
    limit: int | None = None,
) -> list[dict]:
    """Phát hiện của một lần quét, lọc tuỳ chọn.

    Sắp xếp: đã xác minh lên trước, rồi điểm CVSS giảm dần. Đây là thứ tự người
    đọc báo cáo cần — thứ chắc chắn và nặng nhất nằm trên cùng.
    """
    sql = ["SELECT * FROM findings WHERE scan_id = ?"]
    args: list[Any] = [scan_id]
    if status:
        sql.append("AND status = ?"); args.append(status)
    if severity:
        sql.append("AND cvss_severity = ?"); args.append(severity)
    if vuln_type:
        sql.append("AND vuln_type = ?"); args.append(vuln_type)
    sql.append(
        "ORDER BY CASE status WHEN 'verified' THEN 0 WHEN 'observed' THEN 1"
        " WHEN 'suspected' THEN 2 ELSE 3 END,"
        " COALESCE(cvss_score, -1) DESC, idx ASC"
    )
    if limit is not None:
        sql.append("LIMIT ?"); args.append(limit)
    return [dict(r) for r in conn.execute(" ".join(sql), args).fetchall()]


def get_coverage(conn: sqlite3.Connection, scan_id: int) -> dict:
    urls = conn.execute(
        "SELECT url, from_spider FROM coverage_urls WHERE scan_id = ? ORDER BY url",
        (scan_id,),
    ).fetchall()
    points = conn.execute(
        """SELECT url, method, param, source FROM coverage_points
           WHERE scan_id = ? ORDER BY url, param""",
        (scan_id,),
    ).fetchall()
    return {
        "crawled_urls": [r["url"] for r in urls],
        "spider_urls": [r["url"] for r in urls if r["from_spider"]],
        "injection_points": [dict(r) for r in points],
    }


def get_refuted(conn: sqlite3.Connection, scan_id: int) -> list[dict]:
    return [
        dict(r) for r in conn.execute(
            "SELECT vuln_type, url, param, reason FROM refuted WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()
    ]


def delete_scan(conn: sqlite3.Connection, scan_id: int) -> bool:
    """Xoá một lần quét và mọi dòng con. Không đụng tới file JSON và ảnh."""
    with conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    return cur.rowcount > 0


def trend(conn: sqlite3.Connection, target: str | None = None, limit: int = 20) -> list[dict]:
    """Diễn biến qua các lần quét: để trả lời "lần này đỡ hơn lần trước chưa"."""
    sql = ("SELECT id, target, started_at, duration_sec, requests_sent,"
           " total_findings, verified_findings FROM scans")
    args: list[Any] = []
    if target:
        sql += " WHERE target = ?"; args.append(target)
    sql += " ORDER BY started_at DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in conn.execute(sql, args).fetchall()]
