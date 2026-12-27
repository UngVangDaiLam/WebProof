#!/usr/bin/env python3
"""Nhập các file báo cáo JSON trong output/ vào SQLite.

Chạy được nhiều lần mà không làm bẩn dữ liệu: khoá tự nhiên của một lần quét là
``(target, started_at)``, nên nhập lại cùng một file sẽ ghi đè bản cũ.

    python scripts/import_reports.py                 # quét cả thư mục output/
    python scripts/import_reports.py output/a.json   # chỉ vài file
    python scripts/import_reports.py --db /tmp/x.db --dry-run

File JSON KHÔNG bị xoá hay sửa: chúng vẫn là nơi duy nhất giữ cặp
request/response và ảnh chụp, còn DB chỉ giữ phần tra cứu được.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Console Windows mặc định là cp1252, không mã hoá nổi tiếng Việt → script chết giữa
# chừng ngay ở dòng `print` đầu tiên có dấu (đã gặp 27/12: UnicodeEncodeError ở
# '\u1ec7'). Ép UTF-8 cho stdout/stderr thay vì bỏ dấu trong thông báo.
for _luong in (sys.stdout, sys.stderr):
    try:
        _luong.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):  # luồng đã bị thay bằng thứ không hỗ trợ
        pass

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from webproof import db  # noqa: E402


def is_report(data: object) -> bool:
    """Một báo cáo quét phải là dict có mảng findings và một target.

    Lọc thế này để checkpoint.json và các file JSON lạc chỗ khác không bị nhập
    nhầm thành một lần quét rỗng.
    """
    return (
        isinstance(data, dict)
        and isinstance(data.get("findings"), list)
        and bool(data.get("target"))
        and bool(data.get("started_at"))
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", type=Path,
                    help="file báo cáo; bỏ trống thì quét cả output/")
    ap.add_argument("--db", type=Path, default=None, help="đường dẫn file .db")
    ap.add_argument("--dir", type=Path, default=Path("output"),
                    help="thư mục quét khi không nêu file (mặc định: output)")
    ap.add_argument("--dry-run", action="store_true",
                    help="chỉ liệt kê file sẽ nhập, không ghi gì")
    args = ap.parse_args()

    paths = args.files or sorted(args.dir.glob("*.json"))
    if not paths:
        print(f"Không tìm thấy file JSON nào trong {args.dir}")
        return 1

    ok = skipped = failed = 0
    with db.open_db(args.db) as conn:
        for p in paths:
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as e:
                print(f"  LỖI   {p.name}: đọc không được ({type(e).__name__})")
                failed += 1
                continue
            if not is_report(data):
                print(f"  bỏ    {p.name}: không phải báo cáo quét")
                skipped += 1
                continue
            n = len(data["findings"])
            if args.dry_run:
                print(f"  (thử) {p.name}: {data['target']} — {n} phát hiện")
                ok += 1
                continue
            try:
                sid = db.save_report(conn, data, report_path=str(p))
            except Exception as e:  # một file hỏng không được chặn cả mẻ
                print(f"  LỖI   {p.name}: lưu không được ({type(e).__name__}: {e})")
                failed += 1
                continue
            print(f"  OK    {p.name}: scan_id={sid}, {data['target']}, {n} phát hiện")
            ok += 1

        if not args.dry_run:
            total = conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"]
            nf = conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"]
            print(f"\nDB hiện có {total} lần quét, {nf} phát hiện.")

    print(f"Nhập {ok} file, bỏ qua {skipped}, lỗi {failed}.")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
