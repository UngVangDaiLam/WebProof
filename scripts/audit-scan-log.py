#!/usr/bin/env python3
"""Soi log một lần quét một cách CÓ HỆ THỐNG, thay cho grep tùy hứng.

Vì sao cần: ngày 27/12 soi log bằng grep rời rạc nên bỏ lọt 4 lỗi gốc. Cái làm lộ ra
lỗi #48 không phải "đếm số dòng lỗi" mà là **chia [RETRY] cho [ERROR]** — tỷ lệ cứu
được 0% chứng minh lỗi tất định chứ không chập chờn. Script này tự làm mọi phép đối
chiếu kiểu đó, nên lần sau không phụ thuộc vào việc nhớ ra nên grep cái gì.

Dùng:
    python scripts/audit-scan-log.py output/scan-3lab-....log
    python scripts/audit-scan-log.py output/moi.log --baseline output/cu.log
    python scripts/audit-scan-log.py output/moi.log --results output/results-bwapp.json

Luôn ghi ra UTF-8 (console Windows cp1252 không in được tiếng Việt):
    python scripts/audit-scan-log.py log.txt --out bao-cao.txt
"""
from __future__ import annotations

import argparse
import io
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

# ---- các mẫu dòng log -------------------------------------------------------

RE_RETRY = re.compile(r"\[RETRY\]\s+(\w+)\s+(\S+)\s+(\w+)\s+\(lần (\d+)\)")
RE_ERROR = re.compile(r"\[ERROR\]\s+(\w+)\s+(\S+)\s+(\w+):")
RE_SKIP_CHECK = re.compile(r"check ([\w-]+) tại (\S+?)(?:\?\S*)? param=(\S+) → bỏ qua check \(lỗi HTTP: (\w+)\)")
RE_SKIP_VERIFY = re.compile(r"Verify bỏ qua (.+?) tại (\S+?)(?:\?\S*)? param=(\S+) \(lỗi HTTP: (\w+)\)")
RE_LAB_DONE = re.compile(r">>> XONG: (\w+)")
RE_LAB_START = re.compile(r">>> BAT DAU: (\w+)")
RE_TRACEBACK = re.compile(r"Traceback \(most recent call last\)")
RE_CRITICAL = re.compile(r"CRITICAL")
RE_BLOCKED = re.compile(r"\[BLOCKED(?:-REDIRECT)?\]")
RE_EMERGENCY = re.compile(r"EmergencyStop|dừng khẩn cấp")
RE_BACKOFF = re.compile(r"\[BACK-OFF\].*x([\d.]+)")
RE_WAF = re.compile(r"\[WAF\]")
RE_SCAN_OK = re.compile(r"\[SCAN\]")
RE_POINTS = re.compile(r"=== INJECTION POINTS: (\d+) ===")
# Mỗi request đã xong, kèm thời gian — dùng để phát hiện "cả máy chủ khựng".
RE_SCAN_MS = re.compile(r"\[SCAN\]\s+(\w+)\s+(\S+)\s+→\s+\d+\s+(\d+)ms")
# Ngưỡng coi là chậm bất thường (ms). Oracle time-based tiêm SLEEP 2s, nên mọi thứ
# chậm quanh mốc đó là dấu hiệu tranh chấp, không phải lỗ hổng.
CHAM_MS = 1500

# Lỗi nào đáng báo động: ngoài danh sách này thì coi là bất thường, phải nhìn tận mắt.
KNOWN_TRANSPORT = {
    "RemoteProtocolError", "ReadTimeout", "ConnectError", "ConnectTimeout",
    "ReadError", "WriteError", "PoolTimeout", "InvalidURL", "UnicodeError",
    "LocalProtocolError", "WriteTimeout",
}


def phan_tich(path: Path) -> dict:
    d = {
        "file": str(path),
        "dong": 0,
        "lab_xong": [],
        "lab_batdau": [],
        "retry": Counter(),          # loại lỗi -> số lần retry
        "retry_lan1": Counter(),     # loại lỗi -> số request khác nhau đã retry
        "error": Counter(),          # loại lỗi -> số lần bỏ cuộc hẳn
        "error_url": defaultdict(Counter),
        "skip_check": [],
        "skip_verify": [],
        "traceback": 0,
        "critical": 0,
        "blocked": 0,
        "emergency": 0,
        "waf": 0,
        "scan_ok": 0,
        "backoff_max": 0.0,
        "injection_points": [],
        "cham_url": Counter(),       # URL -> số lần request chậm > CHAM_MS
        "cham_tong": 0,
    }
    with io.open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            d["dong"] += 1
            if m := RE_RETRY.search(line):
                d["retry"][m.group(3)] += 1
                if m.group(4) == "1":
                    d["retry_lan1"][m.group(3)] += 1
            if m := RE_ERROR.search(line):
                d["error"][m.group(3)] += 1
                d["error_url"][m.group(3)][m.group(2)] += 1
            if m := RE_SKIP_CHECK.search(line):
                d["skip_check"].append(m.groups())
            if m := RE_SKIP_VERIFY.search(line):
                d["skip_verify"].append(m.groups())
            if m := RE_LAB_DONE.search(line):
                d["lab_xong"].append(m.group(1))
            if m := RE_LAB_START.search(line):
                d["lab_batdau"].append(m.group(1))
            if m := RE_POINTS.search(line):
                d["injection_points"].append(int(m.group(1)))
            if m := RE_BACKOFF.search(line):
                d["backoff_max"] = max(d["backoff_max"], float(m.group(1)))
            if RE_TRACEBACK.search(line):
                d["traceback"] += 1
            if RE_CRITICAL.search(line):
                d["critical"] += 1
            if RE_BLOCKED.search(line):
                d["blocked"] += 1
            if RE_EMERGENCY.search(line):
                d["emergency"] += 1
            if RE_WAF.search(line):
                d["waf"] += 1
            if RE_SCAN_OK.search(line):
                d["scan_ok"] += 1
            if m := RE_SCAN_MS.search(line):
                if int(m.group(3)) > CHAM_MS:
                    d["cham_url"][m.group(2)] += 1
                    d["cham_tong"] += 1
    return d


def viet_bao_cao(d: dict, base: dict | None, results: list[Path], out) -> int:
    """Ghi báo cáo; trả về số VẤN ĐỀ cần người xem tận mắt."""
    van_de = 0
    w = out.write

    w("=" * 78 + "\n")
    w("SOI LOG QUÉT: %s\n" % d["file"])
    w("=" * 78 + "\n\n")

    # --- 1. Lần quét có chạy trọn không -------------------------------------
    w("## 1. Lần quét có chạy trọn không\n\n")
    w("  Số dòng log        : {:,}\n".format(d["dong"]))
    w("  Lab bắt đầu        : %s\n" % (", ".join(d["lab_batdau"]) or "(không rõ)"))
    w("  Lab chạy XONG      : %s\n" % (", ".join(d["lab_xong"]) or "(KHÔNG CÓ)"))
    w("  Điểm chèn mỗi lab  : %s\n" % (d["injection_points"] or "(không rõ)"))
    w("  Request thành công : %d\n" % d["scan_ok"])
    thieu = set(d["lab_batdau"]) - set(d["lab_xong"])
    if thieu:
        w("  !! VẤN ĐỀ: lab bắt đầu mà KHÔNG xong: %s\n" % ", ".join(sorted(thieu)))
        van_de += 1
    w("\n")

    # --- 2. Lỗi nghiêm trọng -------------------------------------------------
    w("## 2. Lỗi nghiêm trọng (phải bằng 0)\n\n")
    for ten, so in (("Traceback", d["traceback"]), ("CRITICAL", d["critical"]),
                    ("Dừng khẩn cấp", d["emergency"])):
        dau = "OK  " if so == 0 else "!! VẤN ĐỀ"
        w("  %-16s : %-6d %s\n" % (ten, so, dau))
        if so:
            van_de += 1
    w("\n")

    # --- 3. Retry có cứu được gì không — PHÉP ĐỐI CHIẾU ĐÃ LÒI RA LỖI #48 ----
    w("## 3. Retry có cứu được không (retry lần 1 vs bỏ cuộc hẳn)\n\n")
    w("  Tỷ lệ cứu thấp = lỗi TẤT ĐỊNH, retry chỉ phí request. Đây là phép đối\n")
    w("  chiếu đã làm lộ lỗi #48 (504/504 ca hỏng = cứu được 0%).\n\n")
    w("  %-24s %8s %8s %10s\n" % ("Loại lỗi", "đã retry", "hỏng hẳn", "cứu được"))
    w("  " + "-" * 54 + "\n")
    for loai in sorted(set(d["retry_lan1"]) | set(d["error"])):
        r1 = d["retry_lan1"][loai]
        er = d["error"][loai]
        if r1:
            ty_le = 100.0 * (r1 - er) / r1
            canh_bao = "  <-- retry vô ích" if ty_le < 20 and r1 >= 10 else ""
            w("  %-24s %8d %8d %9.0f%%%s\n" % (loai, r1, er, ty_le, canh_bao))
            if ty_le < 20 and r1 >= 10:
                van_de += 1
        else:
            w("  %-24s %8s %8d %10s\n" % (loai, "-", er, "-"))
        if loai not in KNOWN_TRANSPORT:
            w("      !! VẤN ĐỀ: loại lỗi LẠ, chưa từng gặp — phải xem tận mắt\n")
            van_de += 1
    if not d["retry"] and not d["error"]:
        w("  (không có lỗi vận chuyển nào)\n")
    w("\n")

    # --- 4. Mất độ phủ: check / verify bị bỏ ---------------------------------
    w("## 4. Mất độ phủ (check hoặc bước xác minh bị bỏ)\n\n")
    if d["skip_check"]:
        w("  !! VẤN ĐỀ: %d CHECK bị bỏ\n" % len(d["skip_check"]))
        van_de += 1
        theo_loai = Counter((c[3], c[0]) for c in d["skip_check"])
        for (loi, check), n in theo_loai.most_common():
            w("      %-22s check=%-18s x%d\n" % (loi, check, n))
        trang = Counter(c[1] for c in d["skip_check"])
        w("      Trang bị ảnh hưởng: %s\n" % ", ".join(f"{u} (x{n})" for u, n in trang.most_common(6)))
    else:
        w("  OK   không check nào bị bỏ\n")

    if d["skip_verify"]:
        w("  !! VẤN ĐỀ: %d bước XÁC MINH bị bỏ — có thể mất true positive\n" % len(d["skip_verify"]))
        van_de += 1
        for v in d["skip_verify"]:
            w("      %-16s %-26s %s param=%s\n" % (v[3], v[0], v[1], v[2]))
    else:
        w("  OK   không bước xác minh nào bị bỏ\n")
    w("\n")

    # --- 5. Target có chặn mình không ----------------------------------------
    w("## 5. Phản ứng của target\n\n")
    w("  Redirect/URL bị chặn : %d  (scope guard làm việc — không phải lỗi)\n" % d["blocked"])
    w("  Phát hiện WAF        : %d\n" % d["waf"])
    w("  Back-off cao nhất    : x%.1f %s\n" % (
        d["backoff_max"], "  <-- target từng khựng nặng" if d["backoff_max"] >= 8 else ""))
    w("\n")

    # --- 5b. Cả máy chủ có khựng không (phép kiểm đã làm lộ lỗi #50) ----------
    w("## 5b. Cả máy chủ có khựng không — độ tin cậy của mọi oracle ĐO THỜI GIAN\n\n")
    w("  4 luồng quét dùng chung một PHPSESSID, mà PHP khoá file session theo từng\n")
    w("  request. Một luồng chạy SLEEP(2) thật làm MỌI luồng khác đứng ~2 giây. Nếu\n")
    w("  những trang KHÔNG có điểm chèn SQL (vd /security.php) cũng chậm, thì mọi\n")
    w("  kết luận 'verified' dựa trên thời gian đều đáng ngờ (lỗi #50, #51).\n\n")
    if d["cham_tong"]:
        w("  Request chậm > %dms  : %d, trải trên %d URL khác nhau\n"
          % (CHAM_MS, d["cham_tong"], len(d["cham_url"])))
        # Trang "vô can": không phải trang thường bị tiêm SQL mà vẫn chậm.
        vo_can = [(u, n) for u, n in d["cham_url"].items()
                  if any(k in u for k in ("security.php", "login.php", "upload", "csp",
                                          "brute", "captcha", "logout"))]
        for u, n in sorted(d["cham_url"].items(), key=lambda x: -x[1])[:8]:
            w("      %-52s x%d\n" % (u[:52], n))
        if len(d["cham_url"]) >= 5 and vo_can:
            w("  !! VẤN ĐỀ: cả máy chủ khựng — %d trang vô can cũng chậm\n" % len(vo_can))
            w("     Mọi 'verified' có oracle đo thời gian phải xem bằng chứng tận mắt:\n")
            w("     mẫu đối chứng (control/confirm) có nhanh không?\n")
            van_de += 1
    else:
        w("  OK   không request nào chậm bất thường\n")
    w("\n")

    # --- 6. Kết quả quét ------------------------------------------------------
    if results:
        w("## 6. Kết quả (đọc từ file results JSON)\n\n")
        for rp in results:
            if not rp.exists():
                w("  (thiếu %s)\n" % rp)
                continue
            data = json.loads(rp.read_text(encoding="utf-8"))
            fs = data.get("findings", [])
            tt = Counter(f["status"] for f in fs)
            w("  %-22s %d phát hiện | %s\n" % (rp.name, len(fs), dict(tt)))
            for f in fs:
                if f["status"] != "verified":
                    continue
                v = f.get("verification") or {}
                w("      verified: %-16s %-10s %-34s oracle=%s\n" % (
                    f["check_id"], (f.get("param") or "-")[:10], f["url"][:34],
                    v.get("oracle", "?")))
            # Cảnh báo: cùng (url, param) ra nhiều loại lỗ hổng verified → nghi nhãn sai
            theo_diem = defaultdict(list)
            for f in fs:
                if f["status"] == "verified":
                    theo_diem[(f["url"], f.get("param"))].append(f["check_id"])
            for (url, param), checks in theo_diem.items():
                if len(checks) >= 2:
                    w("      !! XEM LẠI: %s param=%s ra %d loại verified: %s\n"
                      % (url[:46], param, len(checks), ", ".join(checks)))
                    w("         (có thể là MỘT lỗ hổng bị gán nhiều nhãn — xem lỗi #47)\n")
                    van_de += 1
        w("\n")

    # --- 7. So với lần quét trước --------------------------------------------
    if base:
        w("## 7. So với lần quét trước (%s)\n\n" % Path(base["file"]).name)
        w("  %-26s %10s %10s %8s\n" % ("Chỉ số", "trước", "nay", "đổi"))
        w("  " + "-" * 58 + "\n")
        chi_so = [("Check bị bỏ", len(base["skip_check"]), len(d["skip_check"])),
                  ("Xác minh bị bỏ", len(base["skip_verify"]), len(d["skip_verify"])),
                  ("Traceback", base["traceback"], d["traceback"])]
        for loai in sorted(set(base["error"]) | set(d["error"])):
            chi_so.append(("Lỗi hẳn: " + loai, base["error"][loai], d["error"][loai]))
        for ten, cu, moi in chi_so:
            delta = moi - cu
            dau = "=" if delta == 0 else ("TỐT HƠN" if delta < 0 else "!! XẤU ĐI")
            w("  %-26s %10d %10d %+6d  %s\n" % (ten, cu, moi, delta, dau))
            if delta > 0:
                van_de += 1
        w("\n")

    w("=" * 78 + "\n")
    if van_de:
        w("KẾT LUẬN: %d điểm cần xem tận mắt (tìm '!!' ở trên).\n" % van_de)
    else:
        w("KẾT LUẬN: không thấy vấn đề nào trong các phép kiểm trên.\n")
    w("Script chỉ kiểm được thứ nó biết hỏi. Luôn đọc thêm phần đầu và cuối log.\n")
    w("=" * 78 + "\n")
    return van_de


def main() -> int:
    ap = argparse.ArgumentParser(description="Soi log quét WebProof có hệ thống")
    ap.add_argument("log", type=Path)
    ap.add_argument("--baseline", type=Path, help="log lần quét trước để so")
    ap.add_argument("--results", type=Path, nargs="*", default=[],
                    help="các file results-*.json của lần quét này")
    ap.add_argument("--out", type=Path, help="ghi ra file UTF-8 thay vì in ra màn hình")
    a = ap.parse_args()

    if not a.log.exists():
        print("khong thay file log:", a.log)
        return 2

    d = phan_tich(a.log)
    base = phan_tich(a.baseline) if a.baseline and a.baseline.exists() else None

    buf = io.StringIO()
    van_de = viet_bao_cao(d, base, list(a.results), buf)
    text = buf.getvalue()

    if a.out:
        a.out.write_text(text, encoding="utf-8")
        print("da ghi:", a.out, "| van de:", van_de)
    else:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(text)
    return 1 if van_de else 0


if __name__ == "__main__":
    raise SystemExit(main())
