"""Lưu dần kết quả quét để bị ngắt đột ngột không mất trắng.

Trước đây findings chỉ nằm trong RAM tới khi quét xong: container bị kill ở điểm
130/137 là mất toàn bộ. Giờ mỗi điểm chèn xong được ghi nối một dòng JSON.
Ghi nối chứ không ghi đè: bị kill giữa lúc ghi thì chỉ hỏng dòng cuối cùng.

    dòng đầu  {"kind": "start", ...}   bối cảnh lần quét + danh sách điểm chèn
    dòng sau  {"kind": "point", ...}   kết quả của một điểm chèn
"""

from __future__ import annotations

import json
import logging
import os
import threading
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from webproof.models import Finding, ScanResult

logger = logging.getLogger("webproof.partial")

SCANNED = "scanned"    # đã thử xong mọi kiểm tra
PARTIAL = "partial"    # đã bắt đầu nhưng dở dang (lỗi HTTP, dừng khẩn cấp)
PENDING = "pending"    # chưa đụng tới


def _url_status(rows: list[dict]) -> dict[str, str]:
    """URL chỉ được coi là đã quét khi MỌI điểm chèn của nó đã quét."""
    per_url: dict[str, set] = {}
    for r in rows:
        per_url.setdefault(r["url"], set()).add(r["status"])
    return {u: next(iter(s)) if len(s) == 1 else PARTIAL for u, s in per_url.items()}


def build_coverage(points, statuses: list[str], spider_urls: list[str]) -> dict:
    """Danh sách URL + điểm chèn, kèm trạng thái THẬT của từng cái."""
    rows, by_source = [], {}
    for pt, status in zip(points, statuses):
        rows.append({"url": pt.url, "method": pt.method.upper(),
                     "param": pt.param, "source": pt.source, "status": status})
        by_source[pt.source] = by_source.get(pt.source, 0) + 1
    url_status = _url_status(rows)
    return {
        "crawled_urls": sorted(url_status),
        "spider_urls": spider_urls,
        "injection_points": rows,
        "points_by_source": by_source,
        "url_status": url_status,
        "points_scanned": sum(s == SCANNED for s in statuses),
    }


def incomplete_notice(metadata: dict | None, lang: str = "vi") -> str:
    """Câu cảnh báo khi báo cáo chưa phủ hết điểm chèn; "" nếu đã chạy đủ."""
    meta = metadata or {}
    cov = meta.get("coverage") or {}
    total = len(cov.get("injection_points") or [])
    done = cov.get("points_scanned")
    if done is None:      # báo cáo bản cũ, không biết trạng thái từng điểm
        return ""
    vi = lang != "en"
    count = (f"đã quét {done}/{total} điểm chèn" if vi
             else f"{done}/{total} injection points scanned")
    if meta.get("interrupted"):
        return (f"Lần quét bị ngắt đột ngột: {count}. Báo cáo dựng lại từ dữ liệu "
                "lưu dần nên không có cảnh báo ZAP, ảnh chụp và phần LLM viết." if vi else
                f"This scan was interrupted: {count}. The report was rebuilt from saved "
                "progress, so it has no ZAP alerts, screenshots or LLM text.")
    if done >= total:
        return ""
    if meta.get("stopped_by_user"):
        return (f"Lần quét được dừng giữa chừng: {count}." if vi
                else f"This scan was stopped early: {count}.")
    if meta.get("halted"):
        return (f"Lần quét tự dừng vì mục tiêu chặn hoặc quá tải: {count}." if vi
                else f"This scan halted because the target blocked it or was overloaded: {count}.")
    return (f"Một số điểm chèn gặp lỗi kết nối: {count}." if vi
            else f"Some injection points hit connection errors: {count}.")


class PartialLog:
    """Ghi dần xuống đĩa. Lỗi ghi chỉ cảnh báo: không được làm hỏng lần quét."""

    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()

    def start(self, *, result: ScanResult) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Còn file cũ nghĩa là lần khôi phục trước thất bại — giữ lại một bản.
            if self.path.exists():
                os.replace(self.path, self.path.with_suffix(".prev.jsonl"))
        except OSError as e:
            logger.warning("Không chuẩn bị được file lưu dần: %s", e)
        self._append({"kind": "start", "result": asdict(result)})

    def point(self, index: int, status: str, findings, refuted, requests_sent: int) -> None:
        self._append({
            "kind": "point", "i": index, "status": status,
            "findings": [asdict(f) for f in findings], "refuted": refuted,
            "requests_sent": requests_sent,
            "at": datetime.now(timezone.utc).isoformat(),
        })

    def _append(self, row: dict) -> None:
        if self.path is None:
            return
        try:
            line = json.dumps(row, ensure_ascii=False, default=str) + "\n"
            with self._lock, self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())   # mất điện cũng không mất điểm đã xong
        except (OSError, ValueError, TypeError) as e:
            logger.warning("Lưu dần kết quả lỗi (bỏ qua): %s", e)


def load_partial(path: str | Path) -> ScanResult | None:
    """Dựng lại ScanResult từ file lưu dần. None nếu không có gì dùng được."""
    path = Path(path)
    if not path.is_file():
        return None
    rows = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue        # dòng ghi dở lúc bị kill
    if not rows or rows[0].get("kind") != "start":
        return None

    data = rows[0]["result"]
    data["findings"] = [Finding(**f) for f in data["findings"]]
    result = ScanResult(**data)
    cov = result.scan_metadata["coverage"]
    points = cov["injection_points"]
    for row in rows[1:]:
        if row.get("kind") != "point":
            continue
        result.findings.extend(Finding(**f) for f in row["findings"])
        result.refuted.extend(row["refuted"])
        result.requests_sent = max(result.requests_sent, row["requests_sent"])
        result.finished_at = max(result.finished_at, row["at"])
        if 0 <= row["i"] < len(points):
            points[row["i"]]["status"] = row["status"]

    cov["url_status"] = _url_status(points)
    cov["points_scanned"] = sum(p["status"] == SCANNED for p in points)
    result.scan_metadata["interrupted"] = True
    result.duration_sec = (datetime.fromisoformat(result.finished_at)
                           - datetime.fromisoformat(result.started_at)).total_seconds()
    return result
