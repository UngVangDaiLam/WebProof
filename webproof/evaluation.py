"""Đánh giá offline kết quả WebProof trên ground truth.

Module này chỉ đọc CSV/JSON đã có. Nó không khởi động crawler và không gửi HTTP.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Iterable, Mapping
from urllib.parse import urlsplit, urlunsplit


_URL_FIELDS = ("url", "testcase", "test_case", "test", "name", "id")
_TYPE_FIELDS = ("check_id", "type", "category", "cwe", "vuln_type", "vulnerability")
_LABEL_FIELDS = ("realvuln", "vulnerable", "is_vulnerable", "expected", "label", "truth")


def _first_field(row: Mapping[str, str], names: Iterable[str], default: str = "") -> str:
    lowered = {str(key).strip().lower(): value for key, value in row.items()}
    for name in names:
        if name in lowered and lowered[name] not in (None, ""):
            return str(lowered[name]).strip()
    return default


def _as_bool(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "y", "t", "vulnerable"}


def normalize_url(url: str) -> str:
    """Chuẩn hóa nhẹ URL để kết quả và nhãn khác dấu slash vẫn khớp."""
    parsed = urlsplit(str(url).strip())
    path = parsed.path.rstrip("/") or "/"
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), path, parsed.query, ""))


def normalize_check(value: str) -> str:
    value = str(value).lower().strip()
    if "89" in value or "sql" in value:
        return "sqli"
    if "79" in value or "xss" in value or "cross-site" in value:
        return "xss"
    return value


def load_labels(path: str | Path) -> dict[tuple[str, str], bool]:
    """Đọc ground truth CSV thành ``(normalized_url, check_id) -> bool``.

    Loader chấp nhận tên cột thường gặp trong OWASP Benchmark và fixture nội bộ.
    """
    labels: dict[tuple[str, str], bool] = {}
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("ground truth CSV không có header")
        for row in reader:
            url = _first_field(row, _URL_FIELDS)
            check_id = normalize_check(_first_field(row, _TYPE_FIELDS))
            label = _first_field(row, _LABEL_FIELDS)
            if not url or not check_id or label == "":
                continue
            labels[(normalize_url(url), check_id)] = _as_bool(label)
    if not labels:
        raise ValueError("ground truth CSV không có dòng nhãn hợp lệ")
    return labels


def _finding_pairs(report: Mapping, statuses: set[str]) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for finding in report.get("findings", []):
        if not isinstance(finding, Mapping):
            continue
        if str(finding.get("status", "")).lower() not in statuses:
            continue
        url = finding.get("url")
        check_id = finding.get("check_id") or finding.get("vuln_type")
        if url and check_id:
            pairs.add((normalize_url(str(url)), normalize_check(str(check_id))))
    return pairs


def _ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def evaluate_report(
    report: Mapping,
    labels: Mapping[tuple[str, str], bool],
    *,
    mode: str = "strict",
) -> dict:
    """Tính confusion matrix và chỉ số cho một report đã sinh."""
    if mode not in {"strict", "full"}:
        raise ValueError("mode phải là 'strict' hoặc 'full'")
    statuses = {"verified"} if mode == "strict" else {"verified", "suspected"}
    predicted = _finding_pairs(report, statuses)
    actual_positive = {key for key, value in labels.items() if value}
    actual_negative = set(labels) - actual_positive
    tp = len(predicted & actual_positive)
    fp = len(predicted & actual_negative)
    fn = len(actual_positive - predicted)
    tn = len(actual_negative - predicted)
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    fpr = _ratio(fp, fp + tn)
    f1 = _ratio(2 * precision * recall, precision + recall)
    return {
        "mode": mode,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "f1": f1,
        "benchmark_score": recall - fpr,
        "predicted_cases": len(predicted),
        "labeled_cases": len(labels),
        "requests_sent": report.get("requests_sent", 0),
        "duration_sec": report.get("duration_sec", 0),
    }


def evaluate_json(
    report_path: str | Path,
    labels_path: str | Path,
    *,
    mode: str = "strict",
) -> dict:
    report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    if not isinstance(report, dict):
        raise ValueError("results JSON phải là object")
    return evaluate_report(report, load_labels(labels_path), mode=mode)


def write_evaluation(result: Mapping, path: str | Path) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(dict(result), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return output

