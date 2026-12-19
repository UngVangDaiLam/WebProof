"""Nạp payload từ file và lọc payload không an toàn trước khi dùng.

LƯU Ý: Safety Filter chặn SLEEP/BENCHMARK/pg_sleep vì payload từ file hoặc LLM
không được phép gây delay trên target. Verifier time-based tự build payload SLEEP
nội bộ (không đi qua module này) và chỉ bật khi scan_mode=full.
Không dùng payloads.load() hoặc safety_filter() để nạp payload cho Verifier time-based.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable


_FORBIDDEN_WORDS = re.compile(
    r"\b(?:drop|delete|update|insert|truncate|alter|grant|revoke|shutdown|reboot|mkfs)\b",
    re.IGNORECASE,
)
_FORBIDDEN_PATTERNS = (
    re.compile(r";"),
    re.compile(r"\binto\s+outfile\b", re.IGNORECASE),
    re.compile(r"\bload_file\s*\(", re.IGNORECASE),
    re.compile(r"\bxp_cmdshell\b", re.IGNORECASE),
    re.compile(r"(?:rm\s+-rf|curl\s+[^\n|]*\|\s*(?:sh|bash)|wget\s+[^\n|]*\|\s*(?:sh|bash))", re.IGNORECASE),
    re.compile(r"\b(?:sleep|benchmark|pg_sleep)\s*\(", re.IGNORECASE),
)

# XML payloads (XXE) dùng dấu ; cho entity reference — chỉ chặn stacked SQL,
# không chặn XML syntax. Filter này bỏ qua regex semicolon.
_FORBIDDEN_PATTERNS_XML = tuple(p for p in _FORBIDDEN_PATTERNS if p.pattern != r";")


def is_safe_payload(payload: str, *, xml_mode: bool = False) -> bool:
    if not isinstance(payload, str) or not payload.strip():
        return False
    if _FORBIDDEN_WORDS.search(payload):
        return False
    patterns = _FORBIDDEN_PATTERNS_XML if xml_mode else _FORBIDDEN_PATTERNS
    return not any(pattern.search(payload) for pattern in patterns)


def safety_filter(payloads: Iterable[str], *, xml_mode: bool = False) -> list[str]:
    """Giữ payload đọc/thăm dò, loại payload ghi/xóa/DoS và loại trùng."""
    result: list[str] = []
    seen: set[str] = set()
    for payload in payloads:
        if is_safe_payload(payload, xml_mode=xml_mode) and payload not in seen:
            seen.add(payload)
            result.append(payload)
    return result


_XML_CHECK_IDS = frozenset({"xxe"})


def load(check_id: str, root: str | Path = "payloads") -> list[str]:
    path = Path(root) / f"{check_id.lower()}.txt"
    if not path.exists():
        return []
    lines = [
        line for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    xml_mode = check_id.lower() in _XML_CHECK_IDS
    return safety_filter(lines, xml_mode=xml_mode)

