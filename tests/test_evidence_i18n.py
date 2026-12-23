"""Catalog dịch evidence phải phủ hết chuỗi engine thực sự sinh ra.

Test này đọc mã nguồn bằng AST, rút ra mọi chuỗi được dùng làm evidence, rồi
kiểm từng chuỗi có khớp một mục trong CATALOG không. Nhờ vậy, thêm check mới mà
quên bổ sung bản dịch thì test đỏ ngay, thay vì âm thầm hiện tiếng Anh trên UI.
"""

from __future__ import annotations

import ast
import io
import re
from pathlib import Path

import pytest

from webproof import evidence as ev

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ["webproof/scanner.py", "webproof/verifier.py",
           "webproof/anomaly.py", "webproof/engine.py"]

# Chuỗi không phải câu evidence: tên loại lỗ hổng, hằng kỹ thuật.
_SKIP = re.compile(r"^(Anomaly Detection|[A-Z][\w\-]*(\s[A-Z][\w\-]*)+)$")


def _literal(node) -> str | None:
    """Dựng lại chuỗi từ Constant hoặc f-string, thay mỗi biểu thức bằng {}."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        out = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                out.append(v.value)
            else:
                out.append("{}")
        return "".join(out)
    return None


def _collect() -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for rel in SOURCES:
        src = io.open(ROOT / rel, encoding="utf-8").read()
        tree = ast.parse(src)
        for node in ast.walk(tree):
            # self._finding(ip, check, type, subtype, payload, EVIDENCE, ...)
            if isinstance(node, ast.Call):
                name = getattr(node.func, "attr", "")
                if name.endswith("_finding") and len(node.args) >= 6:
                    text = _literal(node.args[5])
                    if text:
                        found.append((rel, node.lineno, text))
                for kw in node.keywords:
                    if kw.arg == "evidence":
                        text = _literal(kw.value)
                        if text:
                            found.append((rel, kw.value.lineno, text))
            # finding.evidence = "..."
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Attribute) and t.attr == "evidence":
                        text = _literal(node.value)
                        if text:
                            found.append((rel, node.lineno, text))
            # {"detail": f"..."} trong anomaly.py
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if isinstance(k, ast.Constant) and k.value == "detail":
                        text = _literal(v)
                        if text:
                            found.append((rel, getattr(v, "lineno", node.lineno), text))
    return found


def _sample(template: str) -> str:
    """Biến mẫu f-string thành một chuỗi cụ thể để thử khớp."""
    return template.replace("{}", "SAMPLE")


CASES = [c for c in _collect()
         if c[2].strip() and not _SKIP.match(c[2].strip()) and len(c[2].strip()) > 3]


def test_collected_evidence_is_not_empty():
    """Nếu AST không rút được gì thì test dưới sẽ pass giả — chặn trường hợp đó."""
    assert len(CASES) >= 20, f"chỉ rút được {len(CASES)} chuỗi evidence"


@pytest.mark.parametrize("rel,lineno,template", CASES,
                         ids=[f"{c[0].split('/')[-1]}:{c[1]}" for c in CASES])
def test_every_evidence_string_is_translatable(rel, lineno, template):
    text = _sample(template)
    assert ev.is_known(text), (
        f"{rel}:{lineno} chưa có trong CATALOG của webproof/evidence.py: {text!r}"
    )


def test_zap_evidence_is_left_alone():
    """Evidence của ZAP là trích nguyên văn từ response — dịch là sai lệch bằng chứng."""
    for raw in ["<title>Index of /vulnerabilities</title>", "Set-Cookie: PHPSESSID",
                "Apache/2.4.7 (Debian)", "Parent Directory", "<!-- Create db button -->"]:
        assert ev.render(raw, "vi") == raw
        assert ev.render(raw, "en") == raw


def test_round_trip_both_directions():
    for entry in ev.CATALOG:
        vi, en = entry["vi"], entry["en"]
        sample_vi = re.sub(r"\{(\w+)\}", "X", vi)
        sample_en = re.sub(r"\{(\w+)\}", "X", en)
        assert ev.render(sample_en, "vi") != sample_en or vi == en, f"EN→VI hỏng: {en!r}"
        assert ev.render(sample_vi, "en") != sample_vi or vi == en, f"VI→EN hỏng: {vi!r}"


def test_unknown_text_passes_through():
    for raw in ["", "   ", "chuỗi lạ chưa từng có trong catalog 12345"]:
        assert ev.render(raw, "vi") == raw
