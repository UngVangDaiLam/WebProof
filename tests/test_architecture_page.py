"""Trang Kiến trúc không được nói sai về chính công cụ.

Trang cũ ghi "23 bộ phát hiện, 23 oracle xác minh" trong khi scanner.py chỉ có
22 — chữ viết tay trôi khỏi mã nguồn mà không ai biết. Hai cách chống ở đây:

- Bảng chế độ SINH từ `_MODE_FLAGS` / `_MODE_MAX_PROBES`, nên không thể lệch.
- Danh sách 22 check phải viết tay (bảng điều phối nằm trong thân hàm), nên
  đối chiếu bằng AST với chính bảng đó.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from dashboard import app as dash
from dashboard import architecture as arch


def _dispatch_check_ids() -> list[str]:
    """Mã check lấy từ bảng điều phối trong Detector.find_candidates."""
    tree = ast.parse(pathlib.Path("webproof/scanner.py").read_text(encoding="utf-8"))
    cls = next(n for n in ast.walk(tree)
               if isinstance(n, ast.ClassDef) and n.name == "Detector")
    fn = next(n for n in cls.body
              if isinstance(n, ast.FunctionDef) and n.name == "find_candidates")
    found: list[str] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Tuple) and len(node.elts) == 2:
            first = node.elts[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                found.append(first.value)
    return found


def test_check_list_matches_the_real_dispatch_table():
    assert [cid for cid, _ in arch.CHECKS] == _dispatch_check_ids()


def test_check_count_matches_what_the_report_claims():
    """`total_checks_available` trong scan_metadata phải bằng số check thật."""
    source = pathlib.Path("webproof/engine.py").read_text(encoding="utf-8")
    assert '"total_checks_available": %d' % len(arch.CHECKS) in source


def test_every_check_has_a_name_in_both_languages():
    for cid, name in arch.CHECKS:
        assert name.get("vi") and name.get("en"), cid


# --- bảng chế độ sinh từ engine --------------------------------------------

def test_mode_table_comes_from_the_engine():
    from webproof.engine import _MODE_FLAGS, _MODE_MAX_PROBES
    rows = arch.mode_rows()
    assert [r["name"] for r in rows] == arch.MODE_ORDER
    for row in rows:
        flags = _MODE_FLAGS[row["name"]]
        assert row["probes"] == _MODE_MAX_PROBES[row["name"]]
        for key, _ in arch.MODE_FLAG_LABELS:
            assert row["flags"][key] == bool(flags[key]), (row["name"], key)


def test_every_engine_mode_is_listed():
    """Thêm chế độ mới vào engine mà quên trang này thì test đỏ."""
    from webproof.engine import _MODE_FLAGS
    assert set(arch.MODE_ORDER) == set(_MODE_FLAGS)


def test_passive_mode_is_marked_observe_only():
    rows = {r["name"]: r for r in arch.mode_rows()}
    assert rows["passive"]["flags"]["passive_only"] is True
    assert rows["safe"]["flags"]["passive_only"] is False


# --- nội dung song ngữ ------------------------------------------------------

def _texts(value):
    """Mọi dict song ngữ nằm trong một cấu trúc lồng nhau."""
    if isinstance(value, dict):
        if "vi" in value or "en" in value:
            yield value
            return
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _texts(item)


@pytest.mark.parametrize("name", ["LAYERS", "PIPELINE", "BLOCKS", "STATUSES",
                                  "SAFETY", "STACK", "MODE_NOTES"])
def test_all_content_has_both_languages(name):
    missing = [t for t in _texts(getattr(arch, name))
               if not t.get("vi") or not t.get("en")]
    assert not missing, f"{name}: thiếu bản dịch ở {missing[:2]}"


def test_pick_falls_back_instead_of_showing_nothing():
    assert arch.pick({"vi": "a"}, "en") == "a"
    assert arch.pick("trần", "en") == "trần"


# --- trang dựng được --------------------------------------------------------

def _render(lang: str = "vi") -> str:
    client = dash.app.test_client()
    client.set_cookie("webproof_lang", lang)
    resp = client.get("/about")
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


@pytest.mark.parametrize("needle", [
    "Sơ đồ khối tổng thể", "ScopeGuard", "Luồng một lần quét",
    "Chi tiết từng khối", "Năm chế độ quét", "aggressive",
    "Năm trạng thái", "Ranh giới an toàn", "Hạ tầng", "qwen2.5:3b",
])
def test_page_renders_each_section(needle):
    assert needle in _render(), needle


def test_page_renders_in_english():
    html = _render("en")
    assert "System block diagram" in html
    assert "The 22 checks" in html
    assert "Sơ đồ khối tổng thể" not in html


def test_every_check_appears_on_the_page():
    html = _render()
    for cid, _ in arch.CHECKS:
        assert f">{cid}</code>" in html, cid


def test_mode_flags_render_as_marks_not_python_booleans():
    html = _render()
    assert "True" not in html and "False" not in html


def test_markdown_in_facts_is_rendered_not_shown_raw():
    """Mẫu `**đậm**` và `code` phải thành thẻ, không in ra dấu sao."""
    html = _render()
    assert "**" not in html
    assert "<strong>Chặn phạm vi:</strong>" in html


def test_source_file_paths_point_at_files_that_exist():
    """Trang chỉ người đọc tới file mã nguồn — file đó phải có thật."""
    for block in arch.BLOCKS:
        assert pathlib.Path(block["file"]).exists(), block["file"]
