"""So sánh hai trang: phải nhanh, và ra đúng kết quả như difflib so từng ký tự."""

import difflib
import random

import pytest

from webproof import text_compare
from webproof.text_compare import less_similar_than, similarity

LINES = [f"<p>line {i} user order total {i * 7}</p>\n" for i in range(25)]


def _variants():
    rng = random.Random(1)
    yield "".join(LINES[:12]) + "<p>probe</p>" + "".join(LINES[12:])
    yield "".join(LINES[:15])
    yield "".join(LINES).upper()
    yield "".join(line.replace("order", "buy") for line in LINES)
    yield ""
    for share in (3, 5, 8, 12, 20):
        lines = list(LINES)
        for i in rng.sample(range(25), share):
            lines[i] = "<b>something else entirely</b>\n"
        yield "".join(lines)


@pytest.mark.parametrize("other", list(_variants()))
@pytest.mark.parametrize("threshold", [0.85, 0.90])
def test_same_answer_as_full_ratio(other, threshold):
    base = "".join(LINES)
    full = difflib.SequenceMatcher(None, base, other, autojunk=False).ratio() < threshold
    assert less_similar_than(base, other, threshold) is full


def test_small_change_never_reaches_character_diff(monkeypatch):
    """Trường hợp phổ biến nhất (probe đổi vài chữ) không được đụng tới difflib."""
    def boom(*args, **kwargs):
        raise AssertionError("không được so từng ký tự")
    monkeypatch.setattr(text_compare.difflib, "SequenceMatcher", boom)
    page = "".join(LINES) * 40
    assert less_similar_than(page, page.replace("line 12 ", "line 12 PROBE ", 1), 0.85) is False


@pytest.mark.parametrize("other", list(_variants()))
def test_similarity_matches_difflib(other):
    base = "".join(LINES)
    full = difflib.SequenceMatcher(None, base, other, autojunk=False).ratio()
    assert similarity(base, other) == pytest.approx(full, abs=0.03)


def test_one_missing_row_on_a_big_page_is_still_measured_exactly():
    """Tín hiệu boolean-blind: mất một dòng kết quả trên trang lớn."""
    page = "".join(LINES) * 40
    row = "<tr><td>secret row</td></tr>"
    with_row = page[:9000] + row + page[9000:]
    assert similarity(with_row, page) == pytest.approx(1 - len(row) / (2 * len(page) + len(row)))
