"""So độ giống nhau của hai trang mà không phải so từng ký tự cả trang.

difflib so từng ký tự có chi phí tăng theo tích độ dài hai trang (khoảng 1 giây cho
trang 11 KB) và giữ GIL, nên 8 luồng quét chỉ chạy được như một. Hai trang mà scanner
so thường chỉ khác nhau vài chữ, vì vậy chỉ cần so kỹ đúng chỗ khác nhau.
"""

from __future__ import annotations

import difflib
import os
import re

_CHUNK_RE = re.compile(r'[^>\n]*[>\n]|[^>\n]+')
# Tích độ dài tối đa còn chấp nhận so từng ký tự (cỡ vài mili giây)
_CHAR_DIFF_LIMIT = 250_000


def common_ends(a: str, b: str) -> tuple[int, int]:
    """Độ dài phần đầu và phần cuối giống hệt nhau (không chồng lên nhau)."""
    head = len(os.path.commonprefix((a, b)))
    tail = len(os.path.commonprefix((a[head:][::-1], b[head:][::-1])))
    return head, tail


def _char_matches(a: str, b: str) -> int:
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return sum(block.size for block in matcher.get_matching_blocks())


def _matches(a: str, b: str) -> int:
    """Số ký tự khớp theo đúng thứ tự giữa hai chuỗi."""
    head, tail = common_ends(a, b)
    a, b = a[head:len(a) - tail], b[head:len(b) - tail]
    total = head + tail
    if not a or not b:
        return total
    if len(a) * len(b) <= _CHAR_DIFF_LIMIT:
        return total + _char_matches(a, b)
    # Phần khác nhau còn dài: khớp theo thẻ/dòng, rồi so từng ký tự trong từng đoạn khác.
    chunks_a, chunks_b = _CHUNK_RE.findall(a), _CHUNK_RE.findall(b)
    matcher = difflib.SequenceMatcher(None, chunks_a, chunks_b, autojunk=False)
    for op, a1, a2, b1, b2 in matcher.get_opcodes():
        if op == "equal":
            total += sum(map(len, chunks_a[a1:a2]))
        elif op == "replace":
            left, right = "".join(chunks_a[a1:a2]), "".join(chunks_b[b1:b2])
            if len(left) * len(right) <= _CHAR_DIFF_LIMIT:
                total += _char_matches(left, right)
            else:   # hai đoạn lớn khác hẳn nhau: so theo từ là đủ
                words = [re.findall(r'\w+|\W', text) for text in (left, right)]
                inner = difflib.SequenceMatcher(None, *words, autojunk=False)
                total += sum(len(w) for m in inner.get_matching_blocks()
                             for w in words[0][m.a:m.a + m.size])
    return total


def similarity(a: str, b: str) -> float:
    """Tỉ lệ giống nhau 0..1, cùng công thức với ``difflib.SequenceMatcher.ratio``."""
    if a == b:
        return 1.0
    return 2.0 * _matches(a, b) / (len(a) + len(b))


def less_similar_than(a: str, b: str, threshold: float) -> bool:
    """``similarity(a, b) < threshold``, trả lời sớm khi đã chắc chắn."""
    if a == b:
        return False
    head, tail = common_ends(a, b)
    if 2.0 * (head + tail) / (len(a) + len(b)) >= threshold:
        return False
    # Cận trên của ratio() đã dưới ngưỡng thì chắc chắn khác
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    if matcher.real_quick_ratio() < threshold or matcher.quick_ratio() < threshold:
        return True
    return similarity(a, b) < threshold
