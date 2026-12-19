"""Payload obfuscation — kế thừa đề xuất bài báo (Section 5).

Cung cấp các hàm biến đổi payload để vượt WAF/filter cơ bản,
giữ nguyên tính chất non-destructive (chỉ đọc).
"""

from __future__ import annotations

import urllib.parse


def double_url_encode(payload: str) -> str:
    """Mã hoá URL 2 lần — bypass filter decode 1 lần."""
    first = urllib.parse.quote(payload, safe="")
    return urllib.parse.quote(first, safe="")


def unicode_escape(payload: str) -> str:
    """Chuyển ký tự đặc biệt sang dạng \\uXXXX (JavaScript unicode escape)."""
    out: list[str] = []
    for ch in payload:
        if ch.isalnum() or ch == " ":
            out.append(ch)
        else:
            out.append(f"\\u{ord(ch):04x}")
    return "".join(out)


def hex_encode(payload: str) -> str:
    """Chuyển ký tự không phải chữ-số sang hex HTML entities (&#xHH;)."""
    out: list[str] = []
    for ch in payload:
        if ch.isalnum() or ch == " ":
            out.append(ch)
        else:
            out.append(f"&#x{ord(ch):02x};")
    return "".join(out)


def mixed_case(payload: str) -> str:
    """Xáo trộn hoa-thường cho các keyword HTML/SQL."""
    result: list[str] = []
    toggle = False
    for ch in payload:
        if ch.isalpha():
            result.append(ch.upper() if toggle else ch.lower())
            toggle = not toggle
        else:
            result.append(ch)
    return "".join(result)


def comment_insertion(payload: str) -> str:
    """Chèn SQL comment /**/ giữa các ký tự keyword — bypass keyword filter."""
    import re as _re
    keywords = ("SELECT", "UNION", "FROM", "WHERE", "AND", "OR", "INSERT",
                "UPDATE", "DELETE", "DROP", "EXEC", "SCRIPT")
    result = payload
    for kw in keywords:
        pattern = _re.compile(r"\b" + _re.escape(kw) + r"\b", _re.I)
        m = pattern.search(result)
        if m:
            original = m.group()
            obfuscated = "/**/".join(original)
            result = result[:m.start()] + obfuscated + result[m.end():]
    return result


def null_byte_insert(payload: str) -> str:
    """Chèn null byte (%00) trước ký tự đặc biệt."""
    out: list[str] = []
    for ch in payload:
        if ch in ("'", '"', "<", ">", "(", ")", ";"):
            out.append("%00")
        out.append(ch)
    return "".join(out)


TRANSFORMS: dict[str, callable] = {
    "double_url": double_url_encode,
    "unicode": unicode_escape,
    "hex": hex_encode,
    "mixed_case": mixed_case,
    "comment": comment_insertion,
    "null_byte": null_byte_insert,
}


def obfuscate(payload: str, methods: list[str] | None = None) -> list[str]:
    """Áp dụng các phương pháp obfuscation, trả về danh sách variant."""
    if methods is None:
        methods = list(TRANSFORMS.keys())
    variants: list[str] = []
    for name in methods:
        fn = TRANSFORMS.get(name)
        if fn:
            variant = fn(payload)
            if variant != payload and variant not in variants:
                variants.append(variant)
    return variants
