"""Nhãn context của XSS phải phản ánh đúng chỗ marker xuất hiện."""

import pytest

from webproof.scanner import _reflection_context

M = "WPXSS_a1b2c3"


@pytest.mark.parametrize("body,expected", [
    (f"<p>Welcome {M}</p>", "html-body"),
    (f"Welcome {M}", "html-body"),
    (f'<script>var x = "{M}";</script>', "script"),
    (f'<a href="/go?to={M}">x</a>', "attribute-url"),
    (f'<input type="text" value="{M}">', "attribute"),
])
def test_context_label(body, expected):
    assert _reflection_context(body, expected and body and M) == expected


def test_plain_reflection_is_never_called_escaped():
    """Marker chỉ gồm chữ+số nên bản escape bằng chính nó: nhãn cũ luôn ra
    html-escaped và che mất phản chiếu thô."""
    assert _reflection_context(f"<p>{M}</p>", M) != "html-escaped"
