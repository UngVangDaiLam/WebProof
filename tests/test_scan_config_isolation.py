"""Form quét trên UI không được lặng lẽ kế thừa auth của một target khác.

Bối cảnh: form không có ô nhập cho post_login_url / extra_cookies /
post_login_params. Trước đây mọi ô trống đều rơi về config.yaml trên đĩa, nên
quét bWAPP vẫn kéo theo cấu hình DVWA (cookie lạ, POST sang host ngoài scope)
mà giao diện không báo gì.
"""

from __future__ import annotations

import pytest

from dashboard.app import _same_host


@pytest.mark.parametrize("a,b,expected", [
    ("http://bwapp:80", "http://bwapp:80", True),
    ("http://bwapp:80/login.php", "bwapp:80", True),
    ("HTTP://BWAPP:80", "http://bwapp:80", True),
    ("http://dvwa:80", "http://bwapp:80", False),      # chính là ca gây lỗi
    ("http://bwapp:80", "http://bwapp:8080", False),   # khác cổng là khác host
    ("", "http://bwapp:80", False),
    ("http://bwapp:80", "", False),
    ("", "", False),
    ("not a url at all", "http://bwapp:80", False),
])
def test_same_host(a, b, expected):
    assert _same_host(a, b) is expected


def test_dvwa_config_is_not_inherited_when_scanning_bwapp():
    """Hai host khác nhau -> không kế thừa, nên không có post_login_url ngoài scope."""
    assert not _same_host("http://dvwa:80", "http://bwapp:80")


def test_same_target_still_inherits():
    """Cùng host thì vẫn kế thừa được các trường UI không có ô nhập."""
    assert _same_host("http://bwapp:80", "http://bwapp:80/")
