"""Panel trinh sát phải in RA từng mục, không chỉ đếm.

Và phải chịu được cả hai dạng dữ liệu: báo cáo mới lưu discovered_paths là
DANH SÁCH, báo cáo cũ lưu SỐ NGUYÊN. Trộn hai dạng là chỗ dễ vỡ nhất
(list > int ném TypeError), nên khoá lại bằng test.
"""

from __future__ import annotations

import pytest

from dashboard import app as dash
from webproof.engine import _coverage_warning, _recon_path_count


def _report(recon: dict) -> dict:
    return {
        "target": "http://bwapp:80", "started_at": "2026-12-23T04:00:00+00:00",
        "finished_at": "2026-12-23T05:00:00+00:00", "duration_sec": 3600,
        "urls_crawled": 46, "injection_points": 145, "requests_sent": 1000,
        "findings": [], "refuted": [],
        "summary": {"total": 0, "verified": 0, "suspected": 0, "observed": 0,
                    "by_status": {}, "by_severity": {}, "by_type": {}},
        "scan_metadata": {}, "recon_summary": recon,
    }


_FULL = {
    "ip_addresses": ["172.18.0.2", "10.0.0.5"],
    "open_ports": [{"port": 3306, "service": "mysql"}],
    "web_services": [{"url": "http://bwapp:80/", "server": "Apache", "title": "bWAPP"}],
    "technologies": {"server": ["Apache/2.4.7"]},
    "tls": None,
    "cookies": [{"name": "PHPSESSID", "secure": False, "httponly": True}],
    "discovered_paths": [
        {"path": "/admin", "status": 200, "content_length": 1234, "redirect": ""},
        {"path": "/old", "status": 301, "content_length": 0, "redirect": "/new"},
        {"path": "/secret", "status": 403, "content_length": 99, "redirect": ""},
        {"path": "/boom", "status": 500, "content_length": 10, "redirect": ""},
    ],
    "robots_paths": ["/admin/", "/backup/"],
    "sitemap_urls": ["http://bwapp:80/a.php"],
    "performance": {"avg_response_ms": 1, "min_response_ms": 1, "max_response_ms": 1,
                    "p95_response_ms": 1, "download_speed_kbps": 1.0, "sample_count": 1},
    "hsts": {"present": False, "header": "", "issues": ["hsts_missing"]},
}


def _render(recon: dict) -> str:
    with dash.app.test_request_context("/"):
        return dash.render_template("index.html", report=_report(recon), archived=None)


@pytest.mark.parametrize("needle,why", [
    ("172.18.0.2", "địa chỉ IP phải in ra, không chỉ đếm"),
    ("10.0.0.5", "mọi IP, không phải mỗi cái đầu"),
    (">/admin<", "đường dẫn tìm được phải liệt kê"),
    (">/new<", "đích chuyển hướng phải hiện"),
    (">3306<", "cổng mở phải in số hiệu"),
    (">/backup/<", "đường dẫn trong robots.txt"),
    ("a.php", "URL trong sitemap"),
    (">PHPSESSID<", "tên cookie"),
    (">1234<", "kích thước nội dung"),
])
def test_recon_panel_lists_actual_values(needle, why):
    assert needle in _render(_FULL), why


@pytest.mark.parametrize("code,cls", [(200, "s2"), (301, "s3"), (403, "s4"), (500, "s5")])
def test_status_code_colour_class(code, cls):
    assert f'status-code {cls}">{code}' in _render(_FULL)


def test_legacy_report_with_counts_does_not_crash():
    """Báo cáo cũ lưu số nguyên: vẫn render, và nói rõ vì sao thiếu danh sách."""
    legacy = dict(_FULL, discovered_paths=8, robots_paths=4, sitemap_urls=0)
    html = _render(legacy)
    assert "bản cũ nên chỉ có số lượng" in html
    assert ">/admin<" not in html        # không bịa ra đường dẫn không có


def test_new_report_has_no_legacy_notice():
    assert "bản cũ nên chỉ có số lượng" not in _render(_FULL)


def test_empty_recon_renders():
    assert _render({}) is not None


@pytest.mark.parametrize("value,expected", [
    (8, 8),
    ([{"path": "/a"}, {"path": "/b"}], 2),
    (None, 0),
    ([], 0),
])
def test_recon_path_count_handles_both_shapes(value, expected):
    assert _recon_path_count({"discovered_paths": value}) == expected


def test_coverage_warning_survives_list_shape():
    """list > int ném TypeError — đây là chỗ đổi dạng dữ liệu suýt làm vỡ."""
    as_list = _coverage_warning(2, 5, {"discovered_paths": [{"path": "/x"}] * 30}, False)
    as_int = _coverage_warning(2, 5, {"discovered_paths": 30}, False)
    assert as_list == as_int
    assert "Recon thấy ~30 path" in as_list
