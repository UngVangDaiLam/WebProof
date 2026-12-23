"""Panel "Phạm vi đã quét" phải in RA từng URL và từng điểm chèn.

Trước đây scan_metadata chỉ lưu `urls_crawled: 46` / `injection_points: 145`
và KHÔNG có thông tin gì về ZAP, nên người đọc báo cáo không kiểm chứng được
phạm vi quét: 46 URL nào? 145 điểm chèn ở tham số nào? ZAP có chạy không?

Hai dạng dữ liệu phải cùng chịu được: báo cáo mới có `coverage` + `zap`,
báo cáo cũ không có khoá nào — panel phải nói rõ là thiếu chứ không im lặng.
"""

from __future__ import annotations

import pytest

from dashboard import app as dash


def _report(meta: dict) -> dict:
    return {
        "target": "http://bwapp:80", "started_at": "2026-12-23T04:00:00+00:00",
        "finished_at": "2026-12-23T05:00:00+00:00", "duration_sec": 3600,
        "urls_crawled": 3, "injection_points": 2, "requests_sent": 1000,
        "findings": [], "refuted": [],
        "summary": {"total": 0, "verified": 0, "suspected": 0, "observed": 0,
                    "by_status": {}, "by_severity": {}, "by_type": {}},
        "scan_metadata": meta, "recon_summary": None,
    }


_FULL = {
    "scan_mode": "moderate",
    "enabled_checks": ["sqli"],
    "total_checks_available": 22,
    "coverage": {
        "crawled_urls": [
            "http://bwapp:80/sqli_1.php",
            "http://bwapp:80/xss_get.php",
            "http://bwapp:80/htmli_get.php",
        ],
        "spider_urls": ["http://bwapp:80/", "http://bwapp:80/portal.php"],
        "injection_points": [
            {"url": "http://bwapp:80/sqli_1.php", "method": "GET",
             "param": "title", "source": "zap-spider"},
            {"url": "http://bwapp:80/xss_get.php", "method": "POST",
             "param": "firstname", "source": "script"},
        ],
        "points_by_source": {"zap-spider": 1, "script": 1},
    },
    "zap": {
        "used": True, "version": "2.17.1", "api_url": "",
        "spider_urls_found": 2, "alerts_surfaced": 381,
        "points_by_source": {"zap-spider": 1, "script": 1},
    },
}

_LEGACY = {"scan_mode": "moderate", "enabled_checks": ["sqli"],
           "total_checks_available": 22}


def _render(meta: dict) -> str:
    with dash.app.test_request_context("/"):
        return dash.render_template("index.html", report=_report(meta), archived=None)


@pytest.mark.parametrize("needle,why", [
    ("sqli_1.php", "URL đã quét phải liệt kê từng cái"),
    ("htmli_get.php", "mọi URL, không phải mỗi cái đầu"),
    (">title<", "tên tham số của điểm chèn"),
    (">firstname<", "tham số của điểm chèn thứ hai"),
    ("2.17.1", "phiên bản ZAP phải hiện"),
    ("381", "số cảnh báo ZAP đưa vào báo cáo"),
    ("2</span>", "số URL Spider tìm được"),
])
def test_coverage_panel_lists_actual_values(needle, why):
    assert needle in _render(_FULL), why


def test_zap_marked_as_used():
    html = _render(_FULL)
    assert "ZAP ran" in html or "Có chạy ZAP" in html


def test_zap_marked_as_not_used():
    meta = dict(_FULL)
    meta["zap"] = {"used": False, "version": "", "spider_urls_found": 0,
                   "alerts_surfaced": 0}
    html = _render(meta)
    assert "ZAP not used" in html or "Không dùng ZAP" in html


def test_source_names_are_human_readable():
    """`zap-spider` là khoá nội bộ, người đọc báo cáo thấy tên công cụ."""
    html = _render(_FULL)
    assert "ZAP Spider" in html
    assert "Built-in crawler" in html or "Crawler nội bộ" in html


def test_methods_shown_per_point():
    html = _render(_FULL)
    assert ">GET<" in html and ">POST<" in html


def test_legacy_report_says_data_is_missing():
    """Báo cáo cũ không có danh sách — phải nói rõ, không để panel trống."""
    html = _render(_LEGACY)
    assert "older version" in html or "bản cũ" in html


def test_legacy_report_invents_no_rows():
    html = _render(_LEGACY)
    assert "sqli_1.php" not in html
    assert "zap-spider" not in html


def test_counts_still_shown_on_legacy():
    """Con số vẫn phải hiện dù không có danh sách."""
    html = _render(_LEGACY)
    assert ">3<" in html and ">2<" in html


def test_huge_list_is_capped_with_a_notice():
    """Quét lớn có thể ra hàng nghìn URL — in hết là treo trình duyệt.
    Cắt ở 500 dòng và NÓI RÕ đang cắt, chứ không im lặng bỏ bớt."""
    meta = {k: v for k, v in _FULL.items()}
    meta["coverage"] = dict(_FULL["coverage"],
                            crawled_urls=[f"http://bwapp:80/p{i}" for i in range(600)])
    html = _render(meta)
    # Chỉ xét ô trong bảng: window.WEBPROOF_REPORT vẫn dump cả report ra JSON,
    # nên tìm chuỗi trần sẽ khớp nhầm ở đó.
    assert "<code>http://bwapp:80/p499</code>" in html
    assert "<code>http://bwapp:80/p500</code>" not in html
    assert "first 500" in html or "500 dòng đầu" in html


def test_small_list_has_no_truncation_notice():
    html = _render(_FULL)
    assert "first 500" not in html and "500 dòng đầu" not in html
