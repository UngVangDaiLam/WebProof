"""Trang chi tiết phát hiện phải in ra thứ nó đã có trong dữ liệu.

Báo cáo lưu sẵn `payload`, `source`, `cvss.vector` và `refs`, nhưng template cũ
chỉ in URL/method/param/evidence — người đọc không thấy đã tiêm gì vào, ai tìm
ra, và vector CVSS thì in dạng "AV:N" phải tự tra bảng.

Mẫu tác động/khắc phục trong reporter.py chỉ có tiếng Anh, và LLM chỉ viết lại
cho phát hiện `verified` (18/427 ở lần quét thật) — nên 409 cái còn lại luôn
hiện tiếng Anh dù người dùng chọn tiếng Việt. Khoá lại bằng test.
"""

from __future__ import annotations

import pytest

from dashboard import app as dash
from dashboard.i18n import cvss_parts, ref_url
from webproof import evidence as ev


def _finding(**over) -> dict:
    base = {
        "vuln_type": "SQL Injection", "subtype": "union-based", "check_id": "sqli",
        "url": "http://bwapp/sqli_1.php", "method": "GET", "param": "title",
        "payload": "\" UNION SELECT WPUNION_e2779ad05f11ea39-- ",
        "status": "verified",
        "evidence": "SQLi union marker xuất hiện nguyên vẹn trong response",
        "verification": {"method": "union-marker", "nonce": "WPUNION_e2779ad05f11ea39"},
        "source": "script", "detected_at": "2026-12-22T13:08:38+00:00",
        "cvss": {"score": 9.8, "severity": "Critical",
                 "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "poc": {"method": "GET", "url": "http://bwapp/sqli_1.php", "headers": {}, "body": None},
        "impact": "An attacker can inject SQL queries via the 'title' parameter at "
                  "http://bwapp/sqli_1.php, potentially reading, modifying or deleting "
                  "database contents including user credentials and sensitive records.",
        "remediation": "Use prepared statements or parameterized queries and validate "
                       "input types.",
        "refs": {"cwe": "CWE-89", "wstg": "WSTG-INPV-05"},
    }
    base.update(over)
    return base


def _render(finding: dict, lang: str = "vi") -> str:
    with dash.app.test_request_context("/finding/0", headers={"Cookie": f"webproof_lang={lang}"}):
        return dash.render_template("finding.html", finding=finding, idx=0, total=1,
                                    archived=None)


# --- dữ liệu đã có nhưng trước đây không in ra ------------------------------

def test_payload_is_shown():
    assert "WPUNION_e2779ad05f11ea39--" in _render(_finding())


def test_missing_payload_says_so_instead_of_blank():
    """Check mức endpoint không tiêm gì — ô trống làm người đọc tưởng mất dữ liệu."""
    html = _render(_finding(payload="", check_id="csrf"))
    assert "không tiêm payload" in html


def test_source_is_shown():
    """96/427 phát hiện là cảnh báo ZAP; trước đây trông y hệt phát hiện của ta."""
    assert "ZAP — quét bề mặt" in _render(_finding(source="zap-alert"))
    assert "Bộ dò WebProof" in _render(_finding(source="webproof-detector"))


def test_check_id_is_shown():
    assert "sqli" in _render(_finding())


# --- vector CVSS giải nghĩa được -------------------------------------------

@pytest.mark.parametrize("needle", [
    "Vectơ tấn công", "Qua mạng", "Quyền cần có", "Tính toàn vẹn",
])
def test_cvss_vector_is_decoded(needle):
    assert needle in _render(_finding()), needle


def test_cvss_raw_vector_still_shown():
    """Người quen đọc vector vẫn cần chuỗi gốc để đối chiếu."""
    assert "CVSS:3.1/AV:N/AC:L" in _render(_finding())


def test_no_cvss_says_why():
    """363/427 phát hiện không có mẫu CVSS — phải nói rõ, không để trống."""
    html = _render(_finding(cvss=None))
    assert "chưa có mẫu CVSS" in html


def test_unknown_cvss_metric_is_not_dropped():
    parts = cvss_parts("CVSS:3.1/AV:N/E:F", "vi")
    codes = [p["code"] for p in parts]
    assert "E:F" in codes
    assert [p for p in parts if p["code"] == "E:F"][0]["known"] is False


# --- tham chiếu thành link --------------------------------------------------

def test_cwe_becomes_a_link():
    assert "cwe.mitre.org/data/definitions/89.html" in _render(_finding())


def test_wstg_becomes_a_link():
    assert "owasp.org/www-project-web-security-testing-guide" in _render(_finding())


def test_unknown_ref_stays_plain_text():
    html = _render(_finding(refs={"note": "xem sổ tay nội bộ"}))
    assert "xem sổ tay nội bộ" in html
    assert ref_url("note", "xem sổ tay nội bộ") == ""


def test_links_are_safe():
    """target=_blank mà thiếu noopener là để trang ngoài với tới window.opener."""
    html = _render(_finding())
    assert 'rel="noopener noreferrer"' in html


# --- tác động / khắc phục dịch sang tiếng Việt ------------------------------

def test_impact_template_is_translated():
    html = _render(_finding())
    assert "Kẻ tấn công có thể chèn câu lệnh SQL" in html
    assert "An attacker can inject SQL queries" not in html


def test_remediation_template_is_translated():
    assert "prepared statement" in _render(_finding())
    assert "Use prepared statements or parameterized" not in _render(_finding())


def test_english_mode_keeps_english():
    html = _render(_finding(), lang="en")
    assert "An attacker can inject SQL queries" in html


def test_generic_fallback_impact_is_translated():
    """Câu dự phòng này xuất hiện trên mọi cảnh báo ZAP không khớp mẫu nào."""
    text = ("Information Disclosure was confirmed at http://bwapp/portal.php "
            "via the 'bug' parameter.")
    assert ev.render(text, "vi") == (
        "Đã xác nhận Information Disclosure tại http://bwapp/portal.php "
        "qua tham số 'bug'.")


def test_unverified_fallback_impact_is_translated():
    text = ("Finding is not fully verified and requires manual review to confirm "
            "exploitability.")
    assert "cần người kiểm lại" in ev.render(text, "vi")


def test_llm_prose_passes_through_untouched():
    """Văn do LLM viết không khớp mẫu nào — phải giữ nguyên, không cắt xén."""
    prose = "## Khắc phục\n\n- Dùng truy vấn tham số hoá cho mọi câu lệnh."
    assert ev.render(prose, "vi") == prose
    assert ev.render(prose, "en") == prose


def test_round_trip_impact_both_directions():
    en = ("An attacker can execute arbitrary operating system commands via the "
          "'cmd' parameter at http://x/y, potentially gaining full control of the "
          "server.")
    vi = ev.render(en, "vi")
    assert vi != en
    assert ev.render(vi, "en") == en


# --- xác minh đưa lên đầu ---------------------------------------------------

def test_oracle_block_comes_before_impact():
    """Với phát hiện đã chứng minh, oracle là thứ đáng đọc nhất trên trang."""
    html = _render(_finding())
    assert html.index("union-marker") < html.index("Kẻ tấn công có thể chèn")
