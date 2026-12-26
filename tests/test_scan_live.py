"""Trang quét: log trực tiếp không được là lối vào XSS.

Nội dung sự kiện (detail, url, error) có thể do website mục tiêu quyết định,
nên không được đi qua innerHTML.
"""
from pathlib import Path

DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard"

# Chỗ innerHTML được phép: chỉ gán chuỗi cố định của mình.
ALLOWED_INNER_HTML = {
    "tooltipEl.innerHTML",    # scan.html: bản dịch cố định trong i18n.py
    "pagination.innerHTML",   # main.js: gán chuỗi rỗng để xoá nút cũ
}


def test_inner_html_chi_con_o_cho_dung_chuoi_co_dinh():
    found = set()
    for path in [*DASHBOARD.glob("templates/*.html"),
                 *DASHBOARD.glob("static/js/*.js")]:
        for line in path.read_text(encoding="utf-8").splitlines():
            for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
                if sink in line and not line.strip().startswith("//"):
                    found.add(line.split("=")[0].strip())
    assert found <= ALLOWED_INNER_HTML, found - ALLOWED_INNER_HTML
