"""Bố cục trang chủ: bằng chứng lên đầu, link vẫn trỏ đúng phát hiện gốc."""

from __future__ import annotations

import json
import re

import pytest

from dashboard import app as dash


def _f(name, status, score=None, **extra):
    cvss = {"score": score, "severity": "High", "vector": ""} if score else None
    return {"vuln_type": name, "subtype": "", "url": f"http://t.local/{name}",
            "param": "q", "payload": "x", "status": status, "cvss": cvss,
            "verification": {}, **extra}


# Cố ý xáo trộn: vị trí trong danh sách này chính là <idx> của /finding/<idx>.
MIXED = [
    _f("obs", "observed", 9.9),
    _f("unc", "unconfirmed", 5.0),
    _f("ver-low", "verified", 4.3),
    _f("sus-low", "suspected", 3.0),
    _f("ver-high", "verified", 9.8, verification={"method": "union-marker"}),
    _f("sus-high", "suspected", 8.0),
    _f("ver-none", "verified"),
]
EXPECTED = [4, 2, 6, 5, 3, 1, 0]


@pytest.fixture
def get(tmp_path, monkeypatch):
    monkeypatch.setattr(dash, "OUTPUT_DIR", tmp_path)
    monkeypatch.setattr(dash, "REPORT_PATH", tmp_path / "results.json")

    def _get(report, url="/", name="results.json", lang="vi"):
        (tmp_path / name).write_text(json.dumps(report), encoding="utf-8")
        client = dash.app.test_client()
        client.set_cookie("webproof_lang", lang)
        resp = client.get(url)
        assert resp.status_code == 200
        return resp.get_data(as_text=True)
    return _get


def _report(findings, **extra):
    n = sum(f.get("status") == "verified" for f in findings)
    return {"target": "http://t.local", "findings": findings,
            "summary": {"total": len(findings), "verified": n}, **extra}


def _proven(html):
    return html.split('class="panel proven"')[1].split("</section>")[0]


def _table(html):
    return html.split('id="findings-table"')[1].split("</table>")[0]


def _links(html):
    return re.findall(r'href="(/finding/[^"]+)"', html)


def test_table_order_and_original_index(get):
    html = get(_report(MIXED))
    assert _links(_table(html)) == [f"/finding/{i}" for i in EXPECTED]
    # Mở link đầu bảng phải ra đúng phát hiện đó, không phải phần tử 0.
    assert "ver-high" in get(_report(MIXED), "/finding/4")


def test_archived_scan_keeps_query(get):
    html = get(_report(MIXED), "/?scan=old.json", name="old.json")
    want = [f"/finding/{i}?scan=old.json" for i in EXPECTED]
    assert _links(_table(html)) == want
    assert _links(_proven(html)) == want[:3]


def test_proven_block_lists_method_or_says_missing(get):
    block = _proven(get(_report(MIXED)))
    assert _links(block) == ["/finding/4", "/finding/2", "/finding/6"]
    assert "union-marker" in block and "9.8" in block
    assert block.count("báo cáo chưa ghi phương pháp") == 2
    assert "show-verified" not in block


def test_proven_block_caps_at_six_with_filter_button(get):
    html = get(_report([_f(f"v{i}", "verified", 5.0) for i in range(8)]), lang="en")
    block = _proven(html)
    assert len(_links(block)) == 6
    assert 'id="show-verified"' in block and "8 verified findings" in block


def test_proven_block_empty_state(get):
    block = _proven(get(_report([_f("s", "suspected", 7.0)])))
    assert "chưa có phát hiện nào được chứng minh" in block
    assert not _links(block)


def test_section_order_and_closed_details(get):
    html = get(_report(
        MIXED, executive_summary="tom tat", recon_summary={"open_ports": []},
        scan_metadata={"scan_mode": "moderate"}))
    marks = ["verdict-line", "strip-legend", "panel proven", "findings-table",
             "charts-grid", "executive-summary", ">Trinh sát<", ">Cấu hình quét<",
             ">Phạm vi đã quét<"]
    pos = [html.index(m) for m in marks]
    assert pos == sorted(pos)
    assert html.count('<details class="panel fold">') == 3


@pytest.mark.parametrize("report", [
    {},
    {"target": "x", "findings": [{}]},
    {"target": "x", "findings": [{"vuln_type": "A", "status": "verified", "cvss": None,
                                  "verification": None, "url": None, "payload": None}]},
    {"target": "x", "findings": [], "summary": {}, "scan_metadata": None,
     "recon_summary": None},
    {"target": "x", "findings": [], "summary": {}, "scan_metadata": {
        "enabled_checks": ["sqli"], "coverage": None, "zap": None}},
])
@pytest.mark.parametrize("lang", ["vi", "en"])
def test_old_report_with_missing_fields_still_opens(get, report, lang):
    html = get(report, lang=lang)
    assert "Không dùng ZAP" not in html and "ZAP not used" not in html


def test_missing_summary_is_counted_from_findings(get):
    html = get({"target": "x", "findings": MIXED})
    assert "<b>3</b> trong <b>7</b>" in html


def test_filters_have_labels(get):
    html = get(_report(MIXED))
    for name in ("status", "severity", "type"):
        assert re.search(rf'id="filter-{name}" aria-label="[^"]+"', html)


class TestProofView:
    """Khối "đã gửi / đã trả về" chỉ dựng từ thứ lần quét ghi lại."""

    def view(self, **f):
        return dash.proof_view(f, "vi")

    def test_union_marker_puts_nonce_in_its_column(self):
        v = self.view(param="q", payload="x", verification={
            "method": "union-marker", "columns": 3, "marker_position": 1,
            "template": "' UNION SELECT {cols}-- ", "nonce": "WP1"})
        assert v["sent"] == "q=' UNION SELECT NULL, 'WP1', NULL-- "
        assert (v["sent_mark"], v["got"], v["got_mark"]) == ("WP1", "WP1", "WP1")

    def test_id_swap_and_host(self):
        v = self.view(param="id", verification={
            "method": "id-swap", "swapped_id": 1, "similarity": 1.0})
        assert v["sent"] == "id=1" and "100%" in v["note"] and not v["got_mark"]
        v = self.view(payload="evil.test", verification={"oracle": "host-reflection"})
        assert v["sent"] == "Host: evil.test" and v["got"] == "evil.test"

    @pytest.mark.parametrize("verification", [
        None, {}, "old", {"method": "id-swap"},
        {"method": "union-marker", "template": "{cols}", "nonce": "W", "columns": "?"},
        {"method": "union-marker", "template": "{cols}", "nonce": "W",
         "columns": 1, "marker_position": 9}])
    def test_missing_fields_fall_back_to_payload(self, verification):
        assert self.view(param="q", payload="pp", verification=verification)["sent"] == "q=pp"

    def test_target_data_is_escaped_around_the_mark(self, get):
        block = _proven(get(_report([_f("x", "verified", 9.0, payload="<b>WP9</b>",
                                        verification={"nonce": "WP9"})])))
        assert "&lt;b&gt;<mark>WP9</mark>&lt;/b&gt;" in block
