"""Trang phải chạy được khi không có mạng: mọi thư viện và font nằm trong repo."""

import re

import pytest

import dashboard.app as dash

PAGES = ["/", "/scan", "/history", "/compare", "/about", "/finding/0"]

REPORT = {
    "scan_info": {"target_url": "http://lab.test/"},
    "findings": [{
        "check_id": "WSTG-INPV-05", "vuln_type": "SQL Injection", "subtype": "error",
        "url": "http://lab.test/a", "method": "GET", "parameter": "id",
        "status": "verified", "cvss": {"score": 9.8, "severity": "Critical", "vector": "x"},
    }],
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(dash, "load_report", lambda *a, **k: REPORT)
    dash.app.config["TESTING"] = True
    return dash.app.test_client()


@pytest.mark.parametrize("path", PAGES)
def test_page_loads_nothing_from_other_hosts(client, path):
    resp = client.get(path)
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assets = re.findall(r"<(?:script|link|img)\b[^>]*?(?:src|href)=\"([^\"]+)\"", html)
    assert any(a.endswith(".js") for a in assets)
    assert [a for a in assets if re.match(r"(?:https?:)?//", a)] == []
    for asset in assets:
        assert client.get(asset).status_code == 200, asset


def test_vendor_fonts_exist_and_cover_vietnamese(client):
    css = client.get("/static/vendor/fonts/fonts.css").get_data(as_text=True)
    files = re.findall(r"url\('([^']+)'\)", css)
    assert {"inter-vietnamese.woff2", "jetbrains-mono-vietnamese.woff2"} <= set(files)
    for name in files:
        assert client.get(f"/static/vendor/fonts/{name}").data[:4] == b"wOF2"


def test_style_does_not_import_from_other_hosts(client):
    css = client.get("/static/css/style.css").get_data(as_text=True)
    assert "http" not in re.sub(r"http://www\.w3\.org/\S+", "", css)


def test_scan_password_is_masked(client):
    field = re.search(r"<input[^>]*id=\"auth_password\"[^>]*>", client.get("/scan").get_data(as_text=True))
    assert 'type="password"' in field.group()


def test_gauge_uses_severity_colour(client):
    assert 'class="gauge c-Critical"' in client.get("/finding/0").get_data(as_text=True)
