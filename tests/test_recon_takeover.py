import httpx

from webproof.recon import check_subdomain_takeover


def test_subdomain_takeover_positive(monkeypatch):
    monkeypatch.setattr("webproof.recon.httpx.get", lambda *a, **k: httpx.Response(200, text="No such app"))
    findings = check_subdomain_takeover(["demo.herokuapp.com"])
    assert findings and findings[0]["status"] == "vulnerable"


def test_subdomain_takeover_negative(monkeypatch):
    monkeypatch.setattr("webproof.recon.httpx.get", lambda *a, **k: httpx.Response(200, text="normal application"))
    assert check_subdomain_takeover(["demo.herokuapp.com"]) == []
