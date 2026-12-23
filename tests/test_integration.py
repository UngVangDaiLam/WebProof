"""Offline integration test for config -> detect -> verify -> report."""

import json

import httpx

from webproof.engine import Engine
from webproof.http_client import ScopeGuard
from webproof.models import Finding, InjectionPoint, ScanConfig
from webproof.reporter import write_html_report, write_report


class FakeZap:
    def crawl(self, target, session, max_pages=None, progress_fn=None, recon_seed_urls=None, defer_extraction=False, **kwargs):
        return [InjectionPoint(target + "/search", "GET", "q", {"q": "test"}, "zap-spider")]

    def surface_alerts(self, target):
        return []


class FakeDetector:
    def __init__(self, guard, enabled_checks, session=None, **kwargs):
        pass

    def find_candidates(self, point):
        return [Finding("SQL Injection", "error-based", "sqli", point.url, "GET", "q", "marker", "suspected", "", "marker", "script", "2026-01-01T00:00:00Z")]


class FakeVerifier:
    def __init__(self, guard, **kwargs):
        pass

    def verify(self, finding, point):
        finding.status = "verified"
        finding.verification = {"oracle": "mock"}
        return "verified"


def test_full_pipeline_produces_report(tmp_path):
    cfg = ScanConfig("http://test.local:8080", ["test.local:8080"], ["sqli"], False, 1000, "safe", zap={})
    guard = ScopeGuard(["test.local:8080"], 1000, transport=httpx.MockTransport(lambda request: httpx.Response(200)), sleep=lambda _: None)
    result = Engine(cfg, guard=guard, zap_client=FakeZap(), detector_factory=FakeDetector, verifier_factory=FakeVerifier, consent_fn=lambda _: True).run()
    json_path = write_report(result, tmp_path / "results.json")
    html_path = write_html_report(result, tmp_path / "results.html")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["findings"]
    assert data["findings"][0]["status"] == "verified"
    assert "<!DOCTYPE html>" in html_path.read_text(encoding="utf-8")
    guard.close()
