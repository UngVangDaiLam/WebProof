"""Tests cho HTML report generation."""

import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, ".")

from webproof.models import Finding, ScanResult
from webproof.reporter import write_html_report


def _sample_result() -> ScanResult:
    return ScanResult(
        target="http://test.local:8080",
        started_at="2026-12-17T10:00:00Z",
        finished_at="2026-12-17T10:05:00Z",
        duration_sec=300.0,
        urls_crawled=15,
        injection_points=42,
        requests_sent=200,
        findings=[
            Finding(
                vuln_type="SQL Injection",
                subtype="error-based",
                check_id="sqli",
                url="http://test.local:8080/search?q=test",
                method="GET",
                param="q",
                payload="' OR 1=1--",
                status="verified",
                severity="High",
                evidence="SQL syntax error in response",
                source="detector",
                detected_at="2026-12-17T10:01:00Z",
                verification={"oracle": "union", "confirmed": True},
            ),
            Finding(
                vuln_type="XSS",
                subtype="reflected",
                check_id="xss",
                url="http://test.local:8080/page?name=test",
                method="GET",
                param="name",
                payload="<script>alert(1)</script>",
                status="suspected",
                severity="Medium",
                evidence="Payload reflected in response",
                source="detector",
                detected_at="2026-12-17T10:02:00Z",
            ),
        ],
        refuted=[{"vuln_type": "CSRF", "url": "http://test.local/form", "param": "", "reason": "token present"}],
    )


class TestWriteHtmlReport:
    def test_creates_valid_html(self, tmp_path):
        result = _sample_result()
        path = tmp_path / "report.html"
        output = write_html_report(result, path)
        assert output.exists()
        content = output.read_text(encoding="utf-8")
        assert content.startswith("<!DOCTYPE html>")

    def test_contains_target(self, tmp_path):
        result = _sample_result()
        path = tmp_path / "report.html"
        write_html_report(result, path)
        content = path.read_text(encoding="utf-8")
        assert "test.local:8080" in content

    def test_contains_findings(self, tmp_path):
        result = _sample_result()
        path = tmp_path / "report.html"
        write_html_report(result, path)
        content = path.read_text(encoding="utf-8")
        assert "SQL Injection" in content
        assert "XSS" in content

    def test_contains_refuted(self, tmp_path):
        result = _sample_result()
        path = tmp_path / "report.html"
        write_html_report(result, path)
        content = path.read_text(encoding="utf-8")
        assert "False Positives Filtered" in content

    def test_self_contained_no_external_css(self, tmp_path):
        result = _sample_result()
        path = tmp_path / "report.html"
        write_html_report(result, path)
        content = path.read_text(encoding="utf-8")
        assert '<link rel="stylesheet"' not in content
        assert "<style>" in content

    def test_print_friendly(self, tmp_path):
        result = _sample_result()
        path = tmp_path / "report.html"
        write_html_report(result, path)
        content = path.read_text(encoding="utf-8")
        assert "@media print" in content
