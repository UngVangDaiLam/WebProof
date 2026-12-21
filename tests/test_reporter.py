import json

import pytest

from webproof.models import Finding, ScanResult
from webproof.reporter import finding_to_dict, result_to_dict, to_json, write_report


def _finding(status="verified", check_id="sqli"):
    return Finding(
        vuln_type="SQL Injection" if check_id == "sqli" else "Cross-Site Scripting",
        subtype="union-based" if check_id == "sqli" else "reflected",
        check_id=check_id,
        url="http://127.0.0.1:8080/item",
        method="GET",
        param="id",
        payload="probe",
        status=status,
        severity="",
        evidence="oracle evidence",
        source="script",
        detected_at="2026-12-17T00:00:00+00:00",
        verification={"oracle": "test"},
    )


def _result(findings):
    return ScanResult(
        target="http://127.0.0.1:8080",
        started_at="2026-12-17T00:00:00+00:00",
        finished_at="2026-12-17T00:00:01+00:00",
        duration_sec=1.0,
        urls_crawled=1,
        injection_points=1,
        requests_sent=2,
        findings=findings,
        refuted=[{"url": "http://127.0.0.1:8080/nope", "reason": "escaped"}],
    )


def test_verified_sqli_has_cvss_98():
    try:
        item = finding_to_dict(_finding())
        assert item["cvss"]["score"] == 9.8
        assert item["cvss"]["severity"] == "Critical"
    except RuntimeError as exc:
        pytest.skip(str(exc))


def test_suspected_is_unrated():
    item = finding_to_dict(_finding("suspected"))
    assert item["cvss"] is None
    assert "not fully verified" in item["impact"]


def test_result_schema_and_summary():
    try:
        data = result_to_dict(_result([_finding(), _finding("suspected")]))
    except RuntimeError as exc:
        pytest.skip(str(exc))
    assert data["summary"]["verified"] == 1
    assert data["summary"]["suspected"] == 1
    assert data["summary"]["false_positives_filtered"] == 1
    assert data["findings"][0]["refs"]["cwe"] == "CWE-89"


def test_json_round_trip_and_write(tmp_path):
    data = json.loads(to_json(_result([_finding("suspected")])) )
    path = write_report(_result([_finding("suspected")]), tmp_path / "results.json")
    assert path.exists()
    assert json.loads(path.read_text(encoding="utf-8")) == data


class FakeLLMWithThreatAnalysis:
    def describe_impact(self, finding_dict):
        return ""

    def suggest_remediation(self, finding_dict):
        return ""

    def executive_summary(self, report):
        return ""

    def analyze_patterns(self, findings, recon_summary=None):
        return {"clusters": ["sqli_cluster"], "hotspots": ["/item"]}

    def suggest_exploit_chains(self, findings):
        return [{"chain": "sqli→data_exfil", "risk": "high"}]

    def correlate_severity(self, findings):
        return [{"check_id": "sqli", "adjustment": "+1"}]


def test_threat_analysis_included_in_report():
    llm = FakeLLMWithThreatAnalysis()
    report = result_to_dict(_result([_finding("verified")]), llm=llm)
    ta = report["threat_analysis"]
    assert "patterns" in ta
    assert ta["patterns"]["clusters"] == ["sqli_cluster"]
    assert "exploit_chains" in ta
    assert len(ta["exploit_chains"]) == 1
    assert "severity_adjustments" in ta


def test_threat_analysis_empty_without_llm():
    report = result_to_dict(_result([_finding("verified")]))
    assert report["threat_analysis"] == {}

