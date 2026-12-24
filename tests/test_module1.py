import os
import pytest
import yaml

from webproof.models import AuthConfig, ScanConfig, InjectionPoint, Finding, ScanResult
from webproof.config_loader import load_config
from webproof.http_client import ScopeGuard, OutOfScopeError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

CONFIG_YAML = os.path.join(os.path.dirname(__file__), "..", "config.yaml")

_TEST_CONFIG = {
    "target": "http://127.0.0.1:8080",
    "scope_hosts": ["127.0.0.1:8080"],
    "rate_limit": 10,
    "scan_mode": "safe",
    "use_llm": False,
    "enabled_checks": ["sqli", "xss"],
    "auth": {
        "login_url": "http://127.0.0.1:8080/login",
        "method": "form",
        "username": "admin",
        "password": "${WEBPROOF_PASSWORD}",
        "logged_in_indicator": "Logout",
    },
    "zap": {
        "api_url": "http://127.0.0.1:8090",
        "api_key": "${WEBPROOF_ZAP_KEY}",
    },
}


def _set_env(monkeypatch):
    monkeypatch.setenv("WEBPROOF_PASSWORD", "testpass")
    monkeypatch.setenv("WEBPROOF_ZAP_KEY", "zapkey123")


# ---------------------------------------------------------------------------
# Test 1: load config thành công
# ---------------------------------------------------------------------------

def test_load_config_ok(monkeypatch, tmp_path):
    _set_env(monkeypatch)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.dump(_TEST_CONFIG), encoding="utf-8")
    cfg = load_config(str(cfg_file))

    assert isinstance(cfg, ScanConfig)
    assert cfg.target == "http://127.0.0.1:8080"
    assert "127.0.0.1:8080" in cfg.scope_hosts
    assert cfg.scan_mode == "safe"
    assert cfg.use_llm is False
    assert "sqli" in cfg.enabled_checks
    assert cfg.auth is not None
    assert cfg.auth.password == "testpass"
    assert cfg.zap["api_key"] == "zapkey123"


# ---------------------------------------------------------------------------
# Test 2: thiếu env WEBPROOF_PASSWORD → ValueError
# ---------------------------------------------------------------------------

def test_missing_env_raises(monkeypatch, tmp_path):
    monkeypatch.delenv("WEBPROOF_PASSWORD", raising=False)
    monkeypatch.delenv("WEBPROOF_ZAP_KEY", raising=False)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.dump(_TEST_CONFIG), encoding="utf-8")
    with pytest.raises(ValueError, match="WEBPROOF_PASSWORD"):
        load_config(str(cfg_file))


# ---------------------------------------------------------------------------
# Test 3: scope guard — in scope
# ---------------------------------------------------------------------------

def test_scope_guard_in_scope():
    guard = ScopeGuard(["127.0.0.1:8080"])
    assert guard.is_in_scope("http://127.0.0.1:8080/dvwa/login.php") is True
    assert guard.is_in_scope("http://127.0.0.1:8080/") is True


# ---------------------------------------------------------------------------
# Test 4: scope guard — out of scope → OutOfScopeError, không gửi request
# ---------------------------------------------------------------------------

def test_scope_guard_out_of_scope():
    guard = ScopeGuard(["127.0.0.1:8080"])
    assert guard.is_in_scope("http://evil.com/steal") is False
    with pytest.raises(OutOfScopeError):
        guard.request("GET", "http://evil.com/steal")
    assert guard.requests_sent == 0


# ---------------------------------------------------------------------------
# Test 5: data model ScanResult.summary tự tính đúng
# ---------------------------------------------------------------------------

def test_scan_result_summary():
    f1 = Finding(
        vuln_type="SQL Injection", subtype="union-based", check_id="sqli",
        url="http://127.0.0.1:8080/", method="GET", param="id",
        payload="' UNION SELECT 1--", status="verified", severity="High",
        evidence="marker found", source="webproof-detector", detected_at="2026-12-17T00:00:00",
    )
    f2 = Finding(
        vuln_type="XSS", subtype="reflected", check_id="xss",
        url="http://127.0.0.1:8080/search", method="GET", param="q",
        payload="<script>alert(1)</script>", status="refuted", severity="",
        evidence="escaped", source="webproof-detector", detected_at="2026-12-17T00:00:00",
    )
    result = ScanResult(
        target="http://127.0.0.1:8080", started_at="", finished_at="",
        duration_sec=0, urls_crawled=0, injection_points=0, requests_sent=0,
        findings=[f1, f2], refuted=[{"url": "x"}],
    )
    s = result.summary
    assert s["total"] == 2
    assert s["by_status"]["verified"] == 1
    assert s["by_status"]["refuted"] == 1
    assert s["false_positives_filtered"] == 1
