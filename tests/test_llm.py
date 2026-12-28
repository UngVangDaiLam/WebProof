"""Tests cho LLM interface: NullLLM, OllamaLLM (mock), create_adapter."""

import sys, types
from unittest.mock import MagicMock, patch

import pytest


def _ensure_webproof():
    if "webproof" not in sys.modules:
        sys.path.insert(0, ".")

_ensure_webproof()

from webproof.llm_interface import NullLLM, OllamaLLM, create_adapter, suggest_payloads


class TestNullLLM:
    def test_suggest_payloads_empty(self):
        llm = NullLLM()
        assert llm.suggest_payloads({"check_id": "sqli"}) == []

    def test_describe_impact_empty(self):
        llm = NullLLM()
        assert llm.describe_impact({"vuln_type": "sqli"}) == ""

    def test_suggest_remediation_empty(self):
        llm = NullLLM()
        assert llm.suggest_remediation({"vuln_type": "sqli"}) == ""


class TestOllamaLLM:
    def _mock_response(self, text):
        resp = MagicMock()
        resp.json.return_value = {"response": text}
        resp.raise_for_status = MagicMock()
        return resp

    def test_describe_impact(self):
        llm = OllamaLLM(model="test-model")
        with patch("webproof.llm_interface.httpx.post") as mock_post:
            mock_post.return_value = self._mock_response("Critical SQL injection allows data theft.")
            result = llm.describe_impact({"vuln_type": "sqli", "url": "http://test.local"})
        assert "SQL injection" in result

    def test_suggest_remediation(self):
        llm = OllamaLLM()
        with patch("webproof.llm_interface.httpx.post") as mock_post:
            mock_post.return_value = self._mock_response("- Use parameterized queries\n- Validate input")
            result = llm.suggest_remediation({"vuln_type": "sqli"})
        assert "parameterized" in result

    def test_suggest_payloads_safety_filtered(self):
        llm = OllamaLLM()
        with patch("webproof.llm_interface.httpx.post") as mock_post:
            mock_post.return_value = self._mock_response(
                "' OR 1=1--\n'; DROP TABLE users;--\n\" OR \"a\"=\"a"
            )
            result = llm.suggest_payloads({"check_id": "sqli"})
        # DROP TABLE bị safety_filter chặn
        assert all("DROP" not in p for p in result)
        # Payload safe vẫn qua
        assert any("OR" in p for p in result)

    def test_ollama_timeout_returns_empty(self):
        llm = OllamaLLM()
        with patch("webproof.llm_interface.httpx.post", side_effect=Exception("timeout")):
            result = llm.describe_impact({"vuln_type": "xss"})
        assert result == ""


class TestOutputCap:
    """Mọi lời gọi phải có num_predict: thiếu nó model nhỏ có thể sinh không dừng."""

    @pytest.mark.parametrize("call", [
        lambda llm: llm.suggest_payloads({"check_id": "sqli"}),
        lambda llm: llm.describe_impact({"vuln_type": "sqli"}),
        lambda llm: llm.suggest_remediation({"vuln_type": "sqli"}),
        lambda llm: llm.explain_block({}),
        lambda llm: llm.analyze_patterns([{"check_id": "sqli"}]),
        lambda llm: llm.suggest_exploit_chains([{"check_id": "sqli"}]),
        lambda llm: llm.correlate_severity([{"check_id": "sqli"}]),
        lambda llm: llm.executive_summary({}),
        lambda llm: llm.full_report({}),
    ])
    def test_every_call_caps_output(self, call):
        resp = MagicMock()
        resp.json.return_value = {"response": "{}"}
        with patch("webproof.llm_interface.httpx.post", return_value=resp) as mock_post:
            call(OllamaLLM(model="test-model"))
        assert 0 < mock_post.call_args.kwargs["json"]["options"]["num_predict"] <= 1024

    def test_payload_suggestion_is_short(self):
        resp = MagicMock()
        resp.json.return_value = {"response": "' OR 1=1"}
        with patch("webproof.llm_interface.httpx.post", return_value=resp) as mock_post:
            OllamaLLM(model="test-model").suggest_payloads({"check_id": "sqli"})
        assert mock_post.call_args.kwargs["json"]["options"]["num_predict"] <= 400


class TestCreateAdapter:
    def test_use_llm_false_returns_null(self):
        adapter = create_adapter({"use_llm": False})
        assert isinstance(adapter, NullLLM)

    def test_use_llm_true_returns_ollama(self):
        with patch("webproof.llm_interface.httpx.get") as mock_get:
            mock_get.return_value = MagicMock(raise_for_status=lambda: None)
            adapter = create_adapter({"use_llm": True})
        assert isinstance(adapter, OllamaLLM)

    def test_custom_model(self):
        with patch("webproof.llm_interface.httpx.get") as mock_get:
            mock_get.return_value = MagicMock(raise_for_status=lambda: None)
            adapter = create_adapter({"use_llm": True, "llm_model": "mistral"})
        assert isinstance(adapter, OllamaLLM)
        assert adapter.model == "mistral"

    def test_ollama_unreachable_returns_null(self):
        with patch("webproof.llm_interface.httpx.get", side_effect=Exception("conn refused")):
            adapter = create_adapter({"use_llm": True})
        assert isinstance(adapter, NullLLM)


class TestNullLLMThreatAnalysis:
    def test_analyze_patterns_empty(self):
        assert NullLLM().analyze_patterns([]) == {}

    def test_suggest_exploit_chains_empty(self):
        assert NullLLM().suggest_exploit_chains([]) == []

    def test_correlate_severity_empty(self):
        assert NullLLM().correlate_severity([]) == []


class TestOllamaLLMThreatAnalysis:
    def _mock_response(self, text):
        resp = MagicMock()
        resp.json.return_value = {"response": text}
        resp.raise_for_status = MagicMock()
        return resp

    def test_analyze_patterns_returns_dict(self):
        llm = OllamaLLM()
        json_response = '{"clusters": [], "hotspots": [], "missing_defenses": ["input validation"]}'
        with patch("webproof.llm_interface.httpx.post") as mock_post:
            mock_post.return_value = self._mock_response(json_response)
            result = llm.analyze_patterns([{"check_id": "sqli", "url": "/test"}])
        assert isinstance(result, dict)
        assert "missing_defenses" in result

    def test_analyze_patterns_invalid_json_fallback(self):
        llm = OllamaLLM()
        with patch("webproof.llm_interface.httpx.post") as mock_post:
            mock_post.return_value = self._mock_response("not valid json")
            result = llm.analyze_patterns([{"check_id": "sqli"}])
        assert "raw_analysis" in result

    def test_analyze_patterns_empty_input(self):
        llm = OllamaLLM()
        assert llm.analyze_patterns([]) == {}

    def test_suggest_exploit_chains_returns_list(self):
        llm = OllamaLLM()
        json_response = '[{"chain_name": "SQLi to data theft", "steps": ["sqli", "idor"], "impact": "data exfil", "likelihood": "high", "combined_severity": "critical"}]'
        with patch("webproof.llm_interface.httpx.post") as mock_post:
            mock_post.return_value = self._mock_response(json_response)
            result = llm.suggest_exploit_chains([{"check_id": "sqli"}, {"check_id": "idor"}])
        assert isinstance(result, list)
        assert len(result) == 1
        assert result[0]["chain_name"] == "SQLi to data theft"

    def test_suggest_exploit_chains_empty_input(self):
        llm = OllamaLLM()
        assert llm.suggest_exploit_chains([]) == []

    def test_correlate_severity_returns_list(self):
        llm = OllamaLLM()
        json_response = '[{"check_id": "sqli", "url": "/test", "param": "id", "original_severity": "Medium", "adjusted_severity": "High", "reason": "chained with IDOR"}]'
        with patch("webproof.llm_interface.httpx.post") as mock_post:
            mock_post.return_value = self._mock_response(json_response)
            result = llm.correlate_severity([{"check_id": "sqli", "cvss": {"score": 5.0, "severity": "Medium"}}])
        assert isinstance(result, list)
        assert result[0]["adjusted_severity"] == "High"

    def test_correlate_severity_empty_input(self):
        llm = OllamaLLM()
        assert llm.correlate_severity([]) == []

    def test_correlate_severity_invalid_json(self):
        llm = OllamaLLM()
        with patch("webproof.llm_interface.httpx.post") as mock_post:
            mock_post.return_value = self._mock_response("not json at all")
            result = llm.correlate_severity([{"check_id": "xss"}])
        assert result == []


class TestSuggestPayloadsFunction:
    def test_none_adapter(self):
        assert suggest_payloads(None, {}) == []

    def test_with_adapter(self):
        mock = MagicMock()
        mock.suggest_payloads.return_value = ["' OR 1=1--"]
        result = suggest_payloads(mock, {"check_id": "sqli"})
        assert len(result) == 1


class TestFullReportPrioritisesFindings:
    """#62: danh sách gửi LLM bị cắt còn 15 — phải giữ lại phát hiện quan trọng nhất."""

    @staticmethod
    def _finding(name, status, score=None):
        cvss = None if score is None else {"score": score, "severity": "High"}
        return {"vuln_type": name, "url": f"http://t/{name}", "param": "id",
                "status": status, "cvss": cvss, "evidence": ""}

    @staticmethod
    def _prompt_for(findings):
        with patch("webproof.llm_interface.httpx.post") as mock_post:
            mock_post.return_value.json.return_value = {"response": "ok"}
            OllamaLLM(model="test-model").full_report({"findings": findings})
        return mock_post.call_args.kwargs["json"]["prompt"]

    def test_verified_finding_beyond_position_15_reaches_the_prompt(self):
        noise = [self._finding(f"noise{i:02d}", "observed", 5.3) for i in range(20)]
        prompt = self._prompt_for(noise + [self._finding("late-sqli", "verified", 9.8)])
        assert "late-sqli" in prompt
        assert prompt.count("http://t/") == 15   # vẫn giữ trần độ dài prompt

    def test_highest_cvss_wins_when_verified_exceed_the_cap(self):
        low = [self._finding(f"low{i:02d}", "verified", 4.3) for i in range(20)]
        prompt = self._prompt_for(low + [self._finding("critical-cmdi", "verified", 9.8)])
        assert prompt.index("critical-cmdi") < prompt.index("low00")

    def test_does_not_reorder_the_report_itself(self):
        # DB lưu idx = vị trí trong mảng findings của JSON; sắp tại chỗ sẽ làm lệch.
        findings = [self._finding("a", "unconfirmed"), self._finding("b", "verified", 9.8)]
        prompt = self._prompt_for(findings)
        assert prompt.index("http://t/b") < prompt.index("http://t/a")
        assert [f["vuln_type"] for f in findings] == ["a", "b"]
