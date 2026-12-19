from webproof.payloads import is_safe_payload, safety_filter
from webproof.llm_interface import NullLLM, suggest_payloads


def test_safety_filter_keeps_read_only_and_deduplicates():
    assert safety_filter(["'", "'", "<marker>"]) == ["'", "<marker>"]


def test_safety_filter_rejects_state_change_and_delay():
    values = ["DROP TABLE users", "x; SELECT 1", "SLEEP(3)", "rm -rf /", "safe"]
    assert safety_filter(values) == ["safe"]
    assert not is_safe_payload("UPDATE profile SET name='x'")


def test_null_llm_never_generates_payloads():
    assert suggest_payloads(NullLLM(), {"check_id": "sqli"}) == []

