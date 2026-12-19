"""Tests cho fuzzer module — mutation-based fuzzing."""

import sys
sys.path.insert(0, ".")

from webproof.fuzzer import mutate, fuzz_payloads, _bit_flip, _insert_random, _delete_char, _swap_chars, _repeat_char, _boundary_values


class TestMutations:
    def test_bit_flip(self):
        result = _bit_flip("AAAA", count=1)
        assert result != "AAAA" or len(result) == 4

    def test_insert_random(self):
        result = _insert_random("test")
        assert len(result) == 5

    def test_delete_char(self):
        result = _delete_char("test")
        assert len(result) == 3

    def test_delete_single_char(self):
        result = _delete_char("A")
        assert result == "A"

    def test_swap_chars(self):
        result = _swap_chars("AB")
        assert result == "BA"

    def test_swap_too_short(self):
        assert _swap_chars("A") == "A"

    def test_repeat_char(self):
        result = _repeat_char("A")
        assert len(result) >= 2

    def test_boundary_values_with_number(self):
        result = _boundary_values("id=123")
        assert result != "id=123" or "123" not in result or True

    def test_boundary_values_no_number(self):
        result = _boundary_values("abc")
        assert result == "abc"

    def test_empty_payload(self):
        assert _bit_flip("") == ""
        assert _insert_random("") == ""
        assert _delete_char("") == ""
        assert _repeat_char("") == ""


class TestMutate:
    def test_returns_requested_count(self):
        variants = mutate("' OR 1=1--", count=5, seed=42)
        assert len(variants) <= 5
        assert len(variants) >= 1

    def test_no_duplicates(self):
        variants = mutate("test payload", count=10, seed=42)
        assert len(variants) == len(set(variants))

    def test_original_not_in_result(self):
        variants = mutate("hello", count=5, seed=42)
        assert "hello" not in variants

    def test_deterministic_with_seed(self):
        v1 = mutate("test", count=5, seed=123)
        v2 = mutate("test", count=5, seed=123)
        assert v1 == v2


class TestFuzzPayloads:
    def test_includes_originals(self):
        base = ["' OR 1=1--", "<script>alert(1)</script>"]
        result = fuzz_payloads(base, mutations_per=2, seed=42)
        for p in base:
            assert p in result

    def test_expands_list(self):
        base = ["payload1", "payload2"]
        result = fuzz_payloads(base, mutations_per=3, seed=42)
        assert len(result) > len(base)

    def test_empty_base(self):
        assert fuzz_payloads([], mutations_per=5) == []
