"""Tests cho evasion module — payload obfuscation transforms."""

import sys
sys.path.insert(0, ".")

from webproof.evasion import (
    double_url_encode, unicode_escape, hex_encode,
    mixed_case, comment_insertion, null_byte_insert, obfuscate,
)


class TestDoubleUrlEncode:
    def test_basic(self):
        result = double_url_encode("'")
        assert result == "%2527"

    def test_angle_brackets(self):
        result = double_url_encode("<script>")
        assert "%253C" in result
        assert "%253E" in result

    def test_space_double_encoded(self):
        result = double_url_encode("a b")
        assert "%2520" in result


class TestUnicodeEscape:
    def test_special_chars(self):
        result = unicode_escape("<>")
        assert result == "\\u003c\\u003e"

    def test_preserves_alnum(self):
        assert unicode_escape("abc123") == "abc123"

    def test_quote(self):
        result = unicode_escape("'")
        assert result == "\\u0027"


class TestHexEncode:
    def test_special_chars(self):
        result = hex_encode("<>")
        assert "&#x3c;" in result
        assert "&#x3e;" in result

    def test_preserves_alnum(self):
        assert hex_encode("abc") == "abc"


class TestMixedCase:
    def test_alternates(self):
        result = mixed_case("select")
        assert result.lower() == "select"
        assert result != "select"

    def test_non_alpha_unchanged(self):
        result = mixed_case("123")
        assert result == "123"


class TestCommentInsertion:
    def test_select(self):
        result = comment_insertion("UNION SELECT")
        assert "/**/" in result

    def test_no_keyword(self):
        result = comment_insertion("hello world")
        assert result == "hello world"


class TestNullByteInsert:
    def test_quote(self):
        result = null_byte_insert("'test'")
        assert "%00'" in result

    def test_angle_bracket(self):
        result = null_byte_insert("<script>")
        assert "%00<" in result

    def test_no_special(self):
        assert null_byte_insert("abc") == "abc"


class TestObfuscate:
    def test_returns_multiple_variants(self):
        variants = obfuscate("' OR 1=1--")
        assert len(variants) >= 3

    def test_specific_methods(self):
        variants = obfuscate("<script>", methods=["double_url", "hex"])
        assert len(variants) == 2

    def test_no_duplicates(self):
        variants = obfuscate("test")
        assert len(variants) == len(set(variants))

    def test_excludes_identity(self):
        variants = obfuscate("abc123")
        for v in variants:
            assert v != "abc123"
