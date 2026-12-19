"""Tests cho scan_helpers — decode_response (real-time decoding)."""

import base64
import sys
sys.path.insert(0, ".")

from webproof.scan_helpers import decode_response


class TestDecodeResponse:
    def test_url_decode(self):
        encoded = "value%3D%27test%27%20AND%201"
        result = decode_response(encoded)
        assert "value='test' AND 1" in result

    def test_hex_entity_decode(self):
        encoded = "&#x3c;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3e;"
        result = decode_response(encoded)
        assert "<script>" in result

    def test_base64_decode(self):
        payload = "alert('xss')"
        b64 = base64.b64encode(payload.encode()).decode()
        result = decode_response(f"data:{b64}")
        assert payload in result

    def test_mixed_encoding(self):
        url_part = "%3Cscript%3Ealert%281%29%3C%2Fscript%3E"
        result = decode_response(f"response: {url_part}")
        assert "<script>alert(1)</script>" in result

    def test_plain_text_unchanged(self):
        text = "Hello World, nothing encoded here."
        assert decode_response(text) == text

    def test_short_encoded_ignored(self):
        text = "a%20b"
        assert decode_response(text) == text

    def test_invalid_base64_preserved(self):
        text = "not_really_base64_but_long_enough_string"
        result = decode_response(text)
        assert isinstance(result, str)
