"""Tests cho OOB Listener."""

import sys
import time
from urllib.request import urlopen

import pytest

sys.path.insert(0, ".")

from webproof.oob_listener import OOBListener


class TestOOBListener:
    def test_start_stop(self):
        listener = OOBListener(host="127.0.0.1", port=19876)
        listener.start()
        assert listener._server is not None
        listener.stop()
        assert listener._server is None

    def test_context_manager(self):
        with OOBListener(host="127.0.0.1", port=19877) as listener:
            assert listener._server is not None
        assert listener._server is None

    def test_generate_callback_url(self):
        listener = OOBListener(host="127.0.0.1", port=19878)
        url = listener.generate_callback_url("WPOOB_abc123")
        assert url == "http://127.0.0.1:19878/callback/WPOOB_abc123"

    def test_has_token_false_before_callback(self):
        with OOBListener(host="127.0.0.1", port=19879) as listener:
            assert listener.has_token("WPOOB_missing") is False

    def test_callback_records_token(self):
        with OOBListener(host="127.0.0.1", port=19880) as listener:
            token = "WPOOB_test999"
            url = listener.generate_callback_url(token)
            urlopen(url, timeout=3)
            time.sleep(0.2)
            assert listener.has_token(token) is True

    def test_clear_tokens(self):
        with OOBListener(host="127.0.0.1", port=19881) as listener:
            token = "WPOOB_clearme"
            url = listener.generate_callback_url(token)
            urlopen(url, timeout=3)
            time.sleep(0.2)
            assert listener.has_token(token) is True
            listener.clear()
            assert listener.has_token(token) is False

    def test_query_param_token(self):
        with OOBListener(host="127.0.0.1", port=19882) as listener:
            urlopen("http://127.0.0.1:19882/callback?token=WPOOB_queryparam", timeout=3)
            time.sleep(0.2)
            assert listener.has_token("WPOOB_queryparam") is True
