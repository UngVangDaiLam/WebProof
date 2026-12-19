from webproof.payloads import load


PAYLOAD_CHECKS = (
    "sqli", "xss", "cmdi", "ssti", "xxe", "path-traversal", "lfi", "rfi",
    "open-redirect", "idor", "csrf", "session-fixation", "security-headers",
    "ssrf", "nosqli", "deserialization", "cors", "crlf", "host-header", "jwt",
    "http-smuggling", "websocket",
)


def test_all_expanded_payload_files_loadable():
    for check_id in PAYLOAD_CHECKS:
        assert len(load(check_id)) >= 10, check_id


def test_expanded_payload_thresholds():
    assert len(load("sqli")) >= 400
    assert len(load("xss")) >= 350
    assert len(load("cmdi")) >= 200
    assert len(load("ssti")) >= 150
    assert len(load("xxe")) >= 80
    assert len(load("lfi")) >= 160
    assert len(load("ssrf")) >= 80
    assert len(load("nosqli")) >= 40
