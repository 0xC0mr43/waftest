"""Tests for the response classifier and request builder (no network)."""
from waftest.classify import BlockSignature, Verdict, block_confidence, classify
from waftest.http_engine import ResponseRecord, build_request


def _resp(status=200, body="", reset=False, error=None):
    return ResponseRecord(status=status, body_len=len(body), body_snippet=body,
                          elapsed_ms=1.0, reset=reset, error=error)


def test_block_by_status():
    sig = BlockSignature()
    assert classify(_resp(403), sig) == Verdict.BLOCKED
    assert classify(_resp(200), sig) == Verdict.PASSED


def test_block_by_regex_overrides_200():
    sig = BlockSignature(block_regex="blocked by waf")
    assert classify(_resp(200, "Request blocked by WAF"), sig) == Verdict.BLOCKED


def test_default_markers_catch_soft_block():
    sig = BlockSignature()
    assert classify(_resp(200, "Access Denied - incident id 99"), sig) == Verdict.BLOCKED


def test_reset_is_block_toggle():
    assert classify(_resp(None, reset=True), BlockSignature(reset_is_block=True)) == Verdict.BLOCKED
    assert classify(_resp(None, reset=True), BlockSignature(reset_is_block=False)) == Verdict.UNRESOLVED


def test_unresolved_on_error():
    assert classify(_resp(None, error="timeout"), BlockSignature()) == Verdict.UNRESOLVED


def test_build_request_query_injection():
    req = build_request("GET", "http://t/x?a=1", "<x>", "query", "q")
    assert req["method"] == "GET"
    assert "q=%3Cx%3E" in req["url"]
    assert "a=1" in req["url"]


def test_build_request_json_forces_post():
    req = build_request("GET", "http://t/x", "payload", "body_json", "field")
    assert req["method"] == "POST"
    assert req["json"] == {"field": "payload"}


def test_build_request_header_and_useragent():
    assert build_request("GET", "http://t/", "p", "header")["headers"]["X-WAF-Test"] == "p"
    assert build_request("GET", "http://t/", "p", "useragent")["headers"]["User-Agent"] == "p"


def test_build_request_path():
    req = build_request("GET", "http://t/api", "../etc", "path")
    assert req["url"].endswith("/api/../etc")


def test_build_request_query_hpp_splits_payload_across_duplicate_params():
    req = build_request("GET", "http://t/api", "<script>alert(1)</script>", "query_hpp", "q")
    # same param name appears twice, each half reassembling to the full payload
    assert req["url"].count("q=") == 2
    from urllib.parse import parse_qsl, urlsplit
    pairs = [v for k, v in parse_qsl(urlsplit(req["url"]).query) if k == "q"]
    assert len(pairs) == 2
    assert "".join(pairs) == "<script>alert(1)</script>"


def test_build_request_json_dupkey_has_literal_duplicate_key_on_the_wire():
    req = build_request("GET", "http://t/api", 'x" OR "1"="1', "json_dupkey", "q")
    assert req["method"] == "POST"
    body = req["content"].decode("utf-8")
    # json.loads would collapse a duplicate key, so assert on the raw wire bytes
    assert body.count('"q"') == 2
    assert '"ok"' in body
    assert 'OR \\"1\\"=\\"1' in body
    assert req["headers"]["Content-Type"] == "application/json"


def test_block_confidence_high_on_learned_marker():
    sig = BlockSignature(block_regex="blocked by waf")
    resp = _resp(403, "Request blocked by WAF")
    assert classify(resp, sig) == Verdict.BLOCKED
    assert block_confidence(resp, sig) == "high"


def test_block_confidence_high_on_reset():
    sig = BlockSignature()
    resp = _resp(None, reset=True)
    assert block_confidence(resp, sig) == "high"


def test_block_confidence_high_on_default_marker():
    sig = BlockSignature()
    resp = _resp(200, "Access Denied - incident id 99")
    assert classify(resp, sig) == Verdict.BLOCKED
    assert block_confidence(resp, sig) == "high"


def test_block_confidence_low_on_bare_501_with_no_marker():
    # The PATCH-not-implemented case: status-only "block", no body evidence.
    sig = BlockSignature()
    resp = _resp(501, "")
    assert classify(resp, sig) == Verdict.BLOCKED
    assert block_confidence(resp, sig) == "low"


def test_block_confidence_low_on_bare_405_with_no_marker():
    sig = BlockSignature(block_status={403, 405})
    resp = _resp(405, "")
    assert classify(resp, sig) == Verdict.BLOCKED
    assert block_confidence(resp, sig) == "low"


def test_block_confidence_high_on_bare_403_with_no_marker():
    # 403 is NOT in the ambiguous set — a bare 403 is still the classic,
    # trustworthy WAF status even with no body marker.
    sig = BlockSignature()
    resp = _resp(403, "")
    assert block_confidence(resp, sig) == "high"
