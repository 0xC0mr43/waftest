"""Tests for the response classifier and request builder (no network)."""
from waftest.classify import BlockSignature, Verdict, classify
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
