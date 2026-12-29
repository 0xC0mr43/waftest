"""Tests for the response classifier and request builder (no network)."""
from waftest.classify import BlockSignature, Verdict, block_confidence, classify, response_tag
from waftest.http_engine import ResponseRecord, build_request


def _resp(status=200, body="", reset=False, error=None, headers=None):
    return ResponseRecord(status=status, body_len=len(body), body_snippet=body,
                          elapsed_ms=1.0, reset=reset, error=error, headers=headers or {})


def test_response_tag_rate_limited_on_429():
    assert response_tag(_resp(429)) == "rate_limited"


def test_response_tag_challenge_on_cloudflare_js_challenge_body():
    body = "Checking your browser before accessing example.com... DDoS protection by Cloudflare"
    assert response_tag(_resp(200, body)) == "challenge"


def test_response_tag_challenge_on_cf_mitigated_header():
    assert response_tag(_resp(200, "", headers={"cf-mitigated": "challenge"})) == "challenge"


def test_response_tag_none_for_ordinary_response():
    assert response_tag(_resp(200, "ordinary content")) is None
    assert response_tag(_resp(403, "Request blocked by WAF")) is None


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


def test_build_request_multipart_charset_uses_exotic_charset_per_part():
    req = build_request("GET", "http://t/upload", "<script>x</script>", "multipart_charset", "file")
    assert req["method"] == "POST"
    body = req["content"].decode("utf-8")
    assert "charset=utf-7" in body
    assert "<script>x</script>" in body
    assert req["headers"]["Content-Type"].startswith("multipart/form-data; boundary=")


def test_build_request_body_gzip_decompresses_to_json_with_payload():
    import gzip as _gzip
    import json as _json
    req = build_request("GET", "http://t/api", "' OR 1=1--", "body_gzip", "q")
    assert req["method"] == "POST"
    assert req["headers"]["Content-Encoding"] == "gzip"
    decompressed = _gzip.decompress(req["content"])
    assert _json.loads(decompressed) == {"q": "' OR 1=1--"}


def test_build_request_x_original_url_keeps_path_benign_payload_in_header():
    req = build_request("GET", "http://t/", "/admin/delete-all", "header_x_original_url", "q")
    assert req["url"] == "http://t/"
    assert req["headers"]["X-Original-URL"] == "/admin/delete-all"


def test_build_request_x_rewrite_url_keeps_path_benign_payload_in_header():
    req = build_request("GET", "http://t/", "/admin/delete-all", "header_x_rewrite_url", "q")
    assert req["url"] == "http://t/"
    assert req["headers"]["X-Rewrite-URL"] == "/admin/delete-all"


def test_build_request_x_forwarded_host_carries_payload():
    req = build_request("GET", "http://t/", "evil.internal", "header_x_forwarded_host", "q")
    assert req["url"] == "http://t/"
    assert req["headers"]["X-Forwarded-Host"] == "evil.internal"


def test_build_request_body_gzip_mismatch_claims_gzip_but_body_is_plain():
    import gzip as _gzip
    import json as _json
    req = build_request("GET", "http://t/api", "' OR 1=1--", "body_gzip_mismatch", "q")
    assert req["method"] == "POST"
    assert req["headers"]["Content-Encoding"] == "gzip"
    assert _json.loads(req["content"]) == {"q": "' OR 1=1--"}
    import pytest as _pytest
    with _pytest.raises(Exception):
        _gzip.decompress(req["content"])


def test_build_request_header_method_override_is_literal_get_with_body():
    import json as _json
    req = build_request("POST", "http://t/api", "<script>x</script>", "header_method_override", "q")
    assert req["method"] == "GET"
    assert req["headers"]["X-HTTP-Method-Override"] == "POST"
    assert req["headers"]["X-Method-Override"] == "POST"
    assert _json.loads(req["content"]) == {"q": "<script>x</script>"}


def test_build_request_header_dup_content_type_sends_literal_duplicate_header():
    req = build_request("GET", "http://t/api", "' OR 1=1--", "header_dup_content_type", "q")
    assert req["method"] == "POST"
    ct_values = [v for k, v in req["headers"] if k == "Content-Type"]
    assert ct_values == ["text/plain", "application/json"]


def test_build_request_content_type_variant_uses_nonstandard_subtype():
    import json as _json
    req = build_request("GET", "http://t/api", "' OR 1=1--", "content_type_variant", "q")
    assert req["method"] == "POST"
    assert req["headers"]["Content-Type"] == "application/x-a-json"
    assert _json.loads(req["content"]) == {"q": "' OR 1=1--"}


def test_build_request_multipart_boundary_rfc2231_declares_extended_param():
    req = build_request("GET", "http://t/upload", "<script>x</script>", "multipart_boundary_rfc2231", "file")
    assert req["method"] == "POST"
    assert "boundary*=us-ascii''waftestRFC2231Boundary" in req["headers"]["Content-Type"]
    assert b"<script>x</script>" in req["content"]
    assert b"waftestRFC2231Boundary" in req["content"]


def test_build_request_body_quoted_printable_encodes_body():
    import json as _json
    import quopri as _quopri
    req = build_request("GET", "http://t/api", "1=1 OR a=a", "body_quoted_printable", "q")
    assert req["method"] == "POST"
    assert req["headers"]["Content-Transfer-Encoding"] == "quoted-printable"
    decoded = _quopri.decodestring(req["content"])
    assert _json.loads(decoded) == {"q": "1=1 OR a=a"}
    # quoted-printable escapes '=' itself (to "=3D"), so the raw wire bytes
    # don't contain a literal "1=1" for a byte-scanning WAF to match.
    assert b"1=1" not in req["content"]
    assert b"=3D" in req["content"]


def test_build_request_body_charset_utf7_urlencoded_shift_encodes_angle_brackets():
    req = build_request("GET", "http://t/api", "<script>alert(1)</script>", "body_charset_utf7_urlencoded", "q")
    assert req["method"] == "POST"
    assert req["headers"]["Content-Type"] == "application/x-www-form-urlencoded; charset=utf-7"
    body = req["content"].decode("ascii")
    assert "<script>" not in body
    assert "+ADw-script+AD4-" in body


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
