"""Tests for the WAF signature table (pure logic, no network)."""
from waftest.fingerprint import PLATFORM_SIGNATURES, SIGNATURES, _match


def test_cloudflare_matches_on_server_and_cookie():
    hits = _match(SIGNATURES["Cloudflare"],
                  headers={"server": "cloudflare", "set-cookie": "__cf_bm=x; Path=/"},
                  body="")
    assert any("server" in h for h in hits)


def test_aws_waf_matches_on_header():
    hits = _match(SIGNATURES["AWS WAF / CloudFront"],
                  headers={"x-amzn-requestid": "abc123"}, body="")
    assert hits


def test_google_cloud_armor_matches_on_server_and_trace_header():
    hits = _match(SIGNATURES["Google Cloud Armor / GFE"],
                  headers={"server": "Google Frontend", "x-cloud-trace-context": "abc/1;o=1"},
                  body="")
    assert any(h.startswith("server~") for h in hits)
    assert any(h.startswith("header~") for h in hits)


def test_google_cloud_armor_matches_on_block_page_body():
    hits = _match(SIGNATURES["Google Cloud Armor / GFE"], headers={},
                  body="This request has been blocked by Google Cloud Armor.")
    assert any(h.startswith("body~") for h in hits)


def test_no_false_match_on_unrelated_headers():
    hits = _match(SIGNATURES["Google Cloud Armor / GFE"],
                  headers={"server": "nginx"}, body="hello world")
    assert hits == []


def test_every_signature_entry_has_at_least_one_signal():
    for name, signals in SIGNATURES.items():
        assert signals, name
        for key in signals:
            assert key in ("header", "server", "cookie", "body"), (name, key)


def test_vercel_platform_matches_on_header():
    hits = _match(PLATFORM_SIGNATURES["Vercel"], headers={"x-vercel-id": "iad1::abc"}, body="")
    assert hits


def test_kong_platform_matches_on_header():
    hits = _match(PLATFORM_SIGNATURES["Kong API Gateway"], headers={"x-kong-upstream-latency": "3"}, body="")
    assert hits


def test_every_platform_signature_entry_has_at_least_one_signal():
    for name, signals in PLATFORM_SIGNATURES.items():
        assert signals, name
        for key in signals:
            assert key in ("header", "server", "cookie", "body"), (name, key)
