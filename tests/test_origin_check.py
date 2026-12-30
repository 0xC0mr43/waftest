"""Tests for the origin-IP-exposure check (waftest/origin_check.py).

No real network: httpx.MockTransport stands in for both the "real target"
and "candidate IP" HTTP responses, and socket.gethostbyname is monkeypatched
for DNS so nothing here depends on live crt.sh/DNS/HTTP infrastructure.
"""
import socket

import httpx
import pytest

from waftest.origin_check import (
    OriginCandidate,
    discover_candidate_ips,
    run_origin_check,
    verify_candidate,
)


def test_candidate_score_is_zero_on_error():
    c = OriginCandidate(source="s", ip="1.2.3.4", error="ConnectError: refused")
    assert c.score == 0.0
    assert c.likely_origin is False


def test_candidate_score_weights_page_similarity_more_than_headers():
    identical = OriginCandidate(source="s", ip="1.2.3.4", page_similarity=1.0, header_similarity=1.0)
    assert identical.score == 1.0
    assert identical.likely_origin is True

    only_headers_match = OriginCandidate(source="s", ip="1.2.3.4", page_similarity=0.0, header_similarity=1.0)
    assert only_headers_match.score == pytest.approx(0.2)
    assert only_headers_match.likely_origin is False

    mostly_page_match = OriginCandidate(source="s", ip="1.2.3.4", page_similarity=0.9, header_similarity=0.0)
    assert mostly_page_match.score == pytest.approx(0.72)
    assert mostly_page_match.likely_origin is True


def test_verify_candidate_sends_real_host_header_to_the_ip():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["host"] = request.headers.get("host")
        captured["url"] = str(request.url)
        return httpx.Response(200, text="<html>same site</html>", headers={"Server": "nginx"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    real_resp = httpx.Response(200, text="<html>same site</html>", headers={"Server": "nginx"})

    cand = verify_candidate(client, real_resp, "crt.sh:direct.example.com", "example.com", "203.0.113.5", "/")
    assert captured["host"] == "example.com"
    assert "203.0.113.5" in captured["url"]
    assert cand.page_similarity == 1.0
    assert cand.header_similarity == 1.0
    assert cand.likely_origin is True


def test_verify_candidate_low_similarity_for_a_different_server():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="completely different unrelated content here",
                              headers={"Server": "Apache"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    real_resp = httpx.Response(200, text="<html>same site</html>", headers={"Server": "nginx"})

    cand = verify_candidate(client, real_resp, "user-supplied", "example.com", "198.51.100.9", "/")
    assert cand.page_similarity < 0.5
    assert cand.likely_origin is False


def test_verify_candidate_handles_unreachable_ip_gracefully():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    real_resp = httpx.Response(200, text="x")

    cand = verify_candidate(client, real_resp, "user-supplied", "example.com", "192.0.2.1", "/")
    assert cand.error is not None
    assert cand.score == 0.0


def test_verify_candidate_ignores_volatile_headers():
    """Date/Content-Length/request-ID-style headers legitimately differ
    request-to-request even against the SAME real origin -- comparing them
    would make an identical server look dissimilar to itself."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="same", headers={
            "Date": "Wed, 30 Dec 2026 23:59:59 GMT", "X-Request-Id": "abc-999",
            "Server": "nginx",
        })

    client = httpx.Client(transport=httpx.MockTransport(handler))
    real_resp = httpx.Response(200, text="same", headers={
        "Date": "Tue, 29 Dec 2026 00:00:00 GMT", "X-Request-Id": "xyz-111", "Server": "nginx",
    })

    cand = verify_candidate(client, real_resp, "user-supplied", "example.com", "203.0.113.9", "/")
    assert cand.header_similarity == 1.0  # only Server matters here; it matches


def test_discover_candidate_ips_excludes_the_targets_own_resolved_ip(monkeypatch):
    def fake_gethostbyname(host):
        if host == "example.com":
            return "1.1.1.1"       # the CDN's own IP -- not interesting
        if host == "direct.example.com":
            return "203.0.113.42"  # a real, exposed candidate
        raise OSError("no such host")

    monkeypatch.setattr(socket, "gethostbyname", fake_gethostbyname)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[{"name_value": "direct.example.com"}])

    client = httpx.Client(transport=httpx.MockTransport(handler))
    pairs = discover_candidate_ips("example.com", http_client=client)
    ips = {ip for _source, ip in pairs}
    assert "203.0.113.42" in ips
    assert "1.1.1.1" not in ips  # excluded: same as the target's own resolved IP


def test_discover_candidate_ips_swallows_crtsh_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("crt.sh unreachable")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    # must not raise even though crt.sh itself fails -- this is a best-
    # effort convenience, never a hard dependency
    pairs = discover_candidate_ips("example.invalid", http_client=client)
    assert isinstance(pairs, list)


def test_run_origin_check_reports_baseline_error_without_crashing():
    """If the real target itself can't be reached, the whole run should
    report that cleanly rather than raising."""
    run = run_origin_check("http://this-host-should-not-resolve.invalid/", discover=False)
    assert run.baseline_error is not None
    assert run.candidates == []


def test_write_origin_check_html_surfaces_baseline_error(tmp_path):
    """A user who only opens the HTML report must be able to tell the
    check never ran -- not see an empty, clean-looking 0-candidates table
    that reads as 'nothing suspicious found'."""
    from waftest.origin_check import OriginCheckRun
    from waftest.report import write_origin_check_html

    run = OriginCheckRun(target="http://unreachable.invalid/", hostname="unreachable.invalid",
                         baseline_error="ConnectError: name resolution failed")
    out = tmp_path / "origin.html"
    write_origin_check_html(run, str(out), {"target": run.target})
    html = out.read_text(encoding="utf-8")
    assert "did NOT run" in html
    assert "ConnectError" in html
    assert "0 candidate" not in html  # must not read as "ran clean, found nothing"


def test_write_origin_check_json_includes_baseline_error(tmp_path):
    import json as _json

    from waftest.origin_check import OriginCheckRun
    from waftest.report import write_origin_check_json

    run = OriginCheckRun(target="http://unreachable.invalid/", hostname="unreachable.invalid",
                         baseline_error="ConnectError: refused")
    out = tmp_path / "origin.json"
    write_origin_check_json(run, str(out), {"target": run.target})
    data = _json.loads(out.read_text(encoding="utf-8"))
    assert data["origin_check"]["baseline_error"] == "ConnectError: refused"
