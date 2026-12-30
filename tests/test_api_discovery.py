"""Tests for passive API-spec discovery (waftest/api_discovery.py).

No real network: httpx.MockTransport stands in for the target so nothing
here depends on live infrastructure.
"""
import httpx

from waftest.api_discovery import WELL_KNOWN_PATHS, discover_api_candidates


def test_discover_api_finds_a_published_openapi_spec():
    spec = {"openapi": "3.0.0", "paths": {"/x": {"get": {"responses": {"200": {}}}}}}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            return httpx.Response(200, json=spec, headers={"content-type": "application/json"})
        return httpx.Response(404, text="not found")

    run = discover_api_candidates("http://example.com/", transport=httpx.MockTransport(handler))

    assert len(run.spec_candidates) == 1
    assert run.spec_candidates[0].path == "/openapi.json"
    assert run.spec_candidates[0].looks_like_openapi_spec is True


def test_discover_api_reports_nothing_found_when_every_path_404s():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="not found")

    run = discover_api_candidates("http://example.com/", transport=httpx.MockTransport(handler))

    assert run.spec_candidates == []
    assert run.hits == []
    assert len(run.results) == len(WELL_KNOWN_PATHS)


def test_discover_api_does_not_misclassify_a_plain_html_200_as_a_spec():
    """robots.txt/an app's homepage commonly return 200 with ordinary text
    -- that's a 'hit' (reachable), but must NOT be misread as a spec."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>hello</html>", headers={"content-type": "text/html"})

    run = discover_api_candidates("http://example.com/", transport=httpx.MockTransport(handler))

    assert run.spec_candidates == []
    assert len(run.hits) == len(WELL_KNOWN_PATHS)  # all reachable, none are specs


def test_discover_api_swallows_connection_errors_per_path():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    run = discover_api_candidates("http://example.com/", transport=httpx.MockTransport(handler))

    assert all(r.error is not None for r in run.results)
    assert run.spec_candidates == []


def test_discover_api_only_checks_the_given_paths_when_overridden():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(404, text="not found")

    discover_api_candidates("http://example.com/", paths=["/only-this.json"],
                            transport=httpx.MockTransport(handler))
    assert calls == ["/only-this.json"]


def test_well_known_paths_cover_common_conventions():
    assert "/openapi.json" in WELL_KNOWN_PATHS
    assert "/swagger.json" in WELL_KNOWN_PATHS
    assert "/robots.txt" in WELL_KNOWN_PATHS
