"""Tests for the bounded genetic-algorithm-style adaptive search (adaptive.py).

No real network: a fake Engine whose `send()` classifies the literal wire
value exactly like examples/mock_waf_server.py does (block on a literal
substring) — a naive-but-real integration, not a model of what pass/fail
"should" be."""
import asyncio

import pytest

from waftest.adaptive import AdaptiveResult, _crossover, _fitness, _mutate_chain, adaptive_search
from waftest.classify import BlockSignature
from waftest.http_engine import ResponseRecord
from waftest.mutate.chains import MutationChain


class _FakeEngine:
    """Blocks any request whose X-WAF-Test header still contains the raw
    '<script' substring; everything else passes. Mirrors the mock server's
    naive literal-substring WAF so a chain that actually obfuscates the
    trigger (e.g. case_random/comment_split) can genuinely "pass"."""

    def __init__(self):
        self.calls = 0

    async def send(self, client, **req):
        self.calls += 1
        value = req["headers"]["X-WAF-Test"]
        blocked = "<script" in value
        status = 403 if blocked else 200
        return ResponseRecord(status=status, body_len=10 if blocked else 500,
                              body_snippet="blocked" if blocked else "ok", elapsed_ms=1.0)


def _sig():
    return BlockSignature(baseline_len=10)


def test_adaptive_search_finds_a_real_bypass_when_one_exists():
    engine = _FakeEngine()
    sig = _sig()
    tnames = ["xss_case_tags", "xss_comment_split", "case_random"]
    outcome = asyncio.run(adaptive_search(
        engine, client=None, method="GET", url="http://t/x",
        payload="<script>alert(1)</script>", point="header", param="q",
        base_headers={}, sig=sig, tnames=tnames,
        budget=60, population_size=6, generations=8, seed=1,
    ))
    assert outcome is not None
    assert outcome.found is True
    assert "<script" not in outcome.sent
    assert outcome.requests_used <= 60
    assert engine.calls == outcome.requests_used
    assert outcome.url == "http://t/x"  # header-point chains don't change the URL itself


def test_adaptive_search_respects_request_budget_when_no_bypass_possible():
    class _AlwaysBlockEngine:
        def __init__(self):
            self.calls = 0

        async def send(self, client, **req):
            self.calls += 1
            return ResponseRecord(status=403, body_len=10, body_snippet="blocked", elapsed_ms=1.0)

    engine = _AlwaysBlockEngine()
    outcome = asyncio.run(adaptive_search(
        engine, client=None, method="GET", url="http://t/x",
        payload="<script>alert(1)</script>", point="header", param="q",
        base_headers={}, sig=_sig(), tnames=["xss_case_tags", "case_random"],
        budget=10, population_size=4, generations=10, seed=2,
    ))
    assert outcome is not None
    assert outcome.found is False
    assert outcome.requests_used <= 10
    assert engine.calls <= 10


def test_adaptive_search_returns_none_with_zero_budget():
    outcome = asyncio.run(adaptive_search(
        _FakeEngine(), client=None, method="GET", url="http://t/x",
        payload="<script>", point="header", param="q", base_headers={},
        sig=_sig(), tnames=["xss_case_tags"], budget=0,
    ))
    assert outcome is None


def test_adaptive_search_returns_none_with_no_transforms():
    outcome = asyncio.run(adaptive_search(
        _FakeEngine(), client=None, method="GET", url="http://t/x",
        payload="<script>", point="header", param="q", base_headers={},
        sig=_sig(), tnames=[], budget=20,
    ))
    assert outcome is None


def test_fitness_prefers_lower_anomaly_score_when_header_present():
    sig = _sig()
    low_score_resp = ResponseRecord(status=403, body_len=10, body_snippet="blocked", elapsed_ms=1.0,
                                    headers={"x-modsecurity-anomaly-score": "2"})
    high_score_resp = ResponseRecord(status=403, body_len=10, body_snippet="blocked", elapsed_ms=1.0,
                                     headers={"x-modsecurity-anomaly-score": "8"})
    low = _fitness(low_score_resp, sig, anomaly_header="X-ModSecurity-Anomaly-Score")
    high = _fitness(high_score_resp, sig, anomaly_header="X-ModSecurity-Anomaly-Score")
    assert low > high


def test_fitness_falls_back_to_baseline_deviation_without_oracle_header():
    sig = _sig()
    resp = ResponseRecord(status=403, body_len=50, body_snippet="x", elapsed_ms=1.0, headers={})
    # no anomaly header present even though one was requested -> falls back,
    # must not raise and must not be the PASSED/-1 special cases
    v = _fitness(resp, sig, anomaly_header="X-ModSecurity-Anomaly-Score")
    assert 0.0 <= v <= 1.0


def test_crossover_combines_parent_transforms():
    a = MutationChain(transforms=("t1", "t2"), encoder="plain")
    b = MutationChain(transforms=("t3",), encoder="url")
    import random
    rng = random.Random(0)
    child = _crossover(a, b, rng, max_transforms=3)
    assert set(child.transforms) <= {"t1", "t2", "t3"}
    assert child.encoder in ("plain", "url")


def test_mutate_chain_changes_something():
    import random
    chain = MutationChain(transforms=("t1",), encoder="plain")
    rng = random.Random(0)
    mutated = [_mutate_chain(chain, ["t1", "t2", "t3"], ["plain", "url"], rng) for _ in range(10)]
    assert any(m != chain for m in mutated)


def test_run_bypass_populates_finding_url_end_to_end():
    """A professional report needs to say WHICH endpoint a finding hit, not
    just the base target — this locks in that Finding.url is actually wired
    through run_bypass for both unmutated and mutation-chain findings."""
    import httpx

    from waftest.bypass import run_bypass

    class _QueryEngine:
        """Blocks any query containing the literal '<script' substring —
        mutation chains that break up that substring bypass it."""
        def client(self, base_headers=None):
            return httpx.AsyncClient()

        async def send(self, client, **req):
            blocked = "<script" in req["url"]
            return ResponseRecord(status=403 if blocked else 200,
                                  body_len=10 if blocked else 500,
                                  body_snippet="blocked" if blocked else "ok", elapsed_ms=1.0)

    run = asyncio.run(run_bypass(
        _QueryEngine(), target="http://t/api/widgets", categories=["xss"], sig=_sig(),
        points=["query"], depth=2, encoders=["plain", "url"], max_chains=20,
        limit=1, learn=False,
    ))
    findings = run.all_findings
    assert findings, "expected at least one bypass finding for this setup"
    for f in findings:
        assert f.url, "Finding.url must be populated, not left blank"
        assert f.url.startswith("http://t/api/widgets?")


def test_run_bypass_reports_the_actual_upgraded_method_not_the_requested_one():
    """build_request silently upgrades GET->POST for body-shaped points
    (body_json/body_form/json_nested/...). Finding.method must reflect
    what was ACTUALLY sent, never the method the caller originally asked
    for -- otherwise every report lies about the method for 18 of the 28
    injection points."""
    import httpx

    from waftest.bypass import run_bypass

    class _AlwaysBlockEngine:
        def client(self, base_headers=None):
            return httpx.AsyncClient()

        async def send(self, client, **req):
            return ResponseRecord(status=403, body_len=10, body_snippet="blocked", elapsed_ms=1.0)

    run = asyncio.run(run_bypass(
        _AlwaysBlockEngine(), target="http://t/api/widgets", categories=["xss"], sig=_sig(),
        method="GET", points=["body_json"], depth=0, encoders=["plain"], max_chains=5,
        limit=1, learn=False,
    ))
    # Blocked baseline with no surviving mutation chains -> unresolved, no
    # findings. Re-run with a passthrough engine to force an unmutated_pass
    # finding and check ITS method instead.
    class _AlwaysPassEngine:
        def client(self, base_headers=None):
            return httpx.AsyncClient()

        async def send(self, client, **req):
            return ResponseRecord(status=200, body_len=500, body_snippet="ok", elapsed_ms=1.0)

    run2 = asyncio.run(run_bypass(
        _AlwaysPassEngine(), target="http://t/api/widgets", categories=["xss"], sig=_sig(),
        method="GET", points=["body_json"], depth=0, encoders=["plain"], max_chains=5,
        limit=1, learn=False,
    ))
    findings = run2.all_findings
    assert findings, "expected an unmutated_pass finding for an always-passing WAF"
    for f in findings:
        assert f.point == "body_json"
        assert f.method == "POST", (
            f"body_json silently upgrades GET->POST in build_request; "
            f"Finding.method must say POST, not {f.method!r}"
        )
