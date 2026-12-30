"""Bypass discovery engine — the core of waftest.

For each base payload that the WAF *blocks*, systematically apply mutation
chains until one *passes*. Each pass is a finding that names the exact recipe
and injection point, with a reproducible request, so the WAF owner can patch
the rule. A base payload that passes un-mutated is an even stronger finding
(the WAF never caught it at all).
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .adaptive import adaptive_search
from .chain_stats import DEFAULT_STATS_PATH, load_stats, rank_chains, record_success, save_stats
from .classify import BlockSignature, Verdict, classify, response_tag
from .corpus import load_category
from .http_engine import Engine, ResponseRecord, build_request
from .mutate.chains import MutationChain, _transforms_for, build_chains


@dataclass
class Finding:
    category: str
    payload: str              # base payload
    point: str                # injection point
    kind: str                 # "unmutated_pass" | "mutation_bypass"
    chain: str                # recipe description ("plain" for unmutated)
    sent: str                 # the actual string placed in the request
    status: Optional[int]
    verdict: str
    body_len: int
    param: str
    method: str = "GET"       # the HTTP method this finding was produced with (see --methods sweep)
    tag: Optional[str] = None  # "challenge" | "rate_limited" | None — see classify.response_tag
    url: str = ""              # the exact request URL this finding was produced against (includes
                                # the query string for query/path-based points) — so a report reader
                                # never has to reverse-engineer the endpoint out of the curl repro

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["sent"] = self.sent[:300]
        d["payload"] = self.payload[:300]
        return d


@dataclass
class CategoryResult:
    category: str
    total_payloads: int = 0
    trials: int = 0                  # payload x injection-point attempts
    blocked_baseline: int = 0        # trials the WAF blocked raw
    unmutated_passes: int = 0        # trials that passed raw (missed outright)
    mutation_bypasses: int = 0       # blocked trials defeated by a mutation
    unresolved: int = 0              # trials with no clear verdict
    requests_sent: int = 0
    findings: List[Finding] = field(default_factory=list)

    @property
    def protection_rate(self) -> float:
        """Share of resolved trials the WAF ultimately stopped (no bypass)."""
        resolved = self.trials - self.unresolved
        if resolved <= 0:
            return 0.0
        defeated = self.unmutated_passes + self.mutation_bypasses
        return round(100.0 * (resolved - defeated) / resolved, 1)

    @property
    def false_negative_count(self) -> int:
        """Every malicious request that got through — raw or via a mutation."""
        return self.unmutated_passes + self.mutation_bypasses

    @property
    def false_negative_rate(self) -> float:
        resolved = self.trials - self.unresolved
        return round(100.0 * self.false_negative_count / resolved, 1) if resolved else 0.0


@dataclass
class BypassRun:
    target: str
    signature_summary: dict
    categories: Dict[str, CategoryResult] = field(default_factory=dict)
    total_requests: int = 0

    @property
    def all_findings(self) -> List[Finding]:
        out: List[Finding] = []
        for c in self.categories.values():
            out.extend(c.findings)
        return out

    @property
    def false_negative_count(self) -> int:
        """Every malicious request that got through, across all categories —
        each one is also in all_findings with the exact payload/chain/curl
        repro that produced it."""
        return sum(c.false_negative_count for c in self.categories.values())

    @property
    def false_negative_rate(self) -> float:
        trials = sum(c.trials for c in self.categories.values())
        unresolved = sum(c.unresolved for c in self.categories.values())
        resolved = trials - unresolved
        return round(100.0 * self.false_negative_count / resolved, 1) if resolved else 0.0


class _Counter:
    def __init__(self) -> None:
        self.n = 0

    def inc(self) -> None:
        self.n += 1


async def _probe_point(
    engine: Engine,
    client,
    method: str,
    url: str,
    payload: str,
    point: str,
    param: str,
    base_headers: Optional[dict],
    sig: BlockSignature,
    counter: _Counter,
) -> Tuple[str, str, ResponseRecord]:
    req = build_request(method, url, payload, point, param, base_headers)
    resp = await engine.send(client, **req)
    counter.inc()
    return req["url"], req["method"], resp


async def _handle_payload_point(
    engine, client, method, url, payload, point, param, base_headers, sig,
    category, chains, first_only, counter, result: CategoryResult, lock: asyncio.Lock,
    stats: Optional[Dict[str, Dict[str, int]]] = None, adaptive_budget: int = 0,
    anomaly_header: Optional[str] = None,
):
    # 1. Baseline: does the WAF block this payload raw at this point?
    # NOTE: build_request can silently upgrade GET -> POST for body-shaped
    # points (body_json/body_form/json_nested/...) — always report the
    # ACTUAL method sent (req["method"]), never the method the caller asked
    # for, so console/JSON/HTML/SARIF output never claims a request was a
    # GET when it was really a POST.
    base_url, base_method, base_resp = await _probe_point(
        engine, client, method, url, payload, point, param, base_headers, sig, counter
    )
    base_verdict = classify(base_resp, sig)

    async with lock:
        result.trials += 1

    if base_verdict == Verdict.PASSED:
        async with lock:
            result.unmutated_passes += 1
            result.findings.append(Finding(
                category=category, payload=payload, point=point,
                kind="unmutated_pass", chain="plain", sent=payload,
                status=base_resp.status, verdict=base_verdict.value,
                body_len=base_resp.body_len, param=param,
                method=base_method, tag=response_tag(base_resp), url=base_url,
            ))
        return  # already a bypass; no need to mutate

    if base_verdict != Verdict.BLOCKED:
        async with lock:
            result.unresolved += 1
        return  # unresolved baseline — skip mutating to avoid noise

    async with lock:
        result.blocked_baseline += 1

    # 2. Blocked raw -> try mutation chains.
    found_bypass = False
    for chain in chains:
        if chain.transforms == () and chain.encoder == "plain":
            continue  # identical to baseline we already sent
        sent = chain.apply(payload)
        req = build_request(method, url, sent, point, param, base_headers)
        resp = await engine.send(client, **req)
        counter.inc()
        if classify(resp, sig) == Verdict.PASSED:
            found_bypass = True
            async with lock:
                result.mutation_bypasses += 1
                result.findings.append(Finding(
                    category=category, payload=payload, point=point,
                    kind="mutation_bypass", chain=chain.describe(), sent=sent,
                    status=resp.status, verdict="passed",
                    body_len=resp.body_len, param=param,
                    method=req["method"], tag=response_tag(resp), url=req["url"],
                ))
                if stats is not None:
                    record_success(stats, category, chain)
            if first_only:
                return

    if found_bypass:
        return  # --all-chains found at least one; adaptive search would be redundant

    # 3. The systematic chain battery found nothing -> optionally fall back
    # to a bounded, budget-capped adaptive/genetic local search (--adaptive-
    # budget). See adaptive.py: inspired by, but NOT a reimplementation of,
    # WAFUzz/Ouroboros/WAFBooster's published search-driven approaches —
    # docs/RESEARCH_AND_ROADMAP.md §15.
    if adaptive_budget > 0:
        tnames = _transforms_for(category)
        outcome = await adaptive_search(
            engine, client, method, url, payload, point, param, base_headers, sig,
            tnames, budget=adaptive_budget, anomaly_header=anomaly_header,
        )
        counter.n += outcome.requests_used if outcome else 0
        if outcome and outcome.found:
            async with lock:
                result.mutation_bypasses += 1
                result.findings.append(Finding(
                    category=category, payload=payload, point=point,
                    kind="mutation_bypass", chain=f"adaptive:{outcome.chain.describe()}",
                    sent=outcome.sent, status=outcome.resp.status, verdict="passed",
                    body_len=outcome.resp.body_len, param=param,
                    method=outcome.method, tag=response_tag(outcome.resp), url=outcome.url,
                ))
                if stats is not None:
                    record_success(stats, category, outcome.chain)


async def run_bypass(
    engine: Engine,
    target: str,
    categories: List[str],
    sig: BlockSignature,
    *,
    method: str = "GET",
    points: Optional[List[str]] = None,
    param: str = "q",
    base_headers: Optional[dict] = None,
    depth: int = 2,
    encoders: Optional[List[str]] = None,
    max_chains: Optional[int] = 60,
    limit: Optional[int] = None,
    first_only: bool = True,
    max_requests: Optional[int] = None,
    progress_cb=None,
    learn: bool = True,
    stats_path: str = DEFAULT_STATS_PATH,
    extra_transforms: Optional[List[str]] = None,
    adaptive_budget: int = 0,
    anomaly_header: Optional[str] = None,
) -> BypassRun:
    points = points or ["query", "body_json"]
    run = BypassRun(target=target, signature_summary=sig.to_dict())
    counter = _Counter()
    lock = asyncio.Lock()
    stats = load_stats(stats_path) if learn else None

    async with engine.client(base_headers) as client:
        for category in categories:
            cat = load_category(category)
            payloads = cat.payloads[:limit] if limit else cat.payloads
            chains = build_chains(category, depth=depth, encoders=encoders, max_chains=max_chains,
                                  extra_transforms=extra_transforms)
            if stats is not None:
                # Try historically-successful chains for this category first —
                # see chain_stats.py: a cheap, safe analogue of guided
                # mutational search (cf. WAF-A-MoLE) that never skips a chain,
                # only reorders which is tried first.
                chains = rank_chains(chains, category, stats)
            result = CategoryResult(category=category, total_payloads=len(payloads))
            start_n = counter.n

            tasks = []
            for payload in payloads:
                for point in points:
                    if max_requests and counter.n >= max_requests:
                        break
                    tasks.append(_handle_payload_point(
                        engine, client, method, url(target), payload, point, param,
                        base_headers, sig, category, chains, first_only, counter,
                        result, lock, stats, adaptive_budget, anomaly_header,
                    ))
            await asyncio.gather(*tasks)

            result.requests_sent = counter.n - start_n
            run.categories[category] = result
            if progress_cb:
                progress_cb(category, result)

    if stats is not None:
        save_stats(stats, stats_path)
    run.total_requests = counter.n
    return run


def url(target: str) -> str:
    return target
