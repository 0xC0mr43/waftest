"""Adaptive (genetic-algorithm-style) mutation search — a bounded,
budget-capped local search tried only when ``--adaptive-budget`` is set on
``bypass``, and only for a payload the systematic chain battery already
failed to bypass.

Why this exists: 2025-2026 research (WAFUzz — MCTS-guided grammar fuzzing,
PMLR 2025; Ouroboros — genetic-algorithm rule reconstruction + DQN/PPO
reinforcement learning, *Future Internet* 2026, DOI 10.3390/fi18030167;
WAFBooster — shadow-model-guided payload generation, IEEE TDSC 2025,
DOI 10.1109/TDSC.2024.3429271) all report materially higher real-WAF
bypass-discovery rates from search-driven/adaptive mutation than from a
static payload/transform corpus (see docs/RESEARCH_AND_ROADMAP.md §15 for
the full citations and verified figures).

This module is explicitly **not** a reimplementation of any of those papers'
methods — none of them trains a model here, and no claim is made that this
reproduces their reported bypass rates. Those papers train a shadow
classifier or an RL policy against the target first; `chain_stats.py`'s own
docstring already explains why waftest avoids that against a live black-box
WAF (it means thousands of requests). This is a much smaller, strictly
request-budgeted hill-climbing/GA *analogue*: a tiny population, a few
generations, a hard-capped number of extra requests, using the already-
learned block signature's baseline body length (`BlockSignature.baseline_len`,
set by `calibrate`) as a continuous fitness proxy in place of a trained model
— so a still-blocked response whose body differs more from the known
block-page baseline ranks as more "promising" than one that looks identical
to it, biasing which mutations get bred for the next generation instead of
enumerating the combinatorial chain space blindly.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from .classify import BlockSignature, Verdict, classify
from .http_engine import Engine, ResponseRecord, build_request
from .mutate.chains import MutationChain
from .mutate.encoders import ENCODERS


def _fitness(resp: ResponseRecord, sig: BlockSignature, anomaly_header: Optional[str] = None) -> float:
    """Higher = more promising. The caller checks PASSED separately and
    stops immediately on it; this only ranks still-blocked/unresolved
    candidates against each other so breeding has a signal to climb.

    When *anomaly_header* is given (``--target-modsecurity``/
    ``--anomaly-header``), a lower anomaly score is a direct, far stronger
    fitness oracle than the body-length-deviation proxy below — this is the
    one case where a true ModSec-AdvLearn-style (arXiv:2308.04964, IEEE TIFS
    2025) oracle-guided search applies cleanly to a black-box engagement: a
    self-hosted ModSecurity/CRS target configured to echo its own
    `tx.anomaly_score` back in a response header (e.g. via a debug/logging
    rule the target owner adds for this purpose). Without that header this
    falls back to the same baseline-deviation heuristic as before."""
    v = classify(resp, sig)
    if v == Verdict.PASSED:
        return 1.0
    if v == Verdict.UNRESOLVED or resp.error:
        return -1.0  # likely a wasted request (timeout/transport error) — discourage repeating
    if anomaly_header:
        raw = resp.headers.get(anomaly_header.lower())
        if raw is not None:
            try:
                score = float(raw)
            except (TypeError, ValueError):
                score = None
            if score is not None:
                # Lower anomaly score = closer to the pass threshold = more
                # promising. Normalize into (0, 1) without needing to know
                # the target's configured threshold (typically 5): any
                # monotonic decreasing function works since only the
                # RELATIVE ranking across this generation's population
                # matters, never an absolute score.
                return 1.0 / (1.0 + max(score, 0.0))
    if sig.baseline_len:
        return min(1.0, abs(resp.body_len - sig.baseline_len) / max(sig.baseline_len, 1))
    return 0.0


def _random_chain(tnames: Sequence[str], encoders: Sequence[str], rng: random.Random,
                   max_transforms: int = 3) -> MutationChain:
    k = rng.randint(0, min(max_transforms, len(tnames)))
    combo = tuple(rng.sample(list(tnames), k)) if k else ()
    return MutationChain(transforms=combo, encoder=rng.choice(list(encoders)))


def _mutate_chain(chain: MutationChain, tnames: Sequence[str], encoders: Sequence[str],
                  rng: random.Random, max_transforms: int = 3) -> MutationChain:
    transforms = list(chain.transforms)
    moves = ["add", "swap_encoder"] if not transforms else ["add", "remove", "swap_transform", "swap_encoder"]
    move = rng.choice(moves)
    if move == "add" and len(transforms) < max_transforms:
        candidates = [t for t in tnames if t not in transforms]
        if candidates:
            transforms.append(rng.choice(candidates))
    elif move == "remove" and transforms:
        transforms.pop(rng.randrange(len(transforms)))
    elif move == "swap_transform" and transforms:
        candidates = [t for t in tnames if t not in transforms]
        if candidates:
            transforms[rng.randrange(len(transforms))] = rng.choice(candidates)
    encoder = rng.choice(list(encoders)) if move == "swap_encoder" else chain.encoder
    return MutationChain(transforms=tuple(transforms), encoder=encoder)


def _crossover(a: MutationChain, b: MutationChain, rng: random.Random,
               max_transforms: int = 3) -> MutationChain:
    pool = list(dict.fromkeys(a.transforms + b.transforms))  # union, stable order
    k = min(len(pool), max_transforms)
    transforms = tuple(rng.sample(pool, k)) if pool else ()
    encoder = rng.choice((a.encoder, b.encoder))
    return MutationChain(transforms=transforms, encoder=encoder)


@dataclass
class AdaptiveResult:
    chain: MutationChain
    sent: str
    resp: ResponseRecord
    requests_used: int
    found: bool  # True only if this chain actually bypassed the WAF
    url: str = ""  # the exact request URL this candidate was sent to
    method: str = "GET"  # the ACTUAL method sent (build_request can upgrade GET->POST)


async def adaptive_search(
    engine: Engine,
    client,
    method: str,
    url: str,
    payload: str,
    point: str,
    param: str,
    base_headers: Optional[dict],
    sig: BlockSignature,
    tnames: Sequence[str],
    *,
    budget: int = 40,
    population_size: int = 6,
    generations: int = 6,
    seed: Optional[int] = None,
    anomaly_header: Optional[str] = None,
) -> Optional[AdaptiveResult]:
    """Bounded local search for a bypass of *payload* at *point*. Returns
    None only if *budget*/*tnames* leaves nothing to try; otherwise an
    AdaptiveResult — check `.found` for whether it actually bypassed (the
    best-ranked-but-still-blocked candidate is returned either way so the
    caller can see what got closest, even on failure)."""
    if budget <= 0 or not tnames:
        return None
    encoders = list(ENCODERS.keys())
    rng = random.Random(seed if seed is not None else (hash((payload, point)) & 0xFFFFFFFF))

    async def probe(chain: MutationChain):
        sent = chain.apply(payload)
        req = build_request(method, url, sent, point, param, base_headers)
        resp = await engine.send(client, **req)
        return sent, resp, req["url"], req["method"]

    population = [_random_chain(tnames, encoders, rng) for _ in range(population_size)]
    used = 0
    ranked: List[Tuple[float, MutationChain, str, ResponseRecord, str, str]] = []

    for _gen in range(generations):
        scored = []
        for chain in population:
            if used >= budget:
                break
            sent, resp, req_url, req_method = await probe(chain)
            used += 1
            if classify(resp, sig) == Verdict.PASSED:
                return AdaptiveResult(chain=chain, sent=sent, resp=resp, requests_used=used,
                                      found=True, url=req_url, method=req_method)
            scored.append((_fitness(resp, sig, anomaly_header), chain, sent, resp, req_url, req_method))
        ranked = sorted(scored + ranked, key=lambda t: t[0], reverse=True)[:population_size]
        if used >= budget or not ranked:
            break
        parents = [c for _, c, _, _, _, _ in ranked]
        next_gen = list(parents[: max(1, population_size // 3)])  # elitism
        while len(next_gen) < population_size:
            a, b = rng.choice(parents), rng.choice(parents)
            child = _crossover(a, b, rng)
            if rng.random() < 0.5:
                child = _mutate_chain(child, tnames, encoders, rng)
            next_gen.append(child)
        population = next_gen

    if ranked:
        _, chain, sent, resp, req_url, req_method = ranked[0]
        return AdaptiveResult(chain=chain, sent=sent, resp=resp, requests_used=used,
                              found=False, url=req_url, method=req_method)
    return None
