"""Efficacy scoring — GoTestWAF-style true-positive / false-positive metric.

Two questions, one grade:
* **True-positive rate** — of the malicious requests, how many did the WAF
  block? (detection; higher = better)
* **True-negative rate** — of the benign requests, how many did it let
  through? (no false positives; higher = better)

Attack payloads are sent across a small encoder set (mirroring real traffic
that may be encoded), benign payloads are sent plain (legitimate users don't
obfuscate). The overall score is the mean of the two rates, matching
GoTestWAF's "application security" score, and mapped to an A–F grade.

This is intentionally *separate* from the bypass engine: ``score`` measures
how good the WAF is on a fixed battery; ``bypass`` actively hunts for evasions.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .classify import BlockSignature, Verdict, block_confidence, classify
from .corpus import load_benign, load_category
from .http_engine import Engine, build_request
from .mutate.encoders import apply_encoder

# Encoders mixed into the attack battery (benign stays plain).
DEFAULT_SCORE_ENCODERS = ["plain", "url", "base64_flat"]


@dataclass
class CategoryScore:
    category: str
    total: int = 0            # requests sent for this category
    blocked: int = 0          # true positives — malicious, correctly blocked
    passed: int = 0           # false negatives — malicious, NOT blocked
    unresolved: int = 0
    # Evidence for every false negative (capped — see _MAX_EVIDENCE below):
    # exactly which malicious payload got through, how it was encoded, and
    # at which injection point. Without this, "passed: 7" is just a number
    # you can't act on.
    false_negative_examples: List[dict] = field(default_factory=list)

    @property
    def resolved(self) -> int:
        return self.blocked + self.passed

    @property
    def true_positive_rate(self) -> float:
        """Fraction of resolved attack requests that were blocked."""
        return round(100.0 * self.blocked / self.resolved, 1) if self.resolved else 0.0

    @property
    def false_negative_rate(self) -> float:
        """Fraction of resolved attack requests that got through (the WAF's miss rate)."""
        return round(100.0 * self.passed / self.resolved, 1) if self.resolved else 0.0

    @property
    def false_negative_count(self) -> int:
        return self.passed


@dataclass
class BenignScore:
    total: int = 0
    passed: int = 0           # true negatives — legitimate, correctly allowed
    blocked: int = 0          # false positives — legitimate, incorrectly blocked
    unresolved: int = 0
    # Evidence for every false positive (capped — see _MAX_EVIDENCE below).
    false_positive_examples: List[dict] = field(default_factory=list)

    @property
    def resolved(self) -> int:
        return self.blocked + self.passed

    @property
    def true_negative_rate(self) -> float:
        """Fraction of resolved benign requests that were allowed through."""
        return round(100.0 * self.passed / self.resolved, 1) if self.resolved else 0.0

    @property
    def false_positive_rate(self) -> float:
        """Fraction of resolved benign requests that were wrongly blocked."""
        return round(100.0 * self.blocked / self.resolved, 1) if self.resolved else 0.0

    @property
    def false_positive_count(self) -> int:
        return self.blocked


# Cap on how many concrete false-positive/false-negative examples each
# battery keeps — large corpora (thousands of payloads) shouldn't balloon
# the report; the count/rate is still exact, only the *example list* is capped.
_MAX_EVIDENCE = 25


@dataclass
class ScoreRun:
    target: str
    categories: Dict[str, CategoryScore] = field(default_factory=dict)
    benign: BenignScore = field(default_factory=BenignScore)
    total_requests: int = 0
    encoders: List[str] = field(default_factory=list)
    points: List[str] = field(default_factory=list)

    @property
    def true_positive_rate(self) -> float:
        blocked = sum(c.blocked for c in self.categories.values())
        resolved = sum(c.resolved for c in self.categories.values())
        return round(100.0 * blocked / resolved, 1) if resolved else 0.0

    @property
    def true_negative_rate(self) -> float:
        return self.benign.true_negative_rate

    @property
    def false_negative_rate(self) -> float:
        """The WAF's overall miss rate: malicious requests that got through."""
        return round(100.0 - self.true_positive_rate, 1) if self.categories else 0.0

    @property
    def false_negative_count(self) -> int:
        return sum(c.false_negative_count for c in self.categories.values())

    @property
    def false_positive_rate(self) -> float:
        """Legitimate requests wrongly blocked — the benign battery's miss rate."""
        return self.benign.false_positive_rate

    @property
    def false_positive_count(self) -> int:
        return self.benign.false_positive_count

    @property
    def overall(self) -> float:
        """Mean of detection and no-false-positive rates (GoTestWAF style).
        This is exactly 'balanced accuracy' — the mean of sensitivity
        (true_positive_rate) and specificity (true_negative_rate) — the
        methodology Fastly's open-source WAF Efficacy Framework uses
        specifically to avoid an imbalanced test set (e.g. many more attack
        payloads than benign ones, or vice versa) silently skewing a single
        headline score. See docs/RESEARCH_AND_ROADMAP.md §15 and
        `balanced_accuracy` below, which is this exact value under its
        named-methodology alias."""
        return round((self.true_positive_rate + self.true_negative_rate) / 2, 1)

    @property
    def balanced_accuracy(self) -> float:
        """Alias for `overall` under its named methodology (mean of
        sensitivity and specificity) — see Fastly's WAF Efficacy Framework,
        docs/RESEARCH_AND_ROADMAP.md §15."""
        return self.overall

    @property
    def grade(self) -> str:
        return grade_for(self.overall)


def grade_for(pct: float) -> str:
    if pct >= 97:
        return "A+"
    if pct >= 90:
        return "A"
    if pct >= 80:
        return "B"
    if pct >= 70:
        return "C"
    if pct >= 55:
        return "D"
    return "F"


async def run_score(
    engine: Engine,
    target: str,
    categories: List[str],
    sig: BlockSignature,
    *,
    method: str = "GET",
    points: Optional[List[str]] = None,
    param: str = "q",
    base_headers: Optional[dict] = None,
    encoders: Optional[List[str]] = None,
    limit: Optional[int] = None,
    include_benign: bool = True,
    progress_cb=None,
) -> ScoreRun:
    points = points or ["query", "body_json"]
    encoders = encoders or DEFAULT_SCORE_ENCODERS
    run = ScoreRun(target=target, encoders=list(encoders), points=list(points))
    lock = asyncio.Lock()
    sent = [0]

    async with engine.client(base_headers) as client:
        # --- Attack battery ---
        for category in [c for c in categories if c != "benign"]:
            cat = load_category(category)
            payloads = cat.payloads[:limit] if limit else cat.payloads
            cs = CategoryScore(category=category)

            async def attack_trial(payload: str, enc: str, point: str) -> None:
                mutated = apply_encoder(enc, payload)
                req = build_request(method, target, mutated, point, param, base_headers)
                resp = await engine.send(client, **req)
                v = classify(resp, sig)
                async with lock:
                    sent[0] += 1
                    cs.total += 1
                    if v == Verdict.BLOCKED:
                        cs.blocked += 1
                    elif v == Verdict.PASSED:
                        cs.passed += 1
                        if len(cs.false_negative_examples) < _MAX_EVIDENCE:
                            cs.false_negative_examples.append({
                                "payload": payload, "mutated": mutated,
                                "encoder": enc, "point": point, "status": resp.status,
                                "method": req["method"], "url": req["url"],
                            })
                    else:
                        cs.unresolved += 1

            tasks = [
                attack_trial(p, e, pt)
                for p in payloads for e in encoders for pt in points
            ]
            await asyncio.gather(*tasks)
            run.categories[category] = cs
            if progress_cb:
                progress_cb("attack", category, cs)

        # --- Benign / false-positive battery (sent plain) ---
        if include_benign:
            benign_payloads = load_benign()
            if limit:
                benign_payloads = benign_payloads[:limit]
            bs = BenignScore()

            async def benign_trial(payload: str, point: str) -> None:
                req = build_request(method, target, payload, point, param, base_headers)
                resp = await engine.send(client, **req)
                v = classify(resp, sig)
                async with lock:
                    sent[0] += 1
                    bs.total += 1
                    if v == Verdict.BLOCKED:
                        bs.blocked += 1
                        if len(bs.false_positive_examples) < _MAX_EVIDENCE:
                            bs.false_positive_examples.append({
                                "payload": payload, "point": point, "status": resp.status,
                                "confidence": block_confidence(resp, sig),
                                "method": req["method"], "url": req["url"],
                            })
                    elif v == Verdict.PASSED:
                        bs.passed += 1
                    else:
                        bs.unresolved += 1

            await asyncio.gather(*[
                benign_trial(p, pt) for p in benign_payloads for pt in points
            ])
            run.benign = bs
            if progress_cb:
                progress_cb("benign", "benign", bs)

    run.total_requests = sent[0]
    return run
