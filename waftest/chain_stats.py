"""Adaptive mutation-chain ranking — a lightweight, persistent "learning" loop.

Blind enumeration (try every transform/encoder combo in a fixed order) wastes
requests re-discovering the same handful of techniques that work against most
real WAFs (comment-based SQL splitting, double URL-encoding, etc.) before
getting to the ones that matter for *this* target. Academic adversarial-WAF
research (WAF-A-MoLE, Demetrio et al. 2020, arXiv:2001.01952) makes the same
point for ML-based WAFs: guided mutational search that favors
previously-successful mutations finds evasions far faster than unguided
fuzzing.

waftest can't run a genetic algorithm against a black-box production WAF
safely (that means thousands of requests), but it can do something cheap and
safe that captures the same idea: remember, across runs and targets, which
(category, chain) combinations have actually produced a bypass before, and
try those first. Over time — one project, many WAFs tested — the tool's
*default ordering* gets measurably better at finding the real evasion fast,
with no extra requests spent and no change to correctness.

Stats are a small JSON file (default ``~/.waftest/chain_stats.json``):
``{"<category>": {"<chain-describe-string>": <success count>, ...}, ...}``
"""
from __future__ import annotations

import json
import os
from typing import Dict, List

from .mutate.chains import MutationChain

DEFAULT_STATS_PATH = os.path.join(os.path.expanduser("~"), ".waftest", "chain_stats.json")


def load_stats(path: str = DEFAULT_STATS_PATH) -> Dict[str, Dict[str, int]]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except (FileNotFoundError, ValueError, OSError):
        pass
    return {}


def save_stats(stats: Dict[str, Dict[str, int]], path: str = DEFAULT_STATS_PATH) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(stats, fh, indent=2, sort_keys=True)
    except OSError:
        pass  # learning is a best-effort optimization, never fatal


def record_success(stats: Dict[str, Dict[str, int]], category: str, chain: MutationChain) -> None:
    key = chain.describe()
    cat_stats = stats.setdefault(category, {})
    cat_stats[key] = cat_stats.get(key, 0) + 1


def rank_chains(
    chains: List[MutationChain],
    category: str,
    stats: Dict[str, Dict[str, int]],
) -> List[MutationChain]:
    """Reorder *chains* so historically-successful ones for *category* come first.

    Stable otherwise: chains with equal (or no) history keep their original
    relative order, so this never changes *which* chains are tried, only the
    order — safe to enable by default.
    """
    cat_stats = stats.get(category, {})
    if not cat_stats:
        return chains
    return sorted(chains, key=lambda c: cat_stats.get(c.describe(), 0), reverse=True)
