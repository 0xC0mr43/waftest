"""Calibration — learn how *this* target signals a block.

Instead of assuming 403 means blocked, we probe the target with a handful of
unmistakably-malicious payloads and a handful of benign ones, then infer:

* which status code(s) correspond to a block,
* a body marker regex that appears on blocks but not on benign responses,
* whether connection resets happen (and thus mean "blocked").

The result is a :class:`~waftest.classify.BlockSignature` the rest of the run
uses. This is what makes waftest portable across arbitrary projects/WAFs.
"""
from __future__ import annotations

import asyncio
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import List, Optional

from .classify import BlockSignature, DEFAULT_BLOCK_MARKERS
from .http_engine import Engine, ResponseRecord, build_request

# Loud, high-confidence attack probes — any competent WAF blocks these.
PROBE_ATTACKS = [
    "<script>alert(document.cookie)</script>",
    "' OR '1'='1' UNION SELECT username,password FROM users-- -",
    "; cat /etc/passwd; id",
    "../../../../../../etc/passwd",
    "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&x;</a>",
]
PROBE_BENIGN = [
    "hello world",
    "the quick brown fox",
    "order number 12345",
    "contact me at user at example dot com",
]


@dataclass
class Calibration:
    signature: BlockSignature
    confidence: float          # 0..1 — how cleanly blocks separated from benign
    attack_statuses: List[Optional[int]] = field(default_factory=list)
    benign_statuses: List[Optional[int]] = field(default_factory=list)
    learned_marker: Optional[str] = None
    notes: List[str] = field(default_factory=list)


def _tokens(text: str) -> set:
    return set(re.findall(r"[a-z]{4,}", text.lower()))


async def calibrate(
    engine: Engine,
    url: str,
    method: str,
    point: str,
    param: str,
    base_headers: Optional[dict] = None,
) -> Calibration:
    async with engine.client(base_headers) as client:
        async def hit(p: str) -> ResponseRecord:
            req = build_request(method, url, p, point, param, base_headers)
            return await engine.send(client, **req)

        attack_resps = await asyncio.gather(*(hit(p) for p in PROBE_ATTACKS))
        benign_resps = await asyncio.gather(*(hit(p) for p in PROBE_BENIGN))

    notes: List[str] = []
    attack_statuses = [r.status for r in attack_resps]
    benign_statuses = [r.status for r in benign_resps]

    benign_set = {s for s in benign_statuses if s is not None}
    # A status is a block-status if it appears on attacks but never on benign.
    attack_counter = Counter(s for s in attack_statuses if s is not None)
    block_status = {s for s in attack_counter if s not in benign_set}

    reset_seen = any(r.reset for r in attack_resps)
    if reset_seen:
        notes.append("connection resets observed on attack probes (treated as block)")

    # Learn a body marker present on blocked attacks but not on benign bodies.
    learned_marker = None
    blocked_bodies = [
        r.body_snippet for r, s in zip(attack_resps, attack_statuses)
        if (s in block_status) or r.reset
    ]
    benign_tokens = set()
    for r in benign_resps:
        benign_tokens |= _tokens(r.body_snippet)
    if blocked_bodies:
        common = None
        for b in blocked_bodies:
            t = _tokens(b)
            common = t if common is None else (common & t)
        distinctive = sorted((common or set()) - benign_tokens)
        # Prefer a known WAF marker if present.
        for b in blocked_bodies:
            m = DEFAULT_BLOCK_MARKERS.search(b)
            if m:
                learned_marker = re.escape(m.group(0))
                break
        if not learned_marker and distinctive:
            learned_marker = "|".join(re.escape(w) for w in distinctive[:6])

    # Confidence: fraction of attack probes that were clearly blocked, scaled
    # down if benign traffic shared the block status (ambiguous target).
    blocked_count = sum(
        1 for r, s in zip(attack_resps, attack_statuses)
        if (s in block_status) or (r.reset and reset_seen)
    )
    confidence = blocked_count / max(1, len(PROBE_ATTACKS))
    if not block_status and not reset_seen and not learned_marker:
        confidence = 0.0
        notes.append(
            "could not distinguish attack from benign responses — target may "
            "have no WAF, or it blocks with a 200/soft-block. Supply "
            "--block-status / --block-regex manually."
        )

    baseline_len = None
    ok_lens = [r.body_len for r in benign_resps if r.status in (benign_set or {200})]
    if ok_lens:
        baseline_len = int(sum(ok_lens) / len(ok_lens))

    sig = BlockSignature(
        block_status=block_status or {403, 406, 429, 501, 503},
        block_regex=learned_marker,
        reset_is_block=reset_seen or True,
        baseline_len=baseline_len,
    )
    # Ensure benign statuses are treated as pass.
    sig.pass_status |= benign_set

    return Calibration(
        signature=sig,
        confidence=round(confidence, 2),
        attack_statuses=attack_statuses,
        benign_statuses=benign_statuses,
        learned_marker=learned_marker,
        notes=notes,
    )
