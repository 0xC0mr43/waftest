"""Response classifier — decide blocked / passed / unresolved.

The classifier is driven by a :class:`BlockSignature` that is either supplied
by the user (``--block-status`` / ``--block-regex``) or learned automatically
by :mod:`waftest.calibrate`. Keeping the signature as data (not hard-coded)
is what lets waftest work against *any* project's WAF.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Set

from .http_engine import ResponseRecord


class Verdict(str, Enum):
    BLOCKED = "blocked"
    PASSED = "passed"
    UNRESOLVED = "unresolved"


@dataclass
class BlockSignature:
    block_status: Set[int] = field(default_factory=lambda: {403, 406, 429, 501, 503})
    pass_status: Set[int] = field(default_factory=lambda: {200, 201, 204, 301, 302, 400, 404})
    block_regex: Optional[str] = None          # body pattern that means "blocked"
    reset_is_block: bool = True                # connection reset counts as a block
    baseline_len: Optional[int] = None         # typical passed-body length
    _compiled: Optional[re.Pattern] = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.block_regex:
            self._compiled = re.compile(self.block_regex, re.IGNORECASE | re.DOTALL)

    def to_dict(self) -> dict:
        return {
            "block_status": sorted(self.block_status),
            "pass_status": sorted(self.pass_status),
            "block_regex": self.block_regex,
            "reset_is_block": self.reset_is_block,
            "baseline_len": self.baseline_len,
        }


# Common WAF block-page markers used as a fallback regex when none is learned.
DEFAULT_BLOCK_MARKERS = re.compile(
    r"(access denied|request blocked|forbidden|not acceptable|"
    r"web application firewall|blocked by|security policy|incident id|"
    r"cloudflare|akamai|incapsula|mod_security|modsecurity|the requested url "
    r"was rejected|your request has been blocked|support id)",
    re.IGNORECASE,
)


def classify(resp: ResponseRecord, sig: BlockSignature) -> Verdict:
    if resp.reset:
        return Verdict.BLOCKED if sig.reset_is_block else Verdict.UNRESOLVED
    if resp.error or resp.status is None:
        return Verdict.UNRESOLVED

    # Body regex is the strongest signal when available.
    if sig._compiled and sig._compiled.search(resp.body_snippet):
        return Verdict.BLOCKED

    if resp.status in sig.block_status:
        return Verdict.BLOCKED
    if resp.status in sig.pass_status:
        # Fallback marker check even on a 200 (some WAFs block with 200 + page).
        if DEFAULT_BLOCK_MARKERS.search(resp.body_snippet):
            return Verdict.BLOCKED
        return Verdict.PASSED

    return Verdict.UNRESOLVED
