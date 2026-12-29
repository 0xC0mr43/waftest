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


# Status codes that are frequently just an unrelated application/transport
# condition (wrong HTTP method, routing miss, validation error, "not
# implemented") rather than a WAF decision. A block verdict that rests on
# ONE of these with no supporting body marker is real but low-confidence —
# exactly the ambiguity behind cases like a PATCH-only endpoint returning
# 501 Not Implemented on a backend that never saw the WAF at all. This
# matters most for `legit`: a "false positive" that is really a 405/501 is
# a bug report to the wrong team if reported as a WAF issue.
AMBIGUOUS_NON_WAF_STATUSES = {400, 404, 405, 415, 422, 501}


def block_confidence(resp: ResponseRecord, sig: BlockSignature) -> str:
    """'high' or 'low' confidence that a BLOCKED verdict is really a WAF.

    Only meaningful to call when :func:`classify` already returned
    ``Verdict.BLOCKED`` for *resp*. 'high' whenever a learned/known WAF body
    marker (or a connection reset) is present — that's strong, content-based
    evidence. 'low' when the only evidence is a status code that commonly
    means something unrelated to a WAF (see ``AMBIGUOUS_NON_WAF_STATUSES``).
    """
    if resp.reset:
        return "high"
    if sig._compiled and sig._compiled.search(resp.body_snippet or ""):
        return "high"
    if DEFAULT_BLOCK_MARKERS.search(resp.body_snippet or ""):
        return "high"
    if resp.status in AMBIGUOUS_NON_WAF_STATUSES:
        return "low"
    return "high"


# Interstitial JS/CAPTCHA challenge pages (Cloudflare "Just a moment...",
# Akamai Bot Manager, hCaptcha/reCAPTCHA/Turnstile, generic DDoS-protection
# splash pages) and 429 rate-limiting. Neither is a content-inspection block
# nor a clean pass: a tool's "PASSED" verdict on one is misleading (a real
# browser would be forced to solve a challenge first; a scripted/bypass
# client that gets a 200 on the *challenge page itself* never actually
# reached the target), and lumping a 429 in with "blocked" also misleads
# (that's capacity-based throttling, not a signature the payload tripped).
# Surfaced as a tag on findings/legit results, not folded into Verdict, so
# this never changes the meaning of BLOCKED/PASSED for existing reports.
CHALLENGE_MARKERS = re.compile(
    r"(checking your browser|cf-chl|cf_chl_opt|just a moment|attention required"
    r"|please wait while we verify|verifying you are human|enable javascript and "
    r"cookies|ddos protection by|hcaptcha|recaptcha|turnstile|px-captcha|"
    r"incident has been logged)",
    re.IGNORECASE,
)


def response_tag(resp: ResponseRecord) -> Optional[str]:
    """'challenge', 'rate_limited', or None — see CHALLENGE_MARKERS above."""
    if resp.status == 429:
        return "rate_limited"
    if CHALLENGE_MARKERS.search(resp.body_snippet or ""):
        return "challenge"
    headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
    if "cf-mitigated" in headers and "challenge" in headers.get("cf-mitigated", "").lower():
        return "challenge"
    return None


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
