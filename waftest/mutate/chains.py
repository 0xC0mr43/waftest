"""Chain builder — compose transforms + an encoder into mutation chains.

A :class:`MutationChain` is an ordered list of transform names followed by
exactly one encoder name (the encoder is applied last, since it changes the
wire representation). ``describe()`` yields the human-readable recipe that a
finding reports, e.g. ``comment_sql_inline -> case_random -> url``.

``build_chains`` enumerates chains for a category at a given *depth* (how many
transforms may be combined). Depth 0 = encoders only; depth 1 = single
transform + encoder; depth 2 = pairs of transforms + encoder; etc. Pairs are
where parser-confusion bypasses usually live, so depth 2 is the sweet spot.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import List, Optional, Sequence

from .encoders import ENCODERS, apply_encoder
from .transforms import RELEVANT, TRANSFORMS

# Encoders worth trying by default (plain first so a raw-but-transformed
# payload is tested before heavier encodings).
DEFAULT_ENCODERS = [
    "plain",
    "url",
    "url_double",
    "url_all",
    "html_dec",
    "html_hex",
    "unicode_js",
    "base64_flat",
    "utf16_overlong_url",
]


@dataclass(frozen=True)
class MutationChain:
    transforms: tuple = field(default_factory=tuple)
    encoder: str = "plain"

    def apply(self, payload: str) -> str:
        out = payload
        for t in self.transforms:
            out = TRANSFORMS[t](out)
        return apply_encoder(self.encoder, out)

    def describe(self) -> str:
        parts = list(self.transforms) + [self.encoder]
        return " -> ".join(parts) if parts else "plain"


def _transforms_for(category: str) -> List[str]:
    generic = RELEVANT.get("*", [])
    specific = RELEVANT.get(category, [])
    # specific first (higher signal), then generic, de-duplicated
    seen, ordered = set(), []
    for name in specific + generic:
        if name not in seen:
            seen.add(name)
            ordered.append(name)
    return ordered


def build_chains(
    category: str,
    depth: int = 2,
    encoders: Optional[Sequence[str]] = None,
    max_chains: Optional[int] = None,
    extra_transforms: Optional[Sequence[str]] = None,
) -> List[MutationChain]:
    """Enumerate mutation chains for *category* up to *depth* transforms.

    *extra_transforms* (e.g. the cloud-WAF oversize-body-cutoff transforms,
    opt-in via ``--oversize``) are added as their OWN single-transform,
    plain-encoded chains — never combined with the category's regular
    transforms or with each other. Combining a ~1 MiB body padder with every
    other transform/encoder combo would be both wasteful and a much larger
    footprint on the target than this feature is meant to have; one probe
    per documented size cutoff is enough to answer "is the body inspected
    past this point?".
    """
    encoders = list(encoders) if encoders else DEFAULT_ENCODERS
    for e in encoders:
        if e not in ENCODERS:
            raise KeyError(f"unknown encoder: {e!r}")

    tnames = _transforms_for(category)
    chains: List[MutationChain] = []

    # extra_transforms first: an explicit --oversize request should never be
    # silently dropped by a small --max-chains cap truncating the (much
    # larger) combinatorial list below.
    for name in (extra_transforms or ()):
        chains.append(MutationChain(transforms=(name,), encoder="plain"))

    for k in range(0, depth + 1):
        for combo in itertools.combinations(tnames, k):
            for enc in encoders:
                # skip the fully-inert chain (no transforms + plain) duplicates
                chains.append(MutationChain(transforms=tuple(combo), encoder=enc))

    # De-duplicate while preserving order.
    seen, unique = set(), []
    for c in chains:
        key = (c.transforms, c.encoder)
        if key not in seen:
            seen.add(key)
            unique.append(c)

    if max_chains is not None and len(unique) > max_chains:
        unique = unique[:max_chains]
    return unique


def mutate(payload: str, chain: MutationChain) -> str:
    return chain.apply(payload)
