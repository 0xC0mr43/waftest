"""Mutation engine: encoders + tamper transforms + chain builder.

This package is the differentiator of waftest. A *base* payload that a WAF
blocks is run through layered transformations (encoders and tamper
transforms) to rediscover which specific mutation slips past the rule set.
Each mutation is reversible-to-describe: a finding names the exact chain
(e.g. ``url -> comment_sql -> case_random``) so the WAF owner can fix it.
"""

from .encoders import ENCODERS, apply_encoder
from .transforms import TRANSFORMS
from .chains import MutationChain, build_chains, mutate

__all__ = [
    "ENCODERS",
    "apply_encoder",
    "TRANSFORMS",
    "MutationChain",
    "build_chains",
    "mutate",
]
