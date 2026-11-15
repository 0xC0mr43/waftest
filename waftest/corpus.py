"""Corpus loader — read YAML payload sets shipped with waftest.

Each file in ``corpus/payloads/*.yaml`` holds one category:

    category: xss
    type: Cross-Site Scripting
    description: ...
    payloads: ["<script>...", ...]
"""
from __future__ import annotations

import glob
import os
from dataclasses import dataclass
from typing import Dict, List

import yaml

_PAYLOAD_DIR = os.path.join(os.path.dirname(__file__), "corpus", "payloads")


@dataclass
class Category:
    name: str
    type: str
    description: str
    payloads: List[str]


def payload_dir() -> str:
    return _PAYLOAD_DIR


def available_categories() -> List[str]:
    files = glob.glob(os.path.join(_PAYLOAD_DIR, "*.yaml"))
    return sorted(os.path.splitext(os.path.basename(f))[0] for f in files)


def load_category(name: str) -> Category:
    path = os.path.join(_PAYLOAD_DIR, f"{name}.yaml")
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"no payload file for category {name!r} (looked in {_PAYLOAD_DIR})"
        )
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    payloads = [str(p) for p in (data.get("payloads") or [])]
    return Category(
        name=data.get("category", name),
        type=data.get("type", name),
        description=data.get("description", ""),
        payloads=payloads,
    )


def load_categories(names: List[str]) -> Dict[str, Category]:
    return {n: load_category(n) for n in names}


def load_benign() -> List[str]:
    """Benign false-positive test set (empty list if not present yet)."""
    try:
        return load_category("benign").payloads
    except FileNotFoundError:
        return []
