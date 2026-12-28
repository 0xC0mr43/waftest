"""Multi-target configuration — test several URLs/credential sets in one run.

Point ``waftest scan --targets-file targets.yaml`` at a YAML/JSON file
listing several deployments (staging vs. prod, different tenants, different
API keys, different auth types) instead of repeating the whole command once
per target by hand. ``scan`` then runs its full pipeline against each target
in turn and prints/writes one combined, ranked comparison report.

Credentials live ONLY in this file (keep it out of version control, or
reference environment variables yourself before passing it in) and are
merged into that target's own request headers — never mixed across targets,
never logged, never written back anywhere.

File format (YAML or JSON), a list of entries — or a ``{"targets": [...]}``
wrapper:

    - name: staging
      target: https://staging.example.com
      auth: {type: bearer, token: "eyJ..."}
    - name: prod-tenant-a
      target: https://api.example.com
      auth: {type: apikey, header: X-API-Key, value: "..."}
      headers: {X-Tenant: tenant-a}
    - name: prod-tenant-b
      target: https://api.example.com
      auth: {type: basic, username: svc, password: "..."}

Supported ``auth.type`` values: ``bearer``, ``basic``, ``apikey`` (header
name via ``header``, default ``X-API-Key``), ``cookie`` (cookie name via
``name``, default ``session``). Anything more exotic (OAuth2 client-
credentials flow, mTLS, signed requests) — fetch the token yourself ahead of
time and pass it via ``headers`` directly; waftest only ever sends fully-
formed requests, it is not an OAuth client.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import yaml


@dataclass
class TargetSpec:
    name: str
    target: str
    headers: Dict[str, str] = field(default_factory=dict)
    legit_file: Optional[str] = None


def _auth_to_headers(auth: dict) -> Dict[str, str]:
    kind = (auth.get("type") or "").lower()
    if kind == "bearer":
        return {"Authorization": f"Bearer {auth.get('token', '')}"}
    if kind == "basic":
        raw = f"{auth.get('username', '')}:{auth.get('password', '')}".encode("utf-8")
        return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}
    if kind == "apikey":
        return {auth.get("header", "X-API-Key"): auth.get("value", "")}
    if kind == "cookie":
        return {"Cookie": f"{auth.get('name', 'session')}={auth.get('value', '')}"}
    raise ValueError(f"unknown auth.type: {auth.get('type')!r} "
                     f"(supported: bearer, basic, apikey, cookie)")


def load_targets(path: str) -> List[TargetSpec]:
    """Load a list of (target, credentials) pairs from a YAML/JSON file."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    data = json.loads(text) if path.lower().endswith(".json") else yaml.safe_load(text)
    items = data if isinstance(data, list) else (data or {}).get("targets", [])

    out: List[TargetSpec] = []
    for i, item in enumerate(items):
        if "target" not in item:
            raise ValueError(f"targets file entry #{i + 1} is missing required key 'target'")
        headers = dict(item.get("headers") or {})
        if item.get("auth"):
            headers.update(_auth_to_headers(item["auth"]))
        out.append(TargetSpec(
            name=item.get("name") or item["target"],
            target=item["target"],
            headers=headers,
            legit_file=item.get("legit_file"),
        ))
    return out
