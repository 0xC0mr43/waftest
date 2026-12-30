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

A second way to get multiple targets, for a different situation: you
already have an API *inventory* (an OpenAPI/Swagger spec, a Postman
collection, a HAR capture, or an .xlsx list of endpoints) rather than a
handful of hand-picked deployments. ``waftest scan --api-file
your-api.yaml --target https://api.example.com`` (see
:func:`load_targets_from_api_file`) turns every declared endpoint into
its own target automatically, using the exact same multi-target pipeline
and combined report as ``--targets-file`` — so "test every endpoint in
my API docs" doesn't need a hand-written ``targets.yaml``.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urljoin

import yaml


@dataclass
class TargetSpec:
    name: str
    target: str
    headers: Dict[str, str] = field(default_factory=dict)
    legit_file: Optional[str] = None
    method: Optional[str] = None  # overrides scan's global --method for this target when set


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


def load_targets_from_requests(
    requests: List["LegitRequest"], *,  # noqa: F821 -- forward ref, avoids a legit.py import cycle
    base_target: Optional[str] = None,
    base_headers: Optional[Dict[str, str]] = None,
) -> List[TargetSpec]:
    """Turn a list of :class:`~waftest.legit.LegitRequest` (already loaded
    from an OpenAPI/Swagger spec, Postman collection, HAR capture, or
    .xlsx API inventory via ``legit.load_legit_requests``) into one
    :class:`TargetSpec` per declared operation, each keeping its own
    method -- so ``scan --api-file`` can run the FULL fingerprint+
    calibrate+score+bypass pipeline against every endpoint a spec
    declares, in one run, with one combined ranked report, reusing the
    exact same multi-target machinery ``scan --targets-file`` already has.

    A relative URL (no scheme) from the spec is resolved against
    *base_target* -- the ``--target`` you still pass alongside
    ``--api-file``, needed whenever the spec itself doesn't declare an
    absolute base URL (``servers``/``host``, OpenAPI's own convention).
    """
    out: List[TargetSpec] = []
    for i, r in enumerate(requests):
        url = r.url
        if base_target and not url.lower().startswith(("http://", "https://")):
            base = base_target if base_target.endswith("/") else base_target + "/"
            url = urljoin(base, url.lstrip("/"))
        headers = {**(base_headers or {}), **r.headers}
        name = r.name or f"{r.method} {url}"
        out.append(TargetSpec(name=f"{i + 1}: {name}", target=url, headers=headers,
                              method=(r.method or "GET").upper()))
    return out


def load_targets_from_api_file(
    path: str, *, base_target: Optional[str] = None, base_headers: Optional[Dict[str, str]] = None,
) -> List[TargetSpec]:
    """Load an OpenAPI/Swagger spec, Postman collection, HAR capture, or
    .xlsx API inventory (same formats ``legit --file`` already accepts --
    see ``legit.load_legit_requests``) and turn every declared endpoint
    into its own :class:`TargetSpec`. See :func:`load_targets_from_requests`.
    """
    from .legit import load_legit_requests
    requests = load_legit_requests(path)
    if not requests:
        raise ValueError(
            f"No requests could be derived from {path!r} -- check it's a valid "
            f"OpenAPI/Swagger spec, Postman collection, .har capture, or .xlsx "
            f"API inventory."
        )
    return load_targets_from_requests(requests, base_target=base_target, base_headers=base_headers)
