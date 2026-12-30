"""Passive API-spec discovery — find a starting point when you don't
already have one.

Checks a short, fixed list of well-known, real-world-convention paths
(``/openapi.json``, ``/swagger.json``, ``robots.txt``, etc.) on the
TARGET ITSELF, so there's somewhere to start when no OpenAPI/Swagger spec,
Postman collection, or HAR capture is already in hand. Point ``scan``/
``legit`` at whatever this finds via ``--api-file``/``--file``.

Same trust model as every other command in waftest: every request here
goes to the one target you already authorized, nothing is sent to a third
party. This is a short, curated list of standard conventions, NOT a
wordlist brute-force directory sweep — that is a different, mature
category of tool (ffuf, gobuster, katana, …) this project deliberately
does not duplicate, for the same reason ``origin-check`` doesn't do
third-party OSINT itself: a different scope and a much bigger footprint
than this tool's "guided, not blind" design calls for.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urljoin

import httpx
import yaml

from .openapi_loader import is_openapi_spec

#: Real-world conventions for where a published OpenAPI/Swagger spec, or
#: a general API-discovery hint, commonly lives — not an exhaustive list,
#: just the handful that show up repeatedly across frameworks/tooling.
WELL_KNOWN_PATHS = [
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/swagger.yaml",
    "/v1/openapi.json",
    "/v2/openapi.json",
    "/v3/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/swagger/v1/swagger.json",
    "/.well-known/openapi.yaml",
    "/robots.txt",
    "/sitemap.xml",
]


@dataclass
class ApiDiscoveryResult:
    path: str
    url: str
    status: Optional[int] = None
    content_type: str = ""
    size: int = 0
    looks_like_openapi_spec: bool = False
    body_snippet: str = ""
    error: Optional[str] = None

    @property
    def found_something(self) -> bool:
        return self.error is None and self.status is not None and self.status < 400


@dataclass
class ApiDiscoveryRun:
    target: str
    results: List[ApiDiscoveryResult] = field(default_factory=list)

    @property
    def spec_candidates(self) -> List[ApiDiscoveryResult]:
        """Results that parsed as an actual OpenAPI/Swagger document —
        the ones worth passing to --api-file/--file."""
        return [r for r in self.results if r.looks_like_openapi_spec]

    @property
    def hits(self) -> List[ApiDiscoveryResult]:
        """Every path that resolved to something (not a 404/error), spec
        or not — e.g. robots.txt/sitemap.xml are hits but not specs."""
        return [r for r in self.results if r.found_something]


def discover_api_candidates(
    target: str, *, paths: Optional[List[str]] = None,
    timeout: float = 10.0, verify_tls: bool = True,
    transport: Optional[httpx.BaseTransport] = None,
) -> ApiDiscoveryRun:
    """GET each of WELL_KNOWN_PATHS (or *paths*, if given) against
    *target*'s host, one request per path, and report what came back.
    Every request goes to the target you already authorized — nothing
    here queries a third party.

    *transport* is test-only: pass an ``httpx.MockTransport`` to exercise
    this without a real network call, the same pattern ``origin_check.py``
    uses for its own test suite.
    """
    base = target if target.endswith("/") else target + "/"
    run = ApiDiscoveryRun(target=target)

    with httpx.Client(timeout=timeout, verify=verify_tls, follow_redirects=True,
                      transport=transport) as client:
        for path in (paths or WELL_KNOWN_PATHS):
            url = urljoin(base, path.lstrip("/"))
            try:
                resp = client.get(url)
            except Exception as e:  # noqa: BLE001 -- a dead path is a normal, expected outcome
                run.results.append(ApiDiscoveryResult(path=path, url=url, error=f"{type(e).__name__}: {e}"))
                continue

            looks_like_spec = False
            if resp.status_code < 400:
                try:
                    ctype = resp.headers.get("content-type", "")
                    data = json.loads(resp.text) if "json" in ctype or path.endswith(".json") \
                        else yaml.safe_load(resp.text)
                    looks_like_spec = is_openapi_spec(data)
                except Exception:  # noqa: BLE001 -- not valid JSON/YAML just means "not a spec"
                    looks_like_spec = False

            run.results.append(ApiDiscoveryResult(
                path=path, url=url, status=resp.status_code,
                content_type=resp.headers.get("content-type", ""),
                size=len(resp.content), looks_like_openapi_spec=looks_like_spec,
                body_snippet=resp.text[:200],
            ))

    return run
