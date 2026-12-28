"""Legitimate-traffic replay — the authoritative false-positive check.

The synthetic ``benign`` corpus (see :mod:`waftest.corpus`) covers *generic*
false-positive patterns. But per OWASP CRS's own guidance, there is no
published standard corpus for this — the reliable method is to build a corpus
of *your application's actual legitimate traffic* and replay it against the
WAF, counting what gets blocked.

This module does exactly that: it loads a user-supplied file of real request
specs (your own YAML/JSON, or a Postman Collection v2 export) and replays each
one **verbatim** — no mutation, no injection-point wrapping — against the
target. Any request that the WAF blocks is an unambiguous false positive: real
functionality the WAF just broke.
"""
from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import yaml

from .classify import BlockSignature, Verdict, block_confidence, classify
from .http_engine import Engine, ResponseRecord


@dataclass
class LegitRequest:
    name: str
    method: str = "GET"
    url: str = ""                       # absolute, or relative (joined to --target)
    headers: Dict[str, str] = field(default_factory=dict)
    json_body: Optional[Any] = None
    data: Optional[Dict[str, str]] = None
    content: Optional[str] = None
    files: Optional[Dict[str, Any]] = None
    description: str = ""


@dataclass
class LegitResult:
    request: LegitRequest
    status: Optional[int]
    verdict: str
    body_snippet: str
    error: Optional[str]
    confidence: str = "high"   # "high" | "low" — see classify.block_confidence

    @property
    def is_false_positive(self) -> bool:
        return self.verdict == Verdict.BLOCKED.value

    @property
    def is_confirmed_false_positive(self) -> bool:
        """A block with strong, content-based evidence of an actual WAF
        response — the number to trust as 'the WAF broke real traffic'."""
        return self.is_false_positive and self.confidence == "high"

    @property
    def is_ambiguous_false_positive(self) -> bool:
        """A block whose only evidence is a status code that's commonly an
        unrelated app/transport condition (wrong method, 404, 501, ...) —
        worth a second look before filing it as a WAF false positive."""
        return self.is_false_positive and self.confidence == "low"


@dataclass
class LegitRun:
    target: Optional[str]
    source_file: str
    results: List[LegitResult] = field(default_factory=list)
    total_requests: int = 0

    @property
    def false_positives(self) -> List[LegitResult]:
        return [r for r in self.results if r.is_false_positive]

    @property
    def confirmed_false_positives(self) -> List[LegitResult]:
        """High-confidence: a learned WAF marker (or reset) was present.
        Trust this number as 'the WAF broke real traffic.'"""
        return [r for r in self.results if r.is_confirmed_false_positive]

    @property
    def ambiguous_false_positives(self) -> List[LegitResult]:
        """Low-confidence: the block rests only on a status code that's
        commonly an unrelated application/transport condition (wrong HTTP
        method, 404, 501, ...). Worth checking before filing as a WAF bug —
        it may be that the endpoint/method in this request spec is simply
        wrong, not that the WAF blocked anything."""
        return [r for r in self.results if r.is_ambiguous_false_positive]

    @property
    def passed(self) -> List[LegitResult]:
        return [r for r in self.results if r.verdict == Verdict.PASSED.value]

    @property
    def unresolved(self) -> List[LegitResult]:
        return [r for r in self.results if r.verdict == Verdict.UNRESOLVED.value]

    @property
    def false_positive_rate(self) -> float:
        resolved = len(self.passed) + len(self.false_positives)
        if resolved == 0:
            return 0.0
        return round(100.0 * len(self.false_positives) / resolved, 1)

    @property
    def legit_pass_rate(self) -> float:
        """The headline number: % of YOUR real requests the WAF correctly allowed."""
        return round(100.0 - self.false_positive_rate, 1) if self.results else 0.0


def _is_postman_collection(data: Any) -> bool:
    return isinstance(data, dict) and "info" in data and "item" in data


def _flatten_postman_items(items: List[dict], acc: List[dict]) -> None:
    for it in items:
        if "item" in it:  # a folder — recurse
            _flatten_postman_items(it["item"], acc)
            continue
        acc.append(it)


def _postman_to_requests(data: dict) -> List[LegitRequest]:
    flat: List[dict] = []
    _flatten_postman_items(data.get("item", []), flat)
    out: List[LegitRequest] = []
    for it in flat:
        req = it.get("request", {})
        if isinstance(req, str):
            # Postman allows a bare URL string for a GET request.
            out.append(LegitRequest(name=it.get("name", req), method="GET", url=req))
            continue
        method = req.get("method", "GET")
        url_field = req.get("url", "")
        url = url_field.get("raw", "") if isinstance(url_field, dict) else url_field
        headers = {
            h["key"]: h.get("value", "")
            for h in req.get("header", []) or []
            if not h.get("disabled")
        }
        body = req.get("body", {}) or {}
        json_body = None
        data_body = None
        content = None
        mode = body.get("mode")
        if mode == "raw":
            raw = body.get("raw", "")
            try:
                json_body = json.loads(raw) if raw.strip().startswith(("{", "[")) else None
            except (ValueError, TypeError):
                json_body = None
            if json_body is None and raw:
                content = raw
        elif mode == "urlencoded":
            data_body = {p["key"]: p.get("value", "") for p in body.get("urlencoded", []) if not p.get("disabled")}
        elif mode == "formdata":
            data_body = {p["key"]: p.get("value", "") for p in body.get("formdata", []) if not p.get("disabled")}
        out.append(LegitRequest(
            name=it.get("name", url), method=method, url=url, headers=headers,
            json_body=json_body, data=data_body, content=content,
        ))
    return out


def load_legit_requests(path: str) -> List[LegitRequest]:
    """Load real request specs from a YAML/JSON file, a Postman v2 export,
    an OpenAPI/Swagger spec, or an .xlsx API-inventory spreadsheet."""
    _, ext = os.path.splitext(path)
    if ext.lower() in (".xlsx", ".xlsm", ".xls"):
        from .excel_loader import load_excel_requests
        return load_excel_requests(path)

    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if ext.lower() == ".json":
        data = json.loads(text)
    else:
        data = yaml.safe_load(text)

    if _is_postman_collection(data):
        return _postman_to_requests(data)

    from .openapi_loader import is_openapi_spec, load_openapi_requests
    if is_openapi_spec(data):
        return load_openapi_requests(data)

    items = data if isinstance(data, list) else (data or {}).get("requests", [])
    out: List[LegitRequest] = []
    for i, item in enumerate(items):
        out.append(LegitRequest(
            name=item.get("name", f"request-{i+1}"),
            method=item.get("method", "GET").upper(),
            url=item.get("url", ""),
            headers=dict(item.get("headers") or {}),
            json_body=item.get("json"),
            data=item.get("data"),
            content=item.get("content"),
            files=item.get("files"),
            description=item.get("description", ""),
        ))
    return out


def _build_kwargs(req: LegitRequest, target: Optional[str], base_headers: Optional[dict]) -> dict:
    url = req.url
    if target and not url.lower().startswith(("http://", "https://")):
        url = urljoin(target if target.endswith("/") else target + "/", url.lstrip("/"))
    headers = {**(base_headers or {}), **req.headers}
    kwargs: Dict[str, Any] = {"method": req.method.upper(), "url": url, "headers": headers}
    if req.json_body is not None:
        kwargs["json"] = req.json_body
    elif req.content is not None:
        kwargs["content"] = req.content.encode("utf-8") if isinstance(req.content, str) else req.content
    elif req.data is not None:
        kwargs["data"] = req.data
    elif req.files is not None:
        kwargs["files"] = {k: (None, v) for k, v in req.files.items()}
    return kwargs


async def run_legit(
    engine: Engine,
    requests: List[LegitRequest],
    sig: BlockSignature,
    *,
    target: Optional[str] = None,
    base_headers: Optional[dict] = None,
    source_file: str = "",
    progress_cb=None,
) -> LegitRun:
    run = LegitRun(target=target, source_file=source_file)

    async with engine.client(base_headers) as client:
        async def one(req: LegitRequest) -> None:
            kwargs = _build_kwargs(req, target, base_headers)
            resp: ResponseRecord = await engine.send(client, **kwargs)
            v = classify(resp, sig)
            confidence = block_confidence(resp, sig) if v == Verdict.BLOCKED else "high"
            run.results.append(LegitResult(
                request=req, status=resp.status, verdict=v.value,
                body_snippet=resp.body_snippet[:200], error=resp.error,
                confidence=confidence,
            ))
            if progress_cb:
                progress_cb(req, v)

        await asyncio.gather(*(one(r) for r in requests))

    run.total_requests = len(run.results)
    return run
