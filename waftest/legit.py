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

from .classify import BlockSignature, Verdict, block_confidence, classify, response_tag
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
    # "structural" | "value-specific" | None — see _perturbed_variant(); set
    # only for confirmed false positives, where a cheap one-request retest
    # was possible (json_body or data present).
    fp_class: Optional[str] = None
    # "challenge" | "rate_limited" | None — see classify.response_tag(). A
    # "passed"/200 verdict on a challenge page means a scripted client got
    # the interstitial itself, not the real endpoint; a "blocked"/429 isn't
    # a content-inspection rule at all. Either way the plain verdict alone
    # is misleading, so this is surfaced separately rather than folded in.
    tag: Optional[str] = None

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
    def structural_false_positives(self) -> List[LegitResult]:
        """Confirmed false positives whose perturbation retest (see
        _perturbed_variant) ALSO got blocked — the request's SHAPE, not one
        particular value, triggers the rule. Needs a WAF rule fix; likely
        affects every real request of this shape, not just this recorded
        one. Original synthesis — a heuristic, not a certainty; see
        docs/RESEARCH_AND_ROADMAP.md §11."""
        return [r for r in self.results if r.fp_class == "structural"]

    @property
    def value_specific_false_positives(self) -> List[LegitResult]:
        """Confirmed false positives whose perturbation retest PASSED — this
        one recorded value happened to resemble an attack pattern; changing
        just that value might resolve it without any WAF rule change."""
        return [r for r in self.results if r.fp_class == "value-specific"]

    @property
    def challenged(self) -> List[LegitResult]:
        """Requests that hit a JS/CAPTCHA interstitial — neither a clean
        pass nor a content-inspection block; see classify.response_tag."""
        return [r for r in self.results if r.tag == "challenge"]

    @property
    def rate_limited(self) -> List[LegitResult]:
        """Requests that got a 429 — capacity throttling, not a WAF rule
        the payload tripped; counting these as false positives would be
        misleading."""
        return [r for r in self.results if r.tag == "rate_limited"]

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
    an OpenAPI/Swagger spec, a .har browser-DevTools export, or an .xlsx
    API-inventory spreadsheet."""
    _, ext = os.path.splitext(path)
    if ext.lower() in (".xlsx", ".xlsm", ".xls"):
        from .excel_loader import load_excel_requests
        return load_excel_requests(path)

    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if ext.lower() in (".json", ".har"):
        data = json.loads(text)
    else:
        data = yaml.safe_load(text)

    from .har_loader import is_har, load_har_requests
    if ext.lower() == ".har" or is_har(data):
        return load_har_requests(data)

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


#: Inert filler text with no attack-shaped substrings, used to replace a
#: string value's CONTENT (not append to it) while keeping its rough length —
#: appending would leave any literal triggering substring intact in the
#: original value, which would bias every retest toward "structural" and
#: never actually test whether the value's *content* was the trigger.
_FILLER_TEXT = ("lorem ipsum dolor sit amet consectetur adipiscing elit sed "
                "do eiusmod tempor incididunt ut labore et dolore magna aliqua")


def _perturb(value: Any) -> Any:
    """Change a JSON-ish value's CONTENT while keeping its type and rough
    shape (length, for strings) — used by _perturbed_variant to build a
    structurally-identical sibling request whose content is unrelated to
    the original."""
    if isinstance(value, bool):
        return value  # True/False: no meaningful "different but still valid" value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        return value + 1.0
    if isinstance(value, str):
        if not value:
            return value
        filler = (_FILLER_TEXT * (len(value) // len(_FILLER_TEXT) + 1))[:len(value)]
        return filler if filler != value else filler[:-1] + "x"
    if isinstance(value, list):
        return [_perturb(v) for v in value]
    if isinstance(value, dict):
        return {k: _perturb(v) for k, v in value.items()}
    return value


def _perturbed_variant(req: LegitRequest) -> Optional[LegitRequest]:
    """Original synthesis (not from a disclosed source — a heuristic, not a
    confirmed technique; see docs/RESEARCH_AND_ROADMAP.md §11): when a real
    request is confirmed blocked, it's ambiguous WHY. Either the request's
    *shape* triggers a rule (field name, nesting depth, body size — would
    block an entire class of real, varying user input), or one particular
    *value's content* in this one recorded request happens to resemble an
    attack pattern (e.g. a user's literal bio text containing "select" or
    "<script>"-looking copy). These need different fixes, so it's worth
    telling them apart. This builds a structurally-identical sibling with
    every leaf value's CONTENT replaced (not appended-to — see _FILLER_TEXT)
    while its type/length-class is kept — if run_legit's retest of it ALSO
    blocks, the content wasn't the trigger, so the shape is ("structural");
    if it passes, the original content was ("value-specific"). Only
    possible when json_body or data is set (raw `content`/`files` are too
    fragile to mutate safely) — returns None otherwise, or if nothing in
    the body was perturbable (e.g. all-boolean).
    """
    if req.json_body is not None:
        new_body = _perturb(req.json_body)
        if new_body == req.json_body:
            return None
        return LegitRequest(name=req.name + " (perturbed)", method=req.method, url=req.url,
                             headers=req.headers, json_body=new_body, description=req.description)
    if req.data is not None:
        new_data = _perturb(req.data)
        if new_data == req.data:
            return None
        return LegitRequest(name=req.name + " (perturbed)", method=req.method, url=req.url,
                             headers=req.headers, data=new_data, description=req.description)
    return None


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
            result = LegitResult(
                request=req, status=resp.status, verdict=v.value,
                body_snippet=resp.body_snippet[:200], error=resp.error,
                confidence=confidence, tag=response_tag(resp),
            )
            if result.is_confirmed_false_positive:
                variant = _perturbed_variant(req)
                if variant is not None:
                    vkwargs = _build_kwargs(variant, target, base_headers)
                    vresp: ResponseRecord = await engine.send(client, **vkwargs)
                    v2 = classify(vresp, sig)
                    result.fp_class = "structural" if v2 == Verdict.BLOCKED else "value-specific"
            run.results.append(result)
            if progress_cb:
                progress_cb(req, v)

        await asyncio.gather(*(one(r) for r in requests))

    run.total_requests = len(run.results)
    return run
