"""HTTP engine — build requests with payloads at various injection points
and send them concurrently with rate limiting and backoff.

An *injection point* (placeholder) is where in the request the payload is
placed. Supporting many points matters: a WAF may inspect the query string
but not a JSON body, or the body but not a header.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlencode, urlsplit, urlunsplit

import httpx

INJECTION_POINTS = [
    "query",       # ?param=PAYLOAD
    "body_form",   # application/x-www-form-urlencoded body
    "body_json",   # application/json body {param: PAYLOAD}
    "header",      # custom header value
    "useragent",   # User-Agent header
    "cookie",      # Cookie value
    "path",        # appended to URL path
    # --- API-shaped injection points ---
    "json_nested", # deeply-nested JSON {data:{attributes:{param: PAYLOAD}}}
    "json_array",  # JSON array value {param: [PAYLOAD]}
    "json_key",    # PAYLOAD as a JSON *key* {PAYLOAD: "x"}
    "xml_body",    # application/xml body with PAYLOAD in an element
    "soap_body",   # SOAP envelope (text/xml) with PAYLOAD in an element
    "graphql",     # GraphQL POST, PAYLOAD inside a query argument
    "multipart",   # multipart/form-data field value
    # --- Parser-discrepancy injection points (2026 research) ---
    "query_hpp",   # HTTP Parameter Pollution: PAYLOAD split across 2 occurrences of `param`
    "json_dupkey", # JSON body with a duplicate key: decoy value, then PAYLOAD
]

# Injection points that represent API traffic (used by --api convenience flag).
API_POINTS = ["body_json", "json_nested", "json_array", "json_key",
              "xml_body", "soap_body", "graphql", "multipart", "json_dupkey"]


@dataclass
class ResponseRecord:
    status: Optional[int]
    body_len: int
    body_snippet: str
    elapsed_ms: float
    reset: bool = False          # connection reset / refused
    error: Optional[str] = None  # transport error description
    headers: Dict[str, str] = field(default_factory=dict)


def build_request(
    method: str,
    url: str,
    payload: str,
    point: str,
    param: str = "q",
    base_headers: Optional[Dict[str, str]] = None,
):
    """Return kwargs for ``httpx.AsyncClient.request`` with *payload* injected."""
    headers = dict(base_headers or {})
    content = None
    data = None
    json_body = None
    parts = urlsplit(url)

    if point == "query":
        q = parts.query
        inject = urlencode({param: payload})
        new_q = f"{q}&{inject}" if q else inject
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, new_q, parts.fragment))
        if method == "GET" and base_headers is None:
            method = "GET"
    elif point == "body_form":
        method = "POST" if method == "GET" else method
        data = {param: payload}
    elif point == "body_json":
        method = "POST" if method == "GET" else method
        json_body = {param: payload}
    elif point == "header":
        headers["X-WAF-Test"] = payload
    elif point == "useragent":
        headers["User-Agent"] = payload
    elif point == "cookie":
        headers["Cookie"] = f"{param}={payload}"
    elif point == "path":
        new_path = parts.path.rstrip("/") + "/" + payload
        url = urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))
    # --- API-shaped points ---
    elif point == "json_nested":
        method = "POST" if method == "GET" else method
        json_body = {"data": {"attributes": {param: payload}}}
    elif point == "json_array":
        method = "POST" if method == "GET" else method
        json_body = {param: [payload]}
    elif point == "json_key":
        method = "POST" if method == "GET" else method
        json_body = {payload: "x"}
    elif point == "xml_body":
        method = "POST" if method == "GET" else method
        content = ('<?xml version="1.0" encoding="UTF-8"?>'
                   f"<root><{param}>{payload}</{param}></root>").encode("utf-8")
        headers.setdefault("Content-Type", "application/xml")
    elif point == "soap_body":
        method = "POST" if method == "GET" else method
        content = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            f"<soap:Body><{param}>{payload}</{param}></soap:Body></soap:Envelope>"
        ).encode("utf-8")
        headers.setdefault("Content-Type", "text/xml; charset=utf-8")
        headers.setdefault("SOAPAction", '""')
    elif point == "graphql":
        method = "POST" if method == "GET" else method
        # Inject into a query argument; escape quotes/backslashes for GraphQL.
        esc = payload.replace("\\", "\\\\").replace('"', '\\"')
        json_body = {"query": f'{{ {param}(input: "{esc}") {{ __typename }} }}',
                     "variables": {}}
    elif point == "multipart":
        method = "POST" if method == "GET" else method
        # files= makes httpx send multipart/form-data
        return {"method": method, "url": url, "headers": headers,
                "files": {param: (None, payload)}}
    elif point == "query_hpp":
        # HTTP Parameter Pollution: split the payload across TWO occurrences
        # of the same query parameter. A front-end WAF that inspects each
        # occurrence in isolation never sees the complete payload, while
        # ASP.NET (comma-joins), Node/Express & PHP (arrays), and others
        # reassemble duplicate params very differently server-side. 2026
        # research measured bypass rates climbing from ~18% to ~71% as HPP
        # splitting got more aggressive against managed rulesets (AWS, F5,
        # Cyber Security Cloud) — see docs/RESEARCH_AND_ROADMAP.md §9.1.
        mid = max(1, len(payload) // 2)
        half1, half2 = payload[:mid], payload[mid:]
        q = parts.query
        inject = urlencode([(param, half1), (param, half2)])
        new_q = f"{q}&{inject}" if q else inject
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, new_q, parts.fragment))
    elif point == "json_dupkey":
        # JSON parser-discrepancy bypass (WAFFLED, arXiv:2503.10846): a JSON
        # body with the SAME key twice — a harmless decoy value first, the
        # real payload second. A WAF's JSON parser and the backend's parser
        # often disagree about which occurrence wins (first-wins vs.
        # last-wins), so the WAF may validate the decoy while the backend
        # actually receives the payload.
        method = "POST" if method == "GET" else method
        esc = payload.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        content = ('{"%s": "ok", "%s": "%s"}' % (param, param, esc)).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    else:
        raise ValueError(f"unknown injection point: {point!r}")

    kwargs = {"method": method, "url": url, "headers": headers}
    if data is not None:
        kwargs["data"] = data
    if json_body is not None:
        kwargs["json"] = json_body
    if content is not None:
        kwargs["content"] = content
    return kwargs


class Engine:
    """Concurrent request sender with a worker cap and inter-request delay."""

    def __init__(
        self,
        workers: int = 8,
        timeout: float = 15.0,
        rate_delay: float = 0.0,
        verify_tls: bool = True,
        retries: int = 1,
        proxy: Optional[str] = None,
        snippet_len: int = 400,
    ):
        self.workers = workers
        self.timeout = timeout
        self.rate_delay = rate_delay
        self.verify_tls = verify_tls
        self.retries = retries
        self.proxy = proxy
        self.snippet_len = snippet_len
        # Sync primitives are created lazily and re-bound to whichever event
        # loop is running, so one Engine can be reused across several
        # asyncio.run() calls (e.g. calibrate -> score -> bypass in `scan`).
        self._sem: Optional[asyncio.Semaphore] = None
        self._lock: Optional[asyncio.Lock] = None
        self._loop = None
        self._last = 0.0

    def _primitives(self):
        loop = asyncio.get_running_loop()
        if self._loop is not loop or self._sem is None or self._lock is None:
            self._sem = asyncio.Semaphore(self.workers)
            self._lock = asyncio.Lock()
            self._loop = loop
            self._last = 0.0
        return self._sem, self._lock

    async def _throttle(self, lock: asyncio.Lock) -> None:
        if self.rate_delay <= 0:
            return
        async with lock:
            now = time.monotonic()
            wait = self._last + self.rate_delay - now
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()

    async def send(self, client: httpx.AsyncClient, **req) -> ResponseRecord:
        sem, lock = self._primitives()
        async with sem:
            await self._throttle(lock)
            attempt = 0
            while True:
                attempt += 1
                start = time.monotonic()
                try:
                    r = await client.request(timeout=self.timeout, **req)
                    body = r.text or ""
                    return ResponseRecord(
                        status=r.status_code,
                        body_len=len(body),
                        body_snippet=body[: self.snippet_len],
                        elapsed_ms=(time.monotonic() - start) * 1000,
                        headers={k.lower(): v for k, v in r.headers.items()},
                    )
                except (httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError) as e:
                    if attempt <= self.retries:
                        await asyncio.sleep(0.2 * attempt)
                        continue
                    return ResponseRecord(
                        status=None, body_len=0, body_snippet="",
                        elapsed_ms=(time.monotonic() - start) * 1000,
                        reset=True, error=f"{type(e).__name__}: {e}",
                    )
                except httpx.HTTPError as e:
                    if attempt <= self.retries:
                        await asyncio.sleep(0.2 * attempt)
                        continue
                    return ResponseRecord(
                        status=None, body_len=0, body_snippet="",
                        elapsed_ms=(time.monotonic() - start) * 1000,
                        error=f"{type(e).__name__}: {e}",
                    )

    def client(self, base_headers: Optional[Dict[str, str]] = None) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            verify=self.verify_tls,
            follow_redirects=False,
            proxy=self.proxy,
            headers=base_headers or {},
            limits=httpx.Limits(max_connections=self.workers * 2),
        )
