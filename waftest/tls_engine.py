"""TLS/JA3-JA4 fingerprint impersonation — ``--impersonate`` on `bypass`/`scan`.

Why this exists: arXiv:2602.09606 (Feb 2026) confirmed what the project's
roadmap had already flagged — JA3/JA4 is computed purely from the TLS
Client Hello, sent before any HTTP-layer byte (including the User-Agent
header) even goes out, so rotating UA strings or source IPs alone NEVER
changes it. A WAF/bot-mitigation product that fingerprints TLS can still
tell "this is Python's httpx/OpenSSL stack" from "this is real Chrome" even
when every HTTP header claims to be a browser. That matters specifically
for ``--bot`` testing: without TLS impersonation, a block can't be told
apart from "blocked by UA string" vs. "blocked despite a legit browser TLS
fingerprint" — this closes that gap.

Implementation: `curl_cffi` (an optional dependency — ``pip install
waftest[impersonate]``) wraps libcurl's BoringSSL/QUIC build, which can
replicate a specific real browser's TLS (and HTTP/2) fingerprint exactly,
unlike anything achievable by configuring Python's own `ssl`/OpenSSL stack.
This module is a thin adapter: `ImpersonateEngine` exposes the exact same
two-method shape as `http_engine.Engine` (`.client(base_headers)` as an
async context manager, `.send(client, **req)` -> `ResponseRecord`) so every
existing call site (`bypass.py`, `legit.py`, `score.py`, `calibrate.py`,
`fingerprint.py`, `adaptive.py`) works unmodified whichever engine
`cli._make_engine` constructs — nothing about mutation/calibration/scoring
logic changes, only the transport's TLS fingerprint.

NOT a reimplementation of curl_cffi's own TLS-fingerprint database, and not
a guarantee against every anti-bot product (some also fingerprint HTTP/2
frame ordering, canvas/JS behavior, etc. — out of scope for a CLI tool with
no JS engine). It only closes the specific, confirmed TLS-layer gap above.
"""
from __future__ import annotations

import asyncio
import time
from typing import Dict, Optional

from .http_engine import ResponseRecord

#: A recent, widely-deployed browser fingerprint as the default — see
#: curl_cffi's own docs for the full, version-dependent list of supported
#: `impersonate` values (e.g. "chrome124", "chrome131", "safari17_0",
#: "firefox135", "edge101", ...).
DEFAULT_IMPERSONATE = "chrome124"

_CURL_CFFI_HINT = (
    "TLS/JA3-JA4 impersonation (--impersonate) requires the optional "
    "'curl_cffi' dependency, which is NOT installed. Install it with: "
    "pip install waftest[impersonate]   (or: pip install curl_cffi)"
)


class ImpersonateEngine:
    """Drop-in replacement for `http_engine.Engine`, backed by curl_cffi
    instead of httpx, so the TLS Client Hello matches a real browser's
    fingerprint. Only constructed when `--impersonate <browser>` is passed;
    httpx (`Engine`) stays the default, unchanged, for every other run."""

    def __init__(
        self,
        impersonate: str = DEFAULT_IMPERSONATE,
        workers: int = 8,
        timeout: float = 15.0,
        rate_delay: float = 0.0,
        verify_tls: bool = True,
        retries: int = 1,
        proxy: Optional[str] = None,
        snippet_len: int = 400,
    ):
        try:
            import curl_cffi  # noqa: F401
        except ImportError as e:  # pragma: no cover — exercised only without the optional dep
            raise RuntimeError(_CURL_CFFI_HINT) from e
        self.impersonate = impersonate
        self.workers = workers
        self.timeout = timeout
        self.rate_delay = rate_delay
        self.verify_tls = verify_tls
        self.retries = retries
        self.proxy = proxy
        self.snippet_len = snippet_len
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

    async def send(self, client, **req) -> ResponseRecord:
        sem, lock = self._primitives()
        async with sem:
            await self._throttle(lock)
            attempt = 0
            while True:
                attempt += 1
                start = time.monotonic()
                try:
                    r = await client.request(
                        timeout=self.timeout, impersonate=self.impersonate,
                        allow_redirects=False, **req
                    )
                    body = r.text or ""
                    return ResponseRecord(
                        status=r.status_code,
                        body_len=len(body),
                        body_snippet=body[: self.snippet_len],
                        elapsed_ms=(time.monotonic() - start) * 1000,
                        headers={k.lower(): v for k, v in r.headers.items()},
                    )
                except Exception as e:  # noqa: BLE001 — curl_cffi's own exception
                    # hierarchy (ConnectionError/Timeout/...) all derive from a
                    # common base that isn't importable without the optional
                    # dependency present; treat any transport failure the same
                    # way Engine.send already does for httpx's exceptions.
                    if attempt <= self.retries:
                        await asyncio.sleep(0.2 * attempt)
                        continue
                    return ResponseRecord(
                        status=None, body_len=0, body_snippet="",
                        elapsed_ms=(time.monotonic() - start) * 1000,
                        reset=True, error=f"{type(e).__name__}: {e}",
                    )

    def client(self, base_headers: Optional[Dict[str, str]] = None):
        from curl_cffi import requests as curl_requests
        return curl_requests.AsyncSession(
            headers=base_headers or {},
            impersonate=self.impersonate,
            verify=self.verify_tls,
            proxy=self.proxy,
            # Match http_engine.Engine.client()'s explicit follow_redirects=False:
            # curl_cffi's AsyncSession defaults allow_redirects=True (up to 30
            # hops), unlike httpx's Engine. Left at the default, a WAF/CDN that
            # blocks via a redirect (e.g. a 302 to a CAPTCHA/challenge page)
            # would be silently followed, so ResponseRecord would reflect the
            # FINAL page instead of the actual first-hop response -- classify()/
            # block_confidence() would then judge a different response than
            # the default engine does for the identical request, specifically
            # under --impersonate. Set here AND passed per-request in send()
            # (belt-and-suspenders -- curl_cffi's per-request default is None,
            # which inherits this session-level value, but pinning both means
            # this can't regress if that inheritance default ever changes).
            allow_redirects=False,
        )
