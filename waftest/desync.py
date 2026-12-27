"""HTTP/1.1 desync (request-smuggling) detection — TIMING-ONLY, raw sockets.

Unlike every other check in waftest, a *true positive* here means other
users' traffic on a shared front-end/backend connection could be at risk —
not just the single request this tool sent. This module is deliberately
scoped to the safest documented detection method and nothing more:

**Timing-based detection (PortSwigger's original methodology).** Each probe
is ONE ambiguous request (conflicting ``Content-Length``/``Transfer-Encoding``
framing) sent on its OWN fresh TCP connection, which this module always
closes itself immediately after. We measure how long the server takes to
respond. If the front-end and backend disagree about where the body ends,
one of them is left waiting for bytes that will never arrive, and the
request visibly *hangs* until our read timeout — that hang, compared against
a normal baseline request's response time, is the signal.

This module deliberately does **not** implement the "canary"/response-queue-
poisoning technique (sending a second request on the same connection to see
if it gets a mismatched response). That technique proves exploitability, but
it does so by actually leaving smuggled bytes sitting on a connection that,
in a shared front-end-to-backend connection pool, could attach themselves to
a *different, real user's* next request. Timing-only detection never does
that: at worst, we make the backend wait a few seconds for a request that is
entirely our own, then we close it.

A positive (suspicious) finding here is a strong signal to escalate to a
formal, scoped penetration-test engagement — not to explore further with
this tool. See docs/RESEARCH_AND_ROADMAP.md §3.1 for the full research
background (Kettle, "HTTP/1.1 Must Die" / "HTTP Terminator", PortSwigger
Research, 2025-2026) and why the canary technique is intentionally excluded.
"""
from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlsplit


@dataclass
class DesyncProbeResult:
    name: str
    technique: str          # "CL.TE" | "TE.CL" | "TE.TE"
    description: str
    elapsed_ms: float
    timed_out: bool
    error: Optional[str] = None

    def suspicious(self, baseline_ms: float, read_timeout_s: float) -> bool:
        """Hung for (most of) the read-timeout window with no transport error.

        A clean, fast error (e.g. the server rejects the ambiguous framing
        outright with a 400, which RFC 7230 §3.3.3 recommends and most
        modern stacks do) is the expected, NOT-vulnerable outcome and
        resolves quickly. A hang close to the read-timeout — clearly longer
        than the baseline — means one side of the stack is still waiting for
        body bytes that the other side never sent: a real desync signal.
        """
        if self.error:
            return False
        if self.timed_out:
            return True
        threshold = max(baseline_ms * 4, baseline_ms + 1500)
        return self.elapsed_ms >= min(threshold, read_timeout_s * 1000 * 0.8)


@dataclass
class DesyncRun:
    target: str
    baseline_ms: float
    read_timeout_s: float
    results: List[DesyncProbeResult] = field(default_factory=list)

    @property
    def suspicious_findings(self) -> List[DesyncProbeResult]:
        return [r for r in self.results if r.suspicious(self.baseline_ms, self.read_timeout_s)]


def _connect(host: str, port: int, use_tls: bool, connect_timeout: float) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=connect_timeout)
    if use_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(sock, server_hostname=host)
    return sock


def _send_and_time(
    host: str, port: int, use_tls: bool, raw_bytes: bytes,
    read_timeout: float, connect_timeout: float,
) -> tuple:
    """Send *raw_bytes* on a brand-new connection; always close it ourselves."""
    start = time.monotonic()
    timed_out = False
    err = None
    sock = None
    try:
        sock = _connect(host, port, use_tls, connect_timeout)
        sock.sendall(raw_bytes)
        sock.settimeout(read_timeout)
        try:
            sock.recv(4096)
        except socket.timeout:
            timed_out = True
    except OSError as e:
        err = f"{type(e).__name__}: {e}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    elapsed_ms = (time.monotonic() - start) * 1000
    return elapsed_ms, timed_out, err


def _request_bytes(method: str, path: str, host: str, headers: dict, body: bytes) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    lines.extend(f"{k}: {v}" for k, v in headers.items())
    lines.append("Connection: close")
    head = "\r\n".join(lines) + "\r\n\r\n"
    return head.encode("latin-1") + body


def _baseline_request(path: str, host: str) -> bytes:
    return _request_bytes("GET", path, host, {"Accept": "*/*"}, b"")


# ---------------------------------------------------------------------------
# Probe templates. Each is a single, self-contained, ambiguous request whose
# byte layout is the classic PortSwigger-documented timing probe for that
# desync class. Content-Length values below are exact — they are the whole
# point of the probe, not placeholders.
# ---------------------------------------------------------------------------
def _probe_cl_te(path: str, host: str):
    # Front-end honours Content-Length (4) and forwards only "1\r\nA" (4
    # bytes); backend honours Transfer-Encoding and is left waiting for the
    # rest of a chunked body that will never arrive -> backend hangs.
    body = b"1\r\nA\r\n0\r\n\r\n"
    headers = {"Content-Length": "4", "Transfer-Encoding": "chunked"}
    return ("CL.TE: front-end trusts Content-Length, backend trusts chunked encoding",
            _request_bytes("POST", path, host, headers, body))


def _probe_te_cl(path: str, host: str):
    # Front-end honours Transfer-Encoding and forwards only the 5-byte
    # terminating chunk "0\r\n\r\n"; backend honours Content-Length (6) and
    # is left waiting for the 6th body byte that was never forwarded.
    body = b"0\r\n\r\nX"
    headers = {"Content-Length": "6", "Transfer-Encoding": "chunked"}
    return ("TE.CL: front-end trusts chunked encoding, backend trusts Content-Length",
            _request_bytes("POST", path, host, headers, body))


def _te_te_variant(path: str, host: str, te_header_lines: List[str], label: str):
    body = b"1\r\nA\r\n0\r\n\r\n"
    lines = [f"POST {path} HTTP/1.1", f"Host: {host}", "Content-Length: 4"]
    lines.extend(te_header_lines)
    lines.append("Connection: close")
    head = "\r\n".join(lines) + "\r\n\r\n"
    return (f"TE.TE ({label}): one of the two parsers is tricked into ignoring "
            f"this obfuscated Transfer-Encoding header, so the pair disagrees "
            f"exactly like CL.TE",
            head.encode("latin-1") + body)


PROBE_BUILDERS = [
    ("cl-te", "CL.TE", _probe_cl_te),
    ("te-cl", "TE.CL", _probe_te_cl),
    ("te-te-duplicate-header", "TE.TE",
     lambda path, host: _te_te_variant(
         path, host,
         ["Transfer-Encoding: chunked", "Transfer-Encoding: cow"],
         "duplicate Transfer-Encoding header, second value garbage")),
    ("te-te-space-before-colon", "TE.TE",
     lambda path, host: _te_te_variant(
         path, host, ["Transfer-Encoding : chunked"],
         "space before the colon (invalid per RFC 7230, tolerated by some parsers)")),
    ("te-te-tab-before-value", "TE.TE",
     lambda path, host: _te_te_variant(
         path, host, ["Transfer-Encoding:\tchunked"],
         "tab between colon and value")),
]


def run_desync_probes(
    target: str,
    *,
    read_timeout: float = 5.0,
    connect_timeout: float = 10.0,
    repeat: int = 1,
) -> DesyncRun:
    """Run every timing probe, sequentially, each on its own fresh connection.

    Deliberately sequential (not concurrent) and one-shot per probe by
    default: this keeps the footprint on the target minimal, matching the
    "detection, not exploitation" scope of this module.
    """
    parts = urlsplit(target)
    host = parts.hostname or target
    port = parts.port or (443 if parts.scheme == "https" else 80)
    use_tls = parts.scheme == "https"
    path = parts.path or "/"

    baseline_elapsed, _, baseline_err = _send_and_time(
        host, port, use_tls, _baseline_request(path, host), read_timeout, connect_timeout,
    )
    run = DesyncRun(target=target, baseline_ms=round(baseline_elapsed, 1), read_timeout_s=read_timeout)

    for name, technique, builder in PROBE_BUILDERS:
        for attempt in range(max(1, repeat)):
            description, raw = builder(path, host)
            elapsed, timed_out, err = _send_and_time(
                host, port, use_tls, raw, read_timeout, connect_timeout,
            )
            label = name if repeat <= 1 else f"{name}#{attempt + 1}"
            run.results.append(DesyncProbeResult(
                name=label, technique=technique, description=description,
                elapsed_ms=round(elapsed, 1), timed_out=timed_out, error=err,
            ))

    if baseline_err:
        run.results.insert(0, DesyncProbeResult(
            name="baseline", technique="-", description="plain GET baseline",
            elapsed_ms=round(baseline_elapsed, 1), timed_out=False,
            error=f"baseline request itself failed: {baseline_err} — results below are unreliable",
        ))
    return run
