"""Origin-IP exposure check — is the real server behind `--target` also
reachable DIRECTLY, bypassing whatever CDN/WAF fronts it?

For any CDN-fronted WAF (Cloudflare chief among them), an attacker who
discovers the origin server's real IP address can simply connect to it
directly — no payload mutation needed, the WAF is never in the request
path at all. Published research describes this as common (one widely-
cited analysis found roughly 60-70% of studied domains leaked their origin
IP via DNS history, alternate subdomains, certificate-transparency logs, or
SPF/MX records): APNIC — "Bypassing CDN WAFs with alternate domain
routing"; Wordfence — "The Cloud WAF Bypass Problem"; Intigriti —
"Identifying the server's origin IP behind popular reverse proxies". This
module was design-sketched but deliberately NOT built in an earlier pass
(see docs/RESEARCH_AND_ROADMAP.md §6.2) specifically because it has a
DIFFERENT TRUST MODEL than the rest of waftest:

- Passive discovery (`discover_candidate_ips`) queries crt.sh, a
  THIRD-PARTY certificate-transparency log — reconnaissance about the
  target's infrastructure PROVIDER, not a request to the target itself.
- Active verification connects DIRECTLY to a candidate IP, which may
  belong to someone else entirely if a candidate guess is wrong — this
  tool has never before sent a single byte to anything but the one
  `--target` the user explicitly authorized.

Both reasons are why this is its own command with its own explicit
consent flag (`--i-understand-origin-check-risk`), same pattern as
`desync` — never folded into `scan`'s combined battery.

**v1 scope, documented, not hidden:** verification is HTTP-only. An
origin that listens ONLY on HTTPS (no plain-HTTP responder at all) is not
detected by this version — overriding TLS SNI independently of the
connection target (so a candidate IP's TLS handshake still presents as
the real hostname) needs a custom transport/raw-socket TLS wrapping (the
same technique `desync.py` already uses for its own raw-socket probes),
out of scope for this pass. The scoring formula is also a reduced form of
the thirteenth-pass research's unwaf-inspired weighting (page similarity
60% / TLS certificate match 25% / header match 15%): without a TLS-
certificate component in v1, this re-weights over just the two checks
actually performed — page similarity 80%, header similarity 20% — rather
than silently dropping 25% of the score into nothing.

Every passive-discovery and verification call fails soft (network errors
are swallowed into an `error` field on that one candidate) — discovery is
a best-effort convenience, never a hard dependency; `--candidate-ip` lets
a user supply their OWN OSINT results (SecurityTrails/Shodan/Censys/a
prior scan/whatever) directly, since waftest doesn't call paid third-party
APIs on anyone's behalf (same design philosophy as `legit`'s own
"bring your own real requests", not a synthetic guess).
"""
from __future__ import annotations

import socket
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

import httpx

#: Small, common, origin-exposing hostnames worth trying even when crt.sh
#: itself is unreachable or returns nothing — each is independently
#: documented in the sources above as a frequent real-world leak vector.
_SUBDOMAIN_WORDLIST = [
    "direct", "origin", "origin-www", "ftp", "mail", "webmail", "dev",
    "staging", "test", "old", "backup", "cpanel", "admin", "portal",
]


@dataclass
class OriginCandidate:
    source: str                  # "crt.sh:<hostname>" | "wordlist:<hostname>" | "user-supplied"
    ip: str
    status: Optional[int] = None
    body_snippet: str = ""
    page_similarity: float = 0.0    # 0..1, vs. the real target's own response
    header_similarity: float = 0.0  # 0..1
    error: Optional[str] = None

    @property
    def score(self) -> float:
        """0..1 composite. See the module docstring: this is a reduced,
        HTTP-only v1 of the unwaf-inspired weighting (no TLS-certificate
        component), re-weighted over the two checks this version actually
        performs rather than silently losing 25% of the formula."""
        if self.error:
            return 0.0
        return round(0.8 * self.page_similarity + 0.2 * self.header_similarity, 3)

    @property
    def likely_origin(self) -> bool:
        return self.error is None and self.score >= 0.7


@dataclass
class OriginCheckRun:
    target: str
    hostname: str = ""
    baseline_error: Optional[str] = None
    candidates: List[OriginCandidate] = field(default_factory=list)

    @property
    def likely_origins(self) -> List[OriginCandidate]:
        return [c for c in self.candidates if c.likely_origin]


def discover_candidate_ips(
    hostname: str, *, http_client: Optional[httpx.Client] = None,
) -> List[Tuple[str, str]]:
    """Passive OSINT: query crt.sh's free certificate-transparency JSON API
    for every hostname that has ever had a certificate issued under
    *hostname*'s domain, add a small static wordlist, then resolve each
    via plain DNS. Returns deduplicated (source_hostname, ip) pairs,
    excluding any IP *hostname* itself currently resolves to (still behind
    the same front door, not an exposed origin). A query to crt.sh — a
    third-party service — not a request to the target; see the module
    docstring. Swallows all network errors: fewer/no candidates, not an
    exception, since this is a best-effort convenience."""
    try:
        own_ip = socket.gethostbyname(hostname)
    except OSError:
        own_ip = None

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=15.0)
    hostnames = set()
    try:
        resp = client.get(f"https://crt.sh/?q=%25.{hostname}&output=json")
        if resp.status_code == 200:
            for entry in resp.json():
                for h in entry.get("name_value", "").split("\n"):
                    h = h.strip().lstrip("*.")
                    if h and hostname in h:
                        hostnames.add(("crt.sh", h))
    except Exception:  # noqa: BLE001 — any crt.sh failure just means fewer candidates
        pass
    finally:
        if owns_client:
            client.close()

    for w in _SUBDOMAIN_WORDLIST:
        hostnames.add(("wordlist", f"{w}.{hostname}"))

    out: List[Tuple[str, str]] = []
    seen_ips = set()
    for source, h in sorted(hostnames):
        try:
            ip = socket.gethostbyname(h)
        except OSError:
            continue
        if ip == own_ip or ip in seen_ips:
            continue
        seen_ips.add(ip)
        out.append((f"{source}:{h}", ip))
    return out


# Response headers that vary request-to-request regardless of which server
# answered (timestamps, per-request tracing IDs, body-length echoes) —
# comparing these would make an identical origin look dissimilar to itself.
_VOLATILE_HEADERS = {"date", "content-length", "x-request-id", "x-amzn-trace-id",
                     "cf-ray", "etag", "age", "x-cache"}


def verify_candidate(
    client: httpx.Client, real_resp: httpx.Response, source: str,
    hostname: str, ip: str, path: str,
) -> OriginCandidate:
    """Send ONE plain HTTP request directly to *ip*, with the `Host`
    header forced to *hostname* (the real, CDN/WAF-fronted hostname) — the
    exact technique the cited research describes. HTTP-only in this
    version; see the module docstring for why and what that misses."""
    try:
        resp = client.get(f"http://{ip}{path}", headers={"Host": hostname}, timeout=10.0)
    except Exception as e:  # noqa: BLE001 — a dead/unreachable candidate is a normal, expected outcome
        return OriginCandidate(source=source, ip=ip, error=f"{type(e).__name__}: {e}")

    page_sim = SequenceMatcher(None, real_resp.text[:5000], resp.text[:5000]).ratio()
    real_headers = {k.lower(): v for k, v in real_resp.headers.items() if k.lower() not in _VOLATILE_HEADERS}
    cand_headers = {k.lower(): v for k, v in resp.headers.items() if k.lower() not in _VOLATILE_HEADERS}
    all_keys = set(real_headers) | set(cand_headers)
    matches = sum(1 for k in all_keys if real_headers.get(k) == cand_headers.get(k))
    header_sim = matches / len(all_keys) if all_keys else 0.0

    return OriginCandidate(
        source=source, ip=ip, status=resp.status_code, body_snippet=resp.text[:200],
        page_similarity=round(page_sim, 3), header_similarity=round(header_sim, 3),
    )


def run_origin_check(
    target: str, *, candidate_ips: Optional[List[str]] = None,
    discover: bool = True, verify_tls: bool = True,
) -> OriginCheckRun:
    """Fetch *target* once as the baseline, then test every candidate IP
    (auto-discovered via crt.sh/wordlist, plus any user-supplied
    `candidate_ips`) by requesting the same path directly from it with the
    real Host header — never attempts to exploit or bypass anything
    through a candidate, only reports whether it RESEMBLES the real
    target closely enough to likely be the same server."""
    parts = urlsplit(target)
    hostname = parts.hostname or target
    path = parts.path or "/"
    if parts.query:
        path += f"?{parts.query}"

    run = OriginCheckRun(target=target, hostname=hostname)
    with httpx.Client(timeout=15.0, verify=verify_tls, follow_redirects=False) as client:
        try:
            real_resp = client.get(target)
        except Exception as e:  # noqa: BLE001
            run.baseline_error = f"{type(e).__name__}: {e}"
            return run

        pairs: List[Tuple[str, str]] = []
        if discover:
            pairs.extend(discover_candidate_ips(hostname, http_client=client))
        for ip in candidate_ips or []:
            pairs.append(("user-supplied", ip))

        seen_ips = set()
        for source, ip in pairs:
            if ip in seen_ips:
                continue
            seen_ips.add(ip)
            run.candidates.append(verify_candidate(client, real_resp, source, hostname, ip, path))

    return run
