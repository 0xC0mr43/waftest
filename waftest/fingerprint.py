"""WAF fingerprinting — identify the vendor in front of the target.

Two layers:
1. A built-in signature table (headers, cookies, body markers, block status)
   matched against a benign response and a triggering (malicious) response.
2. Optional shell-out to ``wafw00f`` if it is installed, whose verdict is
   merged in. waftest never *requires* external tools.
"""
from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .http_engine import Engine, build_request

# name -> dict of signal regexes. Any hit contributes to a match.
SIGNATURES: Dict[str, Dict[str, str]] = {
    "Cloudflare": {"header": r"cf-ray|__cflb|cf-cache-status|cf-mitigated|nel:.*report-to.*cf",
                   "cookie": r"__cfduid|cf_clearance|__cf_bm",
                   "server": r"cloudflare", "body": r"cloudflare|attention required|cf-error-details"},
    "AWS WAF / CloudFront": {"header": r"x-amz|x-amzn-RequestId|x-amz-cf-id|x-amzn-waf-action",
                             "server": r"awselb|cloudfront",
                             "body": r"forbidden.{0,40}aws|request blocked.{0,40}aws"},
    # Google Cloud Armor sits behind Google Front End (GFE) — Cloud Armor
    # itself adds no distinctive header, so fingerprinting relies on GFE's
    # own signature plus Cloud Armor's block-page wording.
    # https://cloud.google.com/armor/docs/security-policy-overview
    "Google Cloud Armor / GFE": {"server": r"google\s*frontend|gfe",
                                 "header": r"x-cloud-trace-context",
                                 "body": r"google cloud armor|this request has been blocked"},
    "Akamai": {"header": r"akamai|x-akamai", "server": r"akamaighost", "body": r"akamai"},
    "Imperva Incapsula": {"header": r"x-iinfo|x-cdn", "cookie": r"incap_ses|visid_incap", "body": r"incapsula|_Incapsula_Resource"},
    "F5 BIG-IP ASM": {"cookie": r"TS[0-9a-f]{6,}|BIGipServer", "body": r"the requested url was rejected|support id"},
    "ModSecurity": {"server": r"mod_security|modsecurity", "body": r"mod_security|not acceptable|modsecurity"},
    "Barracuda": {"cookie": r"barra_counter_session", "body": r"barracuda"},
    "Sucuri": {"header": r"x-sucuri-id|x-sucuri-cache", "server": r"sucuri", "body": r"sucuri"},
    "Fortinet FortiWeb": {"cookie": r"FORTIWAFSID", "body": r"fortiweb|fortinet"},
    "Wallarm": {"header": r"nginx-wallarm", "server": r"wallarm"},
    "Azure Front Door / WAF": {"header": r"x-azure-ref|x-msedge-ref", "server": r"azure"},
    "Nemesida": {"body": r"nemesida|suspicious activity"},
    "DenyAll": {"cookie": r"sessioncookie", "body": r"condition intercepted|denyall"},
    "Citrix NetScaler": {"cookie": r"ns_af|citrix_ns_id", "header": r"via:.*ns-cache"},
}

# Modern edge/gateway/serverless platform signatures — NOT WAF vendors.
# "any application built with modern technology" increasingly sits behind
# one of these instead of (or in addition to) a classic WAF; knowing which
# one matters because each has its own body-inspection/protocol quirks
# (e.g. Vercel/Netlify edge functions, Kong/Apigee API gateways, Envoy
# service-mesh ingress). Kept in a separate table from SIGNATURES so a
# platform match is never mistaken for "this is the WAF".
PLATFORM_SIGNATURES: Dict[str, Dict[str, str]] = {
    "Vercel": {"header": r"x-vercel-id|x-vercel-cache", "server": r"vercel"},
    "Netlify": {"header": r"x-nf-request-id", "server": r"netlify"},
    "Fastly": {"header": r"x-served-by|x-fastly-request-id", "server": r"varnish"},
    "AWS API Gateway": {"header": r"x-amzn-apigateway|x-amz-apigw-id", "server": r"amazon\s*api\s*gateway"},
    "Kong API Gateway": {"header": r"via:.*kong|x-kong-", "server": r"kong"},
    "Apigee": {"header": r"x-apigee"},
    "Envoy / Istio": {"header": r"x-envoy-|server:.*envoy", "server": r"envoy"},
    "Google Cloud Run / Functions": {"header": r"x-cloud-trace-context", "server": r"google\s*frontend"},
}


@dataclass
class Fingerprint:
    detected: List[str] = field(default_factory=list)
    scores: Dict[str, int] = field(default_factory=dict)
    evidence: Dict[str, List[str]] = field(default_factory=dict)
    wafw00f: Optional[str] = None
    headers_seen: Dict[str, str] = field(default_factory=dict)
    # Edge/gateway/serverless platform(s) observed — separate from `detected`
    # (WAF vendors) so one is never mistaken for the other.
    platforms: List[str] = field(default_factory=list)
    platform_evidence: Dict[str, List[str]] = field(default_factory=dict)

    @property
    def best(self) -> Optional[str]:
        return self.detected[0] if self.detected else None


def _match(signals: Dict[str, str], *, headers: Dict[str, str], body: str):
    hits = []
    hay_header = "\n".join(f"{k}: {v}" for k, v in headers.items())
    server = headers.get("server", "")
    cookie = headers.get("set-cookie", "")
    for signal, pat in signals.items():
        rx = re.compile(pat, re.IGNORECASE)
        target = {"header": hay_header, "server": server, "cookie": cookie, "body": body}.get(signal, hay_header)
        m = rx.search(target or "")
        if m:
            hits.append(f"{signal}~{m.group(0)[:40]}")
    return hits


async def fingerprint(
    engine: Engine,
    url: str,
    method: str = "GET",
    point: str = "query",
    param: str = "q",
    base_headers: Optional[dict] = None,
    use_wafw00f: bool = True,
) -> Fingerprint:
    trigger = "<script>alert(1)</script>' OR 1=1-- -/../../etc/passwd"
    async with engine.client(base_headers) as client:
        benign_req = build_request(method, url, "healthcheck", point, param, base_headers)
        trig_req = build_request(method, url, trigger, point, param, base_headers)
        benign, trig = await asyncio.gather(
            engine.send(client, **benign_req),
            engine.send(client, **trig_req),
        )

    fp = Fingerprint()
    platform_scores: Dict[str, int] = {}
    for resp in (benign, trig):
        fp.headers_seen.update(resp.headers)
        for name, signals in SIGNATURES.items():
            hits = _match(signals, headers=resp.headers, body=resp.body_snippet)
            if hits:
                fp.scores[name] = fp.scores.get(name, 0) + len(hits)
                fp.evidence.setdefault(name, [])
                for h in hits:
                    if h not in fp.evidence[name]:
                        fp.evidence[name].append(h)
        for name, signals in PLATFORM_SIGNATURES.items():
            hits = _match(signals, headers=resp.headers, body=resp.body_snippet)
            if hits:
                platform_scores[name] = platform_scores.get(name, 0) + len(hits)
                fp.platform_evidence.setdefault(name, [])
                for h in hits:
                    if h not in fp.platform_evidence[name]:
                        fp.platform_evidence[name].append(h)

    fp.detected = [n for n, _ in sorted(fp.scores.items(), key=lambda kv: kv[1], reverse=True)]
    fp.platforms = [n for n, _ in sorted(platform_scores.items(), key=lambda kv: kv[1], reverse=True)]

    if use_wafw00f and shutil.which("wafw00f"):
        try:
            out = subprocess.run(
                ["wafw00f", url, "-a"], capture_output=True, text=True, timeout=60
            )
            m = re.search(r"is behind (.+?)(?: WAF|\.|\n)", out.stdout, re.IGNORECASE)
            if m:
                fp.wafw00f = m.group(1).strip()
        except (subprocess.SubprocessError, OSError):
            pass

    return fp
