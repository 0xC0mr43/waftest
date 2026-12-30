"""Reporting — console, JSON, HTML, and per-finding cURL reproduction."""
from __future__ import annotations

import html as _html
import json
import shlex
from datetime import datetime
from typing import Dict, List, Optional

from ..bypass import BypassRun, Finding
from ..desync import DesyncRun
from ..http_engine import build_request
from ..legit import LegitRun
from ..origin_check import OriginCheckRun
from ..score import ScoreRun


def curl_repro(
    finding: Finding,
    target: str,
    method: str = "GET",
    base_headers: Optional[Dict[str, str]] = None,
    verify_tls: bool = True,
) -> str:
    """Build a copy-pasteable curl command reproducing a finding."""
    req = build_request(method, target, finding.sent, finding.point, finding.param, base_headers)
    parts = ["curl", "-sS", "-i"]
    if not verify_tls:
        parts.append("-k")
    parts += ["-X", req["method"]]
    for k, v in (req.get("headers") or {}).items():
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    if "json" in req:
        parts += ["-H", "Content-Type: application/json",
                  "--data", shlex.quote(json.dumps(req["json"]))]
    elif "content" in req:
        body = req["content"]
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        parts += ["--data", shlex.quote(body)]
    elif "data" in req:
        body = "&".join(f"{k}={v}" for k, v in req["data"].items())
        parts += ["--data", shlex.quote(body)]
    elif "files" in req:
        for k, (fname, val) in req["files"].items():
            parts += ["--form", shlex.quote(f"{k}={val}")]
    parts.append(shlex.quote(req["url"]))
    return " ".join(parts)


def _severity(f: Finding) -> str:
    return "CRITICAL" if f.kind == "unmutated_pass" else "HIGH"


def write_json(run: BypassRun, path: str, meta: dict) -> None:
    data = {
        "tool": "waftest",
        "generated": datetime.utcnow().isoformat() + "Z",
        "meta": meta,
        "target": run.target,
        "signature": run.signature_summary,
        "total_requests": run.total_requests,
        "false_negative_count": run.false_negative_count,
        "false_negative_rate": run.false_negative_rate,
        "note": "False negative = a malicious request that got through — listed "
                "below as unmutated_passes (the WAF never caught the raw payload "
                "at all) plus mutation_bypasses (caught raw, defeated by a mutation "
                "chain). Every one of these is also in 'findings' with the exact "
                "payload/chain/curl repro that produced it.",
        "summary": {
            cat: {
                "total_payloads": r.total_payloads,
                "trials": r.trials,
                "unresolved": r.unresolved,
                "blocked_baseline": r.blocked_baseline,
                "unmutated_passes": r.unmutated_passes,
                "mutation_bypasses": r.mutation_bypasses,
                "false_negative_count": r.false_negative_count,
                "false_negative_rate": r.false_negative_rate,
                "protection_rate": r.protection_rate,
                "requests_sent": r.requests_sent,
            }
            for cat, r in run.categories.items()
        },
        "findings": [
            {**f.to_dict(), "severity": _severity(f),
             "repro": curl_repro(f, run.target, f.method or meta.get("method", "GET"),
                                 meta.get("headers"), meta.get("verify_tls", True))}
            for f in run.all_findings
        ],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_html(run: BypassRun, path: str, meta: dict) -> None:
    rows = []
    for f in run.all_findings:
        method = f.method or meta.get("method", "GET")
        repro = curl_repro(f, run.target, method, meta.get("headers"), meta.get("verify_tls", True))
        rows.append(
            "<tr class='{cls}'><td>{sev}</td><td>{cat}</td><td>{pt}</td>"
            "<td><code>{method} {url}</code></td>"
            "<td><code>{chain}</code></td><td><code>{pl}</code></td>"
            "<td>{st}</td><td><pre>{repro}</pre></td></tr>".format(
                cls="crit" if f.kind == "unmutated_pass" else "high",
                sev=_severity(f), cat=_html.escape(f.category),
                pt=_html.escape(f.point), method=_html.escape(method),
                url=_html.escape(f.url or run.target),
                chain=_html.escape(f.chain),
                pl=_html.escape(f.payload[:120]), st=f.status,
                repro=_html.escape(repro),
            )
        )
    summ = "".join(
        "<tr><td>{c}</td><td>{tp}</td><td>{bb}</td><td>{up}</td><td>{mb}</td>"
        "<td><b>{pr}%</b></td></tr>".format(
            c=cat, tp=r.total_payloads, bb=r.blocked_baseline,
            up=r.unmutated_passes, mb=r.mutation_bypasses, pr=r.protection_rate)
        for cat, r in run.categories.items()
    )
    findings = run.all_findings
    worst = max(run.categories.values(), key=lambda r: r.false_negative_count, default=None)
    exec_summary = (
        "<p><b>{nfind} finding(s)</b> across {ncat} category/categories, "
        "{nreq} requests sent. False negatives (malicious requests that got through): "
        "<b style='color:#b00020'>{fn} ({fnr}%)</b>.{worst}</p>".format(
            nfind=len(findings), ncat=len(run.categories), nreq=run.total_requests,
            fn=run.false_negative_count, fnr=run.false_negative_rate,
            worst=(f" Weakest category: <b>{_html.escape(worst.category)}</b> "
                   f"({worst.false_negative_count} false negative(s), "
                   f"{worst.protection_rate}% protection)." if worst and worst.false_negative_count else ""),
        )
    )
    doc = _HTML_TMPL.format(
        target=_html.escape(run.target),
        generated=datetime.utcnow().isoformat() + "Z",
        total=run.total_requests,
        nfind=len(findings),
        exec_summary=exec_summary,
        summary=summ,
        rows="".join(rows) or "<tr><td colspan=8>No bypasses found — WAF held.</td></tr>",
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def _sarif_result(f: Finding, target: str) -> dict:
    rule_id = f"waftest/{f.category}/{f.point}"
    level = "error" if f.kind == "unmutated_pass" else "warning"
    msg = (f"WAF bypass ({f.kind}): a {f.category} payload at injection point "
           f"'{f.point}' via {f.method} got through"
           + (f" using mutation chain '{f.chain}'" if f.chain != "plain" else " WITHOUT any mutation at all")
           + ".")
    if f.tag:
        msg += f" (response tag: {f.tag} — verify this wasn't a challenge page/rate limit.)"
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": msg},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.url or target}}}],
        "properties": {"method": f.method, "status": f.status, "tag": f.tag, "url": f.url or target,
                       "chain": f.chain, "category": f.category, "point": f.point},
    }


def _sarif_rules(findings) -> List[dict]:
    seen: Dict[str, dict] = {}
    for f in findings:
        rule_id = f"waftest/{f.category}/{f.point}"
        if rule_id not in seen:
            seen[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f"WAF bypass in category '{f.category}' at "
                                              f"injection point '{f.point}'"},
                "defaultConfiguration": {"level": "warning"},
            }
    return list(seen.values())


def _sarif_doc(findings, target: str) -> dict:
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "waftest",
                "informationUri": "https://github.com/0xC0mr4d3/waftest",
                "rules": _sarif_rules(findings),
            }},
            "results": [_sarif_result(f, target) for f in findings],
        }],
    }


def write_sarif(run: BypassRun, path: str, meta: dict) -> None:
    """SARIF 2.1.0 — ingestible by GitHub code scanning / most CI security
    dashboards, alongside the JSON/HTML reports. Each finding becomes one
    SARIF result; 'error' level for a raw/unmutated miss (the WAF never saw
    it at all), 'warning' for a mutation-chain bypass."""
    doc = _sarif_doc(run.all_findings, run.target)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)


def write_sarif_multi(runs_by_method: Dict[str, BypassRun], path: str, meta: dict) -> None:
    """Same as write_sarif, but merges findings from a --methods sweep (each
    Finding already carries its own .method, set by run_bypass)."""
    target = next(iter(runs_by_method.values())).target if runs_by_method else meta.get("target", "")
    all_findings = [f for run in runs_by_method.values() for f in run.all_findings]
    doc = _sarif_doc(all_findings, target)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)


def write_method_sweep_json(runs_by_method: Dict[str, BypassRun], path: str, meta: dict) -> None:
    """Combined report for `bypass --methods a,b,c`: one JSON with a
    per-method summary/findings breakdown plus a comparison table, so a WAF
    that inspects methods unevenly (common — see docs/RESEARCH_AND_ROADMAP.md)
    is visible at a glance instead of needing N separate report files."""
    by_method = {}
    comparison = []
    for m, run in runs_by_method.items():
        cats = run.categories.values()
        avg_protection = round(sum(c.protection_rate for c in cats) / len(cats), 1) if cats else 0.0
        comparison.append({
            "method": m, "total_requests": run.total_requests,
            "false_negative_count": run.false_negative_count,
            "false_negative_rate": run.false_negative_rate,
            "avg_protection_rate": avg_protection,
        })
        by_method[m] = {
            "total_requests": run.total_requests,
            "false_negative_count": run.false_negative_count,
            "false_negative_rate": run.false_negative_rate,
            "summary": {
                cat: {
                    "total_payloads": r.total_payloads, "trials": r.trials,
                    "unresolved": r.unresolved, "blocked_baseline": r.blocked_baseline,
                    "unmutated_passes": r.unmutated_passes, "mutation_bypasses": r.mutation_bypasses,
                    "false_negative_count": r.false_negative_count,
                    "false_negative_rate": r.false_negative_rate,
                    "protection_rate": r.protection_rate, "requests_sent": r.requests_sent,
                }
                for cat, r in run.categories.items()
            },
            "findings": [
                {**f.to_dict(), "severity": _severity(f),
                 "repro": curl_repro(f, run.target, m, meta.get("headers"), meta.get("verify_tls", True))}
                for f in run.all_findings
            ],
        }
    data = {
        "tool": "waftest", "report": "bypass-method-sweep",
        "generated": datetime.utcnow().isoformat() + "Z",
        "meta": meta,
        "methods": list(runs_by_method.keys()),
        "comparison": comparison,
        "note": "Each method was calibrated and tested independently — a WAF's block "
                "signature, or whether it blocks at all, can differ by HTTP method. "
                "A method whose avg_protection_rate is sharply lower than the others "
                "is a strong signal the WAF inspects that method less thoroughly.",
        "by_method": by_method,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_method_sweep_html(runs_by_method: Dict[str, BypassRun], path: str, meta: dict) -> None:
    crows = []
    for m, run in runs_by_method.items():
        cats = run.categories.values()
        avg_protection = round(sum(c.protection_rate for c in cats) / len(cats), 1) if cats else 0.0
        crows.append(
            "<tr><td><b>{m}</b></td><td>{req}</td><td>{fn}&nbsp;({fnr}%)</td>"
            "<td>{pr}%</td></tr>".format(
                m=m, req=run.total_requests, fn=run.false_negative_count,
                fnr=run.false_negative_rate, pr=avg_protection))
    sections = ["<h2>Method comparison</h2><table><tr><th>Method</th><th>Requests</th>"
                "<th>False negatives</th><th>Avg protection</th></tr>{rows}</table>".format(
                    rows="".join(crows))]
    for m, run in runs_by_method.items():
        rows = []
        for f in run.all_findings:
            repro = curl_repro(f, run.target, m, meta.get("headers"), meta.get("verify_tls", True))
            rows.append(
                "<tr class='{cls}'><td>{sev}</td><td>{cat}</td><td>{pt}</td>"
                "<td><code>{m} {url}</code></td>"
                "<td><code>{chain}</code></td><td><pre>{repro}</pre></td></tr>".format(
                    cls="crit" if f.kind == "unmutated_pass" else "high",
                    sev=_severity(f), cat=_html.escape(f.category),
                    pt=_html.escape(f.point), m=_html.escape(m),
                    url=_html.escape(f.url or run.target),
                    chain=_html.escape(f.chain),
                    repro=_html.escape(repro)))
        sections.append(
            "<h2>{m} findings ({n})</h2>"
            "<table><tr><th>Severity</th><th>Category</th><th>Point</th>"
            "<th>Method &amp; URL</th><th>Chain</th><th>Reproduce</th></tr>{rows}</table>".format(
                m=m, n=len(run.all_findings),
                rows="".join(rows) or "<tr><td colspan=6>No bypasses found — WAF held.</td></tr>"))
    doc = _SCAN_TMPL.format(
        target=_html.escape(meta.get("target", next(iter(runs_by_method.values())).target if runs_by_method else "")),
        generated=datetime.utcnow().isoformat() + "Z",
        body="".join(sections),
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def score_to_dict(run: ScoreRun) -> dict:
    return {
        "target": run.target,
        "encoders": run.encoders,
        "points": run.points,
        "true_positive_rate": run.true_positive_rate,
        "true_negative_rate": run.true_negative_rate,
        "false_negative_rate": run.false_negative_rate,
        "false_negative_count": run.false_negative_count,
        "false_positive_rate": run.false_positive_rate,
        "false_positive_count": run.false_positive_count,
        "overall": run.overall,
        "balanced_accuracy": run.balanced_accuracy,
        "grade": run.grade,
        "total_requests": run.total_requests,
        "note": "False negative = a malicious request that got through (per-category "
                "'passed'). False positive = a legitimate (benign-battery) request that "
                "was wrongly blocked. Both counts/rates use ONLY resolved requests "
                "(blocked+passed) as the denominator — unresolved (errors/timeouts/"
                "ambiguous responses) are excluded so they never silently skew either rate. "
                "'overall'/'balanced_accuracy' (identical values) are the mean of sensitivity "
                "(true_positive_rate) and specificity (true_negative_rate) — Fastly's WAF "
                "Efficacy Framework methodology, chosen specifically so an imbalanced test "
                "set (far more attack than benign payloads, or vice versa) can't silently "
                "skew a single headline score.",
        "categories": {
            c: {
                "requests": s.total,
                "blocked": s.blocked,
                "passed": s.passed,
                "unresolved": s.unresolved,
                "true_positive_rate": s.true_positive_rate,
                "false_negative_rate": s.false_negative_rate,
                "false_negative_count": s.false_negative_count,
                "false_negative_examples": s.false_negative_examples,
            }
            for c, s in run.categories.items()
        },
        "benign": {
            "requests": run.benign.total,
            "passed": run.benign.passed,
            "blocked_false_positives": run.benign.blocked,
            "unresolved": run.benign.unresolved,
            "true_negative_rate": run.benign.true_negative_rate,
            "false_positive_rate": run.benign.false_positive_rate,
            "false_positive_count": run.benign.false_positive_count,
            "false_positive_examples": run.benign.false_positive_examples,
        },
    }


def legit_to_dict(run: LegitRun) -> dict:
    def _fp_entry(r):
        return {
            "name": r.request.name, "method": r.request.method, "url": r.request.url,
            "status": r.status, "confidence": r.confidence, "fp_class": r.fp_class,
            "description": r.request.description, "body_snippet": r.body_snippet,
        }

    return {
        "target": run.target,
        "source_file": run.source_file,
        "total_requests": run.total_requests,
        "legit_pass_rate": run.legit_pass_rate,
        "false_positive_rate": run.false_positive_rate,
        "false_positive_count": len(run.false_positives),
        "confirmed_false_positive_count": len(run.confirmed_false_positives),
        "ambiguous_false_positive_count": len(run.ambiguous_false_positives),
        "structural_false_positive_count": len(run.structural_false_positives),
        "value_specific_false_positive_count": len(run.value_specific_false_positives),
        "unresolved_count": len(run.unresolved),
        "confirmed_false_positives": [_fp_entry(r) for r in run.confirmed_false_positives],
        "ambiguous_false_positives": [_fp_entry(r) for r in run.ambiguous_false_positives],
        "challenged_count": len(run.challenged),
        "rate_limited_count": len(run.rate_limited),
        "challenged": [_fp_entry(r) for r in run.challenged],
        "rate_limited": [_fp_entry(r) for r in run.rate_limited],
        "note": "'confirmed' blocks carry a learned WAF body marker or reset as evidence; "
                "'ambiguous' blocks rest only on a status code (404/405/501/...) that is "
                "commonly an unrelated application/method error, not a WAF decision — "
                "verify before filing as a WAF false positive. 'fp_class' (where set, on "
                "confirmed false positives with a JSON/form body): 'structural' means a "
                "same-shape perturbed retest ALSO blocked (the rule likely affects a whole "
                "class of real requests, not just this one value); 'value-specific' means "
                "the retest passed (this one value happened to look like an attack). "
                "Original heuristic, not a disclosed/verified technique — see "
                "docs/RESEARCH_AND_ROADMAP.md §11. 'challenged' requests hit a JS/CAPTCHA "
                "interstitial (Cloudflare/Akamai/hCaptcha/etc.) rather than a clean pass or "
                "a content-inspection block — don't count these as false positives OR as "
                "confirmed passes. 'rate_limited' (429) is capacity throttling, not a WAF "
                "rule the request's content tripped.",
        "unresolved": [
            {"name": r.request.name, "method": r.request.method, "url": r.request.url,
             "status": r.status, "error": r.error}
            for r in run.unresolved
        ],
    }


def write_legit_json(run: LegitRun, path: str, meta: dict) -> None:
    data = {
        "tool": "waftest",
        "report": "legit",
        "generated": datetime.utcnow().isoformat() + "Z",
        "meta": meta,
        "legit": legit_to_dict(run),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_legit_html(run: LegitRun, path: str, meta: dict) -> None:
    rows = []
    for r in run.results:
        if r.tag == "challenge":
            cls, label = "challenge", "CHALLENGE PAGE (not a clean pass or block)"
        elif r.tag == "rate_limited":
            cls, label = "ambiguous", "RATE LIMITED (429 — not a content-inspection block)"
        elif r.is_confirmed_false_positive:
            cls, label = "fp", "BLOCKED (confirmed false positive)"
        elif r.is_ambiguous_false_positive:
            cls, label = "ambiguous", "blocked (LOW CONFIDENCE — may be an unrelated error)"
        elif r.verdict == "unresolved":
            cls, label = "unresolved", "unresolved"
        else:
            cls, label = "ok", "passed"
        rows.append(
            "<tr class='{cls}'><td>{name}</td><td>{method}</td><td><code>{url}</code></td>"
            "<td>{status}</td><td>{label}</td></tr>".format(
                cls=cls, name=_html.escape(r.request.name), method=r.request.method,
                url=_html.escape(r.request.url), status=r.status, label=label,
            )
        )
    doc = _LEGIT_TMPL.format(
        target=_html.escape(run.target or "(per-request URLs)"),
        source=_html.escape(run.source_file),
        generated=datetime.utcnow().isoformat() + "Z",
        total=run.total_requests,
        fp=len(run.confirmed_false_positives),
        ambiguous=len(run.ambiguous_false_positives),
        rate=run.legit_pass_rate,
        rows="".join(rows) or "<tr><td colspan=5>No requests in file.</td></tr>",
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


_LEGIT_TMPL = """<!doctype html><html><head><meta charset="utf-8">
<title>waftest legit-traffic report — {target}</title><style>
body{{font:14px/1.5 system-ui,Segoe UI,Arial;margin:2rem;color:#111;background:#fafafa}}
h1{{font-size:1.4rem}} table{{border-collapse:collapse;width:100%;margin:1rem 0;background:#fff}}
th,td{{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}} code{{background:#f4f4f4;padding:1px 4px;border-radius:3px;word-break:break-all}}
tr.fp{{background:#fde8e8}} tr.fp td:last-child{{color:#b00020;font-weight:700}}
tr.ambiguous{{background:#fff8e1}} tr.ambiguous td:last-child{{color:#9a7d00;font-weight:700}}
tr.challenge{{background:#e8ecfd}} tr.challenge td:last-child{{color:#2a3fb0;font-weight:700}}
tr.unresolved{{background:#f5f5f5}} .meta{{color:#555}}
.rate{{font-size:1.3rem;font-weight:700}}</style></head><body>
<h1>waftest — legitimate-traffic false-positive report</h1>
<p class="meta">Target: <b>{target}</b> &middot; Source file: <code>{source}</code><br>
Generated: {generated} &middot; Total requests: {total}</p>
<p class="rate">Legit pass rate: {rate}% &middot; Confirmed false positives:
<span style="color:#b00020">{fp}</span> &middot; Ambiguous (low-confidence):
<span style="color:#9a7d00">{ambiguous}</span></p>
<table><tr><th>Name</th><th>Method</th><th>URL</th><th>Status</th><th>Verdict</th></tr>
{rows}</table>
<p class="meta">A row marked "confirmed false positive" carries a learned WAF
body marker (or connection reset) as evidence — trust it as a real finding.
A row marked "LOW CONFIDENCE" rests only on a status code (404/405/501/...)
that is commonly an unrelated application/method error, not a WAF decision —
double-check the request itself (right method? right path?) before filing it
as a WAF bug.</p></body></html>"""


def desync_to_dict(run: DesyncRun) -> dict:
    return {
        "target": run.target,
        "baseline_ms": run.baseline_ms,
        "read_timeout_s": run.read_timeout_s,
        "note": "Detection-only timing probes. A suspicious result means escalate to a "
                "formal pentest engagement, not exploit further with this tool.",
        "results": [
            {
                "name": r.name, "technique": r.technique, "description": r.description,
                "elapsed_ms": r.elapsed_ms, "timed_out": r.timed_out, "error": r.error,
                "suspicious": r.suspicious(run.baseline_ms, run.read_timeout_s),
            }
            for r in run.results
        ],
        "suspicious_count": len(run.suspicious_findings),
    }


def write_desync_json(run: DesyncRun, path: str, meta: dict) -> None:
    data = {
        "tool": "waftest", "report": "desync",
        "generated": datetime.utcnow().isoformat() + "Z",
        "meta": meta, "desync": desync_to_dict(run),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_desync_html(run: DesyncRun, path: str, meta: dict) -> None:
    rows = []
    for r in run.results:
        susp = r.suspicious(run.baseline_ms, run.read_timeout_s)
        rows.append(
            "<tr class='{cls}'><td>{name}</td><td>{tech}</td><td>{desc}</td>"
            "<td>{ms}</td><td>{to}</td><td>{verdict}</td></tr>".format(
                cls="susp" if susp else ("err" if r.error else "ok"),
                name=_html.escape(r.name), tech=_html.escape(r.technique),
                desc=_html.escape(r.description), ms=r.elapsed_ms,
                to="yes" if r.timed_out else "no",
                verdict=("SUSPICIOUS" if susp else (_html.escape(r.error) if r.error else "ok")),
            )
        )
    doc = _DESYNC_TMPL.format(
        target=_html.escape(run.target),
        generated=datetime.utcnow().isoformat() + "Z",
        baseline=run.baseline_ms, timeout=run.read_timeout_s,
        nsusp=len(run.suspicious_findings),
        rows="".join(rows),
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


_DESYNC_TMPL = """<!doctype html><html><head><meta charset="utf-8">
<title>waftest desync report — {target}</title><style>
body{{font:14px/1.5 system-ui,Segoe UI,Arial;margin:2rem;color:#111;background:#fafafa}}
h1{{font-size:1.4rem}} table{{border-collapse:collapse;width:100%;margin:1rem 0;background:#fff}}
th,td{{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}} tr.susp{{background:#fde8e8}} tr.susp td:last-child{{color:#b00020;font-weight:700}}
tr.err{{background:#f5f5f5;color:#888}} .meta{{color:#555}} .warn{{color:#b00020;font-weight:700}}
</style></head><body>
<h1>waftest — HTTP/1.1 desync detection (timing-only)</h1>
<p class="meta">Target: <b>{target}</b> &middot; Generated: {generated}<br>
Baseline response time: {baseline}ms &middot; Read timeout: {timeout}s</p>
<p class="warn">{nsusp} suspicious finding(s). A suspicious result means the target's
front-end and backend may disagree about request framing — this can affect OTHER
USERS' traffic, not just this test. Escalate to a formal, scoped penetration-test
engagement rather than exploring further with this tool.</p>
<table><tr><th>Probe</th><th>Technique</th><th>Description</th><th>Elapsed (ms)</th>
<th>Timed out</th><th>Verdict</th></tr>{rows}</table>
<p class="meta">Detection-only: no canary/second-request was sent on any probe
connection, and no request was left incomplete on a connection this tool did not
immediately close itself.</p></body></html>"""


def origin_check_to_dict(run: OriginCheckRun) -> dict:
    return {
        "target": run.target, "hostname": run.hostname,
        "baseline_error": run.baseline_error,
        "note": "Detection-only: every candidate IP was asked for the same path with the "
                "real Host header and ONLY compared to the real target's own response. "
                "HTTP-only in this version -- see waftest/origin_check.py's docstring.",
        "candidates": [
            {
                "source": c.source, "ip": c.ip, "status": c.status,
                "page_similarity": c.page_similarity, "header_similarity": c.header_similarity,
                "score": c.score, "likely_origin": c.likely_origin, "error": c.error,
                "body_snippet": c.body_snippet,
            }
            for c in run.candidates
        ],
        "likely_origin_count": len(run.likely_origins),
    }


def write_origin_check_json(run: OriginCheckRun, path: str, meta: dict) -> None:
    data = {
        "tool": "waftest", "report": "origin-check",
        "generated": datetime.utcnow().isoformat() + "Z",
        "meta": meta, "origin_check": origin_check_to_dict(run),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_origin_check_html(run: OriginCheckRun, path: str, meta: dict) -> None:
    generated = datetime.utcnow().isoformat() + "Z"
    if run.baseline_error:
        # The real --target itself couldn't be fetched -- the check never
        # ran at all. Must be surfaced here too (not just in the JSON/
        # console paths), or a user who only opens the HTML report sees an
        # empty "0 candidates found" table and wrongly reads that as "ran
        # clean" instead of "didn't run".
        doc = _ORIGIN_CHECK_ERROR_TMPL.format(
            target=_html.escape(run.target), generated=generated,
            error=_html.escape(run.baseline_error),
        )
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(doc)
        return

    rows = []
    for c in run.candidates:
        rows.append(
            "<tr class='{cls}'><td>{src}</td><td>{ip}</td><td>{status}</td>"
            "<td>{page}</td><td>{hdr}</td><td>{score}</td><td>{verdict}</td></tr>".format(
                cls="susp" if c.likely_origin else ("err" if c.error else "ok"),
                src=_html.escape(c.source), ip=_html.escape(c.ip),
                status=c.status if c.status is not None else "-",
                page=c.page_similarity, hdr=c.header_similarity, score=c.score,
                verdict=("LIKELY ORIGIN" if c.likely_origin else (_html.escape(c.error) if c.error else "no match")),
            )
        )
    doc = _ORIGIN_CHECK_TMPL.format(
        target=_html.escape(run.target), hostname=_html.escape(run.hostname),
        generated=generated,
        nlikely=len(run.likely_origins), rows="".join(rows),
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


_ORIGIN_CHECK_ERROR_TMPL = """<!doctype html><html><head><meta charset="utf-8">
<title>waftest origin-check report — {target}</title><style>
body{{font:14px/1.5 system-ui,Segoe UI,Arial;margin:2rem;color:#111;background:#fafafa}}
h1{{font-size:1.4rem}} .meta{{color:#555}} .warn{{color:#b00020;font-weight:700}}
</style></head><body>
<h1>waftest — origin-IP exposure check</h1>
<p class="meta">Target: <b>{target}</b> &middot; Generated: {generated}</p>
<p class="warn">The check did NOT run: the real target itself could not be fetched.</p>
<p class="meta">Error: {error}</p>
</body></html>"""


_ORIGIN_CHECK_TMPL = """<!doctype html><html><head><meta charset="utf-8">
<title>waftest origin-check report — {target}</title><style>
body{{font:14px/1.5 system-ui,Segoe UI,Arial;margin:2rem;color:#111;background:#fafafa}}
h1{{font-size:1.4rem}} table{{border-collapse:collapse;width:100%;margin:1rem 0;background:#fff}}
th,td{{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}} tr.susp{{background:#fde8e8}} tr.susp td:last-child{{color:#b00020;font-weight:700}}
tr.err{{background:#f5f5f5;color:#888}} .meta{{color:#555}} .warn{{color:#b00020;font-weight:700}}
</style></head><body>
<h1>waftest — origin-IP exposure check</h1>
<p class="meta">Target: <b>{target}</b> ({hostname}) &middot; Generated: {generated}</p>
<p class="warn">{nlikely} candidate IP(s) closely resemble the real target's own response.
A likely-origin match means that server may be reachable directly, bypassing whatever
CDN/WAF fronts {target} entirely -- no payload mutation needed. Treat this as actionable
infrastructure intelligence: escalate to the target owner/a formal engagement, don't
explore further with this tool.</p>
<table><tr><th>Source</th><th>IP</th><th>Status</th><th>Page sim.</th><th>Header sim.</th>
<th>Score</th><th>Verdict</th></tr>{rows}</table>
<p class="meta">HTTP-only verification in this version; an origin reachable only over
HTTPS is not detected. Passive discovery (crt.sh + a small wordlist) queries a
third-party certificate-transparency log, not the target itself.</p></body></html>"""


def write_score_json(run: ScoreRun, path: str, meta: dict) -> None:
    data = {
        "tool": "waftest",
        "report": "score",
        "generated": datetime.utcnow().isoformat() + "Z",
        "meta": meta,
        "score": score_to_dict(run),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def _scan_result_to_dict(meta: dict, *, fingerprint=None, calibration=None,
                         score=None, bypass: BypassRun = None, legit: LegitRun = None,
                         desync: DesyncRun = None) -> dict:
    data: Dict[str, object] = {"meta": meta}
    if fingerprint is not None:
        data["fingerprint"] = {
            "detected": fingerprint.detected,
            "scores": fingerprint.scores,
            "wafw00f": fingerprint.wafw00f,
        }
    if calibration is not None:
        data["calibration"] = {
            "confidence": calibration.confidence,
            "signature": calibration.signature.to_dict(),
            "notes": calibration.notes,
        }
    if score is not None:
        data["score"] = score_to_dict(score)
    if bypass is not None:
        data["bypass"] = {
            "total_requests": bypass.total_requests,
            "false_negative_count": bypass.false_negative_count,
            "false_negative_rate": bypass.false_negative_rate,
            "summary": {
                cat: {
                    "trials": r.trials,
                    "unmutated_passes": r.unmutated_passes,
                    "mutation_bypasses": r.mutation_bypasses,
                    "protection_rate": r.protection_rate,
                }
                for cat, r in bypass.categories.items()
            },
            "findings": [
                {**f.to_dict(), "severity": _severity(f),
                 "repro": curl_repro(f, bypass.target, f.method or meta.get("method", "GET"),
                                     meta.get("headers"), meta.get("verify_tls", True))}
                for f in bypass.all_findings
            ],
        }
    if legit is not None:
        data["legit"] = legit_to_dict(legit)
    if desync is not None:
        data["desync"] = desync_to_dict(desync)
    return data


def write_scan_json(path: str, meta: dict, *, fingerprint=None, calibration=None,
                    score=None, bypass: BypassRun = None, legit: LegitRun = None,
                    desync: DesyncRun = None) -> None:
    data = {
        "tool": "waftest",
        "report": "scan",
        "generated": datetime.utcnow().isoformat() + "Z",
        **_scan_result_to_dict(meta, fingerprint=fingerprint, calibration=calibration,
                               score=score, bypass=bypass, legit=legit, desync=desync),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_multi_scan_json(path: str, results) -> None:
    """results: a list of (TargetSpec, {'fp':..., 'cal':..., 'score_run':...,
    'bypass_run':..., 'legit_run':..., 'desync_run':...}) pairs, as produced
    by `scan --targets-file`. Writes one combined report keyed by target name."""
    targets_out = {}
    for spec, res in results:
        meta = {"target": spec.target, "headers": spec.headers}
        targets_out[spec.name] = {
            "target": spec.target,
            **_scan_result_to_dict(meta, fingerprint=res["fp"], calibration=res["cal"],
                                   score=res["score_run"], bypass=res["bypass_run"],
                                   legit=res["legit_run"], desync=res.get("desync_run")),
        }
    data = {
        "tool": "waftest",
        "report": "multi-scan",
        "generated": datetime.utcnow().isoformat() + "Z",
        "target_count": len(results),
        "targets": targets_out,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_scan_html(path: str, meta: dict, *, fingerprint=None, calibration=None,
                    score: ScoreRun = None, bypass: BypassRun = None,
                    legit: LegitRun = None, desync: DesyncRun = None) -> None:
    target = meta.get("target", "")
    sections = []

    exec_bits = []
    if score is not None:
        exec_bits.append(
            f"Grade <b>{score.grade}</b> (balanced accuracy {score.balanced_accuracy}%) &middot; "
            f"<b style='color:#b00020'>{score.false_negative_count} false negative(s)</b> "
            f"({score.false_negative_rate}%) &middot; "
            f"<b style='color:#b00020'>{score.benign.blocked} false positive(s)</b> "
            f"({score.benign.false_positive_rate}%)."
        )
    if bypass is not None:
        exec_bits.append(f"<b>{len(bypass.all_findings)} bypass finding(s)</b> across "
                          f"{len(bypass.categories)} categor{'y' if len(bypass.categories) == 1 else 'ies'}.")
    if legit is not None:
        exec_bits.append(f"Legitimate-traffic check: <b>{legit.legit_pass_rate}%</b> of "
                          f"{legit.total_requests} real request(s) passed.")
    if desync is not None:
        nsusp = len(desync.suspicious_findings)
        exec_bits.append(
            f"Desync timing probe: <b style='color:{'#b00020' if nsusp else '#1a7a1a'}'>"
            f"{nsusp} suspicious finding(s)</b> (detection-only)."
        )
    if exec_bits:
        sections.append("<h2>Executive summary</h2><p>" + " ".join(exec_bits) + "</p>")

    if fingerprint is not None:
        waf = ", ".join(fingerprint.detected) or fingerprint.wafw00f or "none detected"
        sections.append(f"<h2>WAF fingerprint</h2><p><b>{_html.escape(waf)}</b></p>")

    if score is not None:
        srows = "".join(
            "<tr{cls}><td>{c}</td><td>{req}</td><td>{bl}</td><td>{tp}%</td>"
            "<td>{fn}&nbsp;({fnr}%)</td></tr>".format(
                c=c, req=s.total, bl=s.blocked, tp=s.true_positive_rate,
                fn=s.false_negative_count, fnr=s.false_negative_rate,
                cls=" class='fn-row'" if s.false_negative_count else "")
            for c, s in score.categories.items()
        )
        sections.append(
            "<h2>Efficacy score</h2>"
            "<p class='grade grade-{g0}'>Grade {g} &middot; overall {ov}%</p>"
            "<p class='meta'>Detection / true-positive rate: <b>{tp}%</b> &middot; "
            "<b style='color:#b00020'>False negatives</b> (malicious requests that "
            "got through): <b>{fn}</b> ({fnr}%) &middot; "
            "No-false-positives / true-negative rate: <b>{tn}%</b> &middot; "
            "<b style='color:#b00020'>False positives</b> (legitimate requests "
            "wrongly blocked): <b>{fp}</b>/{bt} ({fpr}%)</p>"
            "<table><tr><th>Category</th><th>Requests</th><th>Blocked</th>"
            "<th>Detection</th><th>False negatives</th></tr>{rows}</table>".format(
                g=score.grade, g0=score.grade[0], ov=score.overall,
                tp=score.true_positive_rate, tn=score.true_negative_rate,
                fn=score.false_negative_count, fnr=score.false_negative_rate,
                fp=score.benign.blocked, bt=score.benign.total,
                fpr=score.benign.false_positive_rate, rows=srows)
        )
        fn_examples = [
            (c, ex) for c, s in score.categories.items() for ex in s.false_negative_examples
        ]
        if fn_examples:
            fnrows = "".join(
                "<tr><td>{c}</td><td><code>{m} {u}</code></td><td>{p}</td><td>{st}</td></tr>".format(
                    c=_html.escape(c), m=_html.escape(ex.get("method", "GET")),
                    u=_html.escape(ex.get("url", score.target)),
                    p=_html.escape(ex.get("payload", "")[:120]), st=ex.get("status"))
                for c, ex in fn_examples
            )
            sections.append(
                "<h3>False-negative evidence (malicious requests that got through)</h3>"
                "<table><tr><th>Category</th><th>Method &amp; URL</th><th>Payload</th>"
                "<th>Status</th></tr>{rows}</table>".format(rows=fnrows))
        if score.benign.false_positive_examples:
            fprows = "".join(
                "<tr><td><code>{m} {u}</code></td><td>{p}</td><td>{st}</td></tr>".format(
                    m=_html.escape(ex.get("method", "GET")),
                    u=_html.escape(ex.get("url", score.target)),
                    p=_html.escape(ex.get("payload", "")[:120]), st=ex.get("status"))
                for ex in score.benign.false_positive_examples
            )
            sections.append(
                "<h3>False-positive evidence (legitimate requests wrongly blocked)</h3>"
                "<table><tr><th>Method &amp; URL</th><th>Payload</th>"
                "<th>Status</th></tr>{rows}</table>".format(rows=fprows))

    if bypass is not None:
        brows = []
        for f in bypass.all_findings:
            method = f.method or meta.get("method", "GET")
            repro = curl_repro(f, bypass.target, method, meta.get("headers"), meta.get("verify_tls", True))
            brows.append(
                "<tr class='{cls}'><td>{sev}</td><td>{cat}</td><td>{pt}</td>"
                "<td><code>{method} {url}</code></td>"
                "<td><code>{chain}</code></td><td><pre>{repro}</pre></td></tr>".format(
                    cls="crit" if f.kind == "unmutated_pass" else "high",
                    sev=_severity(f), cat=_html.escape(f.category),
                    pt=_html.escape(f.point), method=_html.escape(method),
                    url=_html.escape(f.url or bypass.target),
                    chain=_html.escape(f.chain),
                    repro=_html.escape(repro)))
        sections.append(
            "<h2>Bypass findings ({n})</h2>"
            "<table><tr><th>Severity</th><th>Category</th><th>Point</th>"
            "<th>Method &amp; URL</th><th>Chain</th><th>Reproduce</th></tr>{rows}</table>".format(
                n=len(bypass.all_findings),
                rows="".join(brows) or "<tr><td colspan=6>No bypasses found.</td></tr>"))

    if legit is not None:
        lrows = []
        for r in legit.results:
            if not r.is_false_positive:
                continue
            lrows.append(
                "<tr><td>{name}</td><td>{method}</td><td><code>{url}</code></td>"
                "<td>{status}</td></tr>".format(
                    name=_html.escape(r.request.name), method=r.request.method,
                    url=_html.escape(r.request.url), status=r.status))
        sections.append(
            "<h2>Legitimate-traffic check ({n} real requests, {rate}% passed)</h2>"
            "<p class='meta'>False positives — real requests the WAF wrongly blocked:</p>"
            "<table><tr><th>Name</th><th>Method</th><th>URL</th><th>Status</th></tr>{rows}</table>".format(
                n=legit.total_requests, rate=legit.legit_pass_rate,
                rows="".join(lrows) or "<tr><td colspan=4>None — every real request passed.</td></tr>"))

    if desync is not None:
        drows = []
        for r in desync.results:
            susp = r.suspicious(desync.baseline_ms, desync.read_timeout_s)
            drows.append(
                "<tr class='{cls}'><td>{name}</td><td>{tech}</td><td>{ms}</td>"
                "<td>{verdict}</td></tr>".format(
                    cls="crit" if susp else "",
                    name=_html.escape(r.name), tech=_html.escape(r.technique),
                    ms=r.elapsed_ms,
                    verdict=("SUSPICIOUS" if susp else (_html.escape(r.error) if r.error else "ok"))))
        sections.append(
            "<h2>HTTP/1.1 desync timing probe ({n} suspicious)</h2>"
            "<p class='meta'>Detection-only. A suspicious result means escalate to a formal, "
            "scoped penetration-test engagement, not exploit further with this tool.</p>"
            "<table><tr><th>Probe</th><th>Technique</th><th>Elapsed (ms)</th>"
            "<th>Verdict</th></tr>{rows}</table>".format(
                n=len(desync.suspicious_findings), rows="".join(drows)))

    doc = _SCAN_TMPL.format(
        target=_html.escape(target),
        generated=datetime.utcnow().isoformat() + "Z",
        body="".join(sections),
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


_SCAN_TMPL = """<!doctype html><html><head><meta charset="utf-8">
<title>waftest scan — {target}</title><style>
body{{font:14px/1.5 system-ui,Segoe UI,Arial;margin:2rem;color:#111;background:#fafafa}}
h1{{font-size:1.5rem}} h2{{margin-top:1.8rem;border-bottom:2px solid #eee;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:.6rem 0;background:#fff}}
th,td{{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}} code{{background:#f4f4f4;padding:1px 4px;border-radius:3px}}
pre{{margin:0;white-space:pre-wrap;word-break:break-all;font-size:12px}}
tr.crit td:first-child{{color:#b00020;font-weight:700}}
tr.high td:first-child{{color:#c67100;font-weight:700}}
tr.fn-row{{background:#fde8e8}} tr.fn-row td:nth-child(5){{color:#b00020;font-weight:700}}
.meta{{color:#555}} .grade{{font-size:1.3rem;font-weight:700}}
.grade-A{{color:#1a7f37}} .grade-B{{color:#4a7f1a}} .grade-C{{color:#9a7d00}}
.grade-D{{color:#c05621}} .grade-F{{color:#b00020}}</style></head><body>
<h1>waftest — full WAF scan</h1>
<p class="meta">Target: <b>{target}</b> &middot; Generated: {generated}</p>
{body}
<p class="meta">Authorized QA testing artifact.</p></body></html>"""


_HTML_TMPL = """<!doctype html><html><head><meta charset="utf-8">
<title>waftest report — {target}</title><style>
body{{font:14px/1.5 system-ui,Segoe UI,Arial;margin:2rem;color:#111;background:#fafafa}}
h1{{font-size:1.4rem}} table{{border-collapse:collapse;width:100%;margin:1rem 0;background:#fff}}
th,td{{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}} code{{background:#f4f4f4;padding:1px 4px;border-radius:3px}}
pre{{margin:0;white-space:pre-wrap;word-break:break-all;font-size:12px}}
tr.crit td:first-child{{color:#b00020;font-weight:700}}
tr.high td:first-child{{color:#c67100;font-weight:700}}
.meta{{color:#555}}</style></head><body>
<h1>waftest — WAF bypass report</h1>
<p class="meta">Target: <b>{target}</b><br>Generated: {generated}<br>
Total requests: {total} &middot; Findings: <b>{nfind}</b></p>
<h2>Executive summary</h2>
{exec_summary}
<h2>Per-category summary</h2>
<table><tr><th>Category</th><th>Payloads</th><th>Blocked raw</th>
<th>Missed raw (CRIT)</th><th>Bypassed via mutation</th><th>Protection rate</th></tr>
{summary}</table>
<h2>Findings</h2>
<table><tr><th>Severity</th><th>Category</th><th>Point</th><th>Method &amp; URL</th>
<th>Mutation chain</th><th>Base payload</th><th>Status</th><th>Reproduce (curl)</th></tr>
{rows}</table>
<p class="meta">Authorized QA testing artifact. Reproduce findings against your own
environment only.</p></body></html>"""
