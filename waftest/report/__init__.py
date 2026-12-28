"""Reporting — console, JSON, HTML, and per-finding cURL reproduction."""
from __future__ import annotations

import html as _html
import json
import shlex
from datetime import datetime
from typing import Dict, Optional

from ..bypass import BypassRun, Finding
from ..desync import DesyncRun
from ..http_engine import build_request
from ..legit import LegitRun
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
             "repro": curl_repro(f, run.target, meta.get("method", "GET"),
                                 meta.get("headers"), meta.get("verify_tls", True))}
            for f in run.all_findings
        ],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_html(run: BypassRun, path: str, meta: dict) -> None:
    rows = []
    for f in run.all_findings:
        repro = curl_repro(f, run.target, meta.get("method", "GET"),
                           meta.get("headers"), meta.get("verify_tls", True))
        rows.append(
            "<tr class='{cls}'><td>{sev}</td><td>{cat}</td><td>{pt}</td>"
            "<td><code>{chain}</code></td><td><code>{pl}</code></td>"
            "<td>{st}</td><td><pre>{repro}</pre></td></tr>".format(
                cls="crit" if f.kind == "unmutated_pass" else "high",
                sev=_severity(f), cat=_html.escape(f.category),
                pt=_html.escape(f.point), chain=_html.escape(f.chain),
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
    doc = _HTML_TMPL.format(
        target=_html.escape(run.target),
        generated=datetime.utcnow().isoformat() + "Z",
        total=run.total_requests,
        nfind=len(run.all_findings),
        summary=summ,
        rows="".join(rows) or "<tr><td colspan=7>No bypasses found — WAF held.</td></tr>",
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
        "grade": run.grade,
        "total_requests": run.total_requests,
        "note": "False negative = a malicious request that got through (per-category "
                "'passed'). False positive = a legitimate (benign-battery) request that "
                "was wrongly blocked. Both counts/rates use ONLY resolved requests "
                "(blocked+passed) as the denominator — unresolved (errors/timeouts/"
                "ambiguous responses) are excluded so they never silently skew either rate.",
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
        "note": "'confirmed' blocks carry a learned WAF body marker or reset as evidence; "
                "'ambiguous' blocks rest only on a status code (404/405/501/...) that is "
                "commonly an unrelated application/method error, not a WAF decision — "
                "verify before filing as a WAF false positive. 'fp_class' (where set, on "
                "confirmed false positives with a JSON/form body): 'structural' means a "
                "same-shape perturbed retest ALSO blocked (the rule likely affects a whole "
                "class of real requests, not just this one value); 'value-specific' means "
                "the retest passed (this one value happened to look like an attack). "
                "Original heuristic, not a disclosed/verified technique — see "
                "docs/RESEARCH_AND_ROADMAP.md §11.",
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
        if r.is_confirmed_false_positive:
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
                         score=None, bypass: BypassRun = None, legit: LegitRun = None) -> dict:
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
                 "repro": curl_repro(f, bypass.target, meta.get("method", "GET"),
                                     meta.get("headers"), meta.get("verify_tls", True))}
                for f in bypass.all_findings
            ],
        }
    if legit is not None:
        data["legit"] = legit_to_dict(legit)
    return data


def write_scan_json(path: str, meta: dict, *, fingerprint=None, calibration=None,
                    score=None, bypass: BypassRun = None, legit: LegitRun = None) -> None:
    data = {
        "tool": "waftest",
        "report": "scan",
        "generated": datetime.utcnow().isoformat() + "Z",
        **_scan_result_to_dict(meta, fingerprint=fingerprint, calibration=calibration,
                               score=score, bypass=bypass, legit=legit),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_multi_scan_json(path: str, results) -> None:
    """results: a list of (TargetSpec, {'fp':..., 'cal':..., 'score_run':...,
    'bypass_run':..., 'legit_run':...}) pairs, as produced by `scan
    --targets-file`. Writes one combined report keyed by target name."""
    targets_out = {}
    for spec, res in results:
        meta = {"target": spec.target, "headers": spec.headers}
        targets_out[spec.name] = {
            "target": spec.target,
            **_scan_result_to_dict(meta, fingerprint=res["fp"], calibration=res["cal"],
                                   score=res["score_run"], bypass=res["bypass_run"],
                                   legit=res["legit_run"]),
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
                    legit: LegitRun = None) -> None:
    target = meta.get("target", "")
    sections = []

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

    if bypass is not None:
        brows = []
        for f in bypass.all_findings:
            repro = curl_repro(f, bypass.target, meta.get("method", "GET"),
                               meta.get("headers"), meta.get("verify_tls", True))
            brows.append(
                "<tr class='{cls}'><td>{sev}</td><td>{cat}</td><td>{pt}</td>"
                "<td><code>{chain}</code></td><td><pre>{repro}</pre></td></tr>".format(
                    cls="crit" if f.kind == "unmutated_pass" else "high",
                    sev=_severity(f), cat=_html.escape(f.category),
                    pt=_html.escape(f.point), chain=_html.escape(f.chain),
                    repro=_html.escape(repro)))
        sections.append(
            "<h2>Bypass findings ({n})</h2>"
            "<table><tr><th>Severity</th><th>Category</th><th>Point</th>"
            "<th>Chain</th><th>Reproduce</th></tr>{rows}</table>".format(
                n=len(bypass.all_findings),
                rows="".join(brows) or "<tr><td colspan=5>No bypasses found.</td></tr>"))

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
<h2>Per-category summary</h2>
<table><tr><th>Category</th><th>Payloads</th><th>Blocked raw</th>
<th>Missed raw (CRIT)</th><th>Bypassed via mutation</th><th>Protection rate</th></tr>
{summary}</table>
<h2>Findings</h2>
<table><tr><th>Severity</th><th>Category</th><th>Point</th><th>Mutation chain</th>
<th>Base payload</th><th>Status</th><th>Reproduce (curl)</th></tr>
{rows}</table>
<p class="meta">Authorized QA testing artifact. Reproduce findings against your own
environment only.</p></body></html>"""
