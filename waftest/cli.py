"""waftest command-line interface.

Commands:
  waftest list                      show payload categories & mutation building blocks
  waftest fingerprint  --target U   identify the WAF
  waftest calibrate    --target U   learn the target's block signature
  waftest bypass       --target U   discover bypasses (the main command)
  waftest score        --target U   grade efficacy (detection % + false-positive %)
  waftest scan         --target U   fingerprint + calibrate + score + bypass [+ legit] in one report
  waftest legit --file F            replay YOUR real requests verbatim — the
                                     authoritative false-positive check
  waftest desync --target U         detection-only HTTP/1.1 desync timing
                                     probe (extra consent required)
"""
from __future__ import annotations

import asyncio
import os
import sys
from typing import Dict, List, Optional
from urllib.parse import urlsplit

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

# Windows terminals often default to cp1252; force UTF-8 so rich glyphs
# (spinners, checkmarks, box-drawing) don't crash on encode.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001  pragma: no cover
        pass

from . import __version__
from .calibrate import calibrate as run_calibrate
from .chain_stats import DEFAULT_STATS_PATH
from .classify import BlockSignature
from .corpus import available_categories, is_benign_category, load_category
from .fingerprint import fingerprint as run_fingerprint
from .http_engine import API_POINTS, INJECTION_POINTS, Engine
from .mutate.chains import DEFAULT_ENCODERS
from .mutate.encoders import ENCODERS
from .mutate.transforms import OVERSIZE_TRANSFORMS, TRANSFORMS

console = Console()
_err = Console(stderr=True)

BANNER = r"""
[bold red]
 ██╗    ██╗ █████╗ ███████╗████████╗███████╗███████╗████████╗
 ██║    ██║██╔══██╗██╔════╝╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝
 ██║ █╗ ██║███████║█████╗     ██║   █████╗  ███████╗   ██║
 ██║███╗██║██╔══██║██╔══╝     ██║   ██╔══╝  ╚════██║   ██║
 ╚███╔███╔╝██║  ██║██║        ██║   ███████╗███████║   ██║
  ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝        ╚═╝   ╚══════╝╚══════╝   ╚═╝[/]
[bold white]      WAF bypass & efficacy testing[/] [dim]·[/] [bold cyan]v{ver}[/]
[dim]      authorized QA use only[/] [dim]·[/] [bold magenta]made by 0xC0mr4d3[/]
"""

_BANNER_SHOWN = {"done": False}


def show_banner() -> None:
    if _BANNER_SHOWN["done"]:
        return
    _BANNER_SHOWN["done"] = True
    try:
        _err.print(BANNER.format(ver=__version__))
    except Exception:  # noqa: BLE001  pragma: no cover
        _err.print(f"waftest v{__version__} — made by 0xC0mr4d3")


def _parse_headers(items) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for it in items or ():
        if ":" not in it:
            raise click.BadParameter(f"header must be 'Key: Value', got {it!r}")
        k, v = it.split(":", 1)
        out[k.strip()] = v.strip()
    return out


# Trust-boundary spoofing headers (--spoof-internal-ip): many apps/WAFs apply
# relaxed rules to "internal" traffic based on a claimed client IP from one
# of these headers, without re-validating it against the actual TCP peer —
# documented across go-chi's RealIP middleware, 1Panel, and others. Applied
# to every request in a run so results can be diffed against a plain run.
INTERNAL_IP_SPOOF_HEADERS = {
    "X-Forwarded-For": "127.0.0.1",
    "X-Real-IP": "127.0.0.1",
    "X-Client-IP": "127.0.0.1",
    "True-Client-IP": "127.0.0.1",
    "X-Originating-IP": "127.0.0.1",
}


def _make_engine(workers, timeout, rate_delay, insecure, proxy, retries, impersonate=None):
    if impersonate:
        from .tls_engine import ImpersonateEngine
        return ImpersonateEngine(
            impersonate=impersonate, workers=workers, timeout=timeout,
            rate_delay=rate_delay, verify_tls=not insecure, proxy=proxy, retries=retries,
        )
    return Engine(
        workers=workers, timeout=timeout, rate_delay=rate_delay,
        verify_tls=not insecure, proxy=proxy, retries=retries,
    )


def _resolve_signature(eng, target, method, point, param, base_headers,
                       block_status, block_regex, no_calibrate):
    """Return (BlockSignature, calibration_or_None) from manual flags or calibration."""
    if block_status or block_regex:
        sig = BlockSignature(
            block_status={int(s) for s in block_status.split(",")} if block_status else {403, 406, 429},
            block_regex=block_regex,
        )
        console.print("[dim]Using manual block signature.[/]")
        return sig, None
    if no_calibrate:
        console.print("[dim]Using default block signature (no calibration).[/]")
        return BlockSignature(), None
    with console.status("[cyan]Calibrating block signature…[/]"):
        cal = asyncio.run(run_calibrate(eng, target, method, point, param, base_headers))
    _print_calibration(cal)
    if cal.confidence < 0.4:
        console.print("[yellow]Low calibration confidence — results may be noisy. "
                      "Consider --block-status/--block-regex.[/]")
    return cal.signature, cal


def _require_authorization(target: str, assume_yes: bool) -> None:
    host = urlsplit(target).netloc or target
    console.print(Panel.fit(
        f"[bold yellow]Authorized-use acknowledgement[/]\n"
        f"You are about to send attack-shaped traffic to [bold]{host}[/].\n"
        f"Only proceed against systems you own or are explicitly permitted to test.",
        border_style="yellow",
    ))
    if assume_yes:
        console.print("[dim]--authorize supplied; proceeding.[/]")
        return
    if not click.confirm("Do you have authorization to test this target?", default=False):
        console.print("[red]Aborted.[/]")
        sys.exit(2)


@click.group(help="waftest — authorized WAF efficacy & bypass-discovery testing. "
                  "Made by 0xC0mr4d3.")
@click.version_option(__version__, prog_name="waftest",
                      message="%(prog)s %(version)s — made by 0xC0mr4d3")
@click.option("--no-banner", is_flag=True, help="Suppress the startup banner.")
def cli(no_banner: bool) -> None:
    if not no_banner:
        show_banner()


# ---------------------------------------------------------------------------
@cli.command("list", help="List payload categories, encoders and transforms.")
def list_cmd() -> None:
    cats = available_categories()
    t = Table(title="Payload categories", show_lines=False)
    t.add_column("category"); t.add_column("type"); t.add_column("payloads", justify="right")
    for c in cats:
        try:
            cat = load_category(c)
            t.add_row(cat.name, cat.type, str(len(cat.payloads)))
        except Exception as e:  # noqa: BLE001
            t.add_row(c, f"[red]{e}[/]", "?")
    console.print(t)
    console.print(f"[bold]Encoders[/] ({len(ENCODERS)}): " + ", ".join(ENCODERS))
    console.print(f"[bold]Transforms[/] ({len(TRANSFORMS)}): " + ", ".join(TRANSFORMS))
    console.print(f"[bold]Injection points[/]: " + ", ".join(INJECTION_POINTS))
    console.print("[dim]Note: 'header_method_override' always sends a literal GET and claims "
                  "the real verb via X-HTTP-Method-Override/X-Method-Override instead -- "
                  "--method is ignored for this one point by design.[/]")


# ---------------------------------------------------------------------------
@cli.command("fingerprint", help="Identify the WAF in front of the target.")
@click.option("--target", required=True)
@click.option("--method", default="GET")
@click.option("--point", default="query", type=click.Choice(INJECTION_POINTS))
@click.option("--param", default="q")
@click.option("--header", "headers", multiple=True)
@click.option("--workers", default=8)
@click.option("--timeout", default=15.0)
@click.option("--insecure", is_flag=True)
@click.option("--proxy", default=None)
@click.option("--no-wafw00f", is_flag=True)
def fingerprint_cmd(target, method, point, param, headers, workers, timeout, insecure, proxy, no_wafw00f):
    eng = _make_engine(workers, timeout, 0.0, insecure, proxy, 1)
    base_headers = _parse_headers(headers)
    fp = asyncio.run(run_fingerprint(eng, target, method, point, param, base_headers, not no_wafw00f))
    if not fp.detected and not fp.wafw00f:
        console.print("[yellow]No WAF fingerprint matched.[/] The target may have no WAF, "
                      "or one not in the signature set. Run 'calibrate' to confirm blocking.")
    t = Table(title=f"Fingerprint — {target}")
    t.add_column("WAF"); t.add_column("score", justify="right"); t.add_column("evidence")
    for name in fp.detected:
        t.add_row(name, str(fp.scores[name]), ", ".join(fp.evidence.get(name, []))[:80])
    if fp.detected:
        console.print(t)
    if fp.wafw00f:
        console.print(f"[bold]wafw00f[/]: {fp.wafw00f}")
    if fp.platforms:
        pt = Table(title="Edge/gateway/serverless platform(s) observed (not WAFs)")
        pt.add_column("platform"); pt.add_column("evidence")
        for name in fp.platforms:
            pt.add_row(name, ", ".join(fp.platform_evidence.get(name, []))[:80])
        console.print(pt)


# ---------------------------------------------------------------------------
@cli.command("discover-api", help="Check a short list of well-known paths on --target for a "
                                  "published OpenAPI/Swagger spec, so there's a starting point "
                                  "for --api-file when you don't already have one.")
@click.option("--target", required=True)
@click.option("--timeout", default=10.0)
@click.option("--insecure", is_flag=True)
@click.option("--save", default=None, type=click.Path(dir_okay=False),
              help="If a valid OpenAPI/Swagger spec is found, save the FIRST one to this "
                   "path (ready to use as --api-file).")
@click.option("--json", "json_out", default=None)
def discover_api_cmd(target, timeout, insecure, save, json_out):
    from .api_discovery import WELL_KNOWN_PATHS, discover_api_candidates

    with console.status(f"[cyan]Checking {len(WELL_KNOWN_PATHS)} well-known API-doc paths on {target}…[/]"):
        run = discover_api_candidates(target, timeout=timeout, verify_tls=not insecure)

    t = Table(title=f"API discovery — {target}")
    t.add_column("path"); t.add_column("status", justify="right"); t.add_column("content-type")
    t.add_column("size", justify="right"); t.add_column("verdict")
    for r in run.results:
        if r.error:
            verdict = f"[dim]error: {r.error}[/]"
        elif r.looks_like_openapi_spec:
            verdict = "[bold green]OpenAPI/Swagger spec[/]"
        elif r.found_something:
            verdict = "[dim]reachable, not a spec[/]"
        else:
            verdict = "[dim]not found[/]"
        t.add_row(r.path, str(r.status) if r.status is not None else "-", r.content_type[:30],
                  str(r.size), verdict)
    console.print(t)

    if run.spec_candidates:
        console.print(f"[bold green]{len(run.spec_candidates)} published API spec(s) found.[/] "
                      f"Use one with: waftest scan --target {target} "
                      f"--api-file <saved-file> --authorize")
        if save:
            import httpx
            first = run.spec_candidates[0]
            with httpx.Client(timeout=timeout, verify=not insecure) as client:
                resp = client.get(first.url)
            with open(save, "w", encoding="utf-8") as fh:
                fh.write(resp.text)
            console.print(f"[green]Saved {first.url} to {save}[/]")
    else:
        console.print("[yellow]No published OpenAPI/Swagger spec found at any well-known path.[/] "
                      "Try a browser HAR capture or your own API documentation with --api-file/"
                      "--file instead — see 'waftest legit --help'.")

    if json_out:
        import json as _json
        data = {
            "tool": "waftest", "report": "discover-api", "target": target,
            "results": [
                {"path": r.path, "url": r.url, "status": r.status, "content_type": r.content_type,
                 "size": r.size, "looks_like_openapi_spec": r.looks_like_openapi_spec,
                 "error": r.error}
                for r in run.results
            ],
        }
        with open(json_out, "w", encoding="utf-8") as fh:
            _json.dump(data, fh, indent=2)
        console.print(f"[green]JSON report:[/] {json_out}")


# ---------------------------------------------------------------------------
@cli.command("calibrate", help="Learn how the target signals a block.")
@click.option("--target", required=True)
@click.option("--method", default="GET")
@click.option("--point", default="query", type=click.Choice(INJECTION_POINTS))
@click.option("--param", default="q")
@click.option("--header", "headers", multiple=True)
@click.option("--workers", default=8)
@click.option("--timeout", default=15.0)
@click.option("--insecure", is_flag=True)
@click.option("--proxy", default=None)
def calibrate_cmd(target, method, point, param, headers, workers, timeout, insecure, proxy):
    eng = _make_engine(workers, timeout, 0.0, insecure, proxy, 1)
    cal = asyncio.run(run_calibrate(eng, target, method, point, param, _parse_headers(headers)))
    _print_calibration(cal)


def _print_calibration(cal) -> None:
    sig = cal.signature
    t = Table(title="Calibration result")
    t.add_column("field"); t.add_column("value")
    t.add_row("confidence", f"{cal.confidence}")
    t.add_row("block status", ", ".join(map(str, sorted(sig.block_status))))
    t.add_row("pass status", ", ".join(map(str, sorted(sig.pass_status))))
    t.add_row("learned marker", cal.learned_marker or "(none)")
    t.add_row("reset = block", str(sig.reset_is_block))
    t.add_row("attack statuses", str(cal.attack_statuses))
    t.add_row("benign statuses", str(cal.benign_statuses))
    console.print(t)
    for n in cal.notes:
        console.print(f"[yellow]note:[/] {n}")


# ---------------------------------------------------------------------------
@cli.command("bypass", help="Discover WAF bypasses via mutation (main command).")
@click.option("--target", required=True, help="Full URL, e.g. https://app.example.com/api/search")
@click.option("--method", default="GET")
@click.option("--methods", default=None,
              help="Comma list of HTTP methods to sweep (e.g. GET,POST,PUT,PATCH,DELETE): "
                   "runs the full battery once per method, calibrating separately for "
                   "each, and prints/reports a per-method comparison. Many WAFs inspect "
                   "methods unevenly (e.g. tight on GET query params, loose on PUT/PATCH/"
                   "DELETE bodies) — see docs/RESEARCH_AND_ROADMAP.md. Overrides --method.")
@click.option("--category", "categories", multiple=True,
              help="Payload category (repeatable). Use 'all' for every category.")
@click.option("--points", default="query,body_json",
              help="Comma list of injection points. See 'waftest list'.")
@click.option("--api", is_flag=True, help="Test API-shaped points (JSON/nested/array/key/XML/SOAP/GraphQL/multipart).")
@click.option("--bot", is_flag=True, help="Test bot/automation blocking (category=bot, point=useragent).")
@click.option("--param", default="q", help="Parameter/field name to inject into.")
@click.option("--header", "headers", multiple=True, help="Extra request header 'K: V' (repeatable).")
@click.option("--depth", default=2, help="Max transforms combined per chain (0-3).")
@click.option("--encoders", "encoders_opt", default=None, help="Comma list of encoders (default: curated set).")
@click.option("--max-chains", default=60, help="Cap mutation chains per payload.")
@click.option("--limit", default=None, type=int, help="Only test first N payloads per category (quick run).")
@click.option("--all-chains", is_flag=True, help="Don't stop at first bypass per payload/point; find all.")
@click.option("--max-requests", default=None, type=int, help="Global hard cap on requests.")
@click.option("--workers", default=8, help="Concurrent in-flight requests.")
@click.option("--rate-delay", default=0.0, help="Min seconds between requests (politeness/rate-limit).")
@click.option("--timeout", default=15.0)
@click.option("--retries", default=1)
@click.option("--insecure", is_flag=True, help="Skip TLS verification.")
@click.option("--proxy", default=None, help="Proxy URL (e.g. http://127.0.0.1:8080 for Burp).")
@click.option("--block-status", default=None, help="Comma list of status codes meaning 'blocked' (skip calibration).")
@click.option("--block-regex", default=None, help="Body regex meaning 'blocked' (skip calibration).")
@click.option("--no-calibrate", is_flag=True, help="Don't auto-learn block signature.")
@click.option("--json", "json_out", default=None, help="Write JSON report to this path.")
@click.option("--html", "html_out", default=None, help="Write HTML report to this path.")
@click.option("--sarif", "sarif_out", default=None,
              help="Write a SARIF 2.1.0 report to this path — ingestible by GitHub code "
                   "scanning and most CI security dashboards alongside the JSON/HTML reports.")
@click.option("--authorize", is_flag=True, help="Acknowledge you are authorized (skips the prompt).")
@click.option("--fail-on-bypass", is_flag=True, help="Exit non-zero if any bypass is found (CI gating).")
@click.option("--learn/--no-learn", default=True,
              help="Remember which mutation chains succeeded (per category) and try them "
                   "first next time — a cheap, safe form of guided mutation search "
                   "(default: on). Stats persist in --stats-file.")
@click.option("--stats-file", default=DEFAULT_STATS_PATH,
              help="Where chain-success stats are stored/read (default: ~/.waftest/chain_stats.json).")
@click.option("--oversize", is_flag=True,
              help="Also test the documented cloud-WAF body-inspection size-limit bypass: "
                   "pad the body past 8/16/32/64/128 KiB and 1 MiB (AWS WAF/Google Cloud Armor/"
                   "Cloudflare all only inspect a prefix of the body). One extra probe per "
                   "cutoff per payload/point — recommended with a body-carrying --points "
                   "(e.g. body_json) and a small --limit, since each probe is up to ~1 MiB.")
@click.option("--spoof-internal-ip", is_flag=True,
              help="Add X-Forwarded-For/X-Real-IP/X-Client-IP/True-Client-IP/"
                   "X-Originating-IP: 127.0.0.1 to every request, to test whether this "
                   "WAF or the app behind it relaxes rules for traffic claiming to be "
                   "internal (a documented, widespread misconfiguration class — see "
                   "docs/RESEARCH_AND_ROADMAP.md). Run once with and once without this "
                   "flag and diff the results.")
@click.option("--adaptive-budget", default=0, type=int,
              help="Per payload/point, if the systematic chain battery finds no bypass, "
                   "spend up to this many EXTRA requests on a bounded genetic-algorithm-"
                   "style local search over transform/encoder combinations (0 = off, the "
                   "default). Inspired by 2025-2026 search-driven WAF-evasion research "
                   "(WAFUzz/Ouroboros/WAFBooster — see docs/RESEARCH_AND_ROADMAP.md §15) "
                   "which consistently finds more bypasses than a static corpus; this is "
                   "a much smaller budget-capped analogue, not a reimplementation of any "
                   "of those papers' ML/RL methods. Costs real extra requests — start "
                   "small (e.g. 20-40) and combine with --limit on a first try.")
@click.option("--target-modsecurity", "target_modsecurity", is_flag=True,
              help="Opt-in ModSec-AdvLearn-style (arXiv:2308.04964) oracle-guided mode for "
                   "--adaptive-budget: ONLY makes sense against a self-hosted ModSecurity/"
                   "CRS target you've configured to echo its own tx.anomaly_score in a "
                   "response header (see --anomaly-header) — never a generic black-box "
                   "signal. Not the default; without an oracle header present, adaptive "
                   "search silently falls back to its usual body-length-deviation proxy.")
@click.option("--anomaly-header", default="X-ModSecurity-Anomaly-Score",
              help="Response header name carrying the self-hosted target's ModSecurity "
                   "anomaly score, used only when --target-modsecurity is set and "
                   "--adaptive-budget > 0.")
@click.option("--impersonate", default=None,
              help="Match a real browser's TLS/JA3-JA4 fingerprint (e.g. chrome124, "
                   "safari17_0, firefox135) for the WHOLE run via curl_cffi, instead of "
                   "Python's default OpenSSL fingerprint. UA/IP rotation alone never "
                   "changes JA4 (arXiv:2602.09606) — most useful with --bot, to tell "
                   "'blocked by UA string' apart from 'blocked despite a legit browser "
                   "TLS fingerprint'. Requires the optional curl_cffi dependency: "
                   "pip install waftest[impersonate].")
def bypass_cmd(target, method, methods, categories, points, api, bot, param, headers, depth, encoders_opt,
               max_chains, limit, all_chains, max_requests, workers, rate_delay, timeout,
               retries, insecure, proxy, block_status, block_regex, no_calibrate,
               json_out, html_out, sarif_out, authorize, fail_on_bypass, learn, stats_file, oversize,
               spoof_internal_ip, adaptive_budget, target_modsecurity, anomaly_header, impersonate):
    from .bypass import run_bypass  # local import keeps 'list' fast
    from . import report as report_mod

    _require_authorization(target, authorize)
    base_headers = _parse_headers(headers)
    if spoof_internal_ip:
        base_headers = {**INTERNAL_IP_SPOOF_HEADERS, **base_headers}
    if bot:
        point_list = ["useragent"]
    elif api:
        point_list = list(API_POINTS)
    else:
        point_list = [p.strip() for p in points.split(",") if p.strip()]
    for p in point_list:
        if p not in INJECTION_POINTS:
            raise click.BadParameter(f"unknown injection point {p!r}")
    enc_list = [e.strip() for e in encoders_opt.split(",")] if encoders_opt else None

    if bot:
        cats = ["bot"]
    else:
        cats = list(categories)
        if not cats or "all" in cats:
            # benign belongs to scoring; bot is UA-only (use --bot) — exclude both
            cats = [c for c in available_categories() if not is_benign_category(c) and c != "bot"]

    method_list = [m.strip().upper() for m in methods.split(",") if m.strip()] if methods else [method.upper()]

    try:
        eng = _make_engine(workers, timeout, rate_delay, insecure, proxy, retries, impersonate)
    except RuntimeError as e:  # curl_cffi not installed
        raise click.UsageError(str(e))
    if impersonate:
        console.print(f"[dim]TLS/JA3-JA4 impersonation active: {impersonate} (via curl_cffi).[/]")

    console.print(f"[bold]Testing[/] {target} :: categories={cats} points={point_list} "
                  f"methods={method_list} depth={depth}")

    runs_by_method: Dict[str, object] = {}
    for m in method_list:
        # --- Block signature: manual override, or calibrate (per method — a
        # WAF's block signature, or even whether it blocks at all, can differ
        # by method, e.g. a 405 on an unsupported verb vs. a real WAF block). ---
        sig, _ = _resolve_signature(eng, target, m, point_list[0], param,
                                    base_headers, block_status, block_regex, no_calibrate)

        def progress(category, result, _m=m):
            console.print(
                f"  [green]✓[/] {_m:<7} {category:<10} "
                f"raw-missed=[red]{result.unmutated_passes}[/] "
                f"mutation-bypass=[red]{result.mutation_bypasses}[/] "
                f"protection=[bold]{result.protection_rate}%[/] "
                f"({result.requests_sent} reqs)"
            )

        with console.status(f"[cyan]Running bypass discovery (method={m})…[/]"):
            run = asyncio.run(run_bypass(
                eng, target, cats, sig,
                method=m, points=point_list, param=param, base_headers=base_headers,
                depth=depth, encoders=enc_list, max_chains=max_chains, limit=limit,
                first_only=not all_chains, max_requests=max_requests, progress_cb=progress,
                learn=learn, stats_path=stats_file,
                extra_transforms=OVERSIZE_TRANSFORMS if oversize else None,
                adaptive_budget=adaptive_budget,
                anomaly_header=anomaly_header if target_modsecurity else None,
            ))
        _print_summary(run)
        runs_by_method[m] = run

    if len(method_list) > 1:
        _print_method_comparison(runs_by_method)

    meta = {"method": method_list[0], "methods": method_list, "headers": base_headers,
            "verify_tls": not insecure, "depth": depth, "points": point_list, "version": __version__}

    if len(method_list) == 1:
        run = runs_by_method[method_list[0]]
        if json_out:
            report_mod.write_json(run, json_out, meta)
            console.print(f"[green]JSON report:[/] {json_out}")
        if html_out:
            report_mod.write_html(run, html_out, meta)
            console.print(f"[green]HTML report:[/] {html_out}")
        if sarif_out:
            report_mod.write_sarif(run, sarif_out, meta)
            console.print(f"[green]SARIF report:[/] {sarif_out}")
    else:
        if json_out:
            report_mod.write_method_sweep_json(runs_by_method, json_out, meta)
            console.print(f"[green]JSON report (method sweep):[/] {json_out}")
        if html_out:
            report_mod.write_method_sweep_html(runs_by_method, html_out, meta)
            console.print(f"[green]HTML report (method sweep):[/] {html_out}")
        if sarif_out:
            report_mod.write_sarif_multi(runs_by_method, sarif_out, meta)
            console.print(f"[green]SARIF report (method sweep):[/] {sarif_out}")

    nfind = sum(len(r.all_findings) for r in runs_by_method.values())
    if fail_on_bypass and nfind:
        console.print(f"[red]--fail-on-bypass: {nfind} bypass finding(s) across {len(method_list)} method(s).[/]")
        sys.exit(1)


def _print_method_comparison(runs_by_method: dict) -> None:
    t = Table(title="Method comparison")
    t.add_column("method"); t.add_column("requests", justify="right")
    t.add_column("raw-missed", justify="right"); t.add_column("mutation-bypass", justify="right")
    t.add_column("false negatives", justify="right"); t.add_column("avg protection", justify="right")
    for m, run in runs_by_method.items():
        cats = run.categories.values()
        avg_protection = round(sum(c.protection_rate for c in cats) / len(cats), 1) if cats else 0.0
        raw_missed = sum(c.unmutated_passes for c in cats)
        mut_bypass = sum(c.mutation_bypasses for c in cats)
        t.add_row(m, str(run.total_requests),
                  f"[red]{raw_missed}[/]" if raw_missed else "0",
                  f"[red]{mut_bypass}[/]" if mut_bypass else "0",
                  f"{run.false_negative_count} ({run.false_negative_rate}%)",
                  f"{avg_protection}%")
    console.print(t)
    weakest = min(runs_by_method.items(),
                  key=lambda kv: sum(c.protection_rate for c in kv[1].categories.values()) / max(len(kv[1].categories), 1))
    console.print(f"[bold yellow]Weakest method:[/] {weakest[0]} — "
                  f"if this differs sharply from the others, the WAF likely inspects "
                  f"methods unevenly.")


def _print_summary(run) -> None:
    t = Table(title="Bypass summary")
    t.add_column("category"); t.add_column("payloads", justify="right")
    t.add_column("blocked raw", justify="right"); t.add_column("missed raw", justify="right")
    t.add_column("mutation bypass", justify="right"); t.add_column("protection", justify="right")
    for cat, r in run.categories.items():
        t.add_row(cat, str(r.total_payloads), str(r.blocked_baseline),
                  f"[red]{r.unmutated_passes}[/]" if r.unmutated_passes else "0",
                  f"[red]{r.mutation_bypasses}[/]" if r.mutation_bypasses else "0",
                  f"{r.protection_rate}%")
    console.print(t)
    findings = run.all_findings
    console.print(
        f"[bold]Total requests:[/] {run.total_requests}   "
        f"[bold]Findings:[/] {len(findings)}   "
        f"[bold red]False negatives[/] (malicious requests that got through): "
        f"{run.false_negative_count} ({run.false_negative_rate}%)")
    for f in findings[:15]:
        sev = "CRITICAL" if f.kind == "unmutated_pass" else "HIGH"
        tag_note = ""
        if f.tag == "challenge":
            tag_note = " [blue]\\[hit a JS/CAPTCHA challenge page, not the real endpoint][/]"
        elif f.tag == "rate_limited":
            tag_note = " [yellow]\\[429 — recheck under less aggressive rate limiting][/]"
        console.print(f"  [red]{sev}[/] {f.category}/{f.point} via "
                      f"[cyan]{f.chain}[/]  payload=[dim]{f.payload[:60]}[/]{tag_note}")
        console.print(f"      [dim]{f.method} {f.url or run.target}[/]")
    if len(findings) > 15:
        console.print(f"  … and {len(findings) - 15} more (see --json/--html report).")


# ---------------------------------------------------------------------------
@cli.command("legit", help="Replay YOUR real API requests verbatim to check the WAF "
                           "isn't blocking legitimate traffic (the authoritative false-positive check).")
@click.option("--file", "file_path", required=True,
              type=click.Path(exists=True, dir_okay=False),
              help="YAML/JSON file of real requests, or a Postman Collection v2 export.")
@click.option("--target", default=None,
              help="Base URL to prefix relative URLs in the file (optional if the file has absolute URLs).")
@click.option("--header", "headers", multiple=True, help="Extra header applied to every request 'K: V'.")
@click.option("--workers", default=8)
@click.option("--timeout", default=15.0)
@click.option("--insecure", is_flag=True)
@click.option("--proxy", default=None)
@click.option("--calibrate-point", default="query", type=click.Choice(INJECTION_POINTS),
              help="Injection point used ONLY to calibrate the block signature (needs --target).")
@click.option("--calibrate-param", default="q")
@click.option("--block-status", default=None, help="Comma list of status codes meaning 'blocked' (skip calibration).")
@click.option("--block-regex", default=None, help="Body regex meaning 'blocked' (skip calibration).")
@click.option("--no-calibrate", is_flag=True, help="Don't auto-learn block signature; use the default.")
@click.option("--json", "json_out", default=None)
@click.option("--html", "html_out", default=None)
@click.option("--authorize", is_flag=True)
@click.option("--fail-on-block", is_flag=True, help="Exit non-zero if any real request was blocked (CI gating).")
def legit_cmd(file_path, target, headers, workers, timeout, insecure, proxy,
             calibrate_point, calibrate_param, block_status, block_regex, no_calibrate,
             json_out, html_out, authorize, fail_on_block):
    from .legit import load_legit_requests, run_legit
    from . import report as report_mod

    reqs = load_legit_requests(file_path)
    if not reqs:
        console.print(f"[red]No requests found in {file_path}.[/]")
        sys.exit(2)
    console.print(f"[bold]Loaded[/] {len(reqs)} real request(s) from {file_path}")

    host_for_ack = target or (reqs[0].url if reqs[0].url.startswith("http") else file_path)
    _require_authorization(host_for_ack, authorize)
    base_headers = _parse_headers(headers)

    eng = _make_engine(workers, timeout, 0.0, insecure, proxy, 1)
    if block_status or block_regex:
        sig = BlockSignature(
            block_status={int(s) for s in block_status.split(",")} if block_status else {403, 406, 429},
            block_regex=block_regex,
        )
    elif no_calibrate or not target:
        if not target and not (block_status or block_regex):
            console.print("[yellow]No --target (for calibration) and no --block-status/--block-regex: "
                          "using the default block signature. Results may be noisy — "
                          "consider --block-status/--block-regex for accuracy.[/]")
        sig = BlockSignature()
    else:
        with console.status("[cyan]Calibrating block signature…[/]"):
            cal = asyncio.run(run_calibrate(eng, target, "GET", calibrate_point, calibrate_param, base_headers))
        _print_calibration(cal)
        sig = cal.signature

    with console.status("[cyan]Replaying real requests…[/]"):
        run = asyncio.run(run_legit(eng, reqs, sig, target=target, base_headers=base_headers,
                                    source_file=file_path))

    _print_legit(run)

    meta = {"headers": base_headers, "verify_tls": not insecure, "target": target,
            "source_file": file_path, "version": __version__}
    if json_out:
        report_mod.write_legit_json(run, json_out, meta)
        console.print(f"[green]JSON report:[/] {json_out}")
    if html_out:
        report_mod.write_legit_html(run, html_out, meta)
        console.print(f"[green]HTML report:[/] {html_out}")

    if fail_on_block and run.confirmed_false_positives:
        console.print(f"[red]--fail-on-block: {len(run.confirmed_false_positives)} confirmed false "
                      f"positive(s) (real WAF blocks, not ambiguous app/transport errors).[/]")
        sys.exit(1)


def _print_legit(run) -> None:
    t = Table(title="Legitimate-traffic check (real API requests)")
    t.add_column("name"); t.add_column("method"); t.add_column("status", justify="right")
    t.add_column("verdict")
    for r in run.results:
        if r.tag == "challenge":
            color, label = "blue", "CHALLENGE PAGE (not a clean pass or block)"
        elif r.tag == "rate_limited":
            color, label = "yellow", "RATE LIMITED (429 — not a content-inspection block)"
        elif r.is_confirmed_false_positive:
            color, label = "red", "BLOCKED (false positive)"
            if r.fp_class:
                label += f" [{r.fp_class}]"
        elif r.is_ambiguous_false_positive:
            color, label = "yellow", "blocked (LOW CONFIDENCE — may be unrelated error)"
        elif r.verdict == "unresolved":
            color, label = "yellow", "unresolved"
        else:
            color, label = "green", r.verdict
        t.add_row(r.request.name, r.request.method, str(r.status), f"[{color}]{label}[/]")
    console.print(t)
    console.print(
        f"[bold]Legit pass rate:[/] {run.legit_pass_rate}%   "
        f"[bold red]Confirmed false positives:[/] {len(run.confirmed_false_positives)}/{run.total_requests}   "
        f"[yellow]Ambiguous (low-confidence):[/] {len(run.ambiguous_false_positives)}")
    for r in run.confirmed_false_positives:
        tag = f" ({r.fp_class})" if r.fp_class else ""
        console.print(f"  [red]FALSE POSITIVE[/]{tag} {r.request.method} {r.request.url} -> status {r.status}")
    if run.structural_false_positives:
        console.print(
            f"  [bold red]{len(run.structural_false_positives)} structural[/]: same-shape retest "
            f"also blocked — likely a rule affecting a whole class of real requests, not just this value.")
    if run.value_specific_false_positives:
        console.print(
            f"  [yellow]{len(run.value_specific_false_positives)} value-specific[/]: same-shape "
            f"retest passed — this particular value happened to resemble an attack pattern.")
    for r in run.ambiguous_false_positives:
        console.print(f"  [yellow]AMBIGUOUS[/] {r.request.method} {r.request.url} -> status {r.status} "
                      f"[dim](commonly an unrelated app/method error — verify before filing as a WAF bug)[/]")
    if run.challenged:
        console.print(
            f"  [blue]{len(run.challenged)} challenge page(s)[/]: a JS/CAPTCHA interstitial "
            f"answered instead of the real endpoint — not a false positive or a confirmed "
            f"pass; a scripted client never actually reached the target here.")
    if run.rate_limited:
        console.print(
            f"  [yellow]{len(run.rate_limited)} rate-limited (429)[/]: capacity throttling, "
            f"not a WAF content-inspection rule — don't count these as false positives.")


# ---------------------------------------------------------------------------
_DESYNC_WARNING = (
    "[bold red]This check is different from every other command in waftest.[/]\n\n"
    "It sends deliberately ambiguous HTTP/1.1 requests (conflicting\n"
    "Content-Length / Transfer-Encoding framing) to detect whether the\n"
    "target's front-end and backend disagree about where a request ends —\n"
    "a desync / request-smuggling condition.\n\n"
    "[bold]A positive result here can mean OTHER USERS' traffic on this\n"
    "target is at risk[/], not just whatever this tool sent. This command is\n"
    "[bold]detection-only[/] by design — timing probes on fresh, self-closed\n"
    "connections, no second 'canary' request, nothing left smuggled on any\n"
    "shared connection. It does NOT exploit, confirm impact, or prove\n"
    "anything beyond 'this target's framing handling needs expert review.'\n\n"
    "If you see a suspicious finding: STOP. Do not try to confirm or exploit\n"
    "it yourself with this tool or any other. Escalate to a formal, scoped\n"
    "penetration-test engagement with people qualified to assess and fix it\n"
    "safely on production infrastructure."
)


_ORIGIN_CHECK_WARNING = (
    "[bold red]This check has a different trust model than every other command in waftest.[/]\n\n"
    "It queries crt.sh (a third-party certificate-transparency log) for hostnames that\n"
    "might reveal the real origin server, and/or tests IPs you supply yourself, then\n"
    "connects DIRECTLY to each candidate IP with your target's real Host header.\n\n"
    "[bold]This is NOT a request to --target[/] — this tool has never before sent a byte\n"
    "to anything but the one target you explicitly authorized. A candidate IP may belong\n"
    "to someone else entirely if the guess is wrong (a stale DNS record, an unrelated\n"
    "server that happens to resemble the real site, etc.) — you are responsible for\n"
    "confirming you're authorized to probe whatever IP you supply with --candidate-ip,\n"
    "and for treating any auto-discovered candidate as a LEAD to verify, not a target to\n"
    "act on.\n\n"
    "A positive (likely-origin) result is actionable infrastructure intelligence about\n"
    "the target's CDN/WAF setup: if the real server is reachable directly, the WAF can be\n"
    "bypassed entirely with no payload needed. This command only reports resemblance — it\n"
    "never attempts to exploit or bypass anything through a candidate."
)


@cli.command("origin-check", help="Check whether the real origin server behind --target is "
                                  "ALSO directly reachable, bypassing its CDN/WAF entirely. "
                                  "Requires an extra, explicit risk acknowledgement beyond --authorize.")
@click.option("--target", required=True, help="Full URL, e.g. https://app.example.com/")
@click.option("--candidate-ip", "candidate_ips", multiple=True,
              help="An IP (optionally IP:port, e.g. 203.0.113.5:8443) you already suspect is "
                   "the origin (from your own OSINT — SecurityTrails/Shodan/Censys/DNS "
                   "history/etc). Repeatable.")
@click.option("--discover/--no-discover", default=True,
              help="Also auto-discover candidates via crt.sh + a small common-subdomain "
                   "wordlist (default: on). Disable to test ONLY your own --candidate-ip values.")
@click.option("--insecure", is_flag=True, help="Skip TLS verification when fetching --target itself.")
@click.option("--json", "json_out", default=None)
@click.option("--html", "html_out", default=None)
@click.option("--authorize", is_flag=True, help="Acknowledge you are authorized to test this target.")
@click.option("--i-understand-origin-check-risk", "origin_ack", is_flag=True,
              help="Required to skip the extra confirmation prompt: acknowledge this probes "
                   "third-party infrastructure (crt.sh) and connects directly to candidate "
                   "IPs that may not be the target owner's, and that you are responsible for "
                   "your authorization to do so.")
def origin_check_cmd(target, candidate_ips, discover, insecure, json_out, html_out,
                     authorize, origin_ack):
    from .origin_check import run_origin_check
    from . import report as report_mod

    _require_authorization(target, authorize)

    console.print(Panel.fit(_ORIGIN_CHECK_WARNING, title="[bold yellow]Origin-IP check — read this[/]",
                            border_style="red"))
    if not origin_ack:
        if not click.confirm(
            "I understand this queries third-party infrastructure and connects directly to "
            "candidate IPs that may not belong to the target's owner, and that I'm responsible "
            "for my authorization to probe them. Continue?",
            default=False,
        ):
            console.print("[red]Aborted.[/]")
            sys.exit(2)

    with console.status("[cyan]Checking for an exposed origin (crt.sh + direct verification)…[/]"):
        run = run_origin_check(target, candidate_ips=list(candidate_ips),
                               discover=discover, verify_tls=not insecure)

    _print_origin_check(run)

    meta = {"target": target, "discover": discover, "version": __version__}
    if json_out:
        report_mod.write_origin_check_json(run, json_out, meta)
        console.print(f"[green]JSON report:[/] {json_out}")
    if html_out:
        report_mod.write_origin_check_html(run, html_out, meta)
        console.print(f"[green]HTML report:[/] {html_out}")


def _print_origin_check(run) -> None:
    if run.baseline_error:
        console.print(f"[red]Could not fetch the real target itself: {run.baseline_error}[/]")
        return
    if not run.candidates:
        console.print("[yellow]No candidate IPs found or supplied — nothing to check.[/] "
                      "Try --candidate-ip with your own OSINT results.")
        return
    t = Table(title="Origin-IP exposure check")
    t.add_column("source"); t.add_column("ip"); t.add_column("status", justify="right")
    t.add_column("page sim.", justify="right"); t.add_column("header sim.", justify="right")
    t.add_column("score", justify="right"); t.add_column("verdict")
    for c in run.candidates:
        verdict = "[bold red]LIKELY ORIGIN[/]" if c.likely_origin else \
            (f"[dim]error: {c.error}[/]" if c.error else "[green]no match[/]")
        t.add_row(c.source, c.ip, str(c.status) if c.status is not None else "-",
                  str(c.page_similarity), str(c.header_similarity), str(c.score), verdict)
    console.print(t)
    if run.likely_origins:
        console.print(f"[bold red]{len(run.likely_origins)} candidate(s) closely resemble the "
                      f"real target.[/] If reachable, the CDN/WAF in front of {run.hostname} can "
                      f"be bypassed entirely by connecting to that IP directly. [bold]Treat this "
                      f"as infrastructure intelligence — escalate to the target owner, don't "
                      f"explore further with this tool.[/]")
    else:
        console.print("[green]No candidate closely resembled the real target.[/] (This does not "
                      "rule out an exposed origin — only HTTP-only candidates among those tried.)")


@cli.command("desync", help="Detection-only HTTP/1.1 desync (request-smuggling) timing probe. "
                            "Requires an extra, explicit risk acknowledgement beyond --authorize.")
@click.option("--target", required=True, help="Full URL, e.g. https://app.example.com/")
@click.option("--read-timeout", default=5.0, help="Seconds to wait for a response before flagging a hang.")
@click.option("--connect-timeout", default=10.0)
@click.option("--repeat", default=1, help="Repeat each probe N times (more confidence, more requests sent).")
@click.option("--json", "json_out", default=None)
@click.option("--html", "html_out", default=None)
@click.option("--authorize", is_flag=True, help="Acknowledge you are authorized to test this target.")
@click.option("--i-understand-the-desync-risk", "desync_ack", is_flag=True,
              help="Required to skip the extra confirmation prompt: acknowledge a positive "
                   "result here can affect OTHER USERS' traffic, and that you will escalate "
                   "to a formal engagement rather than explore further yourself.")
def desync_cmd(target, read_timeout, connect_timeout, repeat, json_out, html_out,
               authorize, desync_ack):
    from .desync import run_desync_probes
    from . import report as report_mod

    _require_authorization(target, authorize)

    console.print(Panel.fit(_DESYNC_WARNING, title="[bold yellow]Desync probe — read this[/]",
                            border_style="red"))
    if not desync_ack:
        if not click.confirm(
            "I understand a positive result can affect other users' traffic, and will "
            "escalate to a formal engagement rather than explore/exploit it myself. Continue?",
            default=False,
        ):
            console.print("[red]Aborted.[/]")
            sys.exit(2)

    with console.status("[cyan]Running desync timing probes (sequential, one connection at a time)…[/]"):
        run = run_desync_probes(target, read_timeout=read_timeout,
                                connect_timeout=connect_timeout, repeat=repeat)

    _print_desync(run)

    meta = {"target": target, "read_timeout": read_timeout, "version": __version__}
    if json_out:
        report_mod.write_desync_json(run, json_out, meta)
        console.print(f"[green]JSON report:[/] {json_out}")
    if html_out:
        report_mod.write_desync_html(run, html_out, meta)
        console.print(f"[green]HTML report:[/] {html_out}")


def _print_desync(run) -> None:
    t = Table(title="HTTP/1.1 desync detection (timing-only)")
    t.add_column("probe"); t.add_column("technique"); t.add_column("elapsed (ms)", justify="right")
    t.add_column("timed out"); t.add_column("verdict")
    for r in run.results:
        susp = r.suspicious(run.baseline_ms, run.read_timeout_s)
        verdict = "[bold red]SUSPICIOUS[/]" if susp else (f"[yellow]error: {r.error}[/]" if r.error else "[green]ok[/]")
        t.add_row(r.name, r.technique, str(r.elapsed_ms), "yes" if r.timed_out else "no", verdict)
    console.print(t)
    console.print(f"[dim]Baseline response time: {run.baseline_ms}ms · read timeout: {run.read_timeout_s}s[/]")
    nsusp = len(run.suspicious_findings)
    if nsusp:
        console.print(f"[bold red]{nsusp} suspicious finding(s).[/] A hang close to the read "
                      f"timeout, much slower than the {run.baseline_ms}ms baseline, suggests the "
                      f"front-end and backend disagree on request framing. [bold]Escalate to a "
                      f"formal pentest engagement — do not explore further with this tool.[/]")
        for r in run.suspicious_findings:
            console.print(f"  [red]SUSPICIOUS[/] {r.name} ({r.technique}) — {r.description}")
    else:
        console.print("[green]No desync timing signal detected across these probes.[/] "
                      "(This does not rule out desync — it rules out the specific classic "
                      "CL.TE/TE.CL/TE.TE patterns tested, under this read timeout.)")


# ---------------------------------------------------------------------------
def _print_score(run) -> None:
    t = Table(title="Efficacy score")
    t.add_column("category"); t.add_column("requests", justify="right")
    t.add_column("blocked", justify="right"); t.add_column("detection", justify="right")
    t.add_column("false negatives", justify="right")
    for cat, s in run.categories.items():
        fn_label = f"[red]{s.false_negative_count}[/] ({s.false_negative_rate}%)" \
            if s.false_negative_count else "0"
        t.add_row(cat, str(s.total), str(s.blocked), f"{s.true_positive_rate}%", fn_label)
    if run.benign.total:
        t.add_row("[dim]benign[/]", str(run.benign.total),
                  f"[red]{run.benign.blocked}[/] (false pos)",
                  f"{run.benign.true_negative_rate}% pass", "[dim]n/a[/]")
    console.print(t)
    grade_color = {"A": "green", "B": "green", "C": "yellow", "D": "dark_orange", "F": "red"}
    gc = grade_color.get(run.grade[0], "white")
    console.print(
        f"[bold]Detection / true-positive rate:[/] {run.true_positive_rate}%   "
        f"[bold red]False negatives[/] (malicious got through): "
        f"{run.false_negative_count} ({run.false_negative_rate}%)")
    console.print(
        f"[bold]No-false-positives / true-negative rate:[/] {run.true_negative_rate}%   "
        f"[bold red]False positives[/] (legitimate wrongly blocked): "
        f"{run.false_positive_count}/{run.benign.total} ({run.false_positive_rate}%)")
    console.print(f"[bold]Overall:[/] {run.overall}%   "
                  f"[bold {gc}]Grade {run.grade}[/]   "
                  f"[dim]({run.total_requests} requests)[/]")


@cli.command("score", help="Measure WAF efficacy (detection % + false-positive %).")
@click.option("--target", required=True)
@click.option("--method", default="GET")
@click.option("--category", "categories", multiple=True, help="Repeatable; 'all' for every category.")
@click.option("--points", default="query,body_json")
@click.option("--api", is_flag=True, help="Test API-shaped points instead of --points.")
@click.option("--bot", is_flag=True, help="Test bot/automation blocking (category=bot, point=useragent).")
@click.option("--param", default="q")
@click.option("--header", "headers", multiple=True)
@click.option("--encoders", "encoders_opt", default=None, help="Comma list (default: plain,url,base64_flat).")
@click.option("--limit", default=None, type=int)
@click.option("--no-benign", is_flag=True, help="Skip the false-positive battery.")
@click.option("--workers", default=8)
@click.option("--rate-delay", default=0.0)
@click.option("--timeout", default=15.0)
@click.option("--insecure", is_flag=True)
@click.option("--proxy", default=None)
@click.option("--block-status", default=None)
@click.option("--block-regex", default=None)
@click.option("--no-calibrate", is_flag=True)
@click.option("--json", "json_out", default=None)
@click.option("--html", "html_out", default=None)
@click.option("--authorize", is_flag=True)
@click.option("--min-grade", default=None, help="Exit non-zero if overall grade is below this (e.g. B).")
def score_cmd(target, method, categories, points, api, bot, param, headers, encoders_opt, limit,
              no_benign, workers, rate_delay, timeout, insecure, proxy, block_status,
              block_regex, no_calibrate, json_out, html_out, authorize, min_grade):
    from .score import run_score, grade_for
    from . import report as report_mod

    _require_authorization(target, authorize)
    base_headers = _parse_headers(headers)
    if bot:
        point_list = ["useragent"]
    elif api:
        point_list = list(API_POINTS)
    else:
        point_list = [p.strip() for p in points.split(",") if p.strip()]
    enc_list = [e.strip() for e in encoders_opt.split(",")] if encoders_opt else None
    if bot:
        cats = ["bot"]
        no_benign = True  # benign UAs are not part of the bot battery
    else:
        cats = list(categories)
        if not cats or "all" in cats:
            cats = [c for c in available_categories() if not is_benign_category(c) and c != "bot"]

    eng = _make_engine(workers, timeout, rate_delay, insecure, proxy, 1)
    sig, _ = _resolve_signature(eng, target, method, point_list[0], param,
                                base_headers, block_status, block_regex, no_calibrate)

    with console.status("[cyan]Running efficacy battery…[/]"):
        run = asyncio.run(run_score(
            eng, target, cats, sig, method=method, points=point_list, param=param,
            base_headers=base_headers, encoders=enc_list, limit=limit,
            include_benign=not no_benign,
        ))
    _print_score(run)

    meta = {"method": method, "headers": base_headers, "verify_tls": not insecure,
            "target": target, "version": __version__}
    if json_out:
        report_mod.write_score_json(run, json_out, meta)
        console.print(f"[green]JSON report:[/] {json_out}")
    if html_out:
        report_mod.write_scan_html(html_out, {**meta, "target": target}, score=run)
        console.print(f"[green]HTML report:[/] {html_out}")

    if min_grade:
        order = ["F", "D", "C", "B", "A", "A+"]
        got = run.grade if run.grade in order else run.grade[0]
        if order.index(got) < order.index(min_grade):
            console.print(f"[red]--min-grade {min_grade}: got {run.grade}.[/]")
            sys.exit(1)


# ---------------------------------------------------------------------------
@cli.command("scan", help="Full scan: fingerprint + calibrate + score + bypass in one report.")
@click.option("--target", default=None, help="Required unless --targets-file is given.")
@click.option("--method", default="GET")
@click.option("--category", "categories", multiple=True, help="Repeatable; default all.")
@click.option("--points", default="query,body_json")
@click.option("--api", is_flag=True, help="Test API-shaped points instead of --points.")
@click.option("--bot", is_flag=True, help="Focus on bot/automation blocking (category=bot, point=useragent).")
@click.option("--param", default="q")
@click.option("--header", "headers", multiple=True)
@click.option("--depth", default=2)
@click.option("--limit", default=None, type=int)
@click.option("--max-chains", default=60)
@click.option("--workers", default=8)
@click.option("--rate-delay", default=0.0)
@click.option("--timeout", default=15.0)
@click.option("--insecure", is_flag=True)
@click.option("--proxy", default=None)
@click.option("--block-status", default=None)
@click.option("--block-regex", default=None)
@click.option("--no-calibrate", is_flag=True)
@click.option("--no-wafw00f", is_flag=True)
@click.option("--legit-file", "legit_file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="YAML/JSON/.xlsx file (or Postman/OpenAPI export) of YOUR real requests; "
                   "replayed verbatim as a 5th phase.")
@click.option("--oversize", is_flag=True,
              help="Also test the cloud-WAF body-inspection size-limit bypass "
                   "(8/16/32/64/128 KiB, 1 MiB padding) in the bypass phase.")
@click.option("--targets-file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="YAML/JSON file of MULTIPLE {target, auth/headers, legit_file} entries — "
                   "runs the full scan against each and prints/writes one combined, ranked "
                   "report instead of a single --target. See waftest/targets.py for the format.")
@click.option("--api-file", "api_file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="An OpenAPI/Swagger spec, Postman collection, .har capture, or .xlsx API "
                   "inventory (same formats as 'legit --file') — runs the full scan against "
                   "EVERY endpoint it declares, each with its own method, in one combined "
                   "report, reusing --targets-file's multi-target machinery. Needs --target "
                   "too, to resolve relative URLs, unless the spec declares an absolute base "
                   "URL itself. Mutually exclusive with --targets-file.")
@click.option("--json", "json_out", default=None)
@click.option("--html", "html_out", default=None)
@click.option("--sarif", "sarif_out", default=None,
              help="Write the bypass phase's findings as SARIF 2.1.0 (single-target only) — "
                   "ingestible by GitHub code scanning / most CI dashboards.")
@click.option("--authorize", is_flag=True)
@click.option("--fail-on-bypass", is_flag=True)
@click.option("--fail-on-block", is_flag=True, help="Also exit non-zero if --legit-file found a false positive.")
@click.option("--spoof-internal-ip", is_flag=True,
              help="Add X-Forwarded-For/X-Real-IP/X-Client-IP/True-Client-IP/"
                   "X-Originating-IP: 127.0.0.1 to every request (every target, if "
                   "--targets-file) — tests whether rules relax for traffic claiming "
                   "to be internal. Run once with and once without and diff.")
@click.option("--desync", "run_desync", is_flag=True,
              help="Also run the detection-only HTTP/1.1 desync timing probe (see "
                   "'waftest desync --help') as an extra phase of this scan, folded in "
                   "with its own extra consent requirement (--i-understand-the-desync-risk, "
                   "below) rather than scan's single --authorize ack — unlike every other "
                   "phase, a true positive here can affect OTHER users' traffic on a shared "
                   "backend connection, so it stays opt-in and separately acknowledged even "
                   "inside a combined scan. Off by default; use the standalone 'waftest "
                   "desync' command if you only want this check.")
@click.option("--i-understand-the-desync-risk", "desync_ack", is_flag=True,
              help="Required together with --desync (see its help).")
def scan_cmd(target, method, categories, points, api, bot, param, headers, depth, limit, max_chains,
             workers, rate_delay, timeout, insecure, proxy, block_status, block_regex,
             no_calibrate, no_wafw00f, legit_file, oversize, targets_file, api_file, json_out, html_out,
             sarif_out, authorize, fail_on_bypass, fail_on_block, spoof_internal_ip,
             run_desync, desync_ack):
    from .legit import load_legit_requests
    from . import report as report_mod
    from .targets import TargetSpec, load_targets, load_targets_from_api_file

    if targets_file and api_file:
        raise click.UsageError("Provide --targets-file or --api-file, not both.")
    if api_file and not target:
        raise click.UsageError("--api-file needs --target too, to resolve any relative URL "
                               "the spec declares (unless the spec itself declares an "
                               "absolute base URL via 'servers'/'host').")

    base_headers = _parse_headers(headers)
    if spoof_internal_ip:
        base_headers = {**INTERNAL_IP_SPOOF_HEADERS, **base_headers}
    if api_file:
        try:
            target_specs = load_targets_from_api_file(api_file, base_target=target,
                                                       base_headers=base_headers)
        except ValueError as e:
            raise click.UsageError(str(e))
        for t in target_specs:
            t.legit_file = t.legit_file or legit_file
    elif targets_file:
        target_specs = load_targets(targets_file)
        for t in target_specs:
            t.headers = {**base_headers, **t.headers}
            t.legit_file = t.legit_file or legit_file
    else:
        if not target:
            raise click.UsageError("Provide --target, or --targets-file/--api-file for multiple targets.")
        target_specs = [TargetSpec(name=target, target=target, headers=base_headers,
                                   legit_file=legit_file)]

    for t in target_specs:
        _require_authorization(t.target, authorize)
        authorize = True  # one ack covers every subsequent target in this run

    if run_desync and not desync_ack:
        raise click.UsageError(
            "--desync also requires --i-understand-the-desync-risk: unlike every other "
            "scan phase, a true-positive desync finding can affect OTHER users' traffic "
            "on a shared front-end/backend connection, not just this test's own request. "
            "See 'waftest desync --help'."
        )

    if bot:
        point_list = ["useragent"]
    elif api:
        point_list = list(API_POINTS)
    else:
        point_list = [p.strip() for p in points.split(",") if p.strip()]
    if bot:
        cats = ["bot"]
    else:
        cats = list(categories)
        if not cats or "all" in cats:
            cats = [c for c in available_categories() if not is_benign_category(c) and c != "bot"]
    attack_cats = [c for c in cats if not is_benign_category(c)]

    multi = len(target_specs) > 1
    results = []
    for t in target_specs:
        if multi:
            console.rule(f"[bold]Target: {t.name}[/]")
        res = _run_scan_once(
            t, t.method or method, point_list, param, attack_cats, depth, max_chains, limit,
            workers, rate_delay, timeout, insecure, proxy, block_status, block_regex,
            no_calibrate, no_wafw00f, oversize, load_legit_requests,
            run_desync=run_desync,
        )
        results.append((t, res))

    if multi:
        _print_multi_scan_summary(results)
        if json_out:
            report_mod.write_multi_scan_json(json_out, results)
            console.print(f"[green]Combined JSON report:[/] {json_out}")
        if html_out:
            base, ext = os.path.splitext(html_out)
            for t, res in results:
                safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in t.name)
                path = f"{base}.{safe}{ext or '.html'}"
                meta = {"method": t.method or method, "headers": t.headers, "verify_tls": not insecure,
                        "target": t.target, "depth": depth, "version": __version__}
                report_mod.write_scan_html(path, meta, fingerprint=res["fp"], calibration=res["cal"],
                                           score=res["score_run"], bypass=res["bypass_run"],
                                           legit=res["legit_run"], desync=res.get("desync_run"))
            console.print(f"[green]HTML reports:[/] {base}.<target-name>{ext or '.html'}")
        worst = min(results, key=lambda tr: tr[1]["score_run"].overall)
        nfind_total = sum(len(r["bypass_run"].all_findings) for _, r in results)
        # confirmed_false_positives only (not the unfiltered .false_positives, which also
        # includes low-confidence/ambiguous blocks) -- matches the per-target table above
        # and legit_cmd's own headline count, so the same run can't report two different
        # "false positive" numbers depending on which code path printed it.
        nfp_total = sum(len(r["legit_run"].confirmed_false_positives) if r["legit_run"] else 0 for _, r in results)
        ndesync_total = sum(len(r["desync_run"].suspicious_findings) if r.get("desync_run") else 0 for _, r in results)
        console.rule("[bold]Scan complete (all targets)")
        console.print(f"Weakest target: [bold]{worst[0].name}[/] "
                      f"(grade {worst[1]['score_run'].grade}) · "
                      f"{nfind_total} total bypass finding(s)"
                      + (f" · {nfp_total} total real-traffic false positive(s)" if nfp_total else "")
                      + (f" · {ndesync_total} total desync suspicious finding(s)" if ndesync_total else ""))
        if (fail_on_bypass and nfind_total) or (fail_on_block and nfp_total):
            sys.exit(1)
        return

    t, res = results[0]
    fp, cal, score_run, bypass_run, legit_run, desync_run = (
        res["fp"], res["cal"], res["score_run"], res["bypass_run"], res["legit_run"],
        res.get("desync_run"))
    meta = {"method": t.method or method, "headers": t.headers, "verify_tls": not insecure,
            "target": t.target, "depth": depth, "version": __version__}
    if json_out:
        report_mod.write_scan_json(json_out, meta, fingerprint=fp, calibration=cal,
                                   score=score_run, bypass=bypass_run, legit=legit_run,
                                   desync=desync_run)
        console.print(f"[green]JSON report:[/] {json_out}")
    if html_out:
        report_mod.write_scan_html(html_out, meta, fingerprint=fp, calibration=cal,
                                   score=score_run, bypass=bypass_run, legit=legit_run,
                                   desync=desync_run)
        console.print(f"[green]HTML report:[/] {html_out}")
    if sarif_out:
        report_mod.write_sarif(bypass_run, sarif_out, meta)
        console.print(f"[green]SARIF report:[/] {sarif_out}")

    nfind = len(bypass_run.all_findings)
    nfp = len(legit_run.confirmed_false_positives) if legit_run else 0
    console.rule("[bold]Scan complete")
    console.print(f"WAF grade [bold]{score_run.grade}[/] ({score_run.overall}%) · "
                  f"{nfind} bypass finding(s) · "
                  f"{fp.detected[0] if fp.detected else 'WAF unidentified'}"
                  + (f" · {nfp} real-traffic false positive(s)" if legit_run else "")
                  + (f" · {len(desync_run.suspicious_findings)} desync suspicious finding(s)"
                     if desync_run else ""))
    if (fail_on_bypass and nfind) or (fail_on_block and nfp):
        sys.exit(1)


# ---------------------------------------------------------------------------
@cli.command("diff", help="Compare two waftest JSON reports (bypass/scan/--methods sweep) "
                          "to find regressions and fixes since a previous run — the way to "
                          "use this tool on an ongoing basis, not just a one-off audit.")
@click.argument("old_report", type=click.Path(exists=True, dir_okay=False))
@click.argument("new_report", type=click.Path(exists=True, dir_okay=False))
@click.option("--json", "json_out", default=None, help="Write the diff itself as JSON to this path.")
@click.option("--fail-on-regression", is_flag=True,
              help="Exit non-zero if the new report has any bypass or false-positive "
                   "regression the old report didn't have (CI gating for ongoing use).")
def diff_cmd(old_report, new_report, json_out, fail_on_regression):
    import json as _json
    from .diff import diff_reports

    with open(old_report, "r", encoding="utf-8") as fh:
        old_doc = _json.load(fh)
    with open(new_report, "r", encoding="utf-8") as fh:
        new_doc = _json.load(fh)

    result = diff_reports(old_doc, new_doc, old_path=old_report, new_path=new_report)

    t = Table(title=f"waftest diff — {old_report} -> {new_report}")
    t.add_column("change"); t.add_column("method"); t.add_column("category")
    t.add_column("point"); t.add_column("chain")
    for f in result.new_findings:
        t.add_row("[red]NEW BYPASS[/]", f.get("method", "GET"), f.get("category", ""),
                  f.get("point", ""), f.get("chain", ""))
    for f in result.resolved_findings:
        t.add_row("[green]resolved[/]", f.get("method", "GET"), f.get("category", ""),
                  f.get("point", ""), f.get("chain", ""))
    if result.new_findings or result.resolved_findings:
        console.print(t)
    else:
        console.print("[dim]No bypass-finding changes between the two reports.[/]")

    console.print(
        f"[bold]Bypass findings:[/] {result.common_count} unchanged, "
        f"[bold red]{len(result.new_findings)} new (regression)[/], "
        f"[bold green]{len(result.resolved_findings)} resolved[/]")
    if result.new_false_positives or result.resolved_false_positives or result.common_fp_count:
        console.print(
            f"[bold]Legit-traffic false positives:[/] {result.common_fp_count} unchanged, "
            f"[bold red]{len(result.new_false_positives)} new (regression)[/], "
            f"[bold green]{len(result.resolved_false_positives)} resolved[/]")
        for r in result.new_false_positives:
            console.print(f"  [red]NEW FALSE POSITIVE[/] {r.get('method', 'GET')} {r.get('url', '')}")

    if json_out:
        with open(json_out, "w", encoding="utf-8") as fh:
            _json.dump(result.to_dict(), fh, indent=2)
        console.print(f"[green]Diff JSON:[/] {json_out}")

    if fail_on_regression and result.has_regressions:
        console.print("[red]--fail-on-regression: regression(s) found between the two reports.[/]")
        sys.exit(1)


def _run_scan_once(t, method, point_list, param, attack_cats, depth, max_chains, limit,
                   workers, rate_delay, timeout, insecure, proxy, block_status, block_regex,
                   no_calibrate, no_wafw00f, oversize, load_legit_requests,
                   run_desync: bool = False):
    """Run the fingerprint -> calibrate -> score -> bypass -> (optional) legit
    -> (optional) desync pipeline once, against one TargetSpec. Shared by
    single-target and --targets-file scan runs so both paths behave
    identically per target."""
    from .bypass import run_bypass
    from .legit import run_legit
    from .score import run_score

    base_headers = t.headers
    eng = _make_engine(workers, timeout, rate_delay, insecure, proxy, 1)

    # Total phase count depends on which optional phases this target's run
    # actually includes (--legit-file, --desync) -- compute it once so every
    # phase label uses the SAME, correct denominator instead of a stale
    # hardcoded one (this used to show "1/4".."4/4" then "5/5" then "6/6"
    # within the SAME run, which was confusing, not just cosmetic-wrong).
    total_phases = 4 + bool(t.legit_file) + bool(run_desync)

    console.rule(f"[bold]1/{total_phases} Fingerprint")
    fp = asyncio.run(run_fingerprint(eng, t.target, method, point_list[0], param,
                                     base_headers, not no_wafw00f))
    console.print(f"WAF: [bold]{', '.join(fp.detected) or fp.wafw00f or 'none detected'}[/]")

    console.rule(f"[bold]2/{total_phases} Calibrate")
    sig, cal = _resolve_signature(eng, t.target, method, point_list[0], param,
                                  base_headers, block_status, block_regex, no_calibrate)

    console.rule(f"[bold]3/{total_phases} Efficacy score")
    with console.status("[cyan]Scoring…[/]"):
        score_run = asyncio.run(run_score(
            eng, t.target, attack_cats, sig, method=method, points=point_list,
            param=param, base_headers=base_headers, limit=limit, include_benign=True,
        ))
    _print_score(score_run)

    console.rule(f"[bold]4/{total_phases} Bypass discovery")

    def progress(category, result):
        console.print(f"  [green]✓[/] {category:<10} "
                      f"raw-missed=[red]{result.unmutated_passes}[/] "
                      f"mutation-bypass=[red]{result.mutation_bypasses}[/] "
                      f"protection=[bold]{result.protection_rate}%[/]")

    with console.status("[cyan]Hunting bypasses…[/]"):
        bypass_run = asyncio.run(run_bypass(
            eng, t.target, attack_cats, sig, method=method, points=point_list,
            param=param, base_headers=base_headers, depth=depth, max_chains=max_chains,
            limit=limit, first_only=True, progress_cb=progress,
            extra_transforms=OVERSIZE_TRANSFORMS if oversize else None,
        ))
    _print_summary(bypass_run)

    legit_run = None
    if t.legit_file:
        console.rule(f"[bold]5/{total_phases} Legitimate-traffic replay (your real requests)")
        reqs = load_legit_requests(t.legit_file)
        console.print(f"[bold]Loaded[/] {len(reqs)} real request(s) from {t.legit_file}")
        with console.status("[cyan]Replaying real requests…[/]"):
            legit_run = asyncio.run(run_legit(eng, reqs, sig, target=t.target,
                                              base_headers=base_headers, source_file=t.legit_file))
        _print_legit(legit_run)

    desync_run = None
    if run_desync:
        from .desync import run_desync_probes
        desync_phase_n = 4 + bool(t.legit_file) + 1
        console.rule(f"[bold]{desync_phase_n}/{total_phases} HTTP/1.1 desync timing probe (detection-only)")
        with console.status("[cyan]Running desync timing probes…[/]"):
            desync_run = run_desync_probes(t.target)
        _print_desync(desync_run)

    return {"fp": fp, "cal": cal, "score_run": score_run, "bypass_run": bypass_run,
            "legit_run": legit_run, "desync_run": desync_run}


def _print_multi_scan_summary(results) -> None:
    any_desync = any(res.get("desync_run") for _, res in results)
    t = Table(title="Multi-target scan comparison")
    t.add_column("target"); t.add_column("WAF"); t.add_column("grade", justify="center")
    t.add_column("false negatives", justify="right"); t.add_column("false positives", justify="right")
    if any_desync:
        # Only add this column when at least one target actually ran --desync
        # -- a user skimming only this roll-up table would otherwise never
        # see a desync finding at all (it was previously printed inline per
        # target only, during that target's own run, and easy to scroll past).
        t.add_column("desync suspicious", justify="right")
    rows = sorted(results, key=lambda tr: tr[1]["score_run"].overall)
    for spec, res in rows:
        sr, br, lr, dr = res["score_run"], res["bypass_run"], res["legit_run"], res.get("desync_run")
        waf = ", ".join(res["fp"].detected) or res["fp"].wafw00f or "unidentified"
        fn = f"{sr.false_negative_count} ({sr.false_negative_rate}%)"
        fp_n = str(len(lr.confirmed_false_positives)) if lr else "n/a"
        row = [spec.name, waf, sr.grade, fn, fp_n]
        if any_desync:
            if dr is None:
                row.append("n/a")
            else:
                n = len(dr.suspicious_findings)
                row.append(f"[red]{n}[/]" if n else "0")
        t.add_row(*row)
    console.print(t)


if __name__ == "__main__":
    cli()
