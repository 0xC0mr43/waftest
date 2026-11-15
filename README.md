# waftest

A powerful, portable CLI for **authorized** WAF (Web Application Firewall) QA
testing. It answers one question for any project you own or are permitted to
test: *can an attacker get a malicious payload past your WAF — and if so, with
exactly which mutation?*

Unlike tools that only score a WAF or only fire a fixed payload list, waftest's
core is a **mutation engine**: every payload the WAF blocks is run through
layered transformations (encoders + semantic tamper transforms) until one slips
through. Each finding names the exact recipe and injection point and ships a
copy-pasteable `curl` to reproduce it, so your team can fix the rule.

> ⚠️ **Authorized use only.** Send attack-shaped traffic exclusively to systems
> you own or have explicit written permission to test. waftest requires an
> authorization acknowledgement before it runs.

## Why it's different

| Capability | waftest | GoTestWAF | wafw00f | WAFNinja | sqlmap `--tamper` |
|---|---|---|---|---|---|
| WAF fingerprinting | ✅ | partial | ✅ | ❌ | ❌ |
| Auto-learns target's block signature | ✅ | manual | — | ❌ | ❌ |
| Efficacy scoring (grade A–F) | ✅ | ✅ | ❌ | ❌ | ❌ |
| **Mutation-chain bypass discovery** | ✅ | ❌ | ❌ | partial | SQLi-only |
| Many injection points | ✅ (7) | ✅ | — | few | query/body |
| Per-finding curl repro | ✅ | ❌ | — | ❌ | ❌ |
| JSON / HTML report | ✅ | ✅ | ❌ | ❌ | ❌ |
| CI gating (`--fail-on-bypass`) | ✅ | partial | ❌ | ❌ | ❌ |

## Install

```bash
pip install -e .          # from this directory
# or just run without installing:
python -m waftest.cli --help
```

Requires Python 3.9+. Dependencies: `httpx`, `click`, `rich`, `PyYAML`.

## Quick start

```bash
# 1. See what's available
waftest list

# 2. Identify the WAF
waftest fingerprint --target https://app.example.com/

# 3. Learn how the target signals a block
waftest calibrate --target https://app.example.com/search --param q

# 4. Hunt for bypasses (the main event)
waftest bypass --target https://app.example.com/search \
    --category xss --category sqli \
    --points query,body_json --param q \
    --depth 2 --authorize \
    --html report.html --json report.json

# 5. Grade the WAF's efficacy (detection % + false-positive %)
waftest score --target https://app.example.com/search --param q --authorize

# 6. Everything in one pass -> single combined report
waftest scan --target https://app.example.com/search --param q --authorize \
    --html scan.html --json scan.json
```

### `score` and `scan`

- **`score`** fires a fixed battery (attacks across a small encoder set + a
  benign false-positive set) and reports a **true-positive rate** (detection),
  a **true-negative rate** (no false positives), an overall %, and an **A–F
  grade** — the GoTestWAF-style metric. Gate CI with `--min-grade B`.
- **`scan`** runs fingerprint → calibrate → score → bypass in sequence and
  writes one combined JSON/HTML report. Gate CI with `--fail-on-bypass`.

### Try it safely against the bundled mock WAF

```bash
python examples/mock_waf_server.py --port 8080 &
waftest bypass --target http://127.0.0.1:8080/search --authorize --limit 10
```

## How the bypass engine works

1. **Calibrate** — probe the target with loud attacks and benign inputs to learn
   which status codes / body markers / resets mean "blocked". (Override with
   `--block-status` / `--block-regex` if you already know.)
2. **Baseline** — send each base payload raw at each injection point.
   - Passes raw → `CRITICAL` finding (the WAF never caught it).
   - Blocked → proceed to mutate.
3. **Mutate** — apply mutation chains (`transform(s) -> encoder`) until one
   passes → `HIGH` finding, tagged with the exact chain.
4. **Report** — console summary + optional JSON/HTML, each finding with a curl.

**Building blocks** (`waftest list` prints the live set):
- **Categories:** xss, sqli, rce, lfi, xxe, ssti, crlf, nosqli, traversal, ssrf, benign (~600 payloads).
- **Encoders (12):** plain, url, url_double, url_all, base64, base64_flat, html_entity, html_dec, html_hex, unicode_js, unicode_css, utf16_overlong_url.
- **Transforms (22):** SQL comment/keyword-split, XSS case/comment-split, RCE `${IFS}`/quote-insertion, LFI nested/double-encode traversal, junk padding, case/whitespace tricks, JSON `$`-operator escaping, …
- **Injection points (7):** query, body_form, body_json, header, useragent, cookie, path.

## Key options (`bypass`)

| Option | Purpose |
|---|---|
| `--category` | Payload set (repeatable; `all` for everything). |
| `--points` | Comma list of injection points. |
| `--param` | Parameter/field name to inject into. |
| `--depth` | Max transforms combined per chain (0–3; 2 is the sweet spot). |
| `--encoders` | Restrict encoders (default: curated set). |
| `--limit` | Only first N payloads per category (fast smoke run). |
| `--all-chains` | Report every bypass, not just the first per payload/point. |
| `--rate-delay` / `--workers` | Politeness / throughput control. |
| `--proxy` | Route through Burp etc. (`http://127.0.0.1:8080`). |
| `--block-status` / `--block-regex` | Manual block signature (skip calibration). |
| `--fail-on-bypass` | Exit non-zero if any bypass found (CI gating). |
| `--authorize` | Acknowledge authorization (skips the prompt). |

## Safety & scope

- Requires explicit authorization acknowledgement before sending traffic.
- Payload corpus contains canonical public test strings only — no genuinely
  destructive commands or real exfiltration.
- Use `--rate-delay` against production to avoid tripping rate limits / alarms.

## Roadmap

- [x] `score` command: GoTestWAF-style true-positive / false-positive efficacy
      score using the benign corpus.
- [x] `scan`: fingerprint + calibrate + score + bypass in one report.
- [ ] SARIF output for code-scanning dashboards.
- [ ] OpenAPI-spec driven request templates.
- [ ] Raw-request / multipart / XML body placeholders.

## License

MIT — see `LICENSE`. For authorized security QA testing only.
