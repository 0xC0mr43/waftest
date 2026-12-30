# waftest

> **made by 0xC0mr4d3**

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
| Many injection points | ✅ (37, incl. API) | ✅ | — | few | query/body |
| API testing (JSON/XML/SOAP/GraphQL/multipart) | ✅ | partial | ❌ | ❌ | ❌ |
| Per-finding curl repro | ✅ | ❌ | — | ❌ | ❌ |
| JSON / HTML report | ✅ | ✅ | ❌ | ❌ | ❌ |
| CI gating (`--fail-on-bypass`) | ✅ | partial | ❌ | ❌ | ❌ |
| **Replays YOUR real traffic for false positives** | ✅ (`legit`, + Postman/HAR import) | ❌ (synthetic only) | ❌ | ❌ | ❌ |
| HTTP/1.1 desync / request-smuggling detection | ✅ (`desync`, timing-only) | ❌ | ❌ | ❌ | ❌ |
| Origin-IP exposure check (CDN/WAF bypass by architecture) | ✅ (`origin-check`) | ❌ | ❌ | ❌ | ❌ |

## Install

Works the same on **Windows, macOS, and Linux** — pure Python, no OS-specific
code paths, no compiled dependencies. Requires Python 3.9+.

**From GitHub, isolated (recommended — works on any OS, no venv to manage):**

```bash
pipx install git+https://github.com/<org>/waftest.git
waftest --help
```

([pipx](https://pipx.pypa.io) installs the CLI into its own isolated
environment and puts `waftest` on your PATH — `pip install pipx` first if you
don't have it, or `python -m pip install --user pipx`.)

**From a clone, for development (editable install):**

```bash
git clone https://github.com/<org>/waftest.git
cd waftest
pip install -e .
```

**Without installing at all** (any OS):

```bash
python -m waftest.cli --help
```

Dependencies (installed automatically): `httpx`, `click`, `rich`, `PyYAML`.
Windows users: run from Windows Terminal or PowerShell 7+ for correct Unicode
rendering of the report tables — the CLI already forces UTF-8 output itself,
but very old `cmd.exe` code pages may still show boxes/garbled characters for
non-ASCII payload content (this is a terminal limitation, not a waftest bug).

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

# 7. The authoritative false-positive check: replay YOUR real API requests
waftest legit --file my_real_requests.yaml --target https://app.example.com \
    --authorize --html legit.html --json legit.json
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
- **Attack categories (19, ~4,100 payloads):** xss, sqli, rce, lfi, traversal, xxe,
  ssti, ssrf, nosqli, crlf, ldapi, xpath, redirect, graphql, headerinj, jwt,
  deserialization, prototype (prototype pollution), smuggling (request
  smuggling). Drawn from PayloadsAllTheThings, SecLists, OWASP, sqlmap, FuzzDB,
  PortSwigger/HackTricks and crafted variants.
- **Benign/false-positive corpus (~300 payloads, 4 files merged automatically):**
  `benign` (generic legitimate text), `benign_api` (JSON/GraphQL/XML/multipart
  shapes), `benign_unicode` (international scripts, emoji, normalization edge
  cases), `benign_web` (redirects, real browser UAs, cookies, JWT-shaped
  tokens). Plus a `bot` scanner/automation-agent set for `--bot`.
- **Encoders (14):** plain, url, url_double, url_all, base64, base64_flat, html_entity, html_dec, html_hex, unicode_js, unicode_css, utf16_overlong_url, **homoglyph** (Unicode confusable substitution), **unicode_fullwidth** (fullwidth-form normalization-mismatch bypass).
- **Transforms (31):** SQL comment/keyword-split, XSS case/comment-split, RCE
  `${IFS}`/quote-insertion, LFI nested/double-encode traversal, redirect
  slash/backslash obfuscation, LDAP/XPath quote breakouts, junk padding,
  case/whitespace tricks, JSON `$`-operator escaping, **GraphQL-specific
  evasion** (whitespace variation, alias wrapping, introspection-keyword
  character insertion, nested-argument relocation), …
- **Injection points (28):** query, body_form, body_json, header, useragent,
  cookie, path, **json_nested, json_array, json_key, xml_body, soap_body,
  graphql, multipart, json_dupkey, multipart_charset, body_gzip**
  (API-shaped; use `--api`), plus **`query_hpp`, `header_x_original_url`,
  `header_x_rewrite_url`, `header_x_forwarded_host`, `body_gzip_mismatch`,
  `header_method_override`, `header_dup_content_type`,
  `content_type_variant`, `multipart_boundary_rfc2231`,
  `body_quoted_printable`, `body_charset_utf7_urlencoded`**. Thirteen of
  these are research-grounded parser/trust-boundary-discrepancy
  techniques, each tied to real, citable vendor/academic findings (not
  guesses); two more (`body_gzip_mismatch`, `header_method_override`) are
  **original synthesis — unverified hypotheses, not disclosed/confirmed
  techniques**, explained and labeled as such in
  [`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md) §11:
  - `query_hpp` — HTTP Parameter Pollution: payload split across duplicate
    query parameters (different backends reassemble duplicates differently)
  - `json_dupkey` — a JSON body with the same key twice: a decoy value,
    then the payload (WAF vs. backend JSON parsers don't always agree on
    which occurrence wins — WAFFLED, arXiv:2503.10846)
  - `multipart_charset` — a multipart part declaring an exotic charset
    (`utf-7`) in its own `Content-Type`, the specific class of bug behind
    **CVE-2026-21876** in ModSecurity CRS (fixed in 4.22.0/3.3.8 — worth
    re-testing on any deployment regardless, since custom rule tuning can
    reopen a fixed bug class)
  - `body_gzip` — a `Content-Encoding: gzip`-compressed body; a WAF that
    doesn't transparently decompress it never inspects the payload at all
    (the documented Imperva Cloud WAF gzip bypass, via Bishop Fox)
  - `header_x_original_url` / `header_x_rewrite_url` — the visible path
    stays benign; the payload rides as a path in one of these headers,
    which many reverse-proxy/framework stacks honor for internal routing
    but a WAF never re-inspects (Orange Tsai's path-normalization research
    lineage; documented in PortSwigger/HackTricks)
  - `header_x_forwarded_host` — payload as a claimed "original" Host some
    stacks trust for routing/security decisions without re-validating it
    (OWASP WSTG, PortSwigger)
  - `body_gzip_mismatch` *(original synthesis)* — declares
    `Content-Encoding: gzip` but sends a PLAIN (not actually gzipped) body;
    extends the documented real-gzip Imperva bypass one step further —
    testing whether a decompression failure fails open
  - `header_method_override` *(original synthesis)* — a literal GET with
    `X-HTTP-Method-Override: POST`; testing whether a WAF's method-scoped
    body inspection (light/skipped on GET) gets bypassed when
    method-override middleware makes the backend treat it as POST
  - `header_dup_content_type` / `content_type_variant` / `body_quoted_printable`
    / `multipart_boundary_rfc2231` / `body_charset_utf7_urlencoded` — the
    protocol-level evasion taxonomy from **WAF Manis / "Break the Wall
    from Bottom"** (IEEE S&P 2024, DOI 10.1109/SP54263.2024.00129): 311
    disclosed evasion cases across 14 WAFs (incl. Cloudflare, Azure,
    Google Cloud Armor, Fortinet, Huawei Cloud), with the same paper
    showing two prior SOTA WAF-testing tools (xwaf, WAFNinja) found
    **zero** bypasses against any of those 14 — direct evidence that
    payload-obfuscation-only tools are structurally blind to this whole
    class, which targets HTTP *parsing*, not payload syntax. See
    [`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md) §12.1
    for the per-technique vendor attribution and a Python-`utf-7`-codec
    implementation gotcha worth knowing about if you extend this.

  **`--spoof-internal-ip`** (on `bypass`/`scan`) is a cross-cutting flag,
  not a point: it adds `X-Forwarded-For`/`X-Real-IP`/`X-Client-IP`/
  `True-Client-IP`/`X-Originating-IP: 127.0.0.1` to every request in the
  run, since several real advisories (go-chi's RealIP middleware, 1Panel,
  F5's "Security Rule Zero") document apps/WAFs relaxing rules for traffic
  claiming to be internal without checking it against the real TCP peer.
  Run once with and once without, and diff.

  `fingerprint` also now reports **edge/gateway/serverless platforms**
  (Vercel, Netlify, Fastly, AWS API Gateway, Kong, Apigee, Envoy/Istio,
  Google Cloud Run/Functions) separately from WAF vendors — useful context
  for "what's actually in front of this app," never conflated with "this
  is the WAF."

  See [`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md) §9.1–9.2,
  §9.8, and §10 for full citations, and §9.7 for an explicit, honest note on
  why this tool implements *documented* techniques comprehensively rather
  than fabricating "zero-day" claims.

## Key options (`bypass`)

| Option | Purpose |
|---|---|
| `--category` | Payload set (repeatable; `all` for everything). |
| `--points` | Comma list of injection points. |
| `--api` | Test the 8 API-shaped points (JSON/nested/array/key/XML/SOAP/GraphQL/multipart). |
| `--bot` | Test bot/automation blocking (category=bot, point=useragent). |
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
| `--methods` | Comma list of HTTP methods to sweep in one run (see below). |
| `--sarif` | Write findings as SARIF 2.1.0 (GitHub code scanning / CI dashboards). |
| `--adaptive-budget` | Extra per-payload requests for a bounded genetic-search fallback (see below). |

## Testing method-wise: does the WAF inspect every verb equally?

WAF rule engines frequently apply uneven inspection depth per HTTP method —
tight on `GET` query params, loose on `PUT`/`PATCH`/`DELETE` bodies, or vice
versa. `--method` picks one verb for a run; `--methods` sweeps several in one
go and prints a side-by-side comparison, calibrating the block signature
separately per method (a WAF's signature, or whether it blocks at all, can
differ by verb):

```bash
waftest bypass --target https://api.example.com/v1/users --param name \
    --methods GET,POST,PUT,PATCH,DELETE --category sqli,xss --authorize \
    --json sweep.json --html sweep.html
```

Console output adds a **method comparison table** (requests / raw-missed /
mutation-bypass / false negatives / average protection rate per method) and
flags the weakest one. `--json`/`--html` switch to a combined report keyed by
method (`by_method.<METHOD>.findings`) instead of the single-method shape.

## Checking this into a real project: regression diffing (`waftest diff`)

A one-off scan tells you *today's* state. Once waftest is checked into a
project, the useful question becomes "did anything get **worse**?" after a
WAF rule change, a CRS/vendor update, or an app deploy — not re-reading a
whole report by eye every time.

```bash
# Baseline, before a change
waftest bypass --target https://api.example.com --authorize --json before.json

# ...WAF rules change, or the app deploys...
waftest bypass --target https://api.example.com --authorize --json after.json

# What changed?
waftest diff before.json after.json --fail-on-regression
```

`diff` reads any report shape waftest produces (`bypass`, `scan`, or a
`--methods` sweep) and reports:
- **New bypasses** (a regression — something that used to be blocked now gets
  through, or a brand-new gap) — identified by `(category, injection point,
  mutation chain, method)`, not the exact payload text, so harmless
  corpus/order changes between runs never show up as false regressions.
- **Resolved bypasses** (fixed since the baseline).
- The same for `legit`/`scan`'s confirmed false positives, if both reports
  have a `legit` section.

`--fail-on-regression` exits non-zero on any new bypass or false positive —
drop it into CI right after a WAF config or app deploy.

## Beyond a static payload corpus: bounded adaptive search (`--adaptive-budget`)

2025-2026 academic research (WAFUzz, Ouroboros, WAFBooster — peer-reviewed,
full citations in [`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md)
§15) consistently finds search-driven/adaptive payload mutation discovers far
more real WAF bypasses than a fixed payload/transform corpus (one head-to-head
benchmark: 84% bypass rate vs. 22-24% for legacy mutation tools, same target
WAF). Those papers train a shadow ML model or an RL policy against the target
first — this tool deliberately doesn't (that needs real training data and
means a lot more request volume against someone's live infrastructure).

`--adaptive-budget N` on `bypass` is a much smaller, honest analogue: when the
systematic chain battery already fails to bypass a payload, spend up to N
*extra* requests on a bounded genetic-algorithm-style local search — a tiny
population of transform/encoder combinations, bred across a few generations,
guided by how far a still-blocked response's body length deviates from the
learned block-page baseline (a free signal `calibrate` already captures) as a
continuous proxy in place of a trained model:

```bash
waftest bypass --target https://api.example.com --param q --authorize \
    --category sqli,xss --limit 10 --adaptive-budget 40
```

0 (the default) disables it entirely — it costs real extra requests, so start
small (20-40) and pair with `--limit` on a first try. A bypass found this way
is reported identically to any other finding, with its chain described as
`adaptive:<transforms> -> <encoder>` so it's clear in the report which search
path found it.

## Testing APIs (REST / GraphQL / SOAP)

Modern traffic is mostly APIs, and WAFs frequently inspect a URL query or a flat
form body but **miss payloads buried in API-shaped requests** — nested JSON, JSON
arrays, a payload used as a JSON *key*, XML/SOAP elements, GraphQL arguments, or
multipart fields. waftest tests all of these.

Use `--api` on `bypass`, `score`, or `scan` to switch from web points to the
full API battery, or name them explicitly with `--points`:

```bash
# Hunt bypasses across every API-shaped injection point
waftest bypass --target https://api.example.com/v1/users --param name --api --authorize

# Grade an API endpoint's WAF, JSON body only
waftest score --target https://api.example.com/graphql --param search \
    --points graphql,json_nested --authorize

# One pass over a REST endpoint accepting JSON
waftest scan --target https://api.example.com/v1/search --param q --api \
    --method POST --authorize --html api-scan.html
```

**API injection points** (`--points`): `body_json`, `json_nested`
(`{data:{attributes:{param:…}}}`), `json_array` (`{param:[…]}`), `json_key`
(payload as the JSON key), `xml_body`, `soap_body`, `graphql` (payload inside a
query argument), `multipart`.

**How to test an API in practice**
1. Point `--target` at the real API endpoint and `--param` at the field name the
   API expects (`name`, `email`, `q`, `filter`…).
2. Set `--method POST` (or PUT/PATCH) to match the route; API points auto-switch
   to POST anyway.
3. Add `--header "Authorization: Bearer <token>"` so requests reach past auth and
   actually hit the WAF-protected logic (use a test token).
4. Run with `--api` to spray every body shape, then read which shape slipped a
   payload through in the report's `curl` repro.
5. For GraphQL, target the `/graphql` endpoint and use `--points graphql`; for
   SOAP services use `--points soap_body` and set the right `--param` element.

## Testing bot / automation blocking

Bot management is a separate WAF layer from payload inspection: it flags the
*client* (scanner, scraper, HTTP library, headless browser) rather than the
content. `--bot` tests it by sending 74 known scanner/bot User-Agents (sqlmap,
nikto, nuclei, curl, python-requests, HeadlessChrome, Scrapy…) through the
`useragent` point.

```bash
# What % of known bots does the WAF block? (higher = better bot management)
waftest score --target https://app.example.com/ --bot --authorize

# Which bot User-Agents slip through?
waftest bypass --target https://app.example.com/ --bot --authorize --html bot.html
```

Rate-based bot defense can be probed by running at high concurrency and watching
for `429`/`503`: `--workers 50 --rate-delay 0`. (JS challenges / CAPTCHA /
TLS-fingerprint defenses need a real browser and are out of scope for an HTTP
CLI.)

## Detecting HTTP/1.1 desync / request smuggling (`desync`)

⚠️ **This command is categorically different from every other check in
waftest.** A true positive means the target's front-end and backend
disagree about where a request ends — which can let one client's request
get mixed with *another, unrelated user's* traffic. Every other command
in this tool only ever affects the single request it sends; `desync` is the
one place that isn't guaranteed, which is why it exists in its own command
with its own extra consent gate, separate from `--authorize`.

`desync` is **detection-only**, using the safest documented method
(PortSwigger's timing-based technique): each probe is one ambiguous
request — conflicting `Content-Length`/`Transfer-Encoding` framing in the
classic CL.TE/TE.CL/TE.TE patterns — sent on its own fresh connection that
waftest closes itself immediately after. There is no "canary" second
request and nothing is ever left sitting on a shared connection. If the
front-end and backend parse the ambiguous framing differently, one of them
hangs waiting for bytes that will never come — that hang, timed against a
normal baseline request, is the only signal this command looks for.

```bash
waftest desync --target https://app.example.com/ --authorize \
    --i-understand-the-desync-risk --html desync.html --json desync.json
```

Omit `--i-understand-the-desync-risk` to get an interactive confirmation
instead. **If you get a suspicious finding: stop.** Don't try to confirm or
exploit it with this tool or any other — escalate to a formal, scoped
penetration-test engagement. See
[`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md) §3.1 for the
full research background and why the exploit-confirming "canary" technique
is deliberately excluded from this tool.

`scan` can also run this as an optional 6th phase — same consent model
(both `--desync` and `--i-understand-the-desync-risk` are required
together), folded into the one combined JSON/HTML report:

```bash
waftest scan --target https://app.example.com/ --authorize \
    --desync --i-understand-the-desync-risk --html scan.html --json scan.json
```

## Checking for an exposed origin server (`origin-check`)

⚠️ **This command also has a different trust model than the rest of
waftest.** Every other command only ever sends requests to the one
`--target` you authorized. `origin-check` is the exception: it queries
crt.sh (a third-party certificate-transparency log) for hostnames that
might reveal the real origin, and connects DIRECTLY to each candidate IP
— which may not belong to the target's owner if the guess is wrong. It's
gated behind its own extra consent flag, same pattern as `desync`.

For any CDN-fronted WAF, if the real origin server is also reachable
directly, an attacker can just connect to that IP and skip the WAF
entirely — no payload mutation needed. Research cited in
[`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md) §6.2/§20.3
found this common (one widely-cited analysis: ~60-70% of studied domains
leaked their origin IP).

```bash
# Auto-discover candidates (crt.sh + a small subdomain wordlist) and verify each
waftest origin-check --target https://app.example.com/ --authorize \
    --i-understand-origin-check-risk --html origin.html --json origin.json

# Or test only your own OSINT results (SecurityTrails/Shodan/Censys/etc.)
waftest origin-check --target https://app.example.com/ --candidate-ip 203.0.113.5 \
    --no-discover --authorize --i-understand-origin-check-risk
```

A "likely origin" result means that IP's response closely resembles the
real target's (page-content + header similarity). **v1 is HTTP-only** — an
origin reachable only over HTTPS isn't detected by this version, documented
in the module's own docstring, not a silent gap.

## TLS/JA3-JA4 fingerprint impersonation (`--impersonate`)

UA-string and IP rotation alone never change a request's JA3/JA4
fingerprint — it's computed purely from the TLS Client Hello, before any
HTTP-layer byte is even sent (confirmed by arXiv:2602.09606, Feb 2026). A
WAF/bot-mitigation product that fingerprints TLS can tell Python's default
OpenSSL stack apart from a real browser even when every header claims to
be one. `--impersonate` (on `bypass`) swaps the transport for
[curl_cffi](https://github.com/lexiforest/curl_cffi) — an **optional**
dependency (`pip install waftest[impersonate]`) — so the whole run's TLS
fingerprint matches a real browser:

```bash
pip install waftest[impersonate]
waftest bypass --target https://app.example.com/ --authorize --bot \
    --impersonate chrome124
```

Most useful with `--bot`: it's the only way to tell "blocked by User-Agent
string" apart from "blocked despite a legitimate browser TLS fingerprint."
Without the optional dependency installed, `--impersonate` fails with a
clear message telling you to install it — every other command and flag is
completely unaffected either way.

## Oracle-guided adaptive search against a self-hosted ModSecurity/CRS target (`--target-modsecurity`)

`--adaptive-budget`'s bounded genetic-algorithm-style search (below) by
default ranks candidates by how far a still-blocked response's body length
deviates from the known block-page baseline — a reasonable black-box
proxy, but a much weaker signal than a real anomaly score. If you're
testing a **self-hosted** ModSecurity/CRS deployment you control, and can
add a debug/logging rule that echoes `tx.anomaly_score` back in a response
header, `--target-modsecurity` switches the adaptive search's fitness
function to use that score directly — a true oracle-guided search in the
spirit of ModSec-AdvLearn (arXiv:2308.04964), rather than a proxy for one:

```bash
waftest bypass --target https://your-modsec-host/search --authorize \
    --adaptive-budget 60 --target-modsecurity \
    --anomaly-header X-ModSecurity-Anomaly-Score
```

This is deliberately **not** the default and doesn't apply to a generic
black-box target — without the header present, the search silently falls
back to the usual body-length-deviation proxy, so it's always safe to try.

## Guided mutation search (learns which bypasses work, gets faster over time)

Blind enumeration re-tries the same handful of generically-effective
techniques (comment-splitting, double-encoding, …) against every new target
before reaching the ones that actually matter for *that* WAF. Inspired by the
guided-mutational-fuzzing principle behind adversarial-WAF research
(WAF-A-MoLE), waftest persists a small, safe, correctness-preserving memory
of which `(category, mutation chain)` combinations have actually produced a
bypass before — in `~/.waftest/chain_stats.json` — and tries those first on
every subsequent `bypass`/`scan` run. It never skips a chain, only reorders
which is tried first, so results are identical either way — just found
faster. On by default; disable with `--no-learn`, or point elsewhere with
`--stats-file`. See [`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md)
for the research behind this and the full improvement roadmap.

## Finding cloud-WAF limitations: body-inspection size limits (`--oversize`)

Every major cloud WAF only inspects a size-limited *prefix* of the request
body — AWS WAF (8 KiB hard limit on ALB/AppSync, up to 64 KiB elsewhere),
Google Cloud Armor (64 KiB default, often tuned down to 8 KiB), and
Cloudflare (historically 8 KiB free / 128 KiB Enterprise, moving toward
1 MiB) all document this. Anything past that cutoff reaches the origin
completely unexamined. `--oversize` adds one probe per documented cutoff —
8/16/32/64/128 KiB and 1 MiB — padding the body so the real payload starts
past it:

```bash
waftest bypass --target https://api.example.com/v1/search --param q \
    --category sqli --points body_json --oversize --limit 5 --authorize
```

Opt-in only (never combined into default runs — each probe can be up to
~1 MiB), and most meaningful against a body-carrying `--points` such as
`body_json`/`xml_body`/`multipart`. See
[`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md) §6 for the
full research, citations, and the architectural origin-IP-exposure risk
(researched, deliberately not automated — see §6.2 for why).

## Ensuring the WAF doesn't block legitimate traffic (post-implementation check)

Catching attacks is only half the job — a WAF that also breaks real users is a
regression, not a win. waftest checks this **two ways**, because there is no
published standard false-positive corpus (confirmed against OWASP CRS's own
guidance: *"build your own corpus of legitimate traffic from your application
and replay it"* — see [coreruleset.org](https://coreruleset.org/docs/concepts/false_positives_tuning)):

1. **Synthetic false-positive battery** (`score`/`scan`, automatic) — ~300
   generic-but-realistic legitimate inputs (names with apostrophes, SQL-keyword
   prose, emails, JSON/GraphQL/XML bodies, international Unicode text and
   scripts, emoji, legitimate redirects/headers/cookies/JWT-shaped tokens, real
   browser User-Agents) split across `benign.yaml`, `benign_api.yaml`,
   `benign_unicode.yaml`, `benign_web.yaml` — reported as the **true-negative
   rate**. Good for a first-pass, generic sanity check on *any* target.

2. **`waftest legit` — the authoritative check.** Generic strings can't prove
   *your* app still works. `legit` replays **your own real API requests**
   verbatim (no mutation, no injection-point wrapping — exactly as your app
   sends them) and reports every one the WAF blocked as a false positive.

   Every block is also classified by **confidence**, so you don't chase the
   wrong bug: a *confirmed* false positive carries real, content-based
   evidence of a WAF decision (a learned/known block marker, or a connection
   reset); an *ambiguous* one rests only on a status code that's commonly an
   unrelated application/transport condition — `400, 404, 405, 415, 422, 501`
   — e.g. a method the backend never implemented, not something the WAF
   touched. Report it as an ambiguous result and go check the request itself
   first.

   Every **confirmed** false positive with a JSON or form body also gets an
   automatic one-request retest (original synthesis — a heuristic, not a
   disclosed technique; see
   [`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md) §11.3): a
   structurally-identical sibling request with every value's content
   replaced by inert filler text of the same length. If the retest ALSO
   blocks, the request's *shape* is the trigger (`"structural"` —  a WAF
   *rule* fix is needed, and it likely affects every real user hitting that
   field, not just this one request); if it passes, the original *value's
   content* was (`"value-specific"` — narrower, possibly not a WAF problem
   at all). Shown as `(structural)`/`(value-specific)` next to each
   confirmed false positive, and as `fp_class` in the JSON report.

```bash
waftest legit --file my_real_requests.yaml --target https://staging.yourapp.com \
    --header "Authorization: Bearer <test-token>" --authorize \
    --html legit.html --json legit.json --fail-on-block   # CI gate
```

`--file` accepts **any of these, auto-detected** — use whatever you already have:

| Format | How |
|---|---|
| Plain YAML/JSON | A list of `{name, method, url, headers, json/data/content/files}` — see `examples/legit_requests.example.yaml` |
| Postman Collection v2 export | Auto-detected; folders flattened, `raw` JSON and `urlencoded`/`formdata` bodies converted automatically |
| **OpenAPI 3.x / Swagger 2.0 spec** (JSON or YAML) | Auto-detected by the `openapi`/`swagger` key. One concrete request per operation — path params substituted, required query params included, a type-driven dummy JSON body built from the schema, placeholder auth headers synthesized from any declared security scheme |
| **`.xlsx` API inventory spreadsheet** | Flexible column names (`name`, `method`, `url`, `headers`, `body`/`json`, `description`) — only `url` is required |
| **`.har`** (browser DevTools Network-tab export, or any HAR-producing proxy) | Auto-detected by extension or the HAR 1.2 `log`/`entries` shape. Hop-by-hop/connection headers (`Host`, `Content-Length`, `:method`, …) are stripped; JSON `postData` is parsed into `json_body`, form `params` into `data` |

Building the file from your own real traffic (a Postman export, a `.har`
export straight from your browser's DevTools, your existing OpenAPI docs,
an Excel API inventory, or your e2e-test fixtures) is what makes this check
trustworthy for *your* environment specifically, not a generic guess.

`scan` can run this as an optional 5th phase: add `--legit-file my_real_requests.yaml`
(any format above) to fold the real-traffic check into the single combined
report, and `--fail-on-block` to gate CI on it alongside `--fail-on-bypass`.

### Testing multiple URLs/credential sets at once (`scan --targets-file`)

Point `scan` at several deployments — staging vs. prod, different tenants,
different API keys, different auth types — in one run instead of repeating
the whole command by hand:

```bash
waftest scan --targets-file targets.yaml --category xss,sqli --authorize
```

```yaml
# targets.yaml
- name: staging
  target: https://staging.example.com
  auth: {type: bearer, token: "eyJ..."}
- name: prod-tenant-a
  target: https://api.example.com
  auth: {type: apikey, header: X-API-Key, value: "..."}
  headers: {X-Tenant: tenant-a}
- name: prod-tenant-b
  target: https://api.example.com
  auth: {type: basic, username: svc, password: "..."}
```

Supported `auth.type`: `bearer`, `basic`, `apikey` (header name via
`header`, default `X-API-Key`), `cookie`. Runs the full pipeline once per
target, prints one ranked comparison table (weakest grade first), and
writes one combined JSON report plus one HTML report per target. Keep
`targets.yaml` out of version control — it's the only place real
credentials live, and waftest never writes them anywhere else.

### False positives and false negatives — how waftest measures each

Every command that classifies a response explicitly tracks **both**:

- **False positive** — a *legitimate* request the WAF wrongly blocked.
  Measured by `legit` (your own real traffic — the authoritative check) and
  `score`'s benign battery. Every false positive is further split into
  **confirmed** (real evidence: a learned WAF body marker or a connection
  reset) vs. **ambiguous** (the block rests only on a status code that's
  commonly an unrelated application/method error — `400/404/405/415/422/501`)
  — see `block_confidence()` in `classify.py`. This split exists because a
  flat false-positive count lies: a `501` from an endpoint that never
  implemented that HTTP method isn't a WAF finding at all.
- **False negative** — a *malicious* request that got through. Measured by
  `bypass`/`scan` (`unmutated_passes` + `mutation_bypasses` — every one is a
  `Finding` with the exact payload, mutation chain, injection point, and a
  ready-to-run curl repro) and by `score`'s attack battery (`passed` per
  category, with up to 25 concrete `false_negative_examples` — payload,
  encoding, injection point, status — kept per category so the count is
  always backed by evidence you can act on, not just a number).

Every finding/example above also carries the **exact method and URL it was
produced against** (`Finding.url`, and `method`/`url` on `score`'s evidence
lists) — console, JSON, HTML, and SARIF output all show it, so a reviewer
never has to reverse-engineer which real endpoint a CRITICAL finding or a
false positive actually hit out of a curl command.

Both directions report an explicit **rate** (`false_positive_rate`,
`false_negative_rate`) computed **only over resolved requests**
(blocked + passed) — a network error, timeout, or a response the signature
can't confidently call either way (`Verdict.UNRESOLVED`) is excluded from
both denominators so it can never silently inflate or deflate either rate.
These fields are in every JSON report (`score`, `bypass`, `scan`, `legit`)
and labeled explicitly in the console/HTML output, not buried under generic
names like "passed"/"blocked".

A third, separate tag — neither a false positive nor a false negative — is
surfaced wherever a response is classified: `tag: "challenge"` (a JS/CAPTCHA
interstitial — Cloudflare "Just a moment...", Akamai Bot Manager, hCaptcha/
reCAPTCHA/Turnstile — answered instead of the real endpoint) or
`tag: "rate_limited"` (a `429` — capacity throttling, not a content-inspection
rule). A "passed" verdict on a challenge page is misleading (a scripted client
got the interstitial, not the real target); a `429` counted as a plain
"blocked" is equally misleading (it's not a rule the payload's content
tripped). Findings/`legit` results carry this tag so neither case silently
distorts the false-positive/false-negative counts.

## Safety & scope

- Requires explicit authorization acknowledgement before sending traffic.
- Payload corpus contains canonical public test strings only — no genuinely
  destructive commands or real exfiltration.
- Use `--rate-delay` against production to avoid tripping rate limits / alarms.

### Before the first run against a real production application

Practical sequencing, not a cited research methodology (see
`docs/RESEARCH_AND_ROADMAP.md` §18 for why: a dedicated search for a
WAF-testing-specific blast-radius/rollback checklist came back with only
one generic, non-WAF-specific confirmed item — a documented-and-tested
rollback plan per AWS Well-Architected OPS06-BP01):

1. **Get written authorization** naming the target, the time window, and
   who to contact if something looks wrong — `--authorize` only
   acknowledges this, it doesn't obtain it.
2. **Start read-only.** `fingerprint` and `calibrate` only send a handful
   of requests and don't need `--authorize`; run them first to confirm
   you're pointed at the right target and the WAF responds as expected
   before running anything that searches for bypasses at scale.
3. **Throttle and cap the first run**: `--workers 2-4`, `--rate-delay
   0.5-1.0`, and `--limit 5-10` (or `--category` scoped to 2-3 categories)
   — confirm the report looks sane before a full, unthrottled sweep.
4. **Tell whoever owns the WAF/CDN dashboard** you're about to run this,
   so a spike in blocked/alerted traffic from one source IP doesn't get
   mistaken for a real incident.
5. **Have a rollback/stop plan**, tested, not just written: know how to
   stop the run (Ctrl-C is safe — `waftest` makes no state-changing
   requests, so there's nothing to "roll back" server-side) and who to
   call if the target's WAF starts rate-limiting or blocking your other
   legitimate traffic.
6. **Run `legit` with your own real traffic early**, not last — it's the
   authoritative false-positive check, and finding out the WAF is already
   misbehaving on real traffic *before* you add bypass-testing load to
   the picture avoids misattributing an existing problem to this tool.

## Roadmap

- [x] `score` command: GoTestWAF-style true-positive / false-positive efficacy
      score using the benign corpus.
- [x] `scan`: fingerprint + calibrate + score + bypass in one report.
- [x] Expanded, categorized benign corpus (API-shaped, Unicode/international, web).
- [x] `legit` command: verbatim replay of real API requests (+ Postman import)
      as the authoritative false-positive check; optional 5th phase in `scan`.
- [x] Guided mutation search: persistent cross-run chain-success learning
      (`chain_stats.py`, `--learn/--no-learn`), inspired by WAF-A-MoLE.
- [x] Unicode-normalization-mismatch encoders (`homoglyph`, `unicode_fullwidth`).
- [x] GraphQL-specific evasion transforms (whitespace, alias, introspection
      keyword, nested-argument relocation).
- [x] **`desync` command: HTTP/1.1 desync / request-smuggling detection**
      (raw-socket, timing-only — CL.TE/TE.CL/TE.TE; its own extra consent
      gate beyond `--authorize`; see
      [`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md) §3.1).
      The exploit-confirming "canary" technique remains deliberately
      unimplemented — see that section for why.
- [x] **Cloud-WAF body-inspection size-limit bypass** (`--oversize`): 6
      opt-in probes (8/16/32/64/128 KiB, 1 MiB) targeting the documented
      inspection cutoffs of AWS WAF, Google Cloud Armor, and Cloudflare —
      see [`docs/RESEARCH_AND_ROADMAP.md`](docs/RESEARCH_AND_ROADMAP.md) §6.1.
- [x] **Google Cloud Armor / Google Front End fingerprinting** added to
      `fingerprint`'s signature table (§6.3).
- [x] **False-positive classification accuracy**: `legit` now splits
      blocks into *confirmed* (evidence-backed) vs. *ambiguous*
      (status-only, commonly an unrelated app/method error) — §7.
- [x] **OpenAPI 3.x/Swagger 2.0 and `.xlsx` API-inventory import for `legit`**
      (and `scan --legit-file`): no hand-written request file needed if you
      already have API docs — see §9.3 of the research doc.
- [x] **Multi-target/credential-set scanning**: `scan --targets-file` runs
      the full pipeline against several URLs/auth combos and writes one
      ranked comparison report — see §9.4.
- [x] **HTTP Parameter Pollution (`query_hpp`) and JSON parser-discrepancy
      (`json_dupkey`) injection points** — §9.1–9.2.
- [x] **Multipart charset confusion (`multipart_charset`, the CVE-2026-21876
      bug class) and gzip Content-Encoding confusion (`body_gzip`, the
      documented Imperva bypass) injection points** — §9.8.
- [x] **Path-override (`header_x_original_url`/`header_x_rewrite_url`) and
      Host-confusion (`header_x_forwarded_host`) injection points, plus
      cross-cutting `--spoof-internal-ip` trust-boundary flag, plus
      edge/gateway/serverless platform fingerprinting** — §10.
- [ ] gRPC/HTTP-2-native and WebSocket post-upgrade blind spots — researched,
      sourcing was vendor-marketing-only (no independent verification or
      disclosed CVE found), deliberately deferred pending firmer evidence
      or a concrete target — §10.3.
- [x] **Original-synthesis WAF bypass techniques (`body_gzip_mismatch`,
      `header_method_override`) and false-positive structural/value-specific
      diagnosis retest — explicitly labeled as unverified hypotheses /
      heuristics, not confirmed or disclosed techniques** — §11.
- [x] **WAF Manis / "Break the Wall from Bottom" (IEEE S&P 2024) protocol-
      level evasion taxonomy: `header_dup_content_type`,
      `content_type_variant`, `multipart_boundary_rfc2231`,
      `body_quoted_printable`, `body_charset_utf7_urlencoded`** — §12.1,
      found via the `/deep-research` workflow.
- [x] **`--methods` sweep for `bypass`**: test multiple HTTP verbs in one run
      with a per-method comparison table (requests/raw-missed/mutation-
      bypass/false negatives/avg protection) and a combined JSON/HTML/SARIF
      report — exposes WAFs that inspect methods unevenly.
- [x] **`waftest diff` — baseline/regression comparison** between two JSON
      reports (`bypass`/`scan`/`--methods` sweep): new vs. resolved bypasses
      and false positives, identified by (category, point, chain, method) so
      harmless corpus-order changes never read as regressions;
      `--fail-on-regression` for CI gating after a WAF/app change. This is
      the recommended way to use waftest on an ongoing basis once it's
      checked into a project, rather than only as a one-off audit.
- [x] **SARIF 2.1.0 output** (`--sarif` on `bypass`/`scan`) — ingestible by
      GitHub code scanning and most CI security dashboards.
- [x] **Challenge-page / rate-limit tagging** (`classify.response_tag`):
      findings and `legit` results are tagged `"challenge"` (Cloudflare/
      Akamai/hCaptcha/Turnstile interstitials) or `"rate_limited"` (429) so
      neither silently distorts false-positive/false-negative counts.
- [x] **Bounded adaptive/genetic-algorithm-style mutation search**
      (`--adaptive-budget` on `bypass`) — a request-budget-capped local
      search fallback inspired by (not a reimplementation of) 2025-2026
      search-driven WAF-evasion research (WAFUzz, Ouroboros, WAFBooster —
      §15.2), live-verified to find real bypasses the systematic battery
      missed.
- [x] **Balanced accuracy, named explicitly** (`ScoreRun.balanced_accuracy`):
      `score`'s existing `overall` metric was already mathematically
      identical to Fastly's WAF Efficacy Framework's balanced-accuracy
      methodology — now labeled and documented as such — §15.3.
- [x] **Every finding now names its exact endpoint** (`Finding.url`,
      `method`/`url` on score's false-negative/false-positive evidence):
      findings previously carried category/point/chain/payload but not the
      exact request URL as its own field — now wired through console,
      JSON, HTML and SARIF output, plus a new Executive Summary and
      false-negative/false-positive evidence tables in `scan`'s HTML
      report — §16.
- [x] **Pre-production correctness audit**: `Finding.method` now reports
      the method actually sent, not the pre-upgrade value (18 injection
      points silently upgrade GET→POST); `confirmed_false_positives`
      (not the unfiltered, ambiguous-inclusive count) now used
      consistently everywhere a false-positive count or `--fail-on-block`
      gate is shown; `calibrate()`'s `reset_is_block` dead-code bug fixed
      — see §17.
- [ ] Origin-IP-exposure check (`waftest origin-check`, passive-OSINT-only,
      its own consent gate) — researched, design sketched, not yet built
      (§6.2 — deliberately deferred: different trust model than the rest of
      the tool).
- [x] **TLS/JA3-JA4 fingerprint impersonation** (`--impersonate` on `bypass`,
      optional `curl_cffi` dependency — `pip install waftest[impersonate]`):
      matches a real browser's TLS Client Hello so `--bot` testing can tell
      "blocked by UA string" apart from "blocked despite a legit browser
      TLS fingerprint" — confirmed need per §18.6 (arXiv:2602.09606: JA4
      resists UA/IP rotation since it's computed purely at the TLS layer).
      Live-verified end-to-end against the mock WAF and against httpbin.org.
      Degrades to a clear `UsageError` (not a crash) when the optional
      dependency isn't installed — see §19.
- [x] **ModSec-AdvLearn-style oracle-guided fitness for `--adaptive-budget`**
      (`--target-modsecurity`/`--anomaly-header`): when a self-hosted
      ModSecurity/CRS target is configured to echo its own
      `tx.anomaly_score` in a response header, the adaptive search's
      fitness function uses it directly instead of the body-length-
      deviation proxy — the one case where a true oracle-guided search
      (arXiv:2308.04964) applies cleanly to this tool's black-box design.
      Falls back to the existing proxy automatically when the header is
      absent — see §19.
- [x] HAR file import for `legit` (alongside Postman, OpenAPI, and Excel) —
      `waftest legit --file session.har`, auto-detected by extension or
      the HAR 1.2 `log`/`entries` shape — see §19.
- [x] **`scan --desync`**: the `desync` command's detection-only HTTP/1.1
      timing probe is now also available as an optional 6th phase of
      `scan`, with its own separate `--i-understand-the-desync-risk`
      acknowledgement folded in (kept distinct from `scan`'s single
      `--authorize`, since a true positive here can affect OTHER users'
      traffic) — resolves the resume-point decision from the 2026-12-27
      session; the standalone `desync` command remains available and
      unchanged — see §19.
- [x] **Four newly-confirmed protocol-level injection points**
      (`multipart_filename_rfc2231` — CVE-2026-104269/GHSA-5pww-8rfg-9crf;
      `multipart_crlf_nonfile` — CVE-2026-52747; `header_websocket_upgrade`
      — a caddy-waf maintainer's Dec 2026 issue; `query_hpp_triple` — a
      more-aggressive 3-way HPP split per the Ethiack 2026 mechanism) —
      see §19.
- [ ] Raw-request / multipart / XML body placeholders for `legit` — on
      review this is largely already covered: `LegitRequest.content`
      (raw bytes/XML/SOAP) and `.files` (multipart) are already supported
      generically by every loader; no further change identified as needed.
- [ ] Latency/timing-based DoS-amplification signal (GraphQL complexity, §3.3).
- [ ] HTTP/2-native desync (H2.CL/H2.TE) — requires an HTTP/2 frame-level
      client; researched but deliberately deferred — see §9.6 and §18.1
      (fresh 2026 sourcing, real-world confirmed cases). STILL deferred
      this pass: no Python library makes raw HTTP/2 frame-level control a
      reasonably-scoped addition, and the lift is the same big one
      documented in §18.1, not newly reduced by anything found this pass.
- [ ] HTTP/3 (QUIC) desync — newly identified gap, needs a QUIC-capable
      client library (e.g. `aioquic`); see §18.2. STILL deferred this
      pass for the same new-protocol-layer reason as HTTP/2 desync above.
- [ ] HTTP Parameter Pollution + server-side comma-join reassembly
      (ASP.NET-style) — see §18.5. Partially addressed this pass by
      `query_hpp_triple` (a more aggressive split, same mechanism); the
      ASP.NET-specific comma-join reassembly server behavior itself still
      isn't separately modeled, since that's server-side reassembly
      behavior this black-box tool can't force either way — the value is
      already captured by sending the more-aggressive split and seeing if
      more bypasses result.
- [ ] GraphQL alias-batching / introspection-derived evasion-query
      crafting beyond the existing static GraphQL corpus — open research
      question, no verified 2025-2026 technique found yet; see §18
      open questions. Re-checked this pass — still no verified technique.
- [ ] gRPC/HTTP-2-native and WebSocket post-upgrade FRAME-level blind spots
      (distinct from the now-implemented `header_websocket_upgrade`
      handshake-header mutation above) — re-checked this pass, sourcing is
      STILL vendor-marketing-only for gRPC and the deeper WebSocket
      frame-inspection claims did not survive verification last pass
      either (§18, "explicitly refuted/unconfirmed"); deliberately left
      unimplemented pending firmer evidence, per the project's standing
      "ground every technique in a disclosed CVE/paper/advisory" rule.
- [x] **`body_chunked` injection point** — CVE-2026-129869 (SamWaf): real
      chunked `Transfer-Encoding` framing, omitting `Content-Length`
      entirely, to trigger documented "skip inspection on chunked/oversized
      body" WAF behavior — see §20.1.
- [x] **Four WAFFLED-inspired multipart/JSON mutations**
      (`multipart_boundary_trailing`, `multipart_lf_only`,
      `multipart_content_disposition_dup`, `json_unicode_escape_key`) —
      original synthesis from named research categories, explicitly
      labeled as such (not literal reproductions) — see §20.2.
- [x] **`origin-check` command** — origin-IP exposure check, previously
      design-only (§6.2); now implemented with its own consent gate,
      passive crt.sh discovery, user-supplied `--candidate-ip`, and
      page/header-similarity scoring — see §20.3.
- [ ] 0.CL / Expect-header desync (CVE-2025-32094) — investigated and
      explicitly NOT implemented: a first attempt's timing probe flagged
      "suspicious" against an ordinary non-vulnerable single server too
      (withholding a promised body hangs ANY honest server, not just a
      desync-vulnerable front-end/backend split — verified empirically
      against `examples/mock_waf_server.py`), and the only known safe
      detection methods need either a canary/second-request technique
      (`desync.py` already refuses this on safety grounds) or a
      stack-specific early-response gadget with no known generic variant
      for Apache per the source research itself — see §20.4.

## License

MIT — see `LICENSE`. For authorized security QA testing only.
