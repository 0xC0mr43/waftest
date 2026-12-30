# waftest — Research Findings & Innovation Roadmap

**Prepared:** 2026-12-27, updated 2026-12-28 · **Author:** 0xC0mr4d3
**Scope:** Deep research into the state of the art in WAF bypass discovery and
false-positive (legitimate-traffic) testing, a gap analysis against waftest's
current engine, and a prioritized roadmap — what was implemented this pass,
and what's next with a concrete design for each. The 2026-12-28 update adds
**cloud-WAF-specific** findings (Cloudflare, Google Cloud Armor, AWS WAF) and
a false-positive **classification-accuracy** fix — see §6 and §7.

---

## 1. Executive summary

waftest already does something most WAF-testing tools don't: it *discovers*
bypasses by mutating blocked payloads until one slips through, rather than
just firing a fixed list and reporting pass/fail. This research pass asked
two questions:

1. **Can the false-positive side be made authoritative, not just generic?**
   Answer: yes — there is no published standard false-positive corpus
   (confirmed directly against OWASP CRS's own documentation), so the
   authoritative method is to replay the target application's *own* real
   traffic. Implemented this pass as the new `waftest legit` command.
2. **Can the bypass-discovery side be made smarter, not just bigger?**
   Answer: yes — current academic work on adversarial WAF evasion
   (WAF-A-MoLE) demonstrates that *guided* mutation search massively
   outperforms blind enumeration. waftest can't safely run a full genetic
   algorithm against a black-box production WAF (that implies thousands of
   requests), but it can adopt the same principle cheaply and safely: learn,
   across runs, which techniques actually work, and try those first.
   Implemented this pass as the new persistent chain-ranking system.

Beyond those two core upgrades, this research surfaced three specific,
citable attack-surface gaps in the corpus/engine (Unicode normalization
mismatch, GraphQL-specific WAF evasion, HTTP/1.1 desync) and one defensive
technology waftest cannot currently test against (TLS/JA3-JA4
fingerprinting) — each assessed below with what was done and what's next.

---

## 2. What was implemented this pass

| Area | Change | Why (research citation) |
|---|---|---|
| **False-positive testing** | New `waftest legit` command: verbatim replay of the user's real requests (own YAML/JSON **or direct Postman v2 collection import**, folders flattened, bodies converted automatically) | OWASP CRS: *"you would likely need to build your own corpus of legitimate traffic from your application and replay it"* — [coreruleset.org](https://coreruleset.org/docs/concepts/false_positives_tuning) |
| **False-positive corpus** | Expanded 176 → ~294 payloads, split into `benign.yaml`, `benign_api.yaml` (JSON/GraphQL/XML/SOAP/multipart shapes), `benign_unicode.yaml` (scripts/emoji/NFC-NFD edge cases), `benign_web.yaml` (redirects/real UAs/cookies/JWT-shaped tokens) | Same false-positive-testing gap, generic layer |
| **Guided mutation search** | New `waftest/chain_stats.py`: persists which `(category, chain)` combinations have produced bypasses before (`~/.waftest/chain_stats.json`) and reorders future candidate chains to try proven winners first — correctness-preserving (same chains tried, different order), on by default, `--learn/--no-learn` | WAF-A-MoLE (Demetrio, Valenza, Costa, Lagorio, SAC 2020, [arXiv:2001.01952](https://arxiv.org/pdf/2001.01952)): guided mutational fuzzing finds evasions far faster than blind search; its tool docs note blind variants "may take hours" |
| **Unicode-normalization bypass** | New encoders `homoglyph` (ASCII→Cyrillic/Greek confusable substitution) and `unicode_fullwidth` (ASCII→fullwidth Unicode forms) | jlajara, *Bypass_WAF_Unicode* — demonstrates WAFs that check raw bytes before a backend's NFKC/NFKD normalization step miss attacks hidden in compatibility-equivalent characters; CAPEC-71; OWASP ASVS V1.1.1 (normalize-then-validate) |
| **GraphQL-specific evasion** | New transforms `graphql_whitespace_vary`, `graphql_alias_wrap`, `graphql_introspection_bypass_char`, `graphql_nested_relocate` | Community/PortSwigger GraphQL WAF-evasion write-ups: signature WAFs match substrings the grammar doesn't care about (whitespace, aliases); introspection blockers keyed on an exact `__schema`/`__type` substring are defeated by inserting a harmless character; several WAAPs inspect only top-level arguments, missing the same value nested in an `input` object — [Invicti](https://www.invicti.com/blog/web-security/graphql-security-testing-checklist), [dev.to WAAP-gaps piece](https://dev.to/falconsedge68483/graphql-security-what-waaps-miss-and-how-to-fix-it-1gnj) |

All of the above shipped with tests (62/62 passing) and were smoke-tested
live against the bundled mock WAF.

---

## 3. Research findings not yet implemented (prioritized roadmap)

### 3.1 HTTP/1.1 desync / request smuggling — IMPLEMENTED 2026-12-27 (timing-only)

**Update:** the detection-only probe described below was built and shipped
as the new `waftest desync` command. It implements exactly step 1-3 of the
design sketch (raw-socket layer, detection-only timing probes, explicit
extra-consent gate) with CL.TE, TE.CL, and three TE.TE header-obfuscation
variants (duplicate header, space-before-colon, tab-before-value). Step 4
(byte-exact CVE-style classification report) is covered by each probe's
`technique` field and description text. **Deliberately not implemented:**
the "canary" second-request technique that would *confirm* exploitability —
see the rationale in the original finding below, which still applies; a
suspicious timing result is a signal to escalate to a formal engagement, not
something this tool tries to confirm further. Verified: 10 new tests
(including a real local-socket hang-vs-fast-response test), smoke-tested
live against the bundled mock WAF.

**Original finding (for reference):** James Kettle's 2025 *"HTTP/1.1 Must Die: The Desync Endgame"*
and 2026 *"HTTP Terminator"* (Black Hat USA / DEF CON) describe this as a
**protocol-structural flaw, not a bug list** — new classes (0.CL desync,
Expect-based desync) are still being found, and desync is "still extremely
prevalent, especially where systems quietly downgrade HTTP/2 to HTTP/1.1
behind the scenes." Sources:
[portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die),
[portswigger.net/research/http-terminator](https://portswigger.net/research/http-terminator).

**Current gap:** waftest's `smuggling` category (107 payloads) tests
*payload strings that look like* smuggling content through `httpx`, which
normalizes request framing — it cannot actually desynchronize a connection
(ambiguous `Content-Length`/`Transfer-Encoding`, malformed chunk sizes,
raw CRLF injection into the request line). That requires raw-socket control
over byte-exact framing.

**Why this is deferred, not implemented now:** a real desync probe can
*disrupt other users' traffic on a shared backend connection* if it
succeeds — this is qualitatively different from every other check in
waftest (which only affects the single request/response it sends). It needs
its own explicit, extra-confirmed opt-in, separate from `--authorize`, and
should default to the safest class of probe (detection via timing/response
differential, not exploitation).

**Design sketch for a future `waftest desync` command:**
1. Raw TCP/TLS socket layer (not httpx) with byte-exact control over
   headers and body framing — a minimal HTTP/1.1 client.
2. Start with **detection-only** probes: send a request with an ambiguous
   `Content-Length: 0\r\nTransfer-Encoding: chunked` pair and a deliberately
   small extra byte, then send a second, canary request on the *same*
   connection; a response mismatch (wrong response body returned to the
   canary) proves desync without needing to actually smuggle a payload.
3. Gate behind `--i-understand-this-can-affect-other-users` (explicit,
   separate from `--authorize`) and a hardcoded low concurrency (1 connection
   at a time, serialized).
4. Report format: CVE-style classification (CL.TE / TE.CL / TE.TE / 0.CL /
   Expect-based) with the exact byte sequence sent, per Kettle's taxonomy.

### 3.2 TLS fingerprinting (JA3/JA4) — bot-management blind spot

**Finding:** Modern bot-management WAFs increasingly gate on the TLS
`ClientHello` fingerprint (JA3, and now JA4 since Chromium's 2023 extension-
order shuffle broke JA3's assumptions) rather than just the `User-Agent`
header — a 2026 arXiv paper trains gradient-boosted classifiers directly on
JA4 fingerprints for bot detection, and vendors (Cloudflare, Auth0) ship it
as a first-class signal. Sources:
[arxiv.org/html/2602.09606](https://arxiv.org/html/2602.09606),
[developers.cloudflare.com/bots/.../ja3-ja4-fingerprint](https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/index.md),
[auth0.com/blog/strengthening-bot-detection-ja4-signals](https://auth0.com/blog/strengthening-bot-detection-ja4-signals/).

**Current gap:** waftest's `--bot` testing (74 scanner User-Agents through
the `useragent` header point) only varies the *application-layer* signal.
`httpx`'s TLS stack produces one fixed, distinctly non-browser JA3/JA4 —
so waftest's own traffic may itself be flagged by fingerprint before a
User-Agent is even inspected, which the `--bot` battery can't currently
reveal or control for.

**Design sketch:** integrate an optional TLS-fingerprint-impersonation HTTP
client (e.g. `curl_cffi`, which wraps curl-impersonate to replicate real
browser `ClientHello`s) as an alternate transport for the `--bot` command
specifically, so the battery can report *"blocked by UA string"* vs.
*"blocked despite a legitimate browser TLS fingerprint — likely blocking on
UA/behavior, not TLS"* as two distinct findings. This is a new dependency
and a parallel code path, scoped as its own feature, not a quick patch.

### 3.3 GraphQL batching/complexity amplification — partially covered

**Finding:** Batched queries defeat per-request rate limits because they
arrive as a single HTTP request (confirmed via Invicti/Strobes 2026
guidance); the `graphql.yaml` corpus already has batching/aliasing/nested
payloads, and this pass added transforms to vary their shape. **Not yet
covered:** `@defer`/`@stream` directive abuse to hide sensitive fields from
naive complexity calculators, and measuring actual resolver-timing
amplification (currently waftest only checks block/pass, not response
latency as a cost signal).

**Design sketch:** add a `--timing` mode to `score`/`bypass` that records
`elapsed_ms` (already captured in `ResponseRecord`, currently discarded in
aggregation) and flags payloads whose *latency* spiked without being
blocked — a cheap DoS-amplification signal distinct from WAF pass/block.

### 3.4 Adversarial-ML-grade guided search (full WAF-A-MoLE-style loop)

**What shipped this pass** (§2) is a safe, cheap approximation: persistent
cross-run chain-success memory. **What the full research technique does
and waftest doesn't (yet):** WAF-A-MoLE runs an actual hill-climbing/genetic
loop *within a single target*, using the WAF's own confidence/anomaly score
(available when testing an open-source WAF like ModSecurity locally) to
guide each mutation step, not just remembering past wins. This requires a
score-returning oracle, which a black-box production WAF doesn't expose
(it just blocks or doesn't) — so the full technique applies cleanly only
when testing self-hosted ModSecurity/CRS at a known paranoia level.

**Design sketch for a future `--target-modsecurity` mode:** when the user
confirms they're testing a local, self-hosted ModSecurity instance (e.g. in
CI against a reference app), read its anomaly score from the
`X-WAF-Anomaly-Score` debug header or audit log, and run genuine hill-
climbing: mutate one transform at a time, keep the mutation if the score
drops, repeat — a scoped, opt-in advanced mode rather than the default.

### 3.5 SARIF output (already on the pre-existing roadmap, re-confirmed valuable)

No new research needed here — this remains the most-requested-pattern gap
for CI/code-scanning dashboard integration (GitHub/GitLab-native findings
display). Design is straightforward: map each `Finding`
(`waftest/bypass.py`) to a SARIF `result` with `ruleId = category`,
`level = error` for `unmutated_pass` / `warning` for `mutation_bypass`, and
the existing `curl_repro` string as `message.text`.

---

## 4. Landscape comparison (updated)

| Capability | waftest (now) | GoTestWAF | wafw00f | WAFNinja | sqlmap `--tamper` |
|---|---|---|---|---|---|
| WAF fingerprinting | ✅ | partial | ✅ | ❌ | ❌ |
| Auto-learns block signature | ✅ | manual | — | ❌ | ❌ |
| Efficacy scoring (A–F) | ✅ | ✅ | ❌ | ❌ | ❌ |
| Mutation-chain bypass discovery | ✅ | ❌ | ❌ | partial | SQLi-only |
| **Guided/learning mutation search** | ✅ (cross-run chain-success memory) | ❌ | ❌ | ❌ | ❌ |
| Unicode-normalization / homoglyph encoders | ✅ | ❌ | — | ❌ | partial |
| GraphQL-specific evasion transforms | ✅ | ❌ | — | ❌ | ❌ |
| **Replays real app traffic for false positives** | ✅ (`legit`, + Postman import) | ❌ (synthetic only) | ❌ | ❌ | ❌ |
| HTTP/1.1 desync detection (timing-only) | ✅ (`desync`, §3.1) | ❌ | ❌ | ❌ | ❌ |
| TLS/JA3-JA4 fingerprint control | ❌ (roadmap §3.2) | ❌ | ❌ | ❌ | ❌ |
| SARIF / CI-native findings | ❌ (roadmap §3.5) | ❌ | ❌ | ❌ | ❌ |

waftest is, as far as this research found, the only tool in this comparison
set that does guided mutation learning, real-traffic false-positive replay,
timing-based desync detection, *and* Unicode/GraphQL-specific evasion. The
remaining TLS-fingerprint gap (§3.2) is shared with every other tool here,
not a waftest-specific weakness, and is flagged as the next highest-value
investment precisely because nothing in this space covers it either.

---

## 6. Cloud-WAF-specific findings (Cloudflare, Google Cloud Armor, AWS WAF) — 2026-12-28

The user asked directly: can this tool find real limitations in Cloudflare,
Google Cloud Armor, or "any" cloud WAF? Research turned up one concrete,
well-documented, **actively exploitable-class** limitation shared by all
three major cloud WAFs, plus one architectural risk that's out of this
tool's safe scope. Both are addressed below.

### 6.1 Body-inspection size-limit bypass — IMPLEMENTED as `--oversize`

**Finding:** every major cloud WAF inspects only a size-limited *prefix* of
the request body, not the whole thing. Anything past that cutoff reaches the
origin completely unexamined. This is not a hypothetical — it is documented
by the vendors themselves and has independent bypass write-ups:

| WAF | Documented inspection cutoff | Source |
|---|---|---|
| **AWS WAF** | Hard 8 KiB limit on ALB/AppSync (not configurable there); 16 KiB default, configurable up to 64 KiB, on CloudFront/API Gateway/Cognito/App Runner/Verified Access | [AWS WAF docs — oversize request components](https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html) |
| **Google Cloud Armor** | 64 KiB default, configurable **down** to 8/16/32/48 KiB (never up) — many real deployments still run at 8 KiB | [Cloud Armor — request body content parsing](https://docs.cloud.google.com/armor/docs/content-parsing); independent bypass write-up: [Kloudle via PortSwigger Daily Swig](https://portswigger.net/daily-swig/google-waf-bypassed-via-oversized-post-requests), [0xcriminal's GCP 8 KB WAF bypass writeup](https://0xcriminal.gitbook.io/fdmyvkhtguuyb/waf-bypasses-in-aws-and-google-cloud-demo/google-cloud-waf/google-cloud-waf-8kb-size-bypass) |
| **Cloudflare** | Historically 8 KiB (free) / 128 KiB (Enterprise); Cloudflare's own Dec 2025 changelog shows the limit itself has been a moving target, trending toward 1 MiB on paid/enterprise zones | [Cloudflare changelog — WAF max payload size change](https://developers.cloudflare.com/changelog/2025-12-05-waf-max-payload-size-change/); background: [Black Hills InfoSec — Bypassing WAFs Using Oversized Requests](https://www.blackhillsinfosec.com/?p=35915), [Quarkslab — In WAF We Should Not Trust](https://blog.quarkslab.com/in-waf-we-should-not-trust.html) |

Check Point's 2026 WAF Comparison Project (vendor-run, treat with the
appropriate grain of salt — see its own caveat below) specifically called out
padding-based evasion as a live class: it reports F5, Cloudflare, and
Fortinet defaulting to **fail-open** on oversized bodies, and gives a
headline Cloudflare detection rate of 63.46% against its padded-RCE dataset
(React2Shell-style). [Check Point blog, 2026](https://blog.checkpoint.com/securing-the-cloud/waf-security-test-results-2026-why-prevention-first-matters-more-than-ever/)

**What shipped:** `waftest/mutate/transforms.py` now has 6 new transforms —
`oversize_pad_8kb` / `_16kb` / `_32kb` / `_64kb` / `_128kb` / `_1mb` — each
padding the body with junk bytes so the real payload starts past that exact
documented cutoff. They are **opt-in only**, via a new `--oversize` flag on
`bypass`/`scan`, and are deliberately NOT combined with the rest of a
category's transforms or with each other (`chains.py`'s `extra_transforms`
mechanism adds them as standalone, plain-encoded, single-transform probes) —
a ~1 MiB probe should never silently multiply into a combinatorial explosion.
They also survive a tight `--max-chains` cap rather than being truncated
away, since an explicit `--oversize` request shouldn't be silently dropped.

```bash
# Does this Cloud Armor / AWS WAF / Cloudflare deployment inspect the whole
# body, or only a size-limited prefix?
waftest bypass --target https://api.example.com/v1/search --param q \
    --category sqli --points body_json --oversize --limit 5 --authorize
```

A bypass found via an `oversize_pad_*kb` chain tells you exactly which
documented cutoff the deployment is using — directly actionable for the WAF
owner (e.g. "raise Cloud Armor's `requestBodyInspectionSize` to the max, or
add a size-based deny rule ahead of content rules, per AWS's own
recommended mitigation pattern").

### 6.2 Origin-IP exposure (CDN/WAF bypass by architecture, not by payload) — researched, NOT implemented

**Finding:** for any CDN-fronted WAF (Cloudflare chief among them), an
attacker who discovers the origin server's real IP address can simply
connect to it directly, skipping the WAF entirely — no payload mutation
needed. Published research describes this as common: one widely-cited
analysis found roughly 60-70% of studied domains leaked their origin IP
(via DNS history, "ftp"/other subdomains resolving differently, certificate-
transparency logs, or SPF/MX records), and even Cloudflare's own
Authenticated Origin Pulls doesn't help once the IP is known — an attacker
can just point their own Cloudflare (or no CDN at all) at the same origin IP.
[APNIC — Bypassing CDN WAFs with alternate domain routing](https://blog.apnic.net/2022/05/19/bypassing-cdn-wafs-with-alternate-domain-routing/),
[Wordfence — The Cloud WAF Bypass Problem](https://www.wordfence.com/?p=15654),
[Intigriti — Identifying the server's origin IP behind popular reverse proxies](https://www.intigriti.com/researchers/blog/hacking-tools/identifying-servers-origin-ip),
[Medium — Leveraging Cloudflare's Authenticated Origin Pulls For Pentesting](https://medium.com/@ss23/leveraging-cloudflares-authenticated-origin-pulls-for-pentesting-565c562ef1bb).

**Why this is NOT implemented in waftest:** every technique above is passive
OSINT against third-party infrastructure the target doesn't control (DNS
history services, certificate-transparency logs, WHOIS) — it is reconnaissance
about the target's *infrastructure provider*, not a request waftest sends to
the target itself. That's a different trust/consent model than everything
else in this tool (which only ever sends requests to the one `--target` the
user explicitly authorized). Folding it in would mean waftest silently
calling third-party OSINT APIs on the user's behalf.

**Design sketch for a future, clearly-separated `waftest origin-check`
command:** query public, passive-only sources (crt.sh certificate-
transparency logs, a DNS-history API) for IPs historically associated with
the target's hostname; for each candidate IP, make ONE plain HTTP(S)
request directly to that IP with the target's `Host:` header set, and report
only "this candidate IP responded with content matching/resembling the
target" — never attempt to bypass anything through it. Gate behind its own
explicit consent (same pattern as `desync`), since a positive result is
actionable intelligence about exposed infrastructure. Deferred to a later
pass; flagged here so it isn't lost.

### 6.3 Fingerprinting — Google Cloud Armor / Google Front End added

`waftest/fingerprint.py`'s signature table had Cloudflare and "AWS WAF /
CloudFront" but nothing for Google Cloud Armor. Cloud Armor itself adds no
distinctive header (it's enforced at Google Front End, the same edge layer
behind most Google Cloud HTTP(S) load balancers), so the new signature keys
on GFE's own `Server: Google Frontend` header, `X-Cloud-Trace-Context`, and
Cloud Armor's block-page wording — the same approach the vendor's own
[security policy overview](https://cloud.google.com/armor/docs/security-policy-overview)
describes for identifying a Cloud-Armor-fronted target. Cloudflare's and AWS
WAF's signatures were also widened slightly (added `cf-mitigated`, `__cf_bm`,
`x-amzn-waf-action`, and block-page body phrases) based on the same research
pass.

## 7. False-positive classification accuracy — confirmed vs. ambiguous

**Problem found in dogfooding:** running `legit` against the bundled mock
WAF, a `PATCH /api/v1/users/me` request was reported as a "false positive"
because the mock server returned `501 Not Implemented` — it never implements
PATCH at all. That's correctly "blocked" by the default signature (501 is
one of the default block-status codes), but it's **not a WAF finding** — the
WAF never saw that request; the backend itself doesn't support the method.
Reporting that as a WAF false positive would send the wrong bug to the wrong
team.

**Fix:** `classify.py` adds `block_confidence(resp, sig)`, called whenever
`classify()` already returned `BLOCKED`. It returns `"high"` when there is
real, content-based evidence of a WAF decision — a learned/known body marker
matched, or a connection reset — and `"low"` when the only evidence is a
status code that is **commonly an unrelated application/transport
condition**: `400, 404, 405, 415, 422, 501` (wrong method, routing miss,
validation error, not-implemented). A bare `403` (or any status outside that
ambiguous set) stays `"high"` — it remains the classic, trustworthy WAF
status even with no body marker.

`legit.py`'s `LegitResult` now carries this as `confidence`, with
`is_confirmed_false_positive` / `is_ambiguous_false_positive` properties, and
`LegitRun.confirmed_false_positives` / `.ambiguous_false_positives`
aggregates. The CLI, JSON, and HTML reports all now show the split instead
of one undifferentiated "false positive" count. Re-running the same `legit`
file against the mock WAF after this fix: **0 confirmed false positives, 1
ambiguous** (the PATCH/501 case) — exactly the intended outcome, verified
live, not just in unit tests (which also cover it: `test_classify.py`'s
`test_block_confidence_low_on_bare_501_with_no_marker` and siblings).

---

## 9. Real-world-scale workflow + two new parser-discrepancy bypasses — 2026-12-28 (second pass)

The user asked for three concrete things: (1) ingest an existing API
inventory — Swagger/OpenAPI, or a plain Excel sheet — instead of hand-
writing request files; (2) test multiple URLs/credential sets in one run;
(3) more advanced, research-grounded bypass techniques and a clearer
post-implementation testing methodology. All three are now implemented.

### 9.1 HTTP Parameter Pollution (HPP) — new `query_hpp` injection point

**Research:** 2026 reporting on an ASP.NET-style XSS bypass found that
splitting a payload across **repeated query parameters** defeated managed
WAF rulesets at rising rates as the split got more aggressive — from ~17.6%
for a naive split up to ~70.6% for the most aggressive variant — against
AWS WAF's Managed ruleset, Cyber Security Cloud, and F5; Google Cloud Armor
resisted in that test, Azure WAF fell to a related escaped-backslash
variant. The mechanism: different backend stacks reassemble duplicate
parameters differently (ASP.NET comma-joins them; Node/Express, PHP and
others produce an array), so a WAF that inspects each occurrence in
isolation never sees the complete, reassembled payload that the backend
actually processes. [cybersecuritynews.com coverage](https://cybersecuritynews.com/wafs-protection-bypassed/)

**What shipped:** a new `query_hpp` injection point (`http_engine.py`)
splits the mutated payload at its midpoint and sends it as two occurrences
of the same query parameter (`?q=<first-half>&q=<second-half>`). Available
everywhere `--points` is accepted, e.g. `waftest bypass --points query_hpp`.

### 9.2 JSON parser-discrepancy bypass — new `json_dupkey` injection point

**Research:** WAFFLED (arXiv:2503.10846, updated March 2026) fuzzed JSON
body formatting and nested structures across AWS, Azure, Google Cloud
Armor, Cloudflare, and ModSecurity, confirming **1,207 bypasses** rooted in
JSON-parsing discrepancies between the WAF and the backend (the authors
reported all of them to the affected vendors, who have since mitigated most
— so expect this specific technique's live hit rate to be lower today than
in the paper, which is exactly why it's worth re-testing your own stack
rather than trusting the paper's numbers). One concrete, well-documented
discrepancy class: **duplicate JSON keys** — most JSON parsers pick either
the first or the last occurrence of a repeated key, and WAF vs. backend
don't always agree on which. [arXiv:2503.10846](https://arxiv.org/pdf/2503.10846)

**What shipped:** a new `json_dupkey` injection point sends a raw (not
``httpx``-serialized, since Python dicts can't hold duplicate keys) JSON
body with the target parameter appearing **twice** — an innocuous decoy
value first, the real payload second: `{"q": "ok", "q": "<payload>"}`. If
the WAF parses first-wins, it validates the decoy and lets the request
through while the backend (if it parses last-wins) receives the payload.

### 9.3 Bulk, spec-driven request generation — OpenAPI/Swagger and Excel import

Previously, `legit` needed a hand-written YAML/JSON file or a Postman
export. Two new loaders remove that requirement entirely for teams who
already have their API documented elsewhere:

- **`waftest/openapi_loader.py`** — point `legit --file` straight at an
  OpenAPI 3.x or Swagger 2.0 spec (JSON or YAML; auto-detected by the
  `openapi`/`swagger` key). For every operation, it builds one concrete,
  schema-valid request: path parameters substituted with example/type-
  driven dummy values, required query parameters included, a type-driven
  dummy JSON body built recursively from the request-body schema (honoring
  `example`/`default`/`enum` where the spec provides them), and placeholder
  auth headers (`Authorization: Bearer REPLACE_ME_TOKEN`, etc.) synthesized
  from any declared `securitySchemes` — so an unauthenticated 401 never
  masquerades as a WAF block (see §7). This is deliberately narrower than
  schema *fuzzing* tools like Schemathesis: it answers "does the WAF block
  my documented, legitimate surface?", not "find a malformed-input bug" —
  that's what the attack corpus + mutation engine already do, far more
  thoroughly than naive schema fuzzing would.
- **`waftest/excel_loader.py`** — point `legit --file` at an `.xlsx` API
  inventory. Recognizes flexible, case/punctuation-insensitive column
  names (`name`, `method`, `url`, `headers`, `body`/`json`, `description`);
  only `url` is required. Headers cells accept either `K: V; K2: V2` or a
  JSON object string; body cells are parsed as JSON when they look like it,
  else sent as a raw body.

Both are auto-detected by file extension/content in
`legit.load_legit_requests` — no new flag needed, and both work identically
through `scan --legit-file` too.

### 9.4 Multiple targets and credential sets in one run — `scan --targets-file`

**Research:** vendor scanning-architecture docs (Cloudflare's vulnerability
scanner, Tenable, Black Duck) converge on the same pattern for testing many
targets/identities: credentials live in one place, are merged per-target
(never shared across targets), and some checks (e.g. BOLA) explicitly need
*multiple* credential sets against the *same* target to compare behavior
between identities.

**What shipped:** `waftest/targets.py` defines a `TargetSpec` and
`load_targets()` reading a YAML/JSON file of `{name, target, auth, headers,
legit_file}` entries — supporting `bearer`, `basic`, `apikey`, and `cookie`
auth types, converted to concrete headers at load time. `scan --targets-file
targets.yaml` runs the full fingerprint → calibrate → score → bypass →
(optional) legit pipeline once per target, then prints a single ranked
comparison table (worst grade first) and writes one combined JSON report
(`write_multi_scan_json`) plus one HTML report per target. A single shared
`_run_scan_once()` helper guarantees the multi-target path and the original
single-`--target` path behave identically per target — same logic, not a
parallel reimplementation.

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
```

### 9.5 Advanced post-WAF-implementation methodology

Beyond the individual commands, vendor guidance converges on a *process*,
not just a tool run. The concrete, citable practices — and how to execute
each one with waftest:

1. **Count-mode staged rollout, not a single pass/fail run.** AWS's own
   WAF implementation guide: switch new rules to count-only mode first,
   monitor matches without blocking, then promote to block once the match
   pattern looks right — because some false positives only appear in
   production due to QA coverage gaps. → run `waftest legit` against
   staging in `--fail-on-block` CI gating mode *before* promoting a rule to
   block mode in production. [AWS — Testing and tuning](https://docs.aws.amazon.com/whitepapers/latest/guidelines-for-implementing-aws-waf/testing-and-tuning.html)
2. **Continuous regression, not a one-time test.** Fastly's WAF test
   harness write-up: rules and the toolchain both change over time, so
   testing has to run continuously, not just at go-live. → wire `waftest
   scan --fail-on-bypass --fail-on-block` into CI on every WAF-rule-change
   PR, not just at initial deployment. [Fastly — Building a WAF test harness](https://www.fastly.com/blog/building-waf-test-harness)
3. **Exclusions as versioned code.** Check Point's guidance: define WAF
   rule exclusions via CLI/IaC rather than a dashboard click, so tuning
   survives a ruleset upgrade instead of being silently reverted. → commit
   `legit_requests.yaml`/`targets.yaml` alongside the WAF's own IaC, so a
   false positive and its fix travel together in the same PR.
4. **Multi-identity testing for authorization bypasses (BOLA/IDOR), not
   just payload testing.** Cloudflare's API scanner requires two credential
   sets for its BOLA check — a WAF test that only ever uses one identity
   can't see an authorization bug at all. → use `scan --targets-file` with
   two entries that share the same `target` but different `auth` (e.g. two
   tenant tokens) to compare responses between identities at the same
   endpoint.
5. **Treat a post-deployment check as compliance evidence, not just an
   engineering artifact.** Microsoft's Azure WAF guidance notes
   post-deployment checks serve as evidence toward standards like PCI-DSS.
   → the `--json`/`--html` reports from every waftest command are
   dated, versioned (tool version in `meta.version`) evidence artifacts —
   keep them, don't just read the console output and discard it.

### 9.6 Explicitly deferred from this pass (researched, not implemented)

- **HTTP/2-native desync (H2.CL/H2.TE/CRLF-in-HTTP/2).** `waftest desync`
  (§3.1) is HTTP/1.1-only (raw sockets). True HTTP/2 desync requires an
  HTTP/2 frame-level client to construct the ambiguous requests (Kettle's
  Netflix/CVE-2021-21295 and AWS ALB findings are front-end-downgrades-to-
  HTTP/1.1 at the back-end) — meaningfully more engineering than the
  timing-only HTTP/1.1 probe, and no 2026 follow-up research was found
  beyond Kettle's Black Hat USA 2025 "HTTP/1 Must Die" paper (which is
  about HTTP/1.1, not a new HTTP/2 primitive). Flagged for a future pass if
  the user has an HTTP/2-terminating target specifically in scope.
- **Iterative, oracle-guided adversarial attacks against a known WAF engine
  (ModSec-AdvLearn-style).** The 2025–2026 ML-evasion literature (WAFBOOSTER,
  ModSec-AdvLearn, an XGBoost-based multiclass classifier citing up to 79%
  evasion rates against AWS/Azure/Cloudflare/ModSecurity in mutated-payload
  testing) is adversarial-ML research against a *known, white-box* WAF
  engine (ModSecurity+CRS) using its own anomaly score as a training
  oracle. This doesn't transfer to a black-box production WAF without that
  oracle — the existing `chain_stats.py` guided-learning mechanism (§3,
  inspired by the same WAF-A-MoLE lineage) is the honest black-box
  analogue already implemented. A genuine ModSec-AdvLearn-style mode
  remains scoped as the opt-in `--target-modsecurity` roadmap item.

---

## 9.7 A note on "zero-day" — what this tool will and won't claim

The user asked for "zero-day WAF bypass technique from your own intelligence."
Read literally, that's not something to deliver honestly: a genuine zero-day
is an unpatched, previously-undisclosed vulnerability in a *specific*
product, verified by actually triggering it against that product — not
something an LLM can respond-generate from pattern-matching over research
summaries without fabricating a claim that would be false. Presenting an
invented technique as a real zero-day would be actively harmful: a WAF
operator reading this report could mistake fiction for a real gap, and a
tester could mistake it for a verified finding. So this tool does the
honest version of what was asked instead:

1. **Implement the full breadth of *documented* techniques** — vendor
   advisories, disclosed CVEs, academic parser-discrepancy research, and
   bug-bounty write-ups — comprehensively enough that running waftest
   against a real target IS how you'd discover whether any of these
   (patched or not, on THIS specific deployment) still work. A patched-
   upstream technique can still be live on an un-upgraded or misconfigured
   instance — that's a real, novel finding for that target even though the
   *technique* itself isn't new.
2. **Synthesize novel combinations explicitly labeled as unverified
   hypotheses**, not disguised as confirmed findings — see §9.9.
3. **Say plainly where the research runs out** — §3 and §9.6 already do
   this for TLS fingerprinting, HTTP/2-native desync, and oracle-guided
   adversarial ML.

### 9.8 Vendor-specific and disclosed-CVE findings added this pass

- **CVE-2026-21876 (ModSecurity CRS, fixed in 4.22.0/3.3.8).** Rule 922110
  checks the charset declared in each multipart part's own `Content-Type`,
  but a capture-variable bug let one part declare a non-whitelisted charset
  (e.g. `UTF-7`) and slip through. → new `multipart_charset` injection
  point (§ below). Worth re-testing even on a patched CRS: the underlying
  question — does this specific deployment validate charset on *every*
  multipart part, not just the first — is deployment-specific, not just
  version-specific (custom rule tuning can reopen a fixed class of bug).
  [coreruleset.org advisory](https://coreruleset.org/20260106/cve-2026-21876-critical-multipart-charset-bypass-fixed-in-crs-4.22.0-and-3.3.8/)
- **Imperva Cloud WAF — gzip Content-Encoding bypass (Bishop Fox).** A WAF
  that inspects the request body as received, without transparently
  decompressing a `Content-Encoding: gzip` body, never sees the plaintext
  payload — while a normal backend/CDN that *does* decompress transparently
  (the common case) receives it in full. → new `body_gzip` injection point.
  [Bishop Fox — Imperva Eliminates Critical Exposure](https://bishopfox.com/blog/imperva-eliminates-critical-exposure)
- **Multipart boundary/charset parser differentials (Vercel WAF, Ptsecurity;
  Rack, PT-2026-29925).** Duplicate `boundary=` parameters in one
  `Content-Type` header, non-UTF-8 bytes in multipart headers, and
  `charset=utf16le`/similar inside a part — Rack takes the LAST duplicate
  boundary parameter while an upstream WAF may take the FIRST, so content
  that passes inspection under one boundary gets parsed under the other by
  the backend. `multipart_charset` covers the charset half of this;
  duplicate-boundary handling is noted as a close relative worth adding if
  a specific target is known to run Rack/Sinatra/Rails behind a WAF.
  [Ptsecurity — Vercel WAF parser differential](https://dbugs.ptsecurity.com/news/examples-of-bypassing-the-vercel-waf-via-parser-differential-20260513); [Ptsecurity — Rack PT-2026-29925](https://dbugs.ptsecurity.com/vulnerability/PT-2026-29925)
- **Cloudflare ACME-validation WAF bypass (FearsOff, via Cloudflare's bug
  bounty, reported Oct 2025/patched).** A logic bypass specific to
  Cloudflare's certificate-validation flow, not a general payload-level
  technique — noted for completeness, not implementable as a generic
  injection point (it's specific to ACME challenge handling, not something
  waftest's request-mutation model applies to).
  [The Register](https://www.theregister.com/2026/01/20/cloudflare_fixes_acme_validation/)
- **Historical, now-mostly-mitigated: JSON Content-Type SQLi bypass
  (Claroty/Team82, Dec 2022).** A regex-based WAF rule matched on
  `Content-Type: application/json` literally, without normalizing case or
  parameters, so `application/json; charset=utf-8` (or similar variations)
  slipped past the check entirely on several major vendors at the time.
  Documented here as the historical precedent for why waftest tests
  `body_json`/`json_dupkey`/`multipart_charset` as DISTINCT points rather
  than assuming "one JSON test covers JSON" — Content-Type parameter
  variations are exactly this class of bug.

### 9.9 Novel chain combinations — explicitly unverified, not confirmed findings

Stacking two independently-documented parser-discrepancy techniques in one
request is a reasonable hypothesis (if a WAF's query-string parser and its
JSON-body parser are discrepant with the backend *independently*, nothing
guarantees a WAF correctly re-validates a request that exploits both at
once) — but this is a **hypothesis to test, not a confirmed bypass**, and
waftest does not report it as one. Concretely, with `--points` accepting a
comma list, nothing stops combining `query_hpp` with a `json_dupkey` body
on the same request today by scripting two waftest runs against the same
target and comparing results — this is left as a manual technique rather
than auto-combined, specifically so any finding from it is something a
human deliberately went looking for, not something the tool silently
fabricated the appearance of confidence in.

---

## 10. Modern-architecture coverage — 2026-12-28 (fifth pass)

User ask: make the tool useful against "any application built with all
kinds of modern technology, whatever system design technique implemented."
Researched which architectural patterns a classic query/body-payload WAF
test misses entirely, and implemented the universally-applicable ones.

### 10.1 Path-override / trust-boundary bypasses (any reverse-proxy stack)

The single most broadly-applicable gap: **any** modern app — regardless of
language or framework — typically sits behind at least one reverse proxy,
CDN, or API gateway that a WAF also sits in front of, and these layers
often honor headers meant for internal routing that a front-end WAF never
re-validates against the literal request it inspected:

- **`X-Original-URL` / `X-Rewrite-URL` path override.** Several frameworks
  and middlewares (notably older Ruby/Rails/Symfony stacks, and various
  dev-proxy setups) let one of these headers silently override the
  effective request path. A WAF rule that blocks `/admin` in the literal
  URL never sees `GET / ` with `X-Original-URL: /admin` — documented in
  PortSwigger's Host-header/path-override material and HackTricks'
  "Proxy / WAF Protections Bypass" page. → new `header_x_original_url` and
  `header_x_rewrite_url` injection points: the visible path stays benign,
  the payload travels as a path in the header.
  [HackTricks — Proxy/WAF Protections Bypass](https://book.hacktricks.xyz/pentesting-web/proxy-waf-protections-bypass)
- **`X-Forwarded-Host` virtual-host confusion.** OWASP WSTG and PortSwigger
  both document apps/gateways that trust a claimed "original" Host from
  this header for routing or security decisions without re-validating it,
  while a WAF's own Host-based rule only ever inspects the real Host
  header. → new `header_x_forwarded_host` injection point.
  [OWASP WSTG — Host Header Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection); [PortSwigger — HTTP Host header attacks](https://portswigger.net/web-security/host-header)
- **Trust-boundary IP spoofing.** Independently documented across multiple
  real advisories (go-chi's RealIP middleware GHSA-rjr7-jggh-pgcp, 1Panel's
  IP-allowlist bypass, F5's "Security Rule Zero" post): many apps/WAFs
  relax rules for traffic claiming to be internal via `X-Forwarded-For`,
  `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, or `X-Originating-IP`,
  without checking those claims against the actual TCP peer. This isn't a
  payload-injection-point question — it's a question of what headers ride
  on *every* request — so it's implemented as a cross-cutting flag,
  **`--spoof-internal-ip`** (on `bypass` and `scan`), which adds all five
  headers (`127.0.0.1`) to every request in the run so results can be
  diffed against a plain run of the same target.
  [GHSA-rjr7-jggh-pgcp (go-chi RealIP)](https://scout.docker.com/vulnerabilities/id/GHSA-rjr7-jggh-pgcp/my-images); [F5 — Security Rule Zero: X-Forwarded-For](https://www.f5.com/company/blog/security-rule-zero-a-warning-about-x-forwarded-for)

### 10.2 Edge/gateway/serverless platform fingerprinting

Modern apps increasingly run on Vercel, Netlify, Cloudflare Workers,
Fastly Compute, AWS API Gateway/Lambda, Kong, Apigee, or an Envoy/Istio
mesh ingress — each with its own body-inspection and protocol quirks, and
none of them a "WAF" in the classic sense `fingerprint` was built to
detect. Added a **separate** `PLATFORM_SIGNATURES` table (Vercel, Netlify,
Fastly, AWS API Gateway, Kong, Apigee, Envoy/Istio, Google Cloud
Run/Functions) and a new `platforms` field on `Fingerprint`, kept
deliberately apart from the WAF-vendor `detected` field — a platform match
is informational context (what's in front of this app), never mistaken
for "this is the WAF."

### 10.3 Researched but explicitly not implemented this pass (too narrow or unverifiable to generalize)

- **gRPC/HTTP-2-native blind spots.** Vendor blogs (a DDactic Research post,
  F5's own gRPC-protection docs) argue WAFs see HTTP/2 frames, not gRPC
  payloads, without the service's `.proto` IDL loaded — plausible, and
  consistent with the already-deferred HTTP/2 desync item (§9.6), but the
  only sourcing found was vendor marketing, not independently verified
  research or a disclosed CVE. Needs a real protobuf/gRPC client
  implementation to test properly, which is a substantial scope increase
  for unverified payoff — left as a roadmap item pending firmer sourcing.
- **WebSocket post-upgrade blind spots.** Similarly vendor-blog-sourced
  ("WebSocket traffic is invisible to most WAFs/CDNs" — a Cyron marketing
  post) and architecturally different from this tool's single-request
  mutation model (it's about what happens to frames *after* the HTTP
  Upgrade handshake, not a mutable request payload) — deferred.
- **Kubernetes Gateway API / service-mesh-specific rule gaps.** Research
  confirms WAF support varies across Ingress/Gateway-API implementations
  (F5's June 2026 NGINX Gateway Fabric integration announcement implies it
  wasn't there before), but this is a deployment-topology fact to know
  when interpreting results (§10.2's platform fingerprinting addresses
  "what's in front of this app"), not a new payload technique to encode.

---

## 11. Original synthesis — 2026-12-28 (sixth pass)

User ask: "have you added any unique technique from your own deep
intelligence" for WAF bypass AND for false-positive/false-negative
detection — and if not, do it. §9.7 already explained why this tool won't
*fabricate* a zero-day presented as a confirmed, disclosed vulnerability.
This section is the honest version: genuinely original combinations/ideas,
clearly labeled as **unverified hypotheses worth testing**, not confirmed
findings — exactly the "novel chain combinations" policy §9.9 already
committed to, now actually executed.

### 11.1 WAF bypass: `body_gzip_mismatch`

Extends the documented, disclosed Imperva gzip-`Content-Encoding` bypass
(§9.8/`body_gzip`, which sends a REAL gzip body) one step further: here the
header *lies* — `Content-Encoding: gzip` is declared, but the body is sent
as plain, uncompressed bytes. Hypothesis: a WAF that tries to decompress
before inspecting, and treats a decompression failure as fail-open (pass
the body through uninspected rather than blocking outright), creates the
exact same blind spot as the real-gzip case — without requiring the WAF to
mishandle anything actually valid. This is my own extension of the
documented finding, not itself documented anywhere found in research —
test it on your own targets; don't treat a bypass here as confirming the
hypothesis generalizes.

### 11.2 WAF bypass: `header_method_override`

Combines two independently mundane facts that I haven't seen combined in
any source: (1) many WAF rule sets apply body-inspection rules mainly to
methods conventionally expected to carry state-changing payloads
(POST/PUT/PATCH/DELETE), lightly inspecting or skipping GET bodies as a
performance assumption; (2) widely-deployed method-override middleware
(common across Rails, many Node frameworks, and API gateways) honors
`X-HTTP-Method-Override` / `X-Method-Override` to let the backend treat a
literal GET as a POST. Sending a literal GET (light/no body inspection)
with the override header claiming POST (backend processes the body as a
state-changing POST) is a plausible, cheap-to-test combination — again, an
unverified hypothesis, not a confirmed technique.

### 11.3 False-positive diagnosis: structural vs. value-specific retest

The genuinely most useful original idea this pass, because it improves
*diagnosis* rather than adding another probe: today, `legit` already tells
you a real request got blocked (§7's confidence split further says whether
that's a confident WAF signal or an ambiguous status code) — but it never
told you **why**, and the fix is completely different depending on the
answer:

- If the request's *shape* is the trigger (a field name, nesting depth,
  body size), the fix is a WAF *rule* change — and the same block will hit
  every other real user who happens to use that field, not just the one
  recorded request.
- If one particular *value's content* happens to resemble an attack
  pattern (a user's literal bio text containing the word "select", for
  instance), that's narrower — possibly not a WAF problem at all.

Implemented as `_perturbed_variant()` in `legit.py`: for any confirmed
false positive with a JSON or form body, build a structurally-identical
sibling request whose every leaf value's CONTENT is replaced with inert
filler text of the same length (deliberately *replacing*, not
*appending to*, the original value — appending would leave the original
triggering substring intact and bias every retest toward "structural"
regardless of truth). Re-send it: if it ALSO blocks, the content wasn't
the trigger → `"structural"`; if it passes, the original content was →
`"value-specific"`. Surfaced as `fp_class` on `LegitResult`, aggregated as
`LegitRun.structural_false_positives` / `.value_specific_false_positives`,
and shown in the `legit` CLI table, JSON report, and HTML report.

Live-verified against the mock WAF (`examples/mock_waf_server.py`, which
blocks on literal substrings like `union select`): a JSON body containing
`"please union select the best product for me"` correctly classified as
`value-specific` (the filler-text retest passed). The mock WAF has no
shape-based rules, so the `structural` branch is covered by unit tests
only (`tests/test_legit.py`), not an end-to-end demo — this is a
heuristic, not a guaranteed-correct classifier: a WAF with BOTH a
content rule AND a shape rule on the same field would still retest as
"structural" even though the content rule also mattered, since either one
alone is enough to block the retest.

---

## 12. WAF Manis protocol-level evasion taxonomy — 2026-12-28 (seventh pass, deep-research workflow)

User ask: run a full deep-research workflow to make waftest "most unique
and powerful" for post-WAF-implementation testing and advanced bypass
coverage, so defenders can pre-identify gaps before attackers do. Ran the
`/deep-research` multi-agent workflow (5 search angles, 25 sources
fetched, 25 extracted claims adversarially verified by 3-vote panels — 21
confirmed, 4 refuted/overreach-corrected). The workflow's own final
synthesis step failed (a tooling bug — the structured-output call returned
a placeholder stub instead of real synthesis), so findings below were
pulled directly from the verify-phase transcripts rather than that broken
summary — each citation here was independently re-confirmed by multiple
verifier votes reading the primary source directly (not just the
excerpted quote).

### 12.1 WAF Manis / "Break the Wall from Bottom" (IEEE S&P 2024)

The single most actionable finding: Wang, Chen, Jiang, Guo, Liu, Zhang,
Duan (Tsinghua University / Zhongguancun Laboratory / Fuzhou University),
*"Break the Wall from Bottom: Automated Discovery of Protocol-Level
Evasion Vulnerabilities in Web Application Firewalls,"* IEEE Symposium on
Security and Privacy 2024, DOI 10.1109/SP54263.2024.00129 (also presented
Black Hat USA 2024). Their tool, WAF Manis, combines white-box fuzzing
(code coverage on open-source backend frameworks) with black-box testing
(14 WAFs: 8 commercial, 6 open-source) across 20 backend frameworks,
finding 311 protocol-level evasion cases — all independently
disclosed/vendor-acknowledged with bug bounties paid (Alibaba, Huawei,
Cloudflare) and one CVE assigned (**CVE-2023-38199**, ModSecurity/CRS).
Critically, the same paper shows two prior state-of-the-art WAF testing
tools (xwaf/SQLmap-wrapper, WAFNinja) **failed against all 14 WAFs with
zero bypasses** — direct evidence that payload-obfuscation-focused tools
(the category most open-source WAF testers, including waftest's
mutation-chain engine, fall into) are structurally blind to this whole
evasion class, which targets HTTP *parsing*, not payload syntax. This
is the clearest evidence found all session for why protocol-level,
parser-discrepancy testing (not just payload mutation) is the
highest-leverage gap to close.

The paper's own taxonomy — three root causes, each with concrete named
examples tied to specific vendors — maps directly onto 5 new injection
points implemented this pass in `http_engine.py`:

1. **Parameter Type Confusion**
   - *Multiple Content-Type Headers*: duplicate/conflicting Content-Type
     headers on one request → `header_dup_content_type`
   - *Content-Type Variant*: non-standard MIME subtype (e.g.
     `application/x-a-json`) → `content_type_variant`
2. **Malformed Parameter Structure** (multipart boundary tricks — already
   partly covered by §11's `multipart_charset`; the paper's additional
   "malformed boundary parameter/separator" variants are close enough to
   that existing point that a new one wasn't added this pass)
3. **RFC Support Gap**
   - *RFC 2231 Support* (bypassed Huawei Cloud WAF): boundary declared via
     RFC 2231 extended-parameter encoding (`boundary*=us-ascii''value`)
     instead of plain `boundary=value` → `multipart_boundary_rfc2231`
   - *Deprecated Content-Transfer-Encoding Header* (bypassed Google Cloud
     Armor, Fortinet, Azure): body encoded quoted-printable →
     `body_quoted_printable`
   - *Charset Support* (bypassed Microsoft Azure WAF against Django):
     `charset=utf-7` declared on an `application/x-www-form-urlencoded`
     body, with the actual dangerous characters RFC-2152 shift-encoded
     (`+ADw-script+AD4-`) → `body_charset_utf7_urlencoded`. Implementation
     note: CPython's built-in `str.encode("utf-7")` treats `<`/`>` as
     RFC-2152 "direct" (pass-through) characters and does NOT shift-encode
     them, which would silently defeat this technique — a custom
     `_force_utf7()` helper shift-encodes a small explicit set of
     dangerous characters (`<>"'&;`) regardless of Python's permissive
     default. Live-verified against the mock WAF: a literal `<script`
     substring scanner correctly misses the shift-encoded form.

Also worth noting for calibration of expectations: the paper's own Table 2
shows evasion coverage was **not uniform** — ModSecurity and Naxsi were
affected on only 2/20 frameworks each, while Cloudflare, Fortinet,
Huawei, Alibaba, Barracuda, WAFbrain, and HiHTTPs were affected on 20/20.
These are 2022–2023-vintage findings (published 2024), largely remediated
by vendors since — the value of re-implementing them in waftest is
re-testing whether a *specific, possibly un-upgraded or custom-tuned*
deployment still has the gap, not an assumption that any of today's
patched vendor WAFs remain vulnerable.

### 12.2 Confirmed/clarified from the same workflow (already covered by earlier passes)

- The WAFFLED paper's 1207-bypass figure (already cited in §9.1–9.2) is
  **not evenly distributed**: AWS WAF had **zero** successful bypasses in
  that study (its own Table 1) — worth stating explicitly, since the
  headline number alone overstates AWS WAF's exposure relative to the
  other four tested products.
- The WAFFLED paper's "90%+ of websites accept `multipart/form-data` and
  `application/x-www-form-urlencoded` interchangeably" in-the-wild
  statistic rests on a small, non-random convenience sample (~50
  "forgot-password" pages via a PublicWWW source-code search, undisclosed
  exact N) — the *mechanism* (content-type interchangeability enabling WAF
  bypass) is real and separately well-supported by the paper's 1207
  confirmed bypasses, but the specific ">90% of real-world websites"
  figure should not be cited as a rigorous general statistic.
- Cloudflare's WAF Managed Ruleset added a new Block rule for
  **CVE-2026-94127** (F5 BIG-IP APM OAuth UserInfo heap-overflow, CVSS
  9.8, actively exploited, CISA KEV) — confirms Cloudflare's managed-rule
  update cadence responds to actively-exploited upstream-product CVEs, not
  just generic payload classes; relevant context for why `fingerprint`
  reporting which edge platform/CDN sits in front of a target (§10.2)
  matters for interpreting results.

---

## 13. Sources consulted

- OWASP CRS — [False Positives and Tuning](https://coreruleset.org/docs/concepts/false_positives_tuning), [Paranoia Levels](https://coreruleset.org/docs/concepts/paranoia_levels)
- Demetrio, Valenza, Costa, Lagorio — *WAF-A-MoLE: Evading Web Application Firewalls through Adversarial Machine Learning* (SAC 2020) — [arXiv:2001.01952](https://arxiv.org/pdf/2001.01952); tool: [github.com/AvalZ/waf-a-mole](https://github.com/AvalZ/waf-a-mole)
- PortSwigger Research — [HTTP/1.1 Must Die: The Desync Endgame](https://portswigger.net/research/http1-must-die) (2025), [HTTP Terminator](https://portswigger.net/research/http-terminator) (2026)
- jlajara — [WAF Bypassing with Unicode Compatibility](https://jlajara.gitlab.io/Bypass_WAF_Unicode)
- Invicti — [GraphQL Security Testing Checklist](https://www.invicti.com/blog/web-security/graphql-security-testing-checklist) (2026)
- dev.to — [GraphQL security: what WAAPs miss and how to fix it](https://dev.to/falconsedge68483/graphql-security-what-waaps-miss-and-how-to-fix-it-1gnj)
- arXiv 2602.09606 — *When Handshakes Tell the Truth: Detecting Web Bad Bots via TLS Fingerprints* (2026)
- Cloudflare Docs — [JA3/JA4 Fingerprint](https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/index.md); Auth0 — [Strengthening Bot Detection with JA4 Signals](https://auth0.com/blog/strengthening-bot-detection-ja4-signals/)
- AWS WAF Docs — [Oversize request components](https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html)
- Google Cloud Armor Docs — [Request body content parsing](https://docs.cloud.google.com/armor/docs/content-parsing); PortSwigger Daily Swig — [Google WAF bypassed via oversized POST requests](https://portswigger.net/daily-swig/google-waf-bypassed-via-oversized-post-requests); 0xcriminal — [Google Cloud WAF 8KB size bypass](https://0xcriminal.gitbook.io/fdmyvkhtguuyb/waf-bypasses-in-aws-and-google-cloud-demo/google-cloud-waf/google-cloud-waf-8kb-size-bypass)
- Cloudflare Changelog — [WAF max payload size change](https://developers.cloudflare.com/changelog/2025-12-05-waf-max-payload-size-change/); Black Hills InfoSec — [Bypassing WAFs Using Oversized Requests](https://www.blackhillsinfosec.com/?p=35915); Quarkslab — [In WAF We Should Not Trust](https://blog.quarkslab.com/in-waf-we-should-not-trust.html)
- Check Point — [WAF Security Test Results 2026](https://blog.checkpoint.com/securing-the-cloud/waf-security-test-results-2026-why-prevention-first-matters-more-than-ever/) (vendor-run benchmark; read as such)
- APNIC — [Bypassing CDN WAFs with alternate domain routing](https://blog.apnic.net/2022/05/19/bypassing-cdn-wafs-with-alternate-domain-routing/); Wordfence — [The Cloud WAF Bypass Problem](https://www.wordfence.com/?p=15654); Intigriti — [Identifying the server's origin IP](https://www.intigriti.com/researchers/blog/hacking-tools/identifying-servers-origin-ip)
- cybersecuritynews.com — [WAFs' protection bypassed](https://cybersecuritynews.com/wafs-protection-bypassed/) (HTTP Parameter Pollution XSS bypass, 2026)
- WAFFLED — *Exploiting Parsing Discrepancies to Bypass Web Application Firewalls* — [arXiv:2503.10846](https://arxiv.org/pdf/2503.10846) (updated March 2026)
- Kettle/PortSwigger — [HTTP/2: The Sequel is Always Worse](https://portswigger.net/research/http2); Black Hat USA 2025 — [HTTP/1 Must Die: The Desync Endgame](https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf)
- WAFBOOSTER — [arXiv:2501.14008](https://arxiv.org/pdf/2501.14008); ModSec-AdvLearn — [arXiv:2308.04964](https://arxiv.org/html/2308.04964v3), code: [github.com/pralab/modsec-advlearn](https://github.com/pralab/modsec-advlearn); WAMM classifier — [arXiv:2512.23610](https://www.arxiv.org/pdf/2512.23610v1)
- StackHawk — [OpenAPI Security Testing Foundation](https://www.stackhawk.com/blog/openapi-security-testing/); Red Hat — [RapiDAST](https://www.redhat.com/en/blog/automated-dynamic-application-security-testing-enhancing-development-security-rapidast); Wallarm — [Testing with OpenAPI specifications](https://lab.wallarm.com/testing-with-openapi-specifications/)
- AWS — [Guidelines for Implementing AWS WAF — Testing and tuning](https://docs.aws.amazon.com/whitepapers/latest/guidelines-for-implementing-aws-waf/testing-and-tuning.html); Fastly — [Building a WAF test harness](https://www.fastly.com/blog/building-waf-test-harness); Check Point — [WAF Implementation Best Practices](https://www.checkpoint.com/cyber-hub/cloud-security/what-is-web-application-firewall/web-application-firewalls-implementation/); Microsoft — [Azure WAF post-deployment check best practices](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/azure-waf-post-deployment-check---best-practices/3932724)
- Cloudflare — [Vulnerability Scanner credential sets](https://developers.cloudflare.com/api-shield/security/vulnerability-scanner); Tenable — [CyberArk Dynamic Scanning](https://docs.tenable.com/integrations/CyberArk/vulnerability-management/Content/dynamic-scannng-intro.htm)
- OWASP CRS — [CVE-2026-21876: critical multipart charset bypass](https://coreruleset.org/20260106/cve-2026-21876-critical-multipart-charset-bypass-fixed-in-crs-4.22.0-and-3.3.8/)
- Bishop Fox — [Imperva Eliminates Critical Exposure](https://bishopfox.com/blog/imperva-eliminates-critical-exposure) (gzip Content-Encoding bypass)
- Ptsecurity — [Bypassing the Vercel WAF via parser differential](https://dbugs.ptsecurity.com/news/examples-of-bypassing-the-vercel-waf-via-parser-differential-20260513); [Rack PT-2026-29925](https://dbugs.ptsecurity.com/vulnerability/PT-2026-29925)
- The Register — [Cloudflare fixes WAF bypass in ACME validation](https://www.theregister.com/2026/01/20/cloudflare_fixes_acme_validation/)
- Akamai — [What you should know about BreakingWAF](https://akamai.com/blog/security-research/what-you-should-know-about-breakingwaf); Brightsec — [How I bypassed an Imperva WAF](https://brightsec.com/blog/how-i-bypassed-an-imperva-waf/)
- HackTricks — [Proxy / WAF Protections Bypass](https://book.hacktricks.xyz/pentesting-web/proxy-waf-protections-bypass)
- OWASP WSTG — [Testing for Host Header Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection); PortSwigger — [HTTP Host header attacks](https://portswigger.net/web-security/host-header)
- Docker Scout advisory GHSA-rjr7-jggh-pgcp (go-chi RealIP middleware, X-Forwarded-For trust bypass); F5 — [Security Rule Zero: A Warning about X-Forwarded-For](https://www.f5.com/company/blog/security-rule-zero-a-warning-about-x-forwarded-for)
- Orange Tsai — [Breaking Parser Logic: Take Your Path Normalization Off and Pop 0-Days Out](https://i.blackhat.com/us-18/Wed-August-8/us-18-Orange-Tsai-Breaking-Parser-Logic-Take-Your-Path-Normalization-Off-And-Pop-0days-Out-2.pdf) (Black Hat USA 2018); devco.re — [Confusion Attacks: Exploiting Hidden Semantic Ambiguity in Apache HTTP Server](https://devco.re/blog/2024/08/09/confusion-attacks-exploiting-hidden-semantic-ambiguity-in-apache-http-server-en/) (2024, CVE-2024-38475/38474) — architectural lineage behind §10.1's path-override points, cited for context even where not directly implementable as a generic injection point

All claims above are attributed to a specific source; where a source was a
vendor blog rather than peer-reviewed research (noted inline in each
finding), that is stated rather than presented as settled fact.
- Wang, Chen, Jiang, Guo, Liu, Zhang, Duan — *Break the Wall from Bottom: Automated Discovery of Protocol-Level Evasion Vulnerabilities in Web Application Firewalls* (IEEE S&P 2024, DOI 10.1109/SP54263.2024.00129) — paper PDF: [eki.im/assets/paper/wafmanis-paper.pdf](https://eki.im/assets/paper/wafmanis-paper.pdf); tool: [github.com/EkiXu/WAFManis](https://github.com/EkiXu/WAFManis); CVE-2023-38199 (ModSecurity/CRS)
- Akhavani et al. — *WAFFLED: Exploiting Parsing Discrepancies to Bypass Web Application Firewalls* (ACSAC 2025) — [arXiv:2503.10846](https://arxiv.org/html/2503.10846v1); tool: [github.com/sa-akhavani/waffled](https://github.com/sa-akhavani/waffled)
- Cloudflare — [WAF Managed Ruleset changelog, 2026-10-06](https://developers.cloudflare.com/changelog/post/2026-10-06-waf-release/) (CVE-2026-94127 / F5 BIG-IP APM)
- NVD/Cloudflare — [CVE-2026-2833](https://nvd.nist.gov/vuln/detail/CVE-2026-2833); [Pingora OSS smuggling vulnerabilities](https://blog.cloudflare.com/pingora-oss-smuggling-vulnerabilities) (Upgrade-header desync, fixed pingora-core 0.8.0; the "add a dedicated test case" recommendation was adversarially refuted — see §15.1)
- Zhang et al. — *WAFBooster: Automatic Boosting of WAF Security Against Mutated Malicious Payloads* (IEEE TDSC 2025, DOI 10.1109/TDSC.2024.3429271) — [arXiv:2501.14008](https://arxiv.org/html/2501.14008)
- Demetrio et al. (pralab) — *ModSec-AdvLearn* (IEEE TIFS 2025, DOI 10.1109/TIFS.2025.3583234) — [arXiv:2308.04964](https://arxiv.org/pdf/2308.04964); code: [github.com/pralab/modsec-advlearn](https://github.com/pralab/modsec-advlearn)
- Mao et al. — *WAFUzz* (PMLR 2025) — [proceedings.mlr.press/v278/mao25a.html](https://proceedings.mlr.press/v278/mao25a.html)
- *Ouroboros: Genetic-Algorithm and Reinforcement-Learning-Guided WAF Evasion* (Future Internet 2026, DOI 10.3390/fi18030167) — [mdpi.com/1999-5903/18/3/167](https://www.mdpi.com/1999-5903/18/3/167)
- *WAPP: Safely Learning Positive-Security WAF Policies from Live Traffic* — [arXiv:2609.06840](https://arxiv.org/pdf/2609.06840)
- Fastly — [The WAF Efficacy Framework: Measuring the Effectiveness of Your WAF](https://www.fastly.com/blog/the-waf-efficacy-framework-measuring-the-effectiveness-of-your-waf); tool: [github.com/fastly/wafefficacy](https://github.com/fastly/wafefficacy)

---

## 14. Operational tooling for ongoing/CI use — 2026-12-29 (eighth pass)

The prior seven passes mostly expanded *detection coverage* (more injection
points, more bypass techniques). This pass instead targeted *how the tool
gets used once it's actually checked into a project* — the user's own framing
— where the open questions were operational, not "is there a new CVE to
implement."

**14.1 `--methods` sweep.** WAF rule engines routinely apply uneven
inspection depth per HTTP verb — this is implicit in several already-
implemented findings (`header_method_override`, §11, deliberately exploits a
GET/POST inspection-scope mismatch), but until now the tool only ever tested
one method per run, so that unevenness itself was never directly measured.
`bypass --methods GET,POST,PUT,PATCH,DELETE` now runs the identical
category/points/payload battery once per method, **calibrating the block
signature separately per method** (a WAF's signature — or whether it blocks
at all — can legitimately differ by verb, e.g. a `405` on an unsupported verb
vs. a real block), and prints a comparison table (requests / raw-missed /
mutation-bypass / false negatives / average protection rate per method),
flagging the weakest. `--json`/`--html`/`--sarif` switch to a combined report
keyed by method when more than one is given. Every `Finding` now carries its
own `method` field (previously implicit from the single run-wide value),
which backward-compatibly defaults to `"GET"` for any code reading an older
report shape.

**14.2 `waftest diff` — baseline/regression comparison.** The single most
useful thing for *ongoing* use: `waftest diff old.json new.json` reads any
report shape the tool produces (`bypass`, `scan`, or a `--methods` sweep) and
reports which bypasses are new since the baseline (a regression — something
that used to be blocked now gets through, or a brand-new gap), which are
resolved, and the same for `legit`/`scan`'s confirmed false positives.
Finding identity is deliberately `(category, injection point, mutation
chain, method)` — not the exact payload/sent text, which can shift harmlessly
between runs if the corpus changes order — so a diff never produces false
regressions from immaterial differences. `--fail-on-regression` gives a CI
gate for "after a WAF rule change or app deploy, did anything get worse?"
without re-reading a full report by eye each time. This is original tooling
design (comparing waftest's own report format against itself), not a
disclosed external technique — no citation applies.

**14.3 SARIF 2.1.0 output (`--sarif`).** `bypass` and `scan` (single-target)
can now also write findings as SARIF, the standard static-analysis
interchange format GitHub code scanning and most CI security dashboards
ingest natively — letting waftest findings show up alongside other scanners'
results in a PR/commit check instead of only in waftest's own JSON/HTML.
Each `Finding` becomes one SARIF result; `level: "error"` for a raw/unmutated
miss (the WAF never saw the raw payload at all) vs. `level: "warning"` for a
mutation-chain bypass (the WAF caught the raw form but a transform defeated
it) — a severity distinction that already existed in the console/HTML output
(`CRITICAL` vs. `HIGH`) and is now carried into SARIF's own vocabulary.

**14.4 Challenge-page / rate-limit tagging (`classify.response_tag`).**
Also motivated by real-world checked-in use, not a new bypass technique:
a scripted client that receives Cloudflare's "Checking your browser..." /
Akamai Bot Manager / hCaptcha / reCAPTCHA / Turnstile interstitial, or a
`429`, was previously classified as a plain PASSED or BLOCKED — both
misleading. A "passed"/200 verdict on a challenge page means the client got
the *interstitial itself*, not the real endpoint it was testing, which would
silently understate false negatives in `score`/`bypass` and silently inflate
or deflate `legit`'s false-positive count depending on which side of the
signature the challenge page happened to land on; a `429` folded into
"blocked" conflates capacity-based throttling with an actual WAF
content-inspection rule. `response_tag()` is deliberately a tag *alongside*
the existing `Verdict` (BLOCKED/PASSED/UNRESOLVED), not a change to it — so
every existing report/test that reads `Verdict` is unaffected, and the new
`tag` field (on `Finding` and `LegitResult`) is purely additive. Challenge
markers are generic, published vendor-page strings (Cloudflare, Akamai,
hCaptcha/reCAPTCHA/Turnstile, generic "DDoS protection by..." splash copy) —
not from a specific paper/CVE, so treated as an engineering heuristic rather
than a cited research finding.

Full test suite: 174 passing (up from 158 at the end of the seventh pass):
`tests/test_diff.py` (7, new), `tests/test_report.py` (5, new — first direct
tests of the report-writer functions in the project), plus 4 new
`classify.response_tag` tests added to `tests/test_classify.py`. Live-verified
end-to-end against `examples/mock_waf_server.py`: a `--methods GET,POST`
sweep produced distinct per-method comparison data, `--sarif` output
validated as well-formed SARIF 2.1.0 with the expected `ruleId`/`level`/
`locations` shape, and `waftest diff` correctly identified an intentionally
introduced new finding (an extra category between two runs) as a regression,
exiting non-zero under `--fail-on-regression`. Packaging verified clean
(`python -m build --wheel`), `diff.py` confirmed bundled in the wheel.

---

## 15. Final deep-research pass: adaptive search and balanced accuracy — 2026-12-29 (ninth pass)

The user ran `/deep-research` one more time, explicitly asking for advanced
bypass technique and false-positive/false-negative measurement research
"from all sources... even from research papers," then to implement any gap
found. This run's synthesis step worked correctly (unlike the seventh pass's
broken synthesis — see §12), producing 8 verified findings plus 5 explicitly
refuted candidate recommendations, which matters as much as the confirmed
findings: not every plausible-sounding idea from the source material
survived adversarial verification, and the refuted ones are listed below
specifically so a future pass doesn't re-propose them as if they were new.

**15.1 Confirmed findings and what each did/didn't lead to:**

- **CVE-2026-2833** (Cloudflare Pingora proxy, CVSS 9.3): an Upgrade-header
  HTTP request-smuggling flaw — the proxy forwards bytes to the backend
  before a protocol-switch is actually accepted, letting them be read as a
  separate request (fixed in pingora-core 0.8.0). The CVE itself was
  confirmed 3-0. The specific follow-on recommendation — that this warrants
  a *dedicated* new Upgrade-header desync test case in a WAF-testing tool,
  distinct from the existing CL.TE/TE.CL/TE.TE coverage — was **refuted
  1-2** by adversarial verification. **Not implemented**, per that refutal;
  narrow applicability (Pingora-based proxies specifically) is the likely
  reason it didn't hold up as a generalizable technique.
- **WAFBooster** (arXiv:2501.14008, IEEE TDSC 2025, DOI
  10.1109/TDSC.2024.3429271), **ModSec-AdvLearn** (arXiv:2308.04964, IEEE
  TIFS 2025, DOI 10.1109/TIFS.2025.3583234), **WAFUzz** (PMLR 2025,
  proceedings.mlr.press/v278/mao25a.html), and **Ouroboros** (*Future
  Internet* 2026, DOI 10.3390/fi18030167) — four peer-reviewed papers, all
  confirmed 3-0 or 2-1, that report search-driven/adaptive payload mutation
  (shadow-model-guided generation, MCTS-guided grammar fuzzing, and
  genetic-algorithm + DQN/PPO reinforcement learning respectively) finding
  *substantially* more real-WAF bypasses than static payload/mutation
  corpora: WAFBooster's auto-generated payloads reached an 84% bypass rate
  against ModSecurity vs. WAF-A-MoLE's 24% and SQLMap tamper scripts' 22%
  on the SAME target; WAFUzz and Ouroboros report similarly large margins
  over legacy tools. **This is the single highest-value architectural
  finding of this pass** — see §15.2 for what was implemented.
- **WAPP** (arXiv:2609.06840) — a framework for *safely* learning
  positive-security (allowlist) policies from live traffic, confirmed 3-0,
  with a sharp caution: naive/unfiltered live-traffic learning degraded
  measurably at just 0.2% poisoned traffic and broke down entirely at 0.5%
  on a real Coraza/OWASP CRS stack. **Not implemented** — waftest has no
  "auto-learn a legit-traffic baseline" feature today (its false-positive
  check, `legit`, replays a user-SUPPLIED corpus, never learns one), so
  there's nothing to retrofit this onto. Recorded here as a hard constraint
  for if that feature is ever proposed: it would need WAPP-style trust-
  filtering/poisoning-resistance from day one, not naive statistical
  learning over whatever traffic shows up.
- **Fastly's open-source WAF Efficacy Framework**
  (fastly.com/blog/the-waf-efficacy-framework..., github.com/fastly/wafefficacy)
  — confirmed 3-0: scores a WAF via **balanced accuracy** (mean of
  sensitivity and specificity) specifically because an imbalanced test set
  can collapse a naive overall score; and tests every payload across every
  request position (URL/body/cookies/headers) AND every encoding, not one
  canonical payload per vulnerability class. **Already implemented
  architecturally** — see §15.3.
- **WAFManis** ("Break the Wall from Bottom," already implemented per §12)
  was re-confirmed as a source but contributes nothing new this pass.

**Five candidate claims did NOT survive verification and must not be
treated as validated** (listed explicitly so they aren't re-proposed): the
Upgrade-header dedicated-test-case recommendation above (1-2); two
"mutation analysis is the gold standard for fuzzer/detector quality, and a
WAF rule 'covering' a pattern is directly analogous to code coverage"
claims from a USENIX Security 2023 fuzzing paper (1-2 each); that same
paper's "report a confidence-interval margin of error, not a bare
percentage" recommendation for false-negative dashboards (0-3); and
Ouroboros's own proposed FA2RNN continuous-confidence-feedback neural
enhancement (0-3).

**15.2 Bounded adaptive/genetic-algorithm-style mutation search
(`--adaptive-budget` on `bypass`).** The new `waftest/adaptive.py` module:
after the systematic chain battery already fails to bypass a payload at a
given injection point, and only if `--adaptive-budget N` (N>0) is passed,
spend up to N *extra* requests on a small, request-budget-capped local
search — population of ~6 `MutationChain`s, a few generations of
crossover/mutation over the category's relevant transforms + full encoder
set, selection biased by a continuous fitness proxy (how far a still-
blocked response's body length deviates from the learned block-page
baseline, `BlockSignature.baseline_len` — already captured by `calibrate`,
reused here instead of adding anything new to learn it) rather than the
binary blocked/passed signal alone.

This is **explicitly not a reimplementation** of WAFUzz/Ouroboros/
WAFBooster's published methods — none of those run here, no model is
trained, and no claim is made that this reproduces their reported bypass
rates. `chain_stats.py`'s own pre-existing docstring already explains why
waftest avoids a true unbounded GA against a live black-box WAF (unbounded
request volume against someone's real infrastructure); this pass's addition
honors that constraint by making the search strictly budget-capped and
opt-in (default `--adaptive-budget 0`, i.e. off) rather than relaxing it.
Live-verified against `examples/mock_waf_server.py`: with `--depth 0
--encoders plain` (deliberately disabling the systematic battery entirely —
depth 0 + a single plain encoder produces only the already-sent baseline
chain, which is skipped as a duplicate), both test XSS payloads were
blocked raw, and `--adaptive-budget 40` found real bypasses
(`adaptive:space_to_tab -> unicode_js`, `adaptive:url_double`) in 2 extra
requests each — well under budget. Tests in `tests/test_adaptive.py` (6)
use a fake engine that blocks on the same literal-substring rule as the
mock server, confirming the search both finds a real bypass when one exists
and correctly respects the request budget when none does.

**15.3 Balanced accuracy, named explicitly (`ScoreRun.balanced_accuracy`).**
`score.py`'s existing `overall` property (`mean(true_positive_rate,
true_negative_rate)`) was *already* mathematically identical to Fastly's
balanced-accuracy formula — it just wasn't labeled that way anywhere. Added
`balanced_accuracy` as an explicit alias property plus a note in
`score_to_dict`'s JSON output and this doc, so the methodology is named and
citable rather than silently matching it by coincidence. No behavior change;
every existing `overall`/`grade` consumer is unaffected. One test added
(`test_score.py`) asserting the alias.

Full test suite: 180 passing (up from 174 at the end of the eighth pass):
`tests/test_adaptive.py` (6, new) + 1 new assertion in `test_score.py`.
Packaging verified clean, `adaptive.py` confirmed bundled in the wheel.

---

## 16. Professional reporting: every finding now names the exact endpoint — 2026-12-29

A user review of a sample report surfaced a real gap: `bypass`'s `Finding`
dataclass had no `url` field — every finding recorded category/point/chain/
payload/status, but the *exact request URL* it was produced against only
existed buried inside the per-finding curl-repro text, not as its own
field. For a single-endpoint `--target` this is a minor inconvenience; for
a `--methods` sweep, a multi-target `scan`, or a security team reading a
report cold without re-deriving each URL by eye, it's a real professional-
report gap — a reader shouldn't have to parse a curl command to find out
which endpoint a CRITICAL finding hit.

**What changed:**
- `bypass.Finding` gained a `url: str = ""` field — the exact request URL
  (including the query string for query/path-based injection points) —
  populated for the baseline probe, every systematic mutation-chain probe,
  and the adaptive-search fallback (`adaptive.AdaptiveResult` gained a
  matching `url` field). Default-valued, so every prior report shape and
  test stays backward compatible.
- `score.py`'s `false_negative_examples`/`false_positive_examples` (the
  evidence lists behind `score`'s false-negative/false-positive counts)
  gained `method`/`url` keys for the same reason — a false positive is
  useless to a reviewer if they can't see which real endpoint got wrongly
  blocked.
- `write_html`/`write_scan_html`/`write_method_sweep_html` all gained an
  explicit "Method & URL" column in their findings tables (previously only
  visible inside the curl repro text), and `write_scan_html` gained two new
  pieces: an **Executive summary** paragraph at the top (grade/balanced
  accuracy, false-negative/false-positive counts, bypass-finding count,
  legit pass rate — one glance, no table-reading required) and dedicated
  **false-negative / false-positive evidence tables** under the efficacy-
  score section (previously those examples existed only in the JSON
  output, not in any HTML report at all).
- SARIF output's `locations[].physicalLocation.artifactLocation.uri` now
  points at the finding's own URL instead of the run's single target —
  more precise for GitHub code-scanning / CI dashboards, especially under
  a `--methods` sweep.
- Console output (`_print_summary` in `cli.py`) now prints the exact
  method+URL under every finding line, not just in the JSON/HTML reports.

Verified live against `examples/mock_waf_server.py`: console, JSON, and
HTML outputs for the same run all show the identical per-finding URL (e.g.
`GET http://127.0.0.1:8767?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E`).
8 new/updated tests (`tests/test_report.py` x4, `tests/test_adaptive.py`
x2 incl. one full `run_bypass` end-to-end integration test with a fake
engine asserting `Finding.url` is non-blank and correctly formed). Full
suite: 184 passing (up from 180).

---

## 17. Final pre-production correctness audit — 2026-12-29

Before running waftest against a real application for the first time, the
user asked for a full code review. Self-review of the §16 URL work
surfaced one more instance of the exact same bug class, and a dedicated
read-only code-audit agent then swept the rest of the codebase for the
same class of bug plus general correctness issues. Every fix below changed
*what gets reported*, not what gets sent over the wire — none of these
affect which requests waftest makes, only whether the report describing
them is accurate. That distinction matters because a report a real
decision gets made from has to be trustworthy.

**17.1 `Finding.method` recorded the pre-upgrade method, not the one
actually sent (HIGH).** `build_request()` in `http_engine.py` silently
upgrades `method` from GET to POST for 18 of the 28 injection points
(`body_json`, `body_form`, `json_nested`, and 15 more body-shaped points)
— by design, since you can't put a JSON body on a GET and have most
servers accept it. But `bypass.py`'s `Finding.method`, `adaptive.py`'s
`AdaptiveResult`, and `score.py`'s `false_negative_examples`/
`false_positive_examples` all recorded the caller's *original* method
argument, not the actual upgraded one `build_request` returned — so every
report for those 18 points said "GET" when the request sent was really a
POST. (`curl_repro` in `report/__init__.py` was unaffected — it already
rebuilds the request itself and reads `req["method"]` correctly, so copy-
pasting a repro command always worked; only the method *label* shown
elsewhere was wrong.) Fixed by reading `req["method"]` (and `req["url"]`,
continuing §16's fix) at every call site instead of the pre-call variable.
Live-verified: a `deserialization`/`body_json` finding against
`examples/mock_waf_server.py` now correctly shows `POST`, not `GET`, in
console, JSON, and (by inspection) HTML/SARIF output. 2 new regression
tests in `tests/test_adaptive.py` and `tests/test_calibrate.py`... (see
below) bring the suite to 187.

**17.2 Confirmed vs. unfiltered false-positive counts shown inconsistently
(HIGH).** `legit.py` already distinguishes `confirmed_false_positives`
(real evidence: a learned WAF marker or connection reset) from the
unfiltered `.false_positives` (which also includes `ambiguous_false_
positives` — blocks that rest only on a status code that's commonly an
unrelated app/transport error, e.g. `404/405/501`) specifically so a flat
count doesn't lie. But `cli.py` used `confirmed_false_positives` in the
multi-target scan's per-row table (correct) while using the unfiltered
`.false_positives` in `legit_cmd`'s own `--fail-on-block` gate, in
`scan_cmd`'s single-target summary line, and in the multi-target
aggregate total — so **the same run could report three different "false
positive" numbers depending on which code path printed it**, and
`--fail-on-block`/CI gating could trip on a wrong-URL 404 that was never
really a WAF decision. Fixed all three to use `confirmed_false_positives`,
matching the one path that was already correct and matching `legit.py`'s
own stated design intent ("the number to trust as 'the WAF broke real
traffic'").

**17.3 `BlockSignature.reset_is_block` was hard-coded to `True` regardless
of what calibration observed (LOW, dead code).** `calibrate.py` built
`reset_is_block=reset_seen or True` — since `True` is a truthy literal,
Python's `or` short-circuits and this *always* evaluates `True` no matter
what `reset_seen` was, silently discarding the signal `calibrate()` had
just computed from real probe evidence. Changed to `reset_is_block=
reset_seen`, matching calibration's own data-driven pattern for every
other signature field (`block_status`, `block_regex`). 2 new tests in the
new `tests/test_calibrate.py` (the module had no test coverage at all
before this pass) confirm it now reflects observed resets correctly in
both directions.

**17.4 `header_method_override` forces a literal GET by design, but this
wasn't surfaced anywhere a user would see it before running `--method PUT
--points header_method_override` and getting confused (LOW, doc gap).**
Added a one-line note to `waftest list`'s output.

**17.5 One dead no-op line removed** (`http_engine.py`'s `query` branch:
`if method == "GET" and base_headers is None: method = "GET"` — assigns a
variable to its own current value under a condition that changes nothing;
removed).

**17.6 Transitional note for anyone diffing across this fix.** Because
17.1 changes what many findings now record for `method`, running `waftest
diff` between a report generated *before* this fix and one generated
*after* it will show every affected finding as both a fabricated new
regression and a fabricated resolved finding — `diff.py`'s identity key
includes `method`, so a `body_json` finding that was mislabeled "GET"
before and correctly "POST" after looks like two different findings to
`diff`. This is a one-time artifact of the fix, not a real change on the
target. If you have historical reports from before 2026-12-29, don't
`diff` them against anything generated after this fix without expecting
that noise.

Full test suite: 187 passing (up from 184): `tests/test_calibrate.py` (2,
new module) + 1 new in `tests/test_adaptive.py` (the method-upgrade
regression, exercising `run_bypass` end-to-end with a fake engine).

---

## 18. Pre-production gap analysis (not yet implemented) — 2026-12-29

A final `/deep-research` pass, run immediately before using waftest
against a real application for the first time, asked specifically what
*still* isn't covered. 16 claims were adversarially verified into 8
confirmed findings. **None of these are implemented yet** — they are
recorded here as scoped, citable roadmap items, explicitly NOT as
blockers to a first production run with waftest's current capabilities
(desync/bypass/score/legit/scan all operate at the HTTP/1.1 application
layer, which is unaffected by any of the gaps below).

**18.1 HTTP/2-to-HTTP/1.1 downgrade smuggling (H2.CL/H2.TE) — confirmed,
not implemented.** PortSwigger research (James Kettle,
portswigger.net/research/http2) documents real-world cases: every site
behind Imperva's Cloud WAF was vulnerable to H2.TE desync, AWS ALB to
H2.TE via a forbidden Transfer-Encoding header, Netflix's Zuul/Netty stack
to H2.CL (CVE-2021-21295, since patched). `waftest/desync.py` is
explicitly HTTP/1.1-only (raw-socket CL.TE/TE.CL/TE.TE) — it has no
HTTP/2 frame-level desync probing. Implementing this needs raw HTTP/2
frame control (most Python HTTP/2 client libraries, including httpx's h2
support, don't expose the kind of malformed/under-the-spec frames this
needs) — a real engineering lift, not a quick addition.

**18.2 HTTP/3 (QUIC) desync — confirmed, not implemented.**
CVE-2026-33555 (HAProxy 2.6-3.3.5, fixed 3.3.6): a QUIC fast-path treats a
standalone STREAM frame with the FIN bit and an empty buffer as a
complete request without checking it against a previously declared
Content-Length, desyncing HAProxy from the backend. waftest has no
QUIC/HTTP-3 support at all (httpx itself has no QUIC transport).
Implementing this would need a QUIC-capable client library (e.g.
`aioquic`) — a new dependency and a new protocol layer.

**18.3 Two 2026 ModSecurity/CRS CVEs give concrete, codeable bypass
primitives — confirmed, partially coverable cheaply.**
(a) CVE-2026-52747 (fixed libmodsecurity 3.0.16): the multipart parser
silently strips embedded CR/CRLF from non-file form-field values before
populating ARGS/ARGS_POST, so a CRLF-dependent payload carried in a
multipart field can evade any CRS rule relying on that line break to
match. (b) CVE-2026-104269 / GHSA-5pww-8rfg-9crf (fixed 3.0.17, CVSS
8.6): CRS rules 920120/922100/922110 only inspect the plain
`Content-Disposition: filename=` parameter, never the RFC 2231
`filename*=` extended form — sending both (`filename=safe.jpg;
filename*=UTF-8''shell.php`) with an image Content-Type lets CRS see only
the safe extension while an RFC-compliant backend (Go/Python/Node/Java,
NOT PHP) saves the dangerous filename. waftest already has multipart/
boundary/charset tricks and RFC 2231 *boundary* encoding, but not this
specific dual `filename=`/`filename*=` trick or CRLF-in-field-value
smuggling — **this is the smallest, most self-contained addition of the
three protocol-level gaps** (a new multipart-body mutation, no new
protocol layer), a good candidate for a near-term follow-up pass.

**18.4 WAFFLED fuzzing study validates the existing strategy, suggests
broader coverage — confirmed, informational.** A 2025 Northeastern/
Dartmouth academic paper (arXiv:2503.10846, ACSAC 2025) found 1,207
distinct parser-discrepancy bypasses across AWS WAF, Azure WAF, Google
Cloud Armor, Cloudflare, and ModSecurity by fuzzing non-malicious
JSON/multipart/XML headers and body segments — confirming content-type/
parser-confusion as the single highest-yield bypass category in current
research, which is already waftest's core strategy. Two related claims
about a web-wide content-type-interchangeability measurement were
explicitly REFUTED (0-3 both times) and must not be cited.

**18.5 HTTP Parameter Pollution + server-side comma-joining — confirmed
(medium confidence), not implemented.** ASP.NET's
`HttpUtility.ParseQueryString()` joins duplicate query parameters with
commas server-side, so `q=1'&q=alert(1)&q='2` becomes `1',alert(1),'2` —
most WAFs inspect each parameter instance separately, not the joined
server-side value, so the fragments reassemble into executable JS via the
comma operator after the backend joins them. An Ethiack 2026 study found
17.6%-70.6% bypass rates across 17 real WAF configs for this specific
technique (the per-vendor breakdown in that study was explicitly REFUTED
0-3 and must not be cited — only the aggregate range and mechanism are
confirmed). Not yet encoded as a dedicated mutation; a candidate for the
HPP-related follow-up alongside 18.3.

**18.6 JA3/JA4 TLS-fingerprint limits — confirmed, explains an existing
limitation rather than a new bug.** A Feb 2026 academic paper (Istanbul
Technical University, arXiv:2602.09606) states in its own authors'
limitations section: rotating User-Agent/IP alone does NOT change a
client's JA4 fingerprint (computed purely from the TLS Client Hello,
independent of the HTTP layer) — so waftest's `--bot` category, which
only varies User-Agent, is fully fingerprintable by a JA4-aware WAF
regardless of how many user-agents it tries. Conversely, TLS-stack-
spoofing tools (curl-impersonate, uTLS-based) CAN bitwise-match a real
browser's Client Hello and defeat JA4 entirely. This confirms the
TLS/JA3-JA4 impersonation gap already named in this project's longer-
standing roadmap list (curl_cffi integration, deferred across several
earlier passes for insufficient sourcing) — now backed by a citable
primary source. Still not implemented; still the right scope for a
dedicated future pass given the new dependency surface (a TLS-fingerprint-
spoofing library) it would require.

**18.7 WebSocket-passthrough bypass via client-controlled headers —
confirmed, narrow.** A caddy-waf maintainer's own Dec 2026 issue
(github.com/fabriziosalmi/caddy-waf/issues/281) confirms that excluding
requests from WAF inspection based on `Connection`/`Upgrade` header
values (a common real-time-traffic passthrough workaround) is a full
bypass, since those headers are entirely client-controlled — any client,
not just a genuine WebSocket one, can set them on an ordinary request to
skip inspection on that route. Three more speculative claims about
deeper post-upgrade frame-level inspection gaps in the same project were
explicitly REFUTED (0-3, 1-2 votes) and must not be reported as
confirmed. This is implementable cheaply as a new mutation (send
`Connection: Upgrade` / `Upgrade: websocket` on an ordinary, non-WebSocket
request to the real target endpoint) — a good small follow-up candidate.

**18.8 Rollback-plan-before-deployment — confirmed, generic (medium
confidence), informational only.** AWS Well-Architected guidance
(OPS06-BP01) says to document and test a rollback plan before deploying
to production — general operational-excellence guidance applied by
analogy here, not WAF-testing-specific. A related, more specific claim
(that AWS recommends scoping the *first run of a new scanner* into small
batches to limit blast radius) was explicitly REFUTED (0-3) and is not
supported by the source — don't cite it as an AWS recommendation.

**Open questions — no claim survived verification, explicitly NOT
confirmed findings, recorded so a future pass doesn't need to re-search
from scratch:**
- gRPC-specific (post-upgrade, HTTP/2-trailer, protobuf-framing) WAF
  inspection blind spots: unresearched, no surviving claim either way.
- GraphQL-specific WAF-evasion query crafting (alias-batching to split a
  malicious query across sub-queries, introspection-derived schema abuse)
  despite waftest already shipping a static GraphQL payload corpus
  (`corpus/payloads/graphql.yaml`) — no 2025-2026 research claim survived
  verification on this specific angle.
- A citable, WAF-testing-specific (not generic-deployment) methodology
  for safely scoping blast radius/rate limits/kill-switches on a live
  production first run, beyond the one generic AWS rollback-plan item
  above — several blog-quality claims (staged canary rollout percentages,
  a timed kill-switch demonstration) were surfaced during search but
  **did not survive the 3-vote adversarial verification step** and are
  explicitly excluded here; they should not be treated as confirmed
  practice, only as leads for a future, better-sourced pass.
- Whether a lightweight, authorized way exists for a testing tool like
  waftest to vary TLS Client Hello parameters (via a controlled uTLS/
  curl-impersonate integration) to measure JA4-based detection coverage
  without fully impersonating one specific real user's fingerprint.

**Recommendation:** none of 18.1-18.8 block a first production run.
waftest's current capabilities (HTTP/1.1 application-layer bypass/score/
legit/scan, with the §17 correctness fixes applied) test real, current
attack surface. 18.3 (multipart `filename=`/`filename*=` dual-header) and
18.7 (WebSocket-passthrough header mutation) are the cheapest, most
self-contained next additions if a further pass is wanted; 18.1/18.2/18.6
each require a new protocol layer or dependency and are properly scoped
as separate, larger future passes — not something to rush in before a
first live run.

## 19. Twelfth pass — implemented every roadmap item that cleared the research bar — 2026-12-30

User instruction this pass: "Implement all open items which [are] found
after research to implement." Went through every open item carried in
memory/README/§18 and, for each, either implemented it (grounded in an
already-cited CVE/paper/advisory from a prior pass, or clearly labeled as
an engineering feature rather than a disclosed technique) or re-confirmed
it should stay deferred and said exactly why — no item was silently
dropped either way.

**Implemented:**

1. **Resolved the long-open resume point** (first raised 2026-12-27): wired
   `desync` into `scan` as an optional 6th phase. Decision made per the
   note left in memory last time ("propose a default next time this comes
   up") — went with "wire it in, but keep its own separate consent
   requirement" rather than leaving it standalone forever or folding it
   under `scan`'s single `--authorize`. `scan --desync` now ALSO requires
   `--i-understand-the-desync-risk` (`cli.py` raises a `UsageError` citing
   both flags if only one is given) — a true-positive desync finding can
   affect other users' traffic, unlike every other `scan` phase, so it
   must stay separately and explicitly acknowledged even inside a combined
   run. The standalone `desync` command is unchanged. `report.write_scan_json`/
   `write_scan_html`/`write_multi_scan_json` all gained an optional
   `desync=` parameter (default `None` — zero change to any report that
   doesn't run this phase); a `desync` key is only present in the JSON
   output when the phase actually ran. Live-verified end-to-end against
   `examples/mock_waf_server.py`: the consent-gate `UsageError` fires
   correctly without the ack flag, and a full `scan --desync
   --i-understand-the-desync-risk` run produces a "6/6" console phase and
   a `"desync"` key in the JSON report with the correct
   `suspicious_count`.

2. **TLS/JA3-JA4 fingerprint impersonation (`--impersonate` on `bypass`)** —
   the single biggest item on the roadmap, closing the gap §18.6's fresh
   source (arXiv:2602.09606, Feb 2026) reconfirmed: JA4 is computed purely
   from the TLS Client Hello, sent before any HTTP-layer byte (including
   the User-Agent header) goes out, so no amount of UA/IP rotation ever
   changes it. New `waftest/tls_engine.py`: `ImpersonateEngine`, a drop-in
   adapter exposing the exact same two-method shape as `http_engine.Engine`
   (`.client(base_headers)` as an async context manager, `.send(client,
   **req)` -> `ResponseRecord`) so every existing call site (`bypass.py`,
   `legit.py`, `score.py`, `calibrate.py`, `fingerprint.py`, `adaptive.py`)
   works completely unmodified — only `cli._make_engine` decides which
   engine class to construct, based on whether `--impersonate <browser>`
   was passed. Backed by `curl_cffi` (wraps libcurl's BoringSSL build,
   which can replicate a specific real browser's TLS fingerprint exactly —
   nothing achievable by configuring Python's own `ssl` module), added as
   a genuinely **optional** dependency (`pyproject.toml`'s new
   `[project.optional-dependencies] impersonate = ["curl_cffi>=0.7"]`
   extra — NOT a core dependency, so every existing install is completely
   unaffected). Missing the optional dependency degrades to a clear
   `click.UsageError` naming the install command, never a crash or a
   confusing stack trace from deep inside `tls_engine.py`.
   - Checked the real API against the installed package (not guessed from
     memory): `curl_cffi.requests.AsyncSession.request()`'s kwarg names
     (`method`, `url`, `headers`, `data`, `content`, `json`, `files`,
     `verify`, `proxy`, `timeout`, `impersonate`) line up closely enough
     with `httpx`'s that `build_request()`'s existing kwargs dict can be
     passed through via `**req` unchanged for every injection point.
   - **Live-verified end-to-end, not just unit-tested**: installed
     `curl_cffi` temporarily, ran `ImpersonateEngine` directly against
     `https://httpbin.org/get` (200, correct headers/body), then ran the
     full `waftest bypass --target <mock-WAF> --impersonate chrome124`
     CLI command against `examples/mock_waf_server.py` end-to-end
     (correctly found both baseline XSS misses over this naive mock, with
     the "TLS/JA3-JA4 impersonation active: chrome124" console line
     printed) — then uninstalled `curl_cffi` again afterward and reran the
     full test suite to confirm it degrades gracefully with the optional
     dependency absent, which is the state the project ships in by
     default.
   - Most useful combined with `--bot`, per the original roadmap framing:
     a block can now be told apart as "blocked by UA string" vs. "blocked
     despite a legitimate browser TLS fingerprint" — but the flag is not
     restricted to `--bot` only, since JA4 affects every request on the
     connection regardless of injection point.

3. **ModSec-AdvLearn-style oracle-guided fitness for `--adaptive-budget`**
   (`--target-modsecurity` / `--anomaly-header` on `bypass`) — the one way
   a true oracle-guided search (arXiv:2308.04964, IEEE TIFS 2025) applies
   cleanly to waftest's black-box-by-default design, as the ninth-pass
   `adaptive.py` docstring already flagged: it needs a target that exposes
   its own anomaly score, which only a self-hosted ModSecurity/CRS
   deployment the user controls can be configured to do. `adaptive._fitness`
   gained an `anomaly_header` parameter: when set AND the response actually
   carries that header with a numeric value, fitness becomes
   `1/(1+score)` (lower anomaly score = closer to the pass threshold = more
   promising) instead of the existing body-length-deviation proxy;
   otherwise it falls back to the old behavior automatically and silently
   — so passing `--target-modsecurity` against a target that doesn't echo
   the header back changes nothing and is always safe to try. Threaded
   through `adaptive_search` -> `bypass._handle_payload_point` ->
   `bypass.run_bypass` -> `cli.bypass_cmd` (only `anomaly_header` from
   `--anomaly-header` is passed down when `--target-modsecurity` is set;
   otherwise `None` reaches `adaptive_search`, which is the existing
   default). Deliberately did NOT build a full oracle-response-scraping
   framework beyond reading one configurable response header — anything
   more (e.g. auto-detecting the header, or assuming a specific
   threshold) would be guessing at a deployment this tool has no way to
   introspect generically.

4. **HAR file import for `legit`** — the other half of the "Raw-request/
   multipart/XML body placeholders, HAR import for legit" roadmap line.
   On review, the first half (raw-request/multipart/XML body
   *placeholders*) turned out to already be covered: `LegitRequest.content`
   (raw bytes, used for XML/SOAP-shaped bodies) and `.files` (multipart)
   are already generic fields every loader can populate — nothing new was
   missing there, so nothing was built for it (see the README roadmap
   entry explaining this). HAR import itself was a real, missing gap: new
   `waftest/har_loader.py` (`is_har`/`load_har_requests`), following the
   exact same auto-detection pattern as the existing Postman/OpenAPI/Excel
   loaders — `legit.load_legit_requests` now checks the `.har` extension
   or the HAR 1.2 spec's own `log`/`entries` shape. Hop-by-hop and
   connection-level headers (`Host`, `Content-Length`, `Connection`,
   HTTP/2 pseudo-headers like `:method`) are stripped on import, since
   replaying them verbatim would either error against httpx or just be
   noise; `postData.text` is parsed as JSON when the MIME type says so
   (falling back to raw `content` otherwise), and `postData.params`
   (url-encoded/form bodies) map to `.data`. 9 new tests
   (`tests/test_har_loader.py`).

5. **Four newly-confirmed protocol-level injection points** in
   `http_engine.py`, all grounded in sources already cited in §18 (no new
   research needed — these were identified there as "cheapest"/already
   confirmed but not yet built):
   - `multipart_filename_rfc2231` (CVE-2026-104269/GHSA-5pww-8rfg-9crf,
     §18.3): a multipart part's dangerous filename rides in the RFC 2231
     extended `filename*=UTF-8''...` form instead of plain `filename=`,
     which OWASP CRS's multipart handling doesn't check (Go/Python/Node/
     Java backends that DO honor `filename*=` are affected — NOT PHP).
   - `multipart_crlf_nonfile` (CVE-2026-52747, §18.3): embeds a literal
     CRLF inside a NON-FILE multipart field's value — the documented CRS
     bug strips CRLF from non-file values before inspection while many
     backend parsers don't.
   - `header_websocket_upgrade` (§18.7, a caddy-waf maintainer's own Dec
     2026 GitHub issue): `Connection: Upgrade` / `Upgrade: websocket` on
     an ordinary (non-WebSocket) request, which some WAF/reverse-proxy
     stacks wave through with reduced inspection even though the server
     never actually upgrades and processes the request normally.
   - `query_hpp_triple` (§18.5/§9.1 mechanism, pushed one step further):
     a 3-way HTTP Parameter Pollution split instead of `query_hpp`'s
     existing 2-way split, since the cited 2026 research found bypass
     rates climbing as the split got more aggressive. The ASP.NET-specific
     server-side comma-join reassembly behavior itself still isn't
     separately modeled — that's server-side behavior this black-box
     tool has no way to force either way; sending the more-aggressive
     split and observing whether more bypasses result already captures
     the actionable part of that finding for a black-box tester.
   - All four added to `INJECTION_POINTS`; the two multipart ones also
     added to `API_POINTS` (they're API/body-shaped). 10 new tests across
     `tests/test_api_points.py`.

**Re-confirmed as still correctly deferred (not implemented this pass,
with the specific reason restated so a future pass doesn't need to
re-derive it from scratch):**

- HTTP/2-native desync (H2.CL/H2.TE, §18.1) and HTTP/3 (QUIC) desync
  (§18.2): both still require a new protocol-layer client (raw HTTP/2
  frame control with no convenient Python library; `aioquic` as a brand
  new dependency for HTTP/3) — the lift described in §18 is unchanged by
  anything found or built this pass, not newly reduced.
- gRPC/HTTP-2-native and WebSocket post-upgrade FRAME-level blind spots
  (distinct from the handshake-header-only `header_websocket_upgrade`
  mutation implemented above): re-checked — sourcing for gRPC is still
  vendor-marketing-only, and the deeper WebSocket frame-inspection claims
  about caddy-waf specifically did not survive 3-vote adversarial
  verification in the eleventh pass either (§18, "explicitly
  refuted/unconfirmed"). Implementing either now would mean fabricating
  an unverified technique, which violates the project's standing
  "ground every technique in a disclosed CVE/paper/advisory, or
  explicitly label it as an unverified hypothesis" rule — so both stay
  out.
- GraphQL alias-batching/introspection-derived evasion-query crafting
  beyond the existing static GraphQL corpus (§18 open questions):
  re-checked this pass specifically because the user asked for
  "everything that clears the research bar" — still no 2025-2026 claim on
  this specific angle survived verification. Left as an open question,
  not a refuted claim (the difference matters: a future pass with a
  better search angle could still find something here).
- The WAF Manis "Malformed Parameter Structure" root cause (distinct
  multipart-boundary trick from the already-implemented
  `multipart_charset`): the eleventh pass judged the existing coverage
  "close enough" as a judgment call, not a user-confirmed decision. Not
  revisited this pass either — no new research changed that judgment,
  and the user's instruction this pass was about items that "clear the
  research bar," which this one already did in an earlier pass without
  being built; re-raising it without new information wouldn't be
  responding to new research, so it's left exactly as the eleventh pass
  left it (still a candidate if the user ever wants full 1:1 taxonomy
  coverage of that paper).

**Test count:** 187 -> 205 passing (`python -m pytest tests/ -q`). New
test files: `tests/test_har_loader.py` (9), `tests/test_tls_engine.py`
(3). Extended: `tests/test_api_points.py` (+4, the new injection points),
`tests/test_adaptive.py` (+2, the oracle-guided fitness function),
`tests/test_report.py` (+2, the scan `desync=` kwarg). Packaging
VERIFIED this pass (`python -m build --wheel` succeeded; both
`har_loader.py` and `tls_engine.py` confirmed present in the built
wheel) — the pip/build-env issue that blocked verification in the
ninth-through-eleventh passes did not recur.

### 19.1 Immediate follow-up: pre-production audit of this pass's own commit (`13e2f11`) — 2026-12-30

Ran a dedicated read-only audit subagent specifically against this pass's
diff before calling it final (user asked to "review the whole code base
one last time to finalize everything"). Found and fixed one real bug plus
three minor/cosmetic issues; nothing else survived scrutiny (the new
injection points' `method`/`url`/`headers` wiring, the `anomaly_header`/
`adaptive_budget` parameter threading, and the false-positive-counting
consistency were all specifically checked and confirmed correct, matching
this project's documented history of exactly these bug classes).

**Fixed:**

1. **[High] `--impersonate` silently followed redirects, unlike the
   default engine.** `tls_engine.py`'s `ImpersonateEngine.client()`
   constructed `curl_cffi.requests.AsyncSession(...)` with no
   `allow_redirects` override — confirmed against curl_cffi's actual
   source that this defaults to `True` (up to 30 hops), unlike
   `http_engine.Engine.client()`'s explicit `follow_redirects=False`. Net
   effect: with `--impersonate` active, a WAF/CDN that blocks via a
   redirect (e.g. a 302 to a CAPTCHA/challenge page — common with
   Cloudflare-style setups) got silently followed, and `ResponseRecord`
   reflected the FINAL page's status/body/headers instead of the actual
   first-hop response that every other engine path judges — `classify()`/
   `block_confidence()` would then be judging a completely different
   response, specifically and only under `--impersonate`, which could
   flip BLOCKED/PASSED verdicts and skew bypass-finding counts. This
   directly undermined the feature's own stated premise (its docstring
   and the README both say `--impersonate` changes ONLY the TLS
   fingerprint) — redirect-following was a second, uncontrolled variable
   differing silently between engines. Fixed: `allow_redirects=False`
   now passed both at session construction (`client()`) and per-request
   (`send()`'s `client.request()` call), matching `Engine`'s behavior.
   New regression test (`tests/test_tls_engine.py`, mocks the curl_cffi
   module to assert the kwarg is actually passed, since the real
   dependency isn't installed by default).
2. **[Low] Dead assertion in a new test** — `tests/test_api_points.py`'s
   `multipart_filename_rfc2231` test had a trailing `or True` that made
   the assertion always pass regardless of its left-hand side, so it
   never actually verified what it claimed to (that no legacy
   `filename=` appears on the same Content-Disposition line before the
   RFC 2231 `filename*=` form). Harmless as shipped — `http_engine.py`
   itself never emitted `filename=` there — but dead test code giving
   false confidence. Fixed to actually extract and check the
   Content-Disposition line.
3. **[Low/cosmetic] Scan phase counters were stale/inconsistent.**
   `_run_scan_once` printed hardcoded `"1/4"`.."4/4"` then `"5/5"` (legit)
   then `"6/6"` (desync) within the SAME run — three different
   denominators depending on which optional phases were active. Fixed:
   `total_phases` is now computed once from which optional phases this
   target's run actually includes, and every phase label uses that same,
   correct denominator.
4. **[Low] Multi-target `scan --targets-file` summary omitted desync
   entirely from its roll-up views** even though `write_multi_scan_json`/
   per-target HTML reports already included it and single-target scan's
   summary line did too — a user skimming only the final comparison table
   would miss desync findings unless they scrolled back through each
   target's inline output. Fixed: `_print_multi_scan_summary` now adds a
   "desync suspicious" column (only when at least one target actually ran
   `--desync`, so it adds no noise to a run that never uses the flag), and
   the "Scan complete (all targets)" summary line now includes a total
   desync-suspicious-finding count alongside the existing bypass/false-
   positive totals.

**Live-verified after fixing:** re-ran `scan --desync
--i-understand-the-desync-risk` against `examples/mock_waf_server.py` —
phase labels now consistently read `"1/5".."5/5"` (was a mix of `/4`,
`/5`, `/6` before the fix). Full test suite: 205 -> 206 passing. Packaging
re-verified clean after the fixes too.

## 20. Fourteenth pass — implementing the thirteenth-pass `/deep-research` findings — 2026-12-30

Follow-up to the `/deep-research` workflow run referenced in §19's
framing ("one last time regarding the codebase and anything left to add
to make this tool most powerful"). Four candidate items came out of that
research; three were implemented, one was investigated and explicitly
NOT implemented after it failed this tool's own correctness bar on first
real test — recorded below rather than silently dropped.

### 20.1 `body_chunked` injection point — CVE-2026-129869 (SamWaf)

SamWaf's `WafEngine.ServeHTTP` (CWE-807) unconditionally skips inspecting
a request body that uses chunked Transfer-Encoding (or is ≥2048 bytes),
letting it reach the backend uninspected. The same research pass found
cross-vendor corroboration of "skip inspection above a size/encoding
threshold" as a pattern: AWS WAF's documented body-inspection cutoff
above 8 KiB, GCP Cloud Armor's historical fixed 8 KiB cap, and Oracle
Cloud WAF's explicit oversized-body allow/block policy choice. Implemented
in `waftest/http_engine.py` as `body_chunked`: sends the payload via a
REAL `Transfer-Encoding: chunked` body (verified directly against httpx:
passing an *iterable* as `content=`, rather than raw bytes, makes httpx
send genuine chunked framing and OMIT `Content-Length` entirely — exactly
the signal the disclosed bug skips inspection on). A small `_ChunkedBody`
class makes this safe to use on `Engine`'s retry path — it is a reusable
iterable (fresh generator per `iter()` call), not a one-shot generator
that would ship an empty body on a retry.

### 20.2 Four WAFFLED-inspired multipart/JSON mutations — original synthesis, not a reproduction

WAFFLED (ACSAC 2025, peer-reviewed, arXiv:2503.10846) is a fuzzer that
found WAF/backend multipart- and JSON-parsing discrepancies across named
categories ("boundary delimiter manipulation", "linefeed removal",
"Content-Disposition disruption", a JSON-parsing-discrepancy class). The
research synthesis surfaced the category NAMES, not the paper's literal
grammar rules — so these four new `http_engine.py` injection points are
this project's own interpretation of each named mechanism, explicitly
labeled as such in their code comments (per this project's standing
honesty policy: a disclosed CVE gets cited by number, an interpreted
research category gets labeled "original synthesis, inspired by... not a
reproduction"):

- `multipart_boundary_trailing` — declares the multipart boundary as a
  QUOTED value with trailing whitespace INSIDE the quotes; the body's
  actual delimiter lines omit that whitespace. A parser that trims before
  comparing still finds the parts; one requiring an exact match against
  the padded declared value does not.
- `multipart_lf_only` — builds the multipart body with bare LF line
  endings instead of RFC-2046-mandated CRLF; a parser strict about CRLF
  can fail to locate the parts at all (several lenient parsers, including
  Python's own `email`/`cgi` modules, accept bare LF).
- `multipart_content_disposition_dup` — two `Content-Disposition` headers
  on the same part with different `name=` values; a parser honoring the
  first occurrence binds a different field name than one honoring the
  last.
- `json_unicode_escape_key` — a JSON object key written ENTIRELY as
  `\uXXXX` escapes (every character, not just the non-ASCII ones
  `json.dumps` would normally escape); a lightweight/regex-based JSON
  key-name scanner may never fully unescape `\u` sequences in a key
  position, while any RFC-8259-compliant backend parser decodes them
  identically to values. Correctly encodes astral (non-BMP) characters as
  UTF-16 surrogate pairs, same as the JSON spec requires.

All five of this section's new points (§20.1 + these four) are also
covered by the existing `test_every_api_point_builds` parametrized test
(API_POINTS sweep) plus dedicated unit tests for each mechanism in
`tests/test_api_points.py` (httpx-header verification for `body_chunked`,
byte-layout assertions for the four multipart/JSON ones).

### 20.3 `waftest origin-check` — origin-IP exposure, finally implemented (was design-only, §6.2)

§6.2 design-sketched this and deliberately did NOT build it, because it
has a different trust model than the rest of waftest (passive OSINT
against third-party infrastructure, plus active requests to candidate
IPs that might not belong to the target's owner). This pass implements it
as its own command, `origin-check`, gated behind its own explicit consent
flag (`--i-understand-origin-check-risk`) — same pattern as `desync`,
never folded into `scan`'s combined battery:

- **Passive discovery** (`waftest/origin_check.py:discover_candidate_ips`):
  queries crt.sh's free certificate-transparency JSON API for hostnames
  ever issued a cert under the target's domain, adds a small static
  wordlist of common origin-exposing subdomains (`direct`, `origin`,
  `ftp`, `staging`, …), resolves each via plain DNS, and excludes any IP
  identical to the target's own currently-resolved IP (still behind the
  same front door). A query to crt.sh — a third-party service — never a
  request to the target. Fails soft: any crt.sh/DNS error just means
  fewer candidates, never an exception.
- **User-supplied candidates** (`--candidate-ip`, repeatable, accepts
  `ip` or `ip:port`): same "bring your own real intelligence" philosophy
  as `legit --file` (which replays the user's own real traffic rather
  than a synthetic guess) — waftest doesn't call paid third-party OSINT
  APIs (SecurityTrails/Shodan/Censys) on anyone's behalf.
- **Active verification**: sends ONE plain HTTP request directly to each
  candidate IP with the real target's `Host:` header forced, then scores
  resemblance to the real target's own response — page similarity via
  `difflib.SequenceMatcher` (80% weight) and header-value match ratio,
  excluding volatile headers like `Date`/`Content-Length`/request-ID
  headers (20% weight). **v1 scope, documented not hidden:** this is a
  reduced form of the research's unwaf-inspired 60/25/15 page/TLS-
  cert/header weighting — without a TLS-certificate-match component
  (overriding TLS SNI independently of the connection target needs a
  custom transport/raw-socket TLS wrapping, the same technique
  `desync.py` already uses for its own probes; out of scope for this
  pass), it re-weights over just the two checks this version performs
  rather than silently losing 25% of the formula. HTTP-only: an origin
  reachable ONLY over HTTPS is not detected by this version.

Live-verified end-to-end against `examples/mock_waf_server.py`
(`--candidate-ip 127.0.0.1:8080 --no-discover` correctly scored it
`LIKELY ORIGIN` at 1.0; an unreachable candidate correctly reported a
connection error, not a false match) and via the real crt.sh API during
development. 11 tests in `tests/test_origin_check.py`, all against
`httpx.MockTransport`/monkeypatched DNS (no live network dependency in
CI). JSON/HTML report writers added (`write_origin_check_json/html`).

**Immediate follow-up fix (same pass):** a dedicated audit subagent
scoped to this pass's diff found that `write_origin_check_html` silently
rendered a normal-looking "0 candidate IP(s) closely resemble the real
target" report when the real `--target` itself was unreachable
(`run.baseline_error` set, `run.candidates` empty) — `write_origin_check_
json` and the CLI's console output both already special-cased this, but
the HTML path didn't, so a user who only opened the HTML report would
read "ran clean" when the check never ran at all. Fixed: `write_origin_
check_html` now renders a distinct, clearly-labeled error page
(`_ORIGIN_CHECK_ERROR_TMPL`) whenever `baseline_error` is set, instead of
falling through to the normal candidates table. Two new regression tests
added. Full suite: 227 -> 229 passing.

### 20.4 0.CL / Expect-header desync — investigated, explicitly NOT implemented this pass

The same research pass surfaced Kettle's Black Hat USA 2025 follow-up
("HTTP/1.1 Must Die: The Desync Endgame"): 0.CL desync, reachable via a
request declaring a body (`Content-Length`) together with an
`Expect: 100-continue` header where the body is then withheld — a
real-world Akamai CDN variant was formally assigned CVE-2025-32094. A
first implementation attempt added two such probes to `desync.py`
following the existing CL.TE/TE.CL/TE.TE timing-probe pattern (one
ambiguous request per fresh connection, flag a hang near the read
timeout as suspicious).

**Live-testing it against `examples/mock_waf_server.py` immediately
exposed why this doesn't actually work as a timing probe:** both new
probes were flagged `SUSPICIOUS`, but the mock server is an ordinary
single-process HTTP server with no front-end/backend split at all — it
hung for the completely mundane reason that it was promised 6 bytes of
body and received none, which ANY honest, non-vulnerable single server
does. Unlike CL.TE/TE.CL/TE.TE (where a lone server picks ONE
interpretation of the conflicting headers and so resolves quickly either
way — verified empirically: those five probes all showed `ok` against
the same mock server), withholding a promised body with no second
request on the connection isn't actually testing a front-end/backend
*disagreement* — it's indistinguishable from simply sending an
incomplete request. That means this probe design would flag "suspicious"
against any ordinary server regardless of vulnerability, a real
false-positive class that directly violates this project's own
accurate-FP+FN-detection standard.

The underlying reason 0.CL doesn't reduce to a safe timing-only probe the
way CL.TE/TE.CL/TE.TE do: Kettle's own research found 0.CL needed a
server-side "early-response gadget" (e.g. IIS's reserved `/con` pseudo-
file) specifically because it's otherwise hard to detect — and explicitly
found NO known generic gadget for Apache, meaning even the gadget-based
approach isn't black-box-generalizable across common stacks. A safe
signal here would require either (a) a canary/second-request technique,
which `desync.py`'s own docstring already explains this module refuses on
safety grounds (risk to a shared connection pool's OTHER users), or (b) a
stack-specific early-response gadget, not generalizable per the paper's
own findings.

**Decision: reverted the two added probes** (`waftest/desync.py` and
`tests/test_desync.py` are unchanged from the thirteenth pass) rather
than ship a probe that fails its own correctness bar. Re-confirmed
deferred, now with concrete empirical grounds rather than a time-
constraint reason — flagged here so this specific investigation (and why
it failed) isn't repeated identically in a future pass.

**Verification for this whole pass:** full test suite 206 -> 227 passing
(21 new: 12 http_engine.py tests for the 5 new injection points — 5 from
the existing `API_POINTS` parametrized sweep plus 7 dedicated mechanism
tests — and 9 origin_check.py tests; test_desync.py's 10 tests are
unchanged, confirming the §20.4 reversion left no trace). `python -m build --wheel`
confirmed `waftest/origin_check.py` bundled correctly alongside the
existing `waftest/desync.py`. Live end-to-end verification against
`examples/mock_waf_server.py` for every new/changed command path
(`bypass` with the 5 new injection points implicitly covered by
`API_POINTS`, `origin-check` with both a matching and a non-matching
candidate).
