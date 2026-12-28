# waftest — Research Findings & Innovation Roadmap

**Prepared:** 2026-12-27, updated 2026-12-28 · **Author:** 0xC0mr4d3 (tooling) /
research assist by Claude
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

## 10. Sources consulted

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

All claims above are attributed to a specific source; where a source was a
vendor blog rather than peer-reviewed research (noted inline in each
finding), that is stated rather than presented as settled fact.
