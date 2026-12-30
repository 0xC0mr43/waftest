# waftest — Research Findings & Technical Roadmap

**Author:** 0xC0mr4d3
**Scope:** The state of the art in WAF bypass discovery and false-positive
(legitimate-traffic) testing, organized by topic, with citations, what
waftest implements for each finding, and what is deliberately deferred
and why.

---

## 1. Philosophy

waftest discovers bypasses by mutating blocked payloads until one slips
through, rather than firing a fixed payload list and reporting pass/fail.
Two design questions shape everything below:

1. **Can the false-positive side be made authoritative, not just
   generic?** There is no published standard false-positive corpus
   (confirmed directly against OWASP CRS's own documentation), so the
   authoritative method is to replay the target application's *own* real
   traffic — see §4 (`waftest legit`).
2. **Can the bypass-discovery side be made smarter, not just bigger?**
   Academic work on adversarial WAF evasion (WAF-A-MoLE and successors)
   demonstrates that *guided* mutation search outperforms blind
   enumeration. waftest can't safely run a full genetic algorithm against
   a black-box production WAF (that implies thousands of requests), but
   it can adopt the same principle cheaply and safely — see §3.

### A note on "zero-day" claims

A genuine zero-day is an unpatched, previously-undisclosed vulnerability
in a *specific* product, verified by actually triggering it against that
product — not something to fabricate from pattern-matching over research
summaries. Presenting an invented technique as a real zero-day would be
actively harmful: a WAF operator reading this document could mistake
fiction for a real gap, and a tester could mistake it for a verified
finding. waftest does the honest version instead:

1. **Implement the full breadth of *documented* techniques** — vendor
   advisories, disclosed CVEs, academic parser-discrepancy research, and
   bug-bounty write-ups — comprehensively enough that running waftest
   against a real target IS how you discover whether any of these
   (patched upstream or not, on *this* specific deployment) still work.
   A patched-upstream technique can still be live on an un-upgraded or
   misconfigured instance.
2. **Synthesize novel combinations explicitly labeled as unverified
   hypotheses**, never disguised as confirmed findings — see §15.
3. **Say plainly where the research runs out** — see §19.

### Stacking independently-documented techniques

Combining two independently-documented parser-discrepancy techniques in
one request is a reasonable hypothesis (if a WAF's query-string parser
and its JSON-body parser are each independently discrepant with the
backend, nothing guarantees it correctly re-validates a request that
exploits both at once) — but this is a **hypothesis to test, not a
confirmed bypass**, and waftest does not report it as one. With
`--points` accepting a comma list, nothing stops combining e.g.
`query_hpp` with a `json_dupkey` body on the same request by scripting
two waftest runs against the same target and comparing results — left as
a manual technique rather than auto-combined, so any finding from it is
something a human deliberately went looking for.

---

## 2. Landscape comparison

| Capability | waftest | GoTestWAF | wafw00f | WAFNinja | sqlmap `--tamper` |
|---|---|---|---|---|---|
| WAF fingerprinting | ✅ | partial | ✅ | ❌ | ❌ |
| Auto-learns block signature | ✅ | manual | — | ❌ | ❌ |
| Efficacy scoring (A–F) | ✅ | ✅ | ❌ | ❌ | ❌ |
| Mutation-chain bypass discovery | ✅ | ❌ | ❌ | partial | SQLi-only |
| **Guided/learning mutation search** | ✅ (cross-run chain-success memory, §3) | ❌ | ❌ | ❌ | ❌ |
| Unicode-normalization / homoglyph encoders | ✅ | ❌ | — | ❌ | partial |
| GraphQL-specific evasion transforms | ✅ | ❌ | — | ❌ | ❌ |
| **Replays real app traffic for false positives** | ✅ (`legit`, + Postman/HAR/OpenAPI/Excel import) | ❌ (synthetic only) | ❌ | ❌ | ❌ |
| HTTP/1.1 desync detection (timing-only) | ✅ (`desync`, §9) | ❌ | ❌ | ❌ | ❌ |
| TLS/JA3-JA4 fingerprint impersonation | ✅ (`--impersonate`, §10) | ❌ | ❌ | ❌ | ❌ |
| Origin-IP exposure check | ✅ (`origin-check`, §11) | ❌ | ❌ | ❌ | ❌ |
| SARIF / CI-native findings | ✅ (§17) | ❌ | ❌ | ❌ | ❌ |

waftest is, as far as this research found, the only tool in this
comparison set that does guided mutation learning, real-traffic
false-positive replay, timing-based desync detection, TLS-fingerprint
impersonation, origin-IP exposure checking, *and* Unicode/GraphQL-
specific evasion in one tool.

---

## 3. Guided and adaptive mutation search

### 3.1 Cross-run chain-success memory

`waftest/chain_stats.py` persists which `(category, chain)` combinations
have produced bypasses before (`~/.waftest/chain_stats.json`) and
reorders future candidate chains to try proven winners first —
correctness-preserving (same chains tried, different order), on by
default, `--learn/--no-learn`.

Source: WAF-A-MoLE (Demetrio, Valenza, Costa, Lagorio, SAC 2020,
[arXiv:2001.01952](https://arxiv.org/pdf/2001.01952)) — guided
mutational fuzzing finds evasions far faster than blind search; its own
tool docs note blind variants "may take hours."

### 3.2 Bounded adaptive/genetic-algorithm-style search (`--adaptive-budget`)

Four peer-reviewed papers — **WAFBooster** ([arXiv:2501.14008](https://arxiv.org/html/2501.14008),
IEEE TDSC 2025, DOI 10.1109/TDSC.2024.3429271), **ModSec-AdvLearn**
([arXiv:2308.04964](https://arxiv.org/pdf/2308.04964), IEEE TIFS 2025,
DOI 10.1109/TIFS.2025.3583234), **WAFUzz** ([PMLR 2025](https://proceedings.mlr.press/v278/mao25a.html)),
and **Ouroboros** (*Future Internet* 2026, DOI 10.3390/fi18030167,
[mdpi.com/1999-5903/18/3/167](https://www.mdpi.com/1999-5903/18/3/167))
— report search-driven/adaptive payload mutation (shadow-model-guided
generation, MCTS-guided grammar fuzzing, and genetic-algorithm + DQN/PPO
reinforcement learning respectively) finding substantially more real-WAF
bypasses than static payload/mutation corpora: WAFBooster's
auto-generated payloads reached an 84% bypass rate against ModSecurity
vs. WAF-A-MoLE's 24% and SQLMap tamper scripts' 22% on the same target.

`waftest/adaptive.py` implements a bounded, budget-capped approximation:
after the systematic chain battery already fails to bypass a payload at
a given injection point, and only if `--adaptive-budget N` (N>0) is
passed, spends up to N *extra* requests on a small local search —
population of ~6 `MutationChain`s, a few generations of
crossover/mutation over the category's relevant transforms plus the full
encoder set, selection biased by a continuous fitness proxy (how far a
still-blocked response's body length deviates from the learned
block-page baseline) rather than the binary blocked/passed signal alone.

This is **explicitly not a reimplementation** of WAFUzz/Ouroboros/
WAFBooster's published methods — none of those run here, no model is
trained, and no claim is made that this reproduces their reported bypass
rates. It is deliberately strictly budget-capped and opt-in (default
`--adaptive-budget 0`, i.e. off) specifically because an unbounded
genetic-algorithm search against someone's real, black-box production
infrastructure implies unbounded request volume — not something waftest
will do by default.

```bash
waftest bypass --target https://app.example.com/search?q=test \
    --authorize --adaptive-budget 40
```

### 3.3 Oracle-guided fitness for a self-hosted ModSecurity target (`--target-modsecurity`)

The full WAF-A-MoLE/ModSec-AdvLearn methodology runs an actual
hill-climbing/genetic loop *within a single target*, using the WAF's own
confidence/anomaly score to guide each mutation step — available when
testing an open-source WAF like ModSecurity locally, but not exposed by
a black-box production WAF (it just blocks or doesn't).

`adaptive._fitness` accepts an `anomaly_header` parameter: when set and
the response actually carries that header with a numeric value, fitness
becomes `1/(1+score)` (lower anomaly score = closer to the pass
threshold = more promising) instead of the body-length-deviation proxy;
otherwise it falls back automatically and silently, so passing the flag
against a target that doesn't echo the header back changes nothing.

```bash
waftest bypass --target https://ci-modsec.internal/ --authorize \
    --adaptive-budget 40 --target-modsecurity --anomaly-header X-WAF-Anomaly-Score
```

### 3.4 Balanced accuracy, named explicitly

Fastly's open-source **WAF Efficacy Framework**
([fastly.com/blog/the-waf-efficacy-framework](https://www.fastly.com/blog/the-waf-efficacy-framework-measuring-the-effectiveness-of-your-waf),
[github.com/fastly/wafefficacy](https://github.com/fastly/wafefficacy))
scores a WAF via **balanced accuracy** (mean of sensitivity and
specificity) specifically because an imbalanced test set can collapse a
naive overall score, and tests every payload across every request
position (URL/body/cookies/headers) and every encoding, not one
canonical payload per vulnerability class.

`score.py`'s `overall` property (`mean(true_positive_rate,
true_negative_rate)`) is mathematically identical to this formula;
`balanced_accuracy` is exposed as an explicit alias property (and in
`score_to_dict`'s JSON output) so the methodology is named and citable
rather than matching it by silent coincidence.

### Related claims investigated and refuted — recorded so they aren't re-proposed

- **Mutation analysis as a direct analogue of code coverage for WAF-rule
  "coverage"**, and **reporting a confidence-interval margin of error
  rather than a bare percentage** for false-negative dashboards (both
  from a USENIX Security 2023 fuzzing paper) — did not survive
  adversarial verification against the source.
- **Ouroboros's proposed FA2RNN continuous-confidence-feedback neural
  enhancement** — did not survive verification.
- **WAPP** ([arXiv:2609.06840](https://arxiv.org/pdf/2609.06840)), a
  framework for *safely* learning positive-security (allowlist) policies
  from live traffic — the paper itself is solid (naive/unfiltered
  live-traffic learning degraded measurably at just 0.2% poisoned
  traffic and broke down entirely at 0.5% on a real Coraza/OWASP CRS
  stack), but waftest has no "auto-learn a legit-traffic baseline"
  feature to retrofit this onto (`legit` replays a user-supplied corpus,
  never learns one). Recorded as a hard constraint if that feature is
  ever proposed: it would need WAPP-style trust-filtering/poisoning
  resistance from day one.

---

## 4. False-positive testing: replaying real traffic

### 4.1 `waftest legit`

OWASP CRS's own documentation states there is no standard false-positive
corpus: *"you would likely need to build your own corpus of legitimate
traffic from your application and replay it"* —
[coreruleset.org](https://coreruleset.org/docs/concepts/false_positives_tuning).
`waftest legit` implements exactly that: verbatim replay of the user's
own real requests.

Supported formats, all auto-detected by file extension/content, no flag
needed:

- Hand-written YAML/JSON (`waftest/legit.py`)
- **Postman v2 collection** export (folders flattened, bodies converted
  automatically)
- **HAR 1.2** (`waftest/har_loader.py`) — hop-by-hop and connection-level
  headers (`Host`, `Content-Length`, `Connection`, HTTP/2 pseudo-headers)
  stripped on import; `postData.text` parsed as JSON when the MIME type
  says so, `postData.params` mapped to form data.
- **OpenAPI 3.x / Swagger 2.0** (`waftest/openapi_loader.py`) — builds
  one concrete, schema-valid request per operation: path parameters
  substituted with example/type-driven dummy values, a type-driven dummy
  JSON body built recursively from the request-body schema, placeholder
  auth headers synthesized from any declared `securitySchemes` so an
  unauthenticated 401 never masquerades as a WAF block (§4.3). This is
  deliberately narrower than schema *fuzzing* tools like Schemathesis —
  it answers "does the WAF block my documented, legitimate surface?",
  not "find a malformed-input bug" (the attack corpus + mutation engine
  already do that, far more thoroughly than naive schema fuzzing would).
- **Excel `.xlsx`** API inventory (`waftest/excel_loader.py`) — flexible,
  case/punctuation-insensitive column names (`name`, `method`, `url`,
  `headers`, `body`/`json`, `description`); only `url` is required.

The false-positive corpus itself (used when no real traffic is supplied)
spans ~294 payloads across `benign.yaml`, `benign_api.yaml` (JSON/
GraphQL/XML/SOAP/multipart shapes), `benign_unicode.yaml` (scripts/emoji/
NFC-NFD edge cases), and `benign_web.yaml` (redirects/real UAs/cookies/
JWT-shaped tokens).

### 4.2 Confirmed vs. ambiguous false positives

**Problem:** a `PATCH /api/v1/users/me` request reported as a "false
positive" because the target returned `501 Not Implemented` — correctly
"blocked" by the default signature, but **not a WAF finding**: the WAF
never saw that request, the backend simply doesn't support the method.
Reporting that as a WAF false positive sends the wrong bug to the wrong
team.

**Fix:** `classify.block_confidence(resp, sig)` returns `"high"` when
there is real, content-based evidence of a WAF decision (a learned/known
body marker matched, or a connection reset) and `"low"` when the only
evidence is a status code that is commonly an unrelated
application/transport condition: `400, 404, 405, 415, 422, 501` (wrong
method, routing miss, validation error, not-implemented). A bare `403`
(or any status outside that ambiguous set) stays `"high"`.

`legit.LegitResult` carries this as `confidence`, with
`is_confirmed_false_positive` / `is_ambiguous_false_positive`
properties; `LegitRun.confirmed_false_positives` /
`.ambiguous_false_positives` aggregate the split. CLI, JSON, and HTML
reports all show the split instead of one undifferentiated count.

### 4.3 Structural vs. value-specific false-positive diagnosis

`legit` tells you a real request got blocked and whether that's a
confident or ambiguous signal — but not **why**, and the fix differs
completely depending on the answer: if the request's *shape* is the
trigger (a field name, nesting depth, body size), the fix is a WAF
*rule* change that will hit every other real user with that field, not
just the recorded request; if one particular *value's content* happens
to resemble an attack pattern, that's narrower and possibly not a WAF
problem at all.

`legit.py`'s `_perturbed_variant()`: for any confirmed false positive
with a JSON or form body, builds a structurally-identical sibling request
whose every leaf value's content is *replaced* (not appended to) with
inert filler text of the same length, then re-sends it. If it also
blocks, the content wasn't the trigger (`"structural"`); if it passes,
the original content was (`"value-specific"`). Surfaced as `fp_class` on
`LegitResult`, aggregated as `LegitRun.structural_false_positives` /
`.value_specific_false_positives`.

This is a heuristic, not a guaranteed-correct classifier: a WAF with
*both* a content rule and a shape rule on the same field would still
retest as "structural" even though the content rule also mattered, since
either one alone is enough to block the retest.

---

## 5. HTTP Parameter Pollution (HPP)

2026 reporting on an ASP.NET-style XSS bypass found that splitting a
payload across **repeated query parameters** defeated managed WAF
rulesets at rising rates as the split got more aggressive — from ~17.6%
for a naive split up to ~70.6% for the most aggressive variant — against
AWS WAF's Managed ruleset, Cyber Security Cloud, and F5; Google Cloud
Armor resisted in that test, Azure WAF fell to a related escaped-
backslash variant
([cybersecuritynews.com](https://cybersecuritynews.com/wafs-protection-bypassed/)).
An Ethiack 2026 study separately found **17.6%-70.6%** bypass rates
across 17 real WAF configurations for the same mechanism (the
per-vendor breakdown in that study did not survive verification and is
not cited here — only the aggregate range and mechanism are confirmed).

The mechanism: different backend stacks reassemble duplicate parameters
differently — ASP.NET's `HttpUtility.ParseQueryString()` comma-joins
them (`q=1'&q=alert(1)&q='2` becomes `1',alert(1),'2`, reassembling into
executable JS via the comma operator), Node/Express/PHP and others
produce an array — so a WAF that inspects each occurrence in isolation
never sees the complete, reassembled payload the backend actually
processes. The ASP.NET-specific server-side comma-join behavior itself
isn't separately modeled (that's server-side reassembly this black-box
tool has no way to force either way); sending a more aggressive split and
observing whether more bypasses result already captures the actionable
part of the finding for a black-box tester.

**Implemented:** `query_hpp` (2-way split) and `query_hpp_triple` (3-way
split, since bypass rates climbed with more aggressive splitting) —
available everywhere `--points` is accepted.

```bash
waftest bypass --target https://app.example.com/ --points query_hpp_triple --authorize
```

---

## 6. JSON and multipart parsing discrepancies

### 6.1 WAFFLED

**Akhavani et al., *WAFFLED: Exploiting Parsing Discrepancies to Bypass
Web Application Firewalls*** (ACSAC 2025) —
[arXiv:2503.10846](https://arxiv.org/html/2503.10846v1), tool:
[github.com/sa-akhavani/waffled](https://github.com/sa-akhavani/waffled).
Fuzzed JSON body formatting and nested structures across AWS, Azure,
Google Cloud Armor, Cloudflare, and ModSecurity, confirming **1,207
bypasses** rooted in JSON-parsing discrepancies between the WAF and the
backend (not evenly distributed: AWS WAF had **zero** successful
bypasses in that study's own Table 1). The authors reported all of them
to the affected vendors, who have since mitigated most — expect this
specific technique's live hit rate to be lower today than in the paper,
which is exactly why it's worth re-testing your own stack rather than
trusting the paper's numbers. (A related in-the-wild statistic from the
same paper — ">90% of websites accept multipart/form-data and
x-www-form-urlencoded interchangeably" — rests on a small, non-random
convenience sample and should not be cited as a rigorous general
statistic; the *mechanism* is real and separately well-supported by the
1,207 confirmed bypasses.)

**Implemented, directly grounded:**
- `json_dupkey` — a raw (not `httpx`-serialized, since Python dicts can't
  hold duplicate keys) JSON body with the target parameter appearing
  twice: `{"q": "ok", "q": "<payload>"}`. Most JSON parsers pick either
  the first or last occurrence of a repeated key; WAF vs. backend don't
  always agree on which.

**Implemented, original synthesis from the paper's named mutation
categories (not literal reproductions — the paper's own grammar rules
weren't available, only its category names):**
- `multipart_boundary_trailing` — declares the multipart boundary as a
  quoted value with trailing whitespace *inside* the quotes; the body's
  actual delimiter lines omit that whitespace. A parser that trims
  before comparing still finds the parts; one requiring an exact match
  against the padded declared value does not.
- `multipart_lf_only` — builds the multipart body with bare LF line
  endings instead of RFC-2046-mandated CRLF; a parser strict about CRLF
  can fail to locate the parts at all (several lenient parsers, including
  Python's own `email`/`cgi` modules, accept bare LF).
- `multipart_content_disposition_dup` — two `Content-Disposition`
  headers on the same part with different `name=` values; a parser
  honoring the first occurrence binds a different field name than one
  honoring the last.
- `json_unicode_escape_key` — a JSON object key written entirely as
  `\uXXXX` escapes (every character, not just the non-ASCII ones
  `json.dumps` would normally escape); a lightweight/regex-based JSON
  key-name scanner may never fully unescape `\u` sequences in a key
  position, while any RFC-8259-compliant backend parser decodes them
  identically to values. Correctly encodes astral (non-BMP) characters
  as UTF-16 surrogate pairs.

### 6.2 WAF Manis — protocol-level evasion taxonomy

**Wang, Chen, Jiang, Guo, Liu, Zhang, Duan (Tsinghua University /
Zhongguancun Laboratory / Fuzhou University), *"Break the Wall from
Bottom: Automated Discovery of Protocol-Level Evasion Vulnerabilities in
Web Application Firewalls"*, IEEE Symposium on Security and Privacy
2024**, DOI 10.1109/SP54263.2024.00129 (also presented Black Hat USA
2024). Paper: [eki.im/assets/paper/wafmanis-paper.pdf](https://eki.im/assets/paper/wafmanis-paper.pdf);
tool: [github.com/EkiXu/WAFManis](https://github.com/EkiXu/WAFManis);
CVE-2023-38199 (ModSecurity/CRS).

Combines white-box fuzzing (code coverage on open-source backend
frameworks) with black-box testing (14 WAFs: 8 commercial, 6
open-source) across 20 backend frameworks, finding 311 protocol-level
evasion cases — all independently disclosed/vendor-acknowledged with bug
bounties paid (Alibaba, Huawei, Cloudflare). Critically, two prior
state-of-the-art WAF testing tools (xwaf/SQLmap-wrapper, WAFNinja)
**failed against all 14 WAFs with zero bypasses** in the same study —
direct evidence that payload-obfuscation-focused tools (the category
most open-source WAF testers, waftest's own mutation-chain engine
included, fall into) are structurally blind to this evasion class, which
targets HTTP *parsing*, not payload syntax.

The paper's taxonomy — three root causes, each with concrete named
examples tied to specific vendors — maps onto implemented injection
points in `http_engine.py`:

1. **Parameter Type Confusion**
   - *Multiple Content-Type Headers*: duplicate/conflicting Content-Type
     headers on one request → `header_dup_content_type`
   - *Content-Type Variant*: non-standard MIME subtype (e.g.
     `application/x-a-json`) → `content_type_variant`
2. **Malformed Parameter Structure** — multipart boundary tricks; the
   paper's "malformed boundary parameter/separator" variants overlap
   closely enough with the existing `multipart_charset` point that a
   separate one wasn't added.
3. **RFC Support Gap**
   - *RFC 2231 Support* (bypassed Huawei Cloud WAF): boundary declared
     via RFC 2231 extended-parameter encoding (`boundary*=us-ascii''value`)
     instead of plain `boundary=value` → `multipart_boundary_rfc2231`
   - *Deprecated Content-Transfer-Encoding Header* (bypassed Google
     Cloud Armor, Fortinet, Azure): body encoded quoted-printable →
     `body_quoted_printable`
   - *Charset Support* (bypassed Microsoft Azure WAF against Django):
     `charset=utf-7` declared on an `application/x-www-form-urlencoded`
     body, with the actual dangerous characters RFC-2152 shift-encoded
     (`+ADw-script+AD4-`) → `body_charset_utf7_urlencoded`. Implementation
     note: CPython's built-in `str.encode("utf-7")` treats `<`/`>` as
     RFC-2152 "direct" (pass-through) characters and does not
     shift-encode them, which would silently defeat this technique — a
     custom `_force_utf7()` helper shift-encodes a small explicit set of
     dangerous characters (`<>"'&;`) regardless of Python's permissive
     default.

Calibration note: the paper's own Table 2 shows evasion coverage was not
uniform — ModSecurity and Naxsi were affected on only 2/20 frameworks
each, while Cloudflare, Fortinet, Huawei, Alibaba, Barracuda, WAFbrain,
and HiHTTPs were affected on 20/20. These are 2022–2023-vintage
findings (published 2024), largely remediated by vendors since — the
value of re-implementing them is re-testing whether a specific, possibly
un-upgraded or custom-tuned deployment still has the gap, not an
assumption that today's patched vendor WAFs remain vulnerable.

### 6.3 Disclosed-CVE findings

- **CVE-2026-21876 (ModSecurity CRS, fixed in 4.22.0/3.3.8).** Rule
  922110 checks the charset declared in each multipart part's own
  Content-Type, but a capture-variable bug let one part declare a
  non-whitelisted charset (e.g. `UTF-7`) and slip through. → `multipart_charset`.
  Worth re-testing even on a patched CRS: whether a specific deployment
  validates charset on *every* multipart part, not just the first, is
  deployment-specific, not just version-specific (custom rule tuning can
  reopen a fixed class of bug).
  [coreruleset.org advisory](https://coreruleset.org/20260106/cve-2026-21876-critical-multipart-charset-bypass-fixed-in-crs-4.22.0-and-3.3.8/)
- **Imperva Cloud WAF — gzip Content-Encoding bypass** (Bishop Fox). A
  WAF that inspects the request body as received, without transparently
  decompressing a `Content-Encoding: gzip` body, never sees the
  plaintext payload while a normal backend/CDN that does decompress
  transparently receives it in full. → `body_gzip`.
  [Bishop Fox](https://bishopfox.com/blog/imperva-eliminates-critical-exposure)
- **Multipart boundary/charset parser differentials** (Vercel WAF,
  Ptsecurity; Rack, PT-2026-29925). Duplicate `boundary=` parameters in
  one Content-Type header, non-UTF-8 bytes in multipart headers, and
  `charset=utf16le`/similar inside a part — Rack takes the *last*
  duplicate boundary parameter while an upstream WAF may take the
  *first*, so content that passes inspection under one boundary gets
  parsed under the other by the backend. `multipart_charset` covers the
  charset half of this; duplicate-boundary handling is a close relative
  worth adding if a specific target is known to run Rack/Sinatra/Rails
  behind a WAF.
  [Ptsecurity — Vercel WAF parser differential](https://dbugs.ptsecurity.com/news/examples-of-bypassing-the-vercel-waf-via-parser-differential-20260513);
  [Ptsecurity — Rack PT-2026-29925](https://dbugs.ptsecurity.com/vulnerability/PT-2026-29925)
- **CVE-2026-104269 / GHSA-5pww-8rfg-9crf** (ModSecurity/libmodsecurity,
  fixed 3.0.17, CVSS 8.6): CRS rules 920120/922100/922110 only inspect
  the plain `Content-Disposition: filename=` parameter, never the RFC
  2231 `filename*=` extended form — sending both (`filename=safe.jpg;
  filename*=UTF-8''shell.php`) with an image Content-Type lets CRS see
  only the safe extension while an RFC-compliant backend (Go/Python/
  Node/Java, **not** PHP) saves the dangerous filename. →
  `multipart_filename_rfc2231`.
- **CVE-2026-52747** (libmodsecurity, fixed 3.0.16): the multipart
  parser silently strips embedded CR/CRLF from non-file form-field
  values before populating ARGS/ARGS_POST, so a CRLF-dependent payload
  carried in a multipart field evades any CRS rule relying on that line
  break to match. → `multipart_crlf_nonfile`.
- **CVE-2026-129869** (SamWaf, CWE-807): `WafEngine.ServeHTTP`
  unconditionally skips inspecting a request body that uses chunked
  Transfer-Encoding (or is ≥2048 bytes), letting it reach the backend
  uninspected. → `body_chunked` (see §7 for the oversized-body family
  this sits alongside).
- **Cloudflare ACME-validation WAF bypass** (FearsOff, via Cloudflare's
  bug bounty). A logic bypass specific to Cloudflare's certificate-
  validation flow, not a general payload-level technique — noted for
  completeness, not implementable as a generic injection point.
  [The Register](https://www.theregister.com/2026/01/20/cloudflare_fixes_acme_validation/)
- **Historical precedent: JSON Content-Type SQLi bypass** (Claroty/Team82,
  Dec 2022). A regex-based WAF rule matched on `Content-Type:
  application/json` literally, without normalizing case or parameters,
  so `application/json; charset=utf-8` slipped past the check entirely
  on several major vendors at the time — the historical precedent for
  why waftest tests `body_json`/`json_dupkey`/`multipart_charset` as
  distinct points rather than assuming "one JSON test covers JSON."

---

## 7. Oversized-body and chunked-encoding bypasses

Every major cloud WAF inspects only a size-limited *prefix* of the
request body, not the whole thing — documented by the vendors
themselves, with independent bypass write-ups:

| WAF | Documented inspection cutoff | Source |
|---|---|---|
| **AWS WAF** | Hard 8 KiB limit on ALB/AppSync (not configurable there); 16 KiB default, configurable up to 64 KiB, on CloudFront/API Gateway/Cognito/App Runner/Verified Access | [AWS WAF docs](https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html) |
| **Google Cloud Armor** | 64 KiB default, configurable **down** to 8/16/32/48 KiB (never up) — many real deployments still run at 8 KiB | [Cloud Armor docs](https://docs.cloud.google.com/armor/docs/content-parsing); [Kloudle via PortSwigger Daily Swig](https://portswigger.net/daily-swig/google-waf-bypassed-via-oversized-post-requests); [0xcriminal writeup](https://0xcriminal.gitbook.io/fdmyvkhtguuyb/waf-bypasses-in-aws-and-google-cloud-demo/google-cloud-waf/google-cloud-waf-8kb-size-bypass) |
| **Cloudflare** | Historically 8 KiB (free) / 128 KiB (Enterprise); trending toward 1 MiB on paid/enterprise zones per Cloudflare's own changelog | [Cloudflare changelog](https://developers.cloudflare.com/changelog/2025-12-05-waf-max-payload-size-change/); [Black Hills InfoSec](https://www.blackhillsinfosec.com/?p=35915); [Quarkslab](https://blog.quarkslab.com/in-waf-we-should-not-trust.html) |

Check Point's WAF Comparison Project (vendor-run, treat with the
appropriate grain of salt) specifically calls out padding-based evasion
as a live class: it reports F5, Cloudflare, and Fortinet defaulting to
**fail-open** on oversized bodies, with a headline Cloudflare detection
rate of 63.46% against its padded-RCE dataset.
[Check Point blog](https://blog.checkpoint.com/securing-the-cloud/waf-security-test-results-2026-why-prevention-first-matters-more-than-ever/)

Cross-vendor corroboration of the same "skip inspection above a
size/encoding threshold" pattern: Oracle Cloud WAF's explicit
oversized-body allow/block policy choice.

**Implemented:**
- `oversize_pad_8kb` / `_16kb` / `_32kb` / `_64kb` / `_128kb` / `_1mb` —
  pads the body with junk bytes so the real payload starts past that
  exact documented cutoff. Opt-in via `--oversize` on `bypass`/`scan`,
  deliberately **not** combined with the rest of a category's
  transforms or with each other — a ~1 MiB probe should never silently
  multiply into a combinatorial explosion. Survives a tight
  `--max-chains` cap rather than being truncated away.
- `body_chunked` (CVE-2026-129869, above) — sends the payload via a real
  `Transfer-Encoding: chunked` body (passing an *iterable*, rather than
  raw bytes, as httpx's `content=` makes it send genuine chunked framing
  and omit `Content-Length` entirely — exactly the signal the disclosed
  bug skips inspection on). A reusable `_ChunkedBody` iterable makes
  this safe to use on `Engine`'s retry path (a fresh generator per
  `iter()` call, not a one-shot generator that would ship an empty body
  on retry).

```bash
# Does this Cloud Armor / AWS WAF / Cloudflare deployment inspect the whole
# body, or only a size-limited prefix?
waftest bypass --target https://api.example.com/v1/search --param q \
    --category sqli --points body_json --oversize --limit 5 --authorize
```

A bypass found via an `oversize_pad_*kb` or `body_chunked` chain tells
you exactly which documented cutoff/mechanism the deployment is using —
directly actionable for the WAF owner (e.g. "raise Cloud Armor's
`requestBodyInspectionSize` to the max, or add a size-based deny rule
ahead of content rules").

---

## 8. HTTP/1.1 desync (request-smuggling) detection

James Kettle's *"HTTP/1.1 Must Die: The Desync Endgame"* (Black Hat USA
2025) and *"HTTP Terminator"* (2026) describe desync as a
**protocol-structural flaw, not a bug list** — new classes are still
being found, and desync is "still extremely prevalent, especially where
systems quietly downgrade HTTP/2 to HTTP/1.1 behind the scenes."
[portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die),
[portswigger.net/research/http-terminator](https://portswigger.net/research/http-terminator).

`waftest desync` implements the **timing-based** technique (the safest
documented method): each probe is one ambiguous request — conflicting
`Content-Length`/`Transfer-Encoding` framing — sent on its own fresh
connection that waftest closes itself immediately after. CL.TE, TE.CL,
and three TE.TE header-obfuscation variants (duplicate header,
space-before-colon, tab-before-value) are covered. If the front-end and
backend disagree about where a request ends, one of them hangs waiting
for bytes that will never come — that hang, timed against a normal
baseline request, is the only signal this command looks for.

**Deliberately not implemented: the "canary" second-request technique**
that would *confirm* exploitability by sending a second request on the
same connection to see if it gets a mismatched response. That proves
exploitability, but does so by leaving smuggled bytes sitting on a
connection that, in a shared front-end-to-backend connection pool, could
attach themselves to a *different, real user's* next request.
Timing-only detection never does that: at worst, the backend waits a
few seconds for a request that is entirely waftest's own, then it closes
it. A suspicious result is a signal to escalate to a formal pentest
engagement, not something this tool tries to confirm further.

```bash
waftest desync --target https://app.example.com/ --authorize \
    --i-understand-the-desync-risk --html desync.html --json desync.json
```

`scan --desync` runs this as an optional phase of a combined scan, with
its own separate `--i-understand-the-desync-risk` acknowledgement
(required together with `--desync`) — kept distinct from `scan`'s single
`--authorize` because a true positive here, unlike every other `scan`
phase, can affect other users' traffic, not just the single request/
response waftest sends.

### Deferred protocol-level desync classes

- **HTTP/2-to-HTTP/1.1 downgrade smuggling (H2.CL/H2.TE).** PortSwigger
  research ([portswigger.net/research/http2](https://portswigger.net/research/http2))
  documents real-world cases: every site behind Imperva's Cloud WAF was
  vulnerable to H2.TE desync, AWS ALB to H2.TE via a forbidden
  Transfer-Encoding header, Netflix's Zuul/Netty stack to H2.CL
  (CVE-2021-21295, since patched). `waftest/desync.py` is explicitly
  HTTP/1.1-only (raw-socket CL.TE/TE.CL/TE.TE) — HTTP/2 frame-level
  desync requires a client capable of constructing malformed/under-the-
  spec frames, which most Python HTTP/2 libraries (including httpx's h2
  support) don't expose. A real engineering lift, not a quick addition.
- **HTTP/3 (QUIC) desync.** CVE-2026-33555 (HAProxy 2.6-3.3.5, fixed
  3.3.6): a QUIC fast-path treats a standalone STREAM frame with the FIN
  bit and an empty buffer as a complete request without checking it
  against a previously declared Content-Length, desyncing HAProxy from
  the backend. waftest has no QUIC/HTTP-3 support at all (httpx itself
  has no QUIC transport) — would need a QUIC-capable client library
  (e.g. `aioquic`), a new dependency and a new protocol layer.
- **0.CL / Expect-header desync (investigated, not implemented).**
  Kettle's Black Hat USA 2025 research describes 0.CL desync, reachable
  via a request declaring a body (`Content-Length`) together with an
  `Expect: 100-continue` header where the body is then withheld — a
  real-world Akamai CDN variant was formally assigned CVE-2025-32094. A
  timing-probe implementation attempt, mirroring the CL.TE/TE.CL/TE.TE
  pattern, was built and tested against a local ordinary single-process
  HTTP server with no front-end/backend split at all: it hung for the
  mundane reason that it was promised 6 bytes of body and received none
  — which *any* honest, non-vulnerable single server does. Unlike
  CL.TE/TE.CL/TE.TE (where a lone server picks one interpretation of
  conflicting headers and resolves quickly either way), withholding a
  promised body with no second request on the connection isn't actually
  testing a front-end/backend *disagreement* — it's indistinguishable
  from sending an incomplete request, a real false-positive class. The
  underlying reason 0.CL doesn't reduce to a safe timing-only probe the
  way CL.TE/TE.CL/TE.TE do: Kettle's own research found 0.CL needed a
  server-side "early-response gadget" (e.g. IIS's reserved `/con`
  pseudo-file) specifically because it's otherwise hard to detect, and
  found no known generic gadget for Apache — meaning even the
  gadget-based approach isn't black-box-generalizable. A safe signal
  here would require either a canary/second-request technique (which
  this module refuses on safety grounds — risk to a shared connection
  pool's other users) or a stack-specific early-response gadget, not
  generalizable per the paper's own findings. Left unimplemented rather
  than shipped with a known false-positive class.
- **A dedicated Upgrade-header desync test case**, prompted by
  CVE-2026-2833 (Cloudflare Pingora proxy, CVSS 9.3: the proxy forwards
  bytes to the backend before a protocol-switch is accepted, letting
  them be read as a separate request; fixed in pingora-core 0.8.0;
  [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-2833),
  [Cloudflare](https://blog.cloudflare.com/pingora-oss-smuggling-vulnerabilities))
  — the CVE itself is real, but the specific recommendation that this
  warrants a *dedicated* new test case, distinct from the existing
  CL.TE/TE.CL/TE.TE coverage, did not survive adversarial verification;
  narrow applicability (Pingora-based proxies specifically) is the
  likely reason.

---

## 9. TLS/JA3-JA4 fingerprint impersonation (`--impersonate`)

Modern bot-management WAFs increasingly gate on the TLS `ClientHello`
fingerprint (JA3, and now JA4 since Chromium's 2023 extension-order
shuffle broke JA3's assumptions) rather than just the `User-Agent`
header. A 2026 paper (Istanbul Technical University,
[arxiv.org/html/2602.09606](https://arxiv.org/html/2602.09606)) trains
gradient-boosted classifiers directly on JA4 fingerprints for bot
detection, and vendors (Cloudflare, Auth0) ship it as a first-class
signal:
[Cloudflare docs](https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/index.md),
[Auth0](https://auth0.com/blog/strengthening-bot-detection-ja4-signals/).
The paper's own limitations section states plainly: rotating
User-Agent/IP alone does **not** change a client's JA4 fingerprint
(computed purely from the TLS Client Hello, sent before any HTTP-layer
byte goes out) — so a `--bot` battery that only varies User-Agent is
fully fingerprintable by a JA4-aware WAF regardless of how many
user-agents it tries. Conversely, TLS-stack-spoofing tools (curl-
impersonate, uTLS-based) *can* bitwise-match a real browser's Client
Hello and defeat JA4 entirely.

**Implemented:** `waftest/tls_engine.py`'s `ImpersonateEngine`, a
drop-in adapter exposing the exact same two-method shape as
`http_engine.Engine` (`.client(base_headers)` as an async context
manager, `.send(client, **req)` → `ResponseRecord`) so every call site
(`bypass.py`, `legit.py`, `score.py`, `calibrate.py`, `fingerprint.py`,
`adaptive.py`) works unmodified — only `cli._make_engine` decides which
engine class to construct, based on whether `--impersonate <browser>`
was passed. Backed by `curl_cffi` (wraps libcurl's BoringSSL build,
which can replicate a specific real browser's TLS fingerprint exactly),
added as a genuinely **optional** dependency
(`pip install waftest[impersonate]`) — not a core dependency, so a
default install is completely unaffected. Missing the optional
dependency degrades to a clear `click.UsageError` naming the install
command, never a crash.

`ImpersonateEngine` disables automatic redirect-following
(`allow_redirects=False`), matching the default engine's
`follow_redirects=False` — curl_cffi's own default (`True`, up to 30
hops) would otherwise silently follow a WAF/CDN redirect-to-challenge-
page, making `classify()`/`block_confidence()` judge a completely
different response than every other engine path, specifically and only
under `--impersonate`.

```bash
waftest bypass --target https://app.example.com/ --authorize --impersonate chrome124
```

Most useful combined with `--bot`: a block can be told apart as "blocked
by UA string" vs. "blocked despite a legitimate browser TLS fingerprint
— likely blocking on UA/behavior, not TLS" — but the flag isn't
restricted to `--bot` only, since JA4 affects every request on the
connection regardless of injection point.

**Open question, not yet pursued:** whether a lightweight, authorized
way exists to vary TLS Client Hello parameters (via a controlled uTLS/
curl-impersonate integration) to *measure* JA4-based detection coverage,
without fully impersonating one specific real user's fingerprint.

---

## 10. GraphQL-specific evasion

Batched queries defeat per-request rate limits because they arrive as a
single HTTP request (confirmed via Invicti/Strobes 2026 guidance); the
`graphql.yaml` corpus already has batching/aliasing/nested payloads.
Signature WAFs match substrings the GraphQL grammar doesn't care about
(whitespace, aliases); introspection blockers keyed on an exact
`__schema`/`__type` substring are defeated by inserting a harmless
character; several WAAPs inspect only top-level arguments, missing the
same value nested in an `input` object.
[Invicti](https://www.invicti.com/blog/web-security/graphql-security-testing-checklist),
[dev.to](https://dev.to/falconsedge68483/graphql-security-what-waaps-miss-and-how-to-fix-it-1gnj).

**Implemented:** transforms `graphql_whitespace_vary`,
`graphql_alias_wrap`, `graphql_introspection_bypass_char`,
`graphql_nested_relocate`.

**Not yet covered:**
- `@defer`/`@stream` directive abuse to hide sensitive fields from naive
  complexity calculators, and measuring actual resolver-timing
  amplification (currently only block/pass is checked, not response
  latency as a cost signal — a `--timing` mode recording `elapsed_ms`
  per payload, already captured in `ResponseRecord` but currently
  discarded in aggregation, would be a cheap DoS-amplification signal
  distinct from WAF pass/block).
- Alias-batching to split a malicious query across sub-queries, and
  introspection-derived schema abuse beyond the existing static corpus —
  no verified research claim on this specific angle has survived
  adversarial verification as of this writing; recorded as an open
  question, not a refuted claim, since a future search angle could still
  find something here.

---

## 11. Origin-IP exposure check (`origin-check`)

For any CDN-fronted WAF (Cloudflare chief among them), an attacker who
discovers the origin server's real IP address can simply connect to it
directly, skipping the WAF entirely — no payload mutation needed.
Published research describes this as common: one widely-cited analysis
found roughly 60-70% of studied domains leaked their origin IP (via DNS
history, "ftp"/other subdomains resolving differently, certificate-
transparency logs, or SPF/MX records), and even Cloudflare's own
Authenticated Origin Pulls doesn't help once the IP is known.
[APNIC](https://blog.apnic.net/2022/05/19/bypassing-cdn-waf-with-alternate-domain-routing/),
[Wordfence](https://www.wordfence.com/?p=15654),
[Intigriti](https://www.intigriti.com/researchers/blog/hacking-tools/identifying-servers-origin-ip),
[Medium — Leveraging Cloudflare's Authenticated Origin Pulls](https://medium.com/@ss23/leveraging-cloudflares-authenticated-origin-pulls-for-pentesting-565c562ef1bb).

This has a **different trust model** than the rest of waftest: passive
OSINT against third-party infrastructure the target doesn't control,
plus active requests to candidate IPs that might not belong to the
target's owner if a guess is wrong. Gated behind its own explicit
consent flag (`--i-understand-origin-check-risk`), never folded into
`scan`'s combined battery:

- **Passive discovery** (`waftest/origin_check.py:discover_candidate_ips`):
  queries crt.sh's free certificate-transparency JSON API for hostnames
  ever issued a cert under the target's domain, adds a small static
  wordlist of common origin-exposing subdomains (`direct`, `origin`,
  `ftp`, `staging`, …), resolves each via plain DNS, and excludes any IP
  identical to the target's own currently-resolved IP. A query to crt.sh
  — a third-party service — is never a request to the target itself.
  Fails soft: any crt.sh/DNS error just means fewer candidates.
- **User-supplied candidates** (`--candidate-ip`, repeatable, accepts
  `ip` or `ip:port`) — the same "bring your own real intelligence"
  philosophy as `legit --file`: waftest doesn't call paid third-party
  OSINT APIs (SecurityTrails/Shodan/Censys) on anyone's behalf.
- **Active verification**: sends one plain HTTP request directly to each
  candidate IP with the real target's `Host:` header forced, then scores
  resemblance to the real target's own response — page similarity via
  `difflib.SequenceMatcher` (80% weight) and header-value match ratio,
  excluding volatile headers like `Date`/`Content-Length`/request-ID
  headers (20% weight).

**v1 scope, documented not hidden:** this is a reduced form of a
researched origin-verification methodology's page/TLS-cert/header
weighting; without a TLS-certificate-match component (overriding TLS
SNI independently of the connection target needs a custom
transport/raw-socket TLS wrapping, the same technique `desync.py` uses
for its own probes), it re-weights over just the two checks this version
performs rather than silently losing a fifth of the formula. HTTP-only:
an origin reachable only over HTTPS is not detected by this version.

```bash
waftest origin-check --target https://app.example.com/ --authorize \
    --i-understand-origin-check-risk --html origin.html --json origin.json

# Or test only your own OSINT results
waftest origin-check --target https://app.example.com/ --candidate-ip 203.0.113.5 \
    --no-discover --authorize --i-understand-origin-check-risk
```

---

## 12. Path-override and trust-boundary bypasses (any reverse-proxy stack)

The single most broadly-applicable gap: **any** modern app sits behind
at least one reverse proxy, CDN, or API gateway that a WAF also sits in
front of, and these layers often honor headers meant for internal
routing that a front-end WAF never re-validates against the literal
request it inspected.

- **`X-Original-URL` / `X-Rewrite-URL` path override.** Several
  frameworks and middlewares (notably older Ruby/Rails/Symfony stacks,
  and various dev-proxy setups) let one of these headers silently
  override the effective request path. A WAF rule that blocks `/admin`
  in the literal URL never sees `GET /` with `X-Original-URL: /admin`.
  [HackTricks — Proxy/WAF Protections Bypass](https://book.hacktricks.xyz/pentesting-web/proxy-waf-protections-bypass).
  → `header_x_original_url`, `header_x_rewrite_url`.
- **`X-Forwarded-Host` virtual-host confusion.** OWASP WSTG and
  PortSwigger both document apps/gateways that trust a claimed
  "original" Host from this header for routing or security decisions
  without re-validating it, while a WAF's own Host-based rule only ever
  inspects the real Host header.
  [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection);
  [PortSwigger](https://portswigger.net/web-security/host-header).
  → `header_x_forwarded_host`.
- **Trust-boundary IP spoofing.** Independently documented across
  multiple real advisories (go-chi's RealIP middleware
  GHSA-rjr7-jggh-pgcp, 1Panel's IP-allowlist bypass, F5's "Security Rule
  Zero" post): many apps/WAFs relax rules for traffic claiming to be
  internal via `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`,
  `True-Client-IP`, or `X-Originating-IP`, without checking those claims
  against the actual TCP peer.
  [GHSA-rjr7-jggh-pgcp](https://scout.docker.com/vulnerabilities/id/GHSA-rjr7-jggh-pgcp/my-images);
  [F5 — Security Rule Zero](https://www.f5.com/company/blog/security-rule-zero-a-warning-about-x-forwarded-for).
  → cross-cutting flag `--spoof-internal-ip` (on `bypass` and `scan`)
  adds all five headers (`127.0.0.1`) to every request in the run, so
  results can be diffed against a plain run of the same target.

Architectural lineage, cited for context even where not directly
implementable as a generic injection point: Orange Tsai, *"Breaking
Parser Logic: Take Your Path Normalization Off and Pop 0-Days Out"*
(Black Hat USA 2018); devco.re, *"Confusion Attacks: Exploiting Hidden
Semantic Ambiguity in Apache HTTP Server"* (2024, CVE-2024-38475/38474).

---

## 13. Platform fingerprinting (cloud WAFs, edge/gateway/serverless)

`fingerprint.py` identifies the WAF/edge platform in front of a target:

- **Cloudflare** — `cf-mitigated`, `__cf_bm`, and block-page wording.
- **AWS WAF / CloudFront** — `x-amzn-waf-action` and block-page phrases.
- **Google Cloud Armor** — Cloud Armor itself adds no distinctive
  header (it's enforced at Google Front End, the same edge layer behind
  most Google Cloud HTTP(S) load balancers), so the signature keys on
  GFE's own `Server: Google Frontend` header, `X-Cloud-Trace-Context`,
  and Cloud Armor's block-page wording — the same approach
  [Google's own security policy overview](https://cloud.google.com/armor/docs/security-policy-overview)
  describes for identifying a Cloud-Armor-fronted target.

A separate `PLATFORM_SIGNATURES` table and `platforms` field on
`Fingerprint` cover modern edge/gateway/serverless platforms that aren't
a "WAF" in the classic sense — Vercel, Netlify, Fastly Compute, AWS API
Gateway/Lambda, Kong, Apigee, Envoy/Istio mesh ingress, Google Cloud
Run/Functions — each with its own body-inspection and protocol quirks.
Kept deliberately apart from the WAF-vendor `detected` field: a platform
match is informational context (what's in front of this app), never
mistaken for "this is the WAF."

**Not implemented (insufficiently sourced for a generic technique):**

- **gRPC/HTTP-2-native blind spots.** Vendor blogs argue WAFs see
  HTTP/2 frames, not gRPC payloads, without the service's `.proto` IDL
  loaded — plausible, consistent with the HTTP/2 desync gap (§8), but
  the only sourcing found is vendor marketing, not independently
  verified research or a disclosed CVE. Would need a real protobuf/gRPC
  client implementation to test properly.
- **WebSocket post-upgrade frame-level blind spots.** Similarly
  vendor-blog-sourced and architecturally different from this tool's
  single-request mutation model (it's about what happens to frames
  *after* the HTTP Upgrade handshake, not a mutable request payload).
  A narrower, confirmed variant — excluding requests from WAF inspection
  based on `Connection`/`Upgrade` header values, a common real-time-
  traffic passthrough workaround — is confirmed by a caddy-waf
  maintainer's own GitHub issue
  ([github.com/fabriziosalmi/caddy-waf/issues/281](https://github.com/fabriziosalmi/caddy-waf/issues/281)):
  those headers are entirely client-controlled, so any client can set
  them on an ordinary request to skip inspection on that route. →
  `header_websocket_upgrade` (sends `Connection: Upgrade`/
  `Upgrade: websocket` on an ordinary, non-WebSocket request). Deeper
  post-upgrade frame-level inspection-gap claims about the same project
  did not survive verification and are not implemented.
- **Kubernetes Gateway API / service-mesh-specific rule gaps.** WAF
  support varies across Ingress/Gateway-API implementations, but this is
  a deployment-topology fact to know when interpreting results (the
  platform fingerprinting above addresses "what's in front of this
  app"), not a new payload technique to encode.

---

## 14. Original-synthesis bypass hypotheses — explicitly unverified

Genuinely original combinations, clearly labeled as **unverified
hypotheses worth testing**, not confirmed findings.

### `body_gzip_mismatch`

Extends the documented, disclosed Imperva gzip-`Content-Encoding` bypass
(§6.3's `body_gzip`, which sends a *real* gzip body) one step further:
here the header *lies* — `Content-Encoding: gzip` is declared, but the
body is sent as plain, uncompressed bytes. Hypothesis: a WAF that tries
to decompress before inspecting, and treats a decompression failure as
fail-open (pass the body through uninspected rather than blocking
outright), creates the same blind spot as the real-gzip case without
requiring the WAF to mishandle anything actually valid. Not itself
documented anywhere found in research — test it on your own targets;
don't treat a bypass here as confirming the hypothesis generalizes.

### `header_method_override`

Combines two independently mundane facts not otherwise seen combined in
one source: (1) many WAF rule sets apply body-inspection rules mainly to
methods conventionally expected to carry state-changing payloads
(POST/PUT/PATCH/DELETE), lightly inspecting or skipping GET bodies as a
performance assumption; (2) widely-deployed method-override middleware
(common across Rails, many Node frameworks, and API gateways) honors
`X-HTTP-Method-Override` / `X-Method-Override` to let the backend treat
a literal GET as a POST. Sending a literal GET (light/no body
inspection) with the override header claiming POST (backend processes
the body as a state-changing POST) is a plausible, cheap-to-test
combination — an unverified hypothesis, not a confirmed technique.

---

## 15. Multiple targets and credential sets in one run

Vendor scanning-architecture docs (Cloudflare's vulnerability scanner,
Tenable, Black Duck) converge on the same pattern for testing many
targets/identities: credentials live in one place, are merged
per-target (never shared across targets), and some checks (e.g. BOLA)
explicitly need *multiple* credential sets against the *same* target to
compare behavior between identities.

`waftest/targets.py` defines a `TargetSpec` and `load_targets()` reading
a YAML/JSON file of `{name, target, auth, headers, legit_file}`
entries — supporting `bearer`, `basic`, `apikey`, and `cookie` auth
types, converted to concrete headers at load time. `scan --targets-file
targets.yaml` runs the full fingerprint → calibrate → score → bypass →
(optional) legit pipeline once per target, then prints a single ranked
comparison table (worst grade first) and writes one combined JSON report
plus one HTML report per target.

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

Use two entries sharing the same `target` with different `auth` (e.g.
two tenant tokens) to compare responses between identities at the same
endpoint — Cloudflare's own API scanner requires two credential sets for
its BOLA check for exactly this reason; a WAF test that only ever uses
one identity can't see an authorization bug at all.

---

## 16. Operational methodology

Beyond individual commands, vendor guidance converges on a *process*:

1. **Count-mode staged rollout, not a single pass/fail run.** AWS's own
   WAF implementation guide: switch new rules to count-only mode first,
   monitor matches without blocking, then promote to block once the
   match pattern looks right — because some false positives only appear
   in production due to QA coverage gaps. → run `waftest legit` against
   staging in `--fail-on-block` CI gating mode *before* promoting a rule
   to block mode in production.
   [AWS — Testing and tuning](https://docs.aws.amazon.com/whitepapers/latest/guidelines-for-implementing-aws-waf/testing-and-tuning.html)
2. **Continuous regression, not a one-time test.** Fastly's WAF test
   harness write-up: rules and the toolchain both change over time, so
   testing has to run continuously. → wire `waftest scan
   --fail-on-bypass --fail-on-block` into CI on every WAF-rule-change
   PR, not just at initial deployment.
   [Fastly](https://www.fastly.com/blog/building-waf-test-harness)
3. **Exclusions as versioned code.** Check Point's guidance: define WAF
   rule exclusions via CLI/IaC rather than a dashboard click, so tuning
   survives a ruleset upgrade. → commit `legit_requests.yaml`/
   `targets.yaml` alongside the WAF's own IaC, so a false positive and
   its fix travel together in the same PR.
4. **Multi-identity testing for authorization bypasses (BOLA/IDOR), not
   just payload testing.** → see §15.
5. **Treat a post-deployment check as compliance evidence, not just an
   engineering artifact.** Microsoft's Azure WAF guidance notes
   post-deployment checks serve as evidence toward standards like
   PCI-DSS. → the `--json`/`--html` reports from every waftest command
   are versioned (tool version in `meta.version`) evidence artifacts —
   keep them, don't just read the console output and discard it.
6. **Document and test a rollback plan before deploying to
   production** (AWS Well-Architected OPS06-BP01) — general
   operational-excellence guidance applied by analogy, not
   WAF-testing-specific. (A related, more specific claim — that AWS
   recommends scoping the *first run of a new scanner* into small
   batches to limit blast radius — is not supported by the source and
   should not be cited as an AWS recommendation.)

---

## 17. Reporting and CI tooling

- **`--methods` sweep.** WAF rule engines routinely apply uneven
  inspection depth per HTTP verb. `bypass --methods
  GET,POST,PUT,PATCH,DELETE` runs the identical category/points/payload
  battery once per method, calibrating the block signature separately
  per method (a WAF's signature can legitimately differ by verb — e.g. a
  `405` on an unsupported verb vs. a real block), and prints a
  comparison table flagging the weakest. `--json`/`--html`/`--sarif`
  switch to a combined report keyed by method when more than one is
  given.
- **`waftest diff`** — reads any report shape the tool produces
  (`bypass`, `scan`, or a `--methods` sweep) and reports which bypasses
  are new since a baseline (a regression), which are resolved, and the
  same for confirmed false positives. Finding identity is deliberately
  `(category, injection point, mutation chain, method)` — not the exact
  payload/sent text, which can shift harmlessly between runs if the
  corpus changes order. `--fail-on-regression` gives a CI gate for
  "after a WAF rule change or app deploy, did anything get worse?"
- **SARIF 2.1.0 output (`--sarif`).** `bypass` and `scan` can write
  findings as SARIF, letting them show up in GitHub code scanning/CI
  security dashboards alongside other tools. `level: "error"` for a raw/
  unmutated miss vs. `level: "warning"` for a mutation-chain bypass.
  Each finding's SARIF `locations[].physicalLocation.artifactLocation.uri`
  points at the finding's own URL, not just the run's single target.
- **Challenge-page / rate-limit tagging (`classify.response_tag`).** A
  scripted client receiving Cloudflare's "Checking your browser..." /
  Akamai Bot Manager / hCaptcha / reCAPTCHA / Turnstile interstitial, or
  a `429`, is tagged alongside the existing BLOCKED/PASSED/UNRESOLVED
  verdict rather than silently misclassified as a plain pass or block —
  additive, so every existing report/test reading the base verdict is
  unaffected.
- **Every finding names the exact endpoint.** `Finding.url` records the
  exact request URL (including query string) for the baseline probe,
  every systematic mutation-chain probe, and the adaptive-search
  fallback; `score.py`'s false-negative/false-positive evidence lists
  carry `method`/`url` too. HTML reports include an explicit "Method &
  URL" column plus an executive-summary paragraph (grade/balanced
  accuracy, false-negative/false-positive counts, bypass-finding count,
  legit pass rate) and dedicated false-negative/false-positive evidence
  tables.

**On accuracy of what gets reported, not just what gets sent:** the
reporting pipeline has been specifically audited for the gap between
*what request was actually sent* and *what a report claims was sent* —
several injection points silently upgrade a caller's `GET` to `POST`
(you can't put a JSON body on a GET and have most servers accept it), so
every report field (`Finding.method`, false-positive/false-negative
evidence, SARIF locations) reads the *actual* request dict's method/URL
rather than the caller's pre-upgrade argument. Confirmed/unfiltered
false-positive counts are read from the same single source
(`confirmed_false_positives`) everywhere a count is shown or a CI gate
checks one, so a single run can't report three different "false
positive" numbers depending on which code path printed it.

---

## 18. API discovery and spec-driven endpoint testing

Every technique above answers "is the WAF effective against *this one*
endpoint" — but a real API surface is rarely one endpoint, and the
earlier tools had no way to point at "all of them" short of writing a
`--targets-file` entry by hand for each. Two additions close that gap,
kept to this project's existing "guided, not blind" scope rather than
growing into a crawler or directory brute-forcer (that is ffuf/gobuster/
katana's job, and duplicating it would both blow up request volume
against a target you're asked to go easy on and work against the whole
point of a WAF-tester staying a narrow, auditable tool):

- **`discover-api`** — checks a short, fixed list of real-world-
  convention paths (`/openapi.json`, `/swagger.json`, `/v3/api-docs`,
  `robots.txt`, `sitemap.xml`, …, see `waftest/api_discovery.py:
  WELL_KNOWN_PATHS`) on the target itself, reporting which resolve to a
  real, parseable OpenAPI/Swagger document. This is passive and
  same-host only — no third-party query (unlike `origin-check`'s crt.sh
  lookup), no open-ended wordlist. It exists purely to give a starting
  point when no spec is already in hand; `--save` writes the first
  match straight to a file ready for the option below.
- **`scan --api-file <path>`** — the same formats `legit --file`
  already accepts (OpenAPI/Swagger, Postman collection, `.har` capture,
  `.xlsx` API inventory — see `waftest/legit.py:load_legit_requests`)
  turned into one `TargetSpec` per declared endpoint
  (`waftest/targets.py:load_targets_from_requests`), each keeping its
  own HTTP method (`TargetSpec.method`, overriding `scan`'s global
  `--method` only for that one target) — then run through the exact
  same multi-target fingerprint→calibrate→score→bypass→legit→desync
  pipeline and combined ranked report `--targets-file` already has, so
  "test every endpoint my API documents" needs no hand-written
  `targets.yaml`. A relative URL in the spec (no `servers`/`host`
  declared) is resolved against the `--target` passed alongside
  `--api-file`.

**Deliberately out of scope**, for the same reason: a general web
crawler or recursive link-follower, and automatic JS-bundle scraping for
hidden endpoints (a legitimate, but heuristic and noisy, recon
technique — not core to what a WAF-tester's own identity should be).
Per-endpoint field/parameter mapping from the spec (injecting into the
*actual* declared field names rather than the shared `--param`/body-
point defaults every other `scan`/`bypass` run already uses) is also not
attempted here — it would need a materially different injection-point
model, and the existing shared-parameter approach is already how this
tool treats every other multi-target run.

```bash
# Find a published spec if you don't already have one
waftest discover-api --target https://api.example.com --save api.json

# Run the full bypass-discovery pipeline against every endpoint it declares
waftest scan --target https://api.example.com --api-file api.json --authorize \
    --html report.html --json report.json
```

---

## 19. Open questions and explicitly deferred items

Recorded so a future search doesn't need to start from scratch:

- **HTTP/2-native and HTTP/3 (QUIC) desync** — §8, both need a new
  protocol-layer client.
- **0.CL / Expect-header desync** — §8, investigated and explicitly not
  shipped after it failed this tool's own false-positive bar.
- **gRPC-specific (post-upgrade, HTTP/2-trailer, protobuf-framing) WAF
  inspection blind spots** — §13, unresearched beyond vendor marketing,
  no surviving claim either way.
- **GraphQL-specific WAF-evasion query crafting** beyond the existing
  static corpus (alias-batching to split a malicious query across
  sub-queries, introspection-derived schema abuse) — §10, no verified
  research claim has survived adversarial verification on this specific
  angle.
- **WebSocket post-upgrade frame-level blind spots** — §13, deeper than
  the confirmed handshake-header mutation already implemented; vendor-
  blog-sourced claims here did not survive verification.
- **A citable, WAF-testing-specific (not generic-deployment) methodology
  for safely scoping blast radius/rate limits/kill-switches on a live
  production first run**, beyond the generic AWS rollback-plan item in
  §16 — several blog-quality claims (staged canary rollout percentages,
  a timed kill-switch demonstration) were surfaced during research but
  did not survive adversarial verification; not confirmed practice, only
  leads for a future, better-sourced pass.
- **TLS Client Hello variation for measuring JA4 detection coverage**
  without fully impersonating one specific real user's fingerprint —
  §9, not yet pursued.
- **The WAF Manis "Malformed Parameter Structure" root cause** as a
  distinct multipart-boundary trick from the existing `multipart_charset`
  point (§6.2) — judged "close enough" as a coverage call; still a
  candidate for full 1:1 taxonomy coverage of that paper if ever wanted.

None of the above block using waftest against a real target today:
`desync`/`bypass`/`score`/`legit`/`scan`/`origin-check` all operate at
the HTTP/1.1 application layer (or, for `origin-check`, plain HTTP),
which is unaffected by any of the protocol-layer gaps listed.

---

## 20. Sources

- OWASP CRS — [False Positives and Tuning](https://coreruleset.org/docs/concepts/false_positives_tuning), [Paranoia Levels](https://coreruleset.org/docs/concepts/paranoia_levels)
- Demetrio, Valenza, Costa, Lagorio — *WAF-A-MoLE: Evading Web Application Firewalls through Adversarial Machine Learning* (SAC 2020) — [arXiv:2001.01952](https://arxiv.org/pdf/2001.01952); tool: [github.com/AvalZ/waf-a-mole](https://github.com/AvalZ/waf-a-mole)
- PortSwigger Research — [HTTP/1.1 Must Die: The Desync Endgame](https://portswigger.net/research/http1-must-die), [HTTP Terminator](https://portswigger.net/research/http-terminator), [HTTP/2: The Sequel is Always Worse](https://portswigger.net/research/http2); Black Hat USA — [HTTP/1 Must Die: The Desync Endgame (paper)](https://i.blackhat.com/BH-USA-25/Presentations/US-25-Kettle-HTTP1-Must-Die-The-Desync-Endgame-wp.pdf)
- jlajara — [WAF Bypassing with Unicode Compatibility](https://jlajara.gitlab.io/Bypass_WAF_Unicode)
- Invicti — [GraphQL Security Testing Checklist](https://www.invicti.com/blog/web-security/graphql-security-testing-checklist)
- dev.to — [GraphQL security: what WAAPs miss and how to fix it](https://dev.to/falconsedge68483/graphql-security-what-waaps-miss-and-how-to-fix-it-1gnj)
- [arXiv:2602.09606](https://arxiv.org/html/2602.09606) — *When Handshakes Tell the Truth: Detecting Web Bad Bots via TLS Fingerprints*
- Cloudflare Docs — [JA3/JA4 Fingerprint](https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/index.md); Auth0 — [Strengthening Bot Detection with JA4 Signals](https://auth0.com/blog/strengthening-bot-detection-ja4-signals/)
- AWS WAF Docs — [Oversize request components](https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html)
- Google Cloud Armor Docs — [Request body content parsing](https://docs.cloud.google.com/armor/docs/content-parsing); PortSwigger Daily Swig — [Google WAF bypassed via oversized POST requests](https://portswigger.net/daily-swig/google-waf-bypassed-via-oversized-post-requests); 0xcriminal — [Google Cloud WAF 8KB size bypass](https://0xcriminal.gitbook.io/fdmyvkhtguuyb/waf-bypasses-in-aws-and-google-cloud-demo/google-cloud-waf/google-cloud-waf-8kb-size-bypass)
- Cloudflare Changelog — [WAF max payload size change](https://developers.cloudflare.com/changelog/2025-12-05-waf-max-payload-size-change/); Black Hills InfoSec — [Bypassing WAFs Using Oversized Requests](https://www.blackhillsinfosec.com/?p=35915); Quarkslab — [In WAF We Should Not Trust](https://blog.quarkslab.com/in-waf-we-should-not-trust.html)
- Check Point — [WAF Security Test Results](https://blog.checkpoint.com/securing-the-cloud/waf-security-test-results-2026-why-prevention-first-matters-more-than-ever/) (vendor-run benchmark; read as such)
- APNIC — [Bypassing CDN WAFs with alternate domain routing](https://blog.apnic.net/2022/05/19/bypassing-cdn-wafs-with-alternate-domain-routing/); Wordfence — [The Cloud WAF Bypass Problem](https://www.wordfence.com/?p=15654); Intigriti — [Identifying the server's origin IP](https://www.intigriti.com/researchers/blog/hacking-tools/identifying-servers-origin-ip); Medium — [Leveraging Cloudflare's Authenticated Origin Pulls For Pentesting](https://medium.com/@ss23/leveraging-cloudflares-authenticated-origin-pulls-for-pentesting-565c562ef1bb)
- cybersecuritynews.com — [WAFs' protection bypassed](https://cybersecuritynews.com/wafs-protection-bypassed/) (HTTP Parameter Pollution XSS bypass)
- WAFFLED — *Exploiting Parsing Discrepancies to Bypass Web Application Firewalls* (ACSAC 2025) — [arXiv:2503.10846](https://arxiv.org/pdf/2503.10846); tool: [github.com/sa-akhavani/waffled](https://github.com/sa-akhavani/waffled)
- WAFBOOSTER — [arXiv:2501.14008](https://arxiv.org/pdf/2501.14008) (IEEE TDSC 2025, DOI 10.1109/TDSC.2024.3429271); ModSec-AdvLearn — [arXiv:2308.04964](https://arxiv.org/html/2308.04964v3) (IEEE TIFS 2025, DOI 10.1109/TIFS.2025.3583234), code: [github.com/pralab/modsec-advlearn](https://github.com/pralab/modsec-advlearn); WAFUzz — [PMLR 2025](https://proceedings.mlr.press/v278/mao25a.html); Ouroboros — *Future Internet* 2026, DOI 10.3390/fi18030167, [mdpi.com/1999-5903/18/3/167](https://www.mdpi.com/1999-5903/18/3/167)
- WAPP — [arXiv:2609.06840](https://arxiv.org/pdf/2609.06840)
- Fastly — [The WAF Efficacy Framework](https://www.fastly.com/blog/the-waf-efficacy-framework-measuring-the-effectiveness-of-your-waf); tool: [github.com/fastly/wafefficacy](https://github.com/fastly/wafefficacy); [Building a WAF test harness](https://www.fastly.com/blog/building-waf-test-harness)
- StackHawk — [OpenAPI Security Testing Foundation](https://www.stackhawk.com/blog/openapi-security-testing/); Red Hat — [RapiDAST](https://www.redhat.com/en/blog/automated-dynamic-application-security-testing-enhancing-development-security-rapidast); Wallarm — [Testing with OpenAPI specifications](https://lab.wallarm.com/testing-with-openapi-specifications/)
- AWS — [Guidelines for Implementing AWS WAF — Testing and tuning](https://docs.aws.amazon.com/whitepapers/latest/guidelines-for-implementing-aws-waf/testing-and-tuning.html); Check Point — [WAF Implementation Best Practices](https://www.checkpoint.com/cyber-hub/cloud-security/what-is-web-application-firewall/web-application-firewalls-implementation/); Microsoft — [Azure WAF post-deployment check best practices](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/azure-waf-post-deployment-check---best-practices/3932724)
- Cloudflare — [Vulnerability Scanner credential sets](https://developers.cloudflare.com/api-shield/security/vulnerability-scanner); Tenable — [CyberArk Dynamic Scanning](https://docs.tenable.com/integrations/CyberArk/vulnerability-management/Content/dynamic-scannng-intro.htm)
- OWASP CRS — [CVE-2026-21876: critical multipart charset bypass](https://coreruleset.org/20260106/cve-2026-21876-critical-multipart-charset-bypass-fixed-in-crs-4.22.0-and-3.3.8/)
- Bishop Fox — [Imperva Eliminates Critical Exposure](https://bishopfox.com/blog/imperva-eliminates-critical-exposure) (gzip Content-Encoding bypass)
- Ptsecurity — [Bypassing the Vercel WAF via parser differential](https://dbugs.ptsecurity.com/news/examples-of-bypassing-the-vercel-waf-via-parser-differential-20260513); [Rack PT-2026-29925](https://dbugs.ptsecurity.com/vulnerability/PT-2026-29925)
- The Register — [Cloudflare fixes WAF bypass in ACME validation](https://www.theregister.com/2026/01/20/cloudflare_fixes_acme_validation/)
- Akamai — [What you should know about BreakingWAF](https://akamai.com/blog/security-research/what-you-should-know-about-breakingwaf); Brightsec — [How I bypassed an Imperva WAF](https://brightsec.com/blog/how-i-bypassed-an-imperva-waf/)
- HackTricks — [Proxy / WAF Protections Bypass](https://book.hacktricks.xyz/pentesting-web/proxy-waf-protections-bypass)
- OWASP WSTG — [Testing for Host Header Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection); PortSwigger — [HTTP Host header attacks](https://portswigger.net/web-security/host-header)
- Docker Scout advisory GHSA-rjr7-jggh-pgcp (go-chi RealIP middleware, X-Forwarded-For trust bypass); F5 — [Security Rule Zero: A Warning about X-Forwarded-For](https://www.f5.com/company/blog/security-rule-zero-a-warning-about-x-forwarded-for)
- Orange Tsai — [Breaking Parser Logic: Take Your Path Normalization Off and Pop 0-Days Out](https://i.blackhat.com/us-18/Wed-August-8/us-18-Orange-Tsai-Breaking-Parser-Logic-Take-Your-Path-Normalization-Off-And-Pop-0days-Out-2.pdf) (Black Hat USA 2018); devco.re — [Confusion Attacks: Exploiting Hidden Semantic Ambiguity in Apache HTTP Server](https://devco.re/blog/2024/08/09/confusion-attacks-exploiting-hidden-semantic-ambiguity-in-apache-http-server-en/) (CVE-2024-38475/38474)
- Wang, Chen, Jiang, Guo, Liu, Zhang, Duan — *Break the Wall from Bottom: Automated Discovery of Protocol-Level Evasion Vulnerabilities in Web Application Firewalls* (IEEE S&P 2024, DOI 10.1109/SP54263.2024.00129) — paper: [eki.im/assets/paper/wafmanis-paper.pdf](https://eki.im/assets/paper/wafmanis-paper.pdf); tool: [github.com/EkiXu/WAFManis](https://github.com/EkiXu/WAFManis); CVE-2023-38199 (ModSecurity/CRS)
- Cloudflare — [WAF Managed Ruleset changelog](https://developers.cloudflare.com/changelog/post/2026-10-06-waf-release/) (CVE-2026-94127 / F5 BIG-IP APM)
- NVD/Cloudflare — [CVE-2026-2833](https://nvd.nist.gov/vuln/detail/CVE-2026-2833); [Pingora OSS smuggling vulnerabilities](https://blog.cloudflare.com/pingora-oss-smuggling-vulnerabilities)

All claims above are attributed to a specific source; where a source is a
vendor blog rather than peer-reviewed research, that is stated rather
than presented as settled fact. A claim that did not survive adversarial
verification during research is noted as such inline and excluded from
the "confirmed" framing elsewhere in this document.
