# Changelog

## 0.6.0 — 2026-11-22

Local targets, fail-closed gates and a complete `findings[]`. JSON consumers: `check:<domain>/<rule>` and `seo:<domain>/<check>@<route>` findings are new, warning-rated `sec:` rows and a missing robots.txt/sitemap are `warn`, and the default `scanning.timeout` is 25 s.

### Wrong or misleading output fixed

- Unknown `--require-seo` check names and malformed `--expect-hreflang` entries are now fatal instead of silently passing.
- An `--expect-hreflang` exemption is no longer scored: Hreflang is skipped at scan time (`seo.skipped`), and `check` notes `<route>: Hreflang exempt`.
- `--require-email-auth` on an explicit `http://` target notes "not evaluated" instead of passing silently.
- Fetch guard: a subresource on the target host is allowed whatever the target's port, so favicon/CSS/JS/font hashing works on `http://127.0.0.1:<port>`.
- CSP `'self'` covers same-origin scripts on a `host:port` target (no more "Script(s) loaded from origin(s) not in CSP: 127.0.0.1").
- Sitemap pages on a `host:port` target audit as `/path` routes, not absolute URLs.
- `--pages all|N` on a local target (explicit `http://`, IP literal, `localhost`, `*.local`) rebases the robots sitemap, child sitemaps and page URLs onto the target, so a preview's production host is never fetched.
- `.peeprc`/`fleet.yaml` `http://` entries scan over plain HTTP when every entry is `http://`; TLS connects to the target's own port.
- Deliberate skips (`skipped …`) no longer count as errors in text output; they print under a separate `Skipped` heading (JSON `errors[]` unchanged). The fleet spoofable-email list honours explicit `http://` targets.
- Finding hints keep an explicit `http://` scheme (`peep scan http://127.0.0.1:4321 --only security`).
- An empty DNS section on an IP-literal target says `(IP literal — no DNS records)`.
- `peep diff` reports a changed page title and routes that appeared/disappeared (`<route>: route added|removed`).
- `report` labels the per-site content score `content:`; a one-domain `correlate`/`report` prints `Isolation score: n/a` (JSON `skipped`) instead of 100/100.
- `correlate`/`report` fold a host that redirects to another scanned host (e.g. `www` → apex) instead of scoring them as a pair.
- JSON-LD: a typed node nested inside another (e.g. `ProfilePage.mainEntity` Person) with `sameAs` is its own entry, so profile links are no longer lost.
- DKIM probes Zoho's `zmail` selector.
- A `google-site-verification` TXT token is labelled `Google Search Console` (was `Google Workspace`).
- A missing CAA record prints `CAA: none — any CA may issue certificates for this domain`.
- WHOIS queries the registrable domain for `www.`/subdomain targets, and an empty `refer:` no longer reads the next line as the server.
- `--pages` route blocks print the hreflang hint once.
- An unreachable site no longer reports robots.txt or the sitemap as missing: only a 404/410 answer counts as absent; a failed fetch (network error, timeout, 5xx, 403/429) leaves the check not evaluated. The text report prints such a file as `unknown (fetch failed)` instead of `absent`, and JSON lists the failed paths in `robots.fetchFailed`. The SEO score then covers the evaluated checks only, so `--min-seo` is judged on a partial score; name the files in `--require-seo` to fail on a failed fetch.
- A null-sender domain (SPF `v=spf1 -all` + DMARC `p=reject`) reports a DKIM miss as info instead of a warning.
- A failed fetch of `/.well-known/security.txt` (timeout, network error, 403/429/5xx) no longer reports "No security.txt"; the check is skipped and not scored. A 404/410 still reports it missing.
- `--require-seo "robots.txt,Sitemap"` fails when the file's fetch failed (the check was not evaluated) instead of passing, and `--require-security-txt` says when the miss is a failed fetch rather than a 404.
- A failed scanner is one crit finding (`scan:<domain>/<scanner>`), no longer doubled by a `check:<domain>/critical-scanner-error-<scanner>` twin on `fleet -j` / `check -j`; the gate still fails and lists it in `failures[]`.
- A missing robots.txt or sitemap is a `warn` finding, not `crit`, both site-level and per `--pages` route (`seo:<domain>/robots-txt@<route>`); SEO scores and `peep check` are unchanged.
- Default `scanning.timeout` is 25 s (was 15 s), so a CDN's own 522 for a dead origin shows as that status. Timeout errors name the duration (`request timed out after 25s`) and add `TLS handshake OK, no HTTP response` when TLS to the same host succeeded; the `http://` fallback after an https timeout waits at most 10 s.

### Ergonomics

- `peep <command> --help` prints that command's usage + flags without running it.
- `--expect-noindex <globs>` marks individual routes as noindex by design.
- `check -v` lists the security checks that cost score.
- `fleet [domain...]` scans the given domains instead of the `.peeprc` fleet.
- Deploy-gate failures are `check:<domain>/<rule>` findings (crit) on `fleet -j` / `check -j`.
- Warning-rated security rows (ACAO `*`, `HTML comments`, CSP allowlist, weak values) are `warn` findings.
- Per-page `--pages` SEO issues are `seo:<domain>/<check>@<route>` findings.

## 0.5.0 — 2026-11-10

Findings contract round plus `--pages all`. JSON consumers: the two envelope changes under Breaking and Ergonomics take effect with this version — the README "JSON output" section now says since when each shape holds.

### Breaking
- **`peep scan a b --json` (2+ domains) is now `{ results, findings }`, not a bare array** — `results` is the old array unchanged, `findings` is every result's `findings[]` concatenated, so a consumer reads one top-level `findings[]` regardless of domain count (one domain stays the bare report, which already has `findings[]`). `peep fleet --json`'s existing `{ results, check }` gains a `findings` key the same way (the fleet rollup — see Ergonomics). `peep diff` reads both new shapes via `results`.

### Ergonomics
- **`findings[]` is now the complete picture, not a subset.** A scanner that couldn't run at all (timeout, thrown error) is now a `scan:<domain>/<scanner>` `crit` finding, first in the list, instead of silently shrinking the findings count — and `peep check` now fails on any real scanner failure, not just dns/http/tls (deliberate skips and the informational `pages` note are still not failures). Missing hardening headers are now `warn` (a default absent on ten fleet domains was never ten crits); `crit` stays for actively-wrong values (e.g. Referrer-Policy `unsafe-url`), HSTS missing on a host serving plain HTTP, and a new `sec:<domain>/tls-expiry` finding (`crit` ≤ 14 days, `warn` ≤ 30). Security/SEO *scores* are unaffected — only finding severity moved. `peep fleet --json`'s `findings[]` rolls an id shared by 2+ domains into one `sec:fleet/<check>` finding (`count`, `domains`, worst severity); a finding unique to one domain keeps its own id.
- **`--pages all`** audits every HTML page the sitemap lists (sitemap index followed one level, first 5 child sitemaps), capped at 100 routes — `--pages-limit <n>` raises the cap. Works on `scan`, `check` (every route becomes a gate), `report`, `fleet`/`correlate`. No sitemap → root-only scan plus a `pages` entry in `errors[]` saying so. Per-page audits now run 8 at a time instead of all at once.

### Wrong or misleading output fixed
- **DKIM probe no longer misses bare `p=` records** — the `v=DKIM1` tag is optional (RFC 6376 §3.6.1, defaults to DKIM1) and Resend et al. publish records without it; such a record at a probed selector previously read as "no DKIM" (false negative hit on a real domain 2026-08-30). Predicate extracted as exported `isDkimRecord()`; empty/revoked `p=` and non-DKIM1 `v=` tags still rejected.
- **Sentry DSNs and other `key@host` strings in script bodies no longer report as exposed emails** — bare-address extraction now runs on visible text only (`<script>`/`<style>` stripped first, URL-userinfo `//key@host` skipped). Separately, a `mailto:` inside an escaped JSON string (Next.js flight data) no longer captures the trailing backslash into the address.
- **Auth-gated hosts (Cloudflare Access) are flagged instead of mis-graded** — a host whose every path 302s to the IdP login page previously produced ~16 artifact findings scored against the login page itself. New `http.authGate` field + `[AUTH-GATED]` flag; `findings[]` collapses to a single `sec:<domain>/auth-gated` warn; `--brief` replaces SEO/security detail lines with one "target requires authentication" line; `check` fails distinctly and skips the noindex/security/SEO/content gates. DNS-based email-auth checks still run (a gated *subdomain* without records of its own is judged against the organizational domain's DMARC — next entry).
- **Subdomains inherit the organizational domain's DMARC** — RFC 7489 §6.6.3: with no `_dmarc.<host>` record, receivers apply the org domain's `sp=` (default `p=`). The `dns` scanner now also queries `_dmarc.<org-domain>` for subdomain targets (`dns.dmarcOrg`); an enforcing inherited policy renders as `i DMARC: inherited from <org> sp=reject` (new `info` rating — no finding, passes `--require-email-auth`, excluded from `fleet`'s spoofable list), `sp=none` stays a warning, no org record stays "missing". A subdomain with no MX under an enforcing org policy reports *SPF* as info too. Field case 2026-08-30: a Cloudflare-Access-gated `staging.` host reported SPF+DMARC missing (crit ×2) purely because it publishes nothing of its own. Org domain = last two labels plus a short multi-part-suffix list (`co.uk`, `org.uk`, `com.au`, `co.jp`, `com.br`, `co.nz`) — no PSL dependency.
- **Fleet rollup key** joins route and check name with a NUL separator written as the `\0` escape (the source previously held a raw NUL byte, which made `fleet.ts` diff as binary), so an unrecognized failure reading `<route> <name>` can never merge with a real route-scoped check.
- **WHOIS no longer comes back empty for every domain that needs the RDAP fallback** — the RDAP bootstrap answers 403 to a request without a recognisable `User-Agent`, and the lookup sent none, so RDAP-only TLDs (`.dev`, `.app`, …) and domains whose WHOIS answer has no registrar (IANA-reserved names) reported `whois: null` with a `scan:<domain>/whois` crit — and no `whois.expiresIn`. The RDAP request now identifies itself.

### Docs
- **README "JSON output" names the version each envelope took its current shape** (`scan` one domain: 0.3.0; `scan` 2+ domains and `fleet`: 0.5.0), so a consumer can tell the shapes apart by `peep --version`.
- **`--pages` on `report`/`correlate`/`fleet`** — help and README now say that without it correlation sees homepage markup only; a subpage-only identifier is never compared across domains.

## 0.4.0 — 2026-08-18

Fleet review response (hub TOOLS.md Round 4, 2026-08-17) plus a memory sanity-check fix (2026-08-18): correlation completeness, fleet-wide rollups, route-aware SEO scoring, and local-target scan hygiene.

### Breaking
- **`peep fleet --format json` / `peep correlate --format json` top-level shape changed**: was a bare `ScanResult[]` array, now `{ results, check: { results, rollup } }` — `results` is the old array (unchanged), `check.results` is per-domain deploy-gate pass/fail, `check.rollup` is the new cross-domain rollup. Any JSON consumer indexing/iterating the array directly needs to read `.results` instead.

### Wrong or misleading output fixed
- **`fleet`/`correlate` silently dropped `--pages`/`--page-routes`** — per-page markup (e.g. a Formspree id only present on `/contact`) was invisible to `shared-form-endpoint`/`fleet-wide-form-endpoint` correlation unless the homepage itself carried it. `buildFleetScanOptions()` now forwards pages/routes to every domain scan.
- **Structured Data no longer scored on legal/utility pages** (`/privacy`, `/terms`, `/legal`, `/imprint`, `/cookies`, case-insensitive, segment-anchored) — `isLegalUtilityRoute()` gates the check out via the existing `seo.skipped` pattern, with a new `SeoResult.skipReasons` map explaining why (`"legal/utility page — schema not expected"`).
- **Local (`http://`) targets no longer read as broken or spoofable** — TLS and WHOIS now print `skipped (explicit http:// target)` instead of throwing/failing raw, and DNS-derived SPF/DMARC/CAA crit findings (meaningless for a target with no real DNS) are suppressed for explicit `http://` scans.

### Ergonomics
- **Copy-pasteable DMARC fix**: `check`'s DMARC ✗ line now appends `→ fix: set _dmarc TXT "v=DMARC1; p=quarantine; rua=mailto:…"`, preferring a real discovered contact address (existing rua, security.txt, CAA iodef, HTML mailto) over a placeholder.
- **`--host <domain>`**: overrides the TLS SNI hostname and HTTP `Host` header, so a preview/staging URL (`https://pr-123.vercel.app`) can be scanned *as* the real domain. Node's global `fetch()` drops a `Host` header (WHATWG forbidden-header-name), so this path uses a raw `node:http`/`node:https` fetch — only when `--host` is set; the default fetch path is untouched. Known gap: `robots.ts`/`assets.ts` don't yet honor `--host` (tracked in FEEDBACK.md).

### Fleet plumbing
- **Deploy-gate rollup**: `fleet` now runs the same `evaluateCheck()` gate as `check`, per domain, and rolls up a failure repeated across domains into one line — `same check fails on 6/10 domains: DMARC missing`, or route-scoped `/contact/: Title on 4/10 domains` — instead of repeating it per domain. Default text shows the rollup only; `-v` adds full per-domain detail; `--format json` always includes both (see Breaking, above).

### Repo hygiene
- Canonical `skills/opsec-check/SKILL.md` refreshed to 0.3.0 (`--lang`/`--brief`/`--fleet`, `--min-seo`/`--require-seo`/`--expect-hreflang`, `--stage pre-launch`, DKIM, per-page `SEO n/12 evaluated`, `findings[]`/`hint`, noindex-aware skip, 40+ vendor-id correlation signals); `~/.claude/skills/opsec-check` now symlinks to it instead of carrying a stale loose copy.
- `CLAUDE.md`'s dependency line reworded: zero-dep was never a hard rule, just today's state — deps are allowed when they earn their keep (pin them, prefer small well-known packages). The Stack section's "Zero runtime npm deps" line is untouched; `dependencies` is still absent from `package.json`.

## 0.3.0 — 2026-08-17

Field-feedback round (storefront + personal site runs, 2026-08-15/16) plus fleet plumbing.

### Wrong or misleading output fixed
- **noindex pages** no longer scored on Canonical URL / Hreflang / Structured Data — skipped, listed in `seo.skipped`, headline says so.
- **No `Accept-Language` by default** (matches Googlebot); `--lang <xx>` to send one. The header actually sent is printed under `HTTP`. Fixes a DE-default store being audited on its EN variant.
- **`peep diff`** prints `compared N field(s), ignored M volatile (…)` so `0 change(s)` is trustworthy; `VOLATILE_FIELDS` exported, `DiffReport.compared` in JSON.
- **`--only whois`** now prints `WHOIS: unavailable (<reason>)` instead of nothing when the lookup fails.
- **Partial `--only` runs** headline as `SEO n/12 evaluated (partial)` instead of a misleading `/100` (`seoHeadline()`, reused by `check`).

### Less generic, more contextual
- Hreflang on an i18n site's untranslated page says so (`site is i18n (root: en, de, x-default) — this page has none…`); `check --expect-hreflang /blog/*:none` exempts routes.
- **Exposed identifiers** line (e-mails from DMARC rua/ruf, CAA iodef, security.txt, mailto:/body); fleet-wide `shared-contact-email` correlation (high).
- Title/description length: ±5 chars around the optimal range is `good` "borderline", not a warning.
- `Access-Control-Allow-Origin: *` on Cloudflare Pages annotated `(host default; override in _headers)`.
- `N analytics vendors (GA4, …)` note when ≥ 2 tracking vendors present.
- **DKIM**: common selectors probed; listed next to SPF/DMARC (informational, never fails `--require-email-auth`); DKIM present + `p=none` → "safe to move to p=quarantine".

### Ergonomics
- `check --stage pre-launch` alias for `--expect noindex` (any other `--stage` value is fatal).
- `humans.txt` / `ads.txt` one-line facts (`— 3 lines, Contact: …`, `— N pub-id(s): …`).
- Per-page audits show `SEO 92/100 (11/12 pass)`; `PageAudit.seoEvaluated` in JSON.

### Fleet plumbing
- **`fleet.yaml`** (`domains`, `pages`, `locales`, `viewports` — shared with looksy/texter/trusty) read from `./fleet.yaml` or `--fleet <path>`; `domains` default the fleet, `pages` default `--pages`. Explicit `.peeprc` / flags win.
- **`--brief`**: red-only, ≤ 10 lines per domain, implies `-q`; on `scan`, `check`, `fleet`.
- **`findings[]`** in every scan JSON in pulse's Finding shape (`scope: 'site'`, ids `sec:`/`seo:`/`email:`, `crit`/`warn`); **`whois.expiresIn`** (days) always present when whois ran. Findings carry a `hint` (`peep scan <domain> --only security|seo|dns`) per the fleet contract. Note: `peep check` skips whois unless `--only whois` — domain-expiry consumers use `peep scan <domain> --only whois -j`.

## 0.2.0 — 2026-08-16
Third-party account IDs, email OPSEC (SPF/DMARC/CAA), report collectors.
