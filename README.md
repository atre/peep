# peep

[![CI](https://github.com/atre/peep/actions/workflows/ci.yml/badge.svg)](https://github.com/atre/peep/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Fleet OPSEC scanner — fingerprint detection, grey-red classification, and cross-site correlation.

Scans a fleet of domains for signals that could reveal common ownership: shared analytics IDs, favicon hashes, TLS SAN overlap, WHOIS registrant matches, DNS patterns, HTML structure fingerprints, and more. Classifies sites as adult ("red") or clean ("grey") and flags cross-cluster violations.

**Zero runtime dependencies. One command. Exit codes built for CI.**

```bash
peep correlate          # Scan the fleet, score how linkable it is
```

## Features

- **11 scanners across 3 phases** — DNS, HTTP, TLS, WHOIS, robots, HTML, analytics, assets, content, security headers, tech stack
- **Third-party account IDs** — 40+ vendor keys (Stripe, PayPal, Meta/TikTok/LinkedIn pixels, Sentry, reCAPTCHA, Intercom, HubSpot, Shopify, …) plus 50+ DNS TXT verification tokens; a shared key is a shared account
- **Email OPSEC** — SPF / DMARC / CAA parsed and judged (spoofable? report mailbox shared with another site?), with `check --require-email-auth`
- **Cross-site correlation** — pairwise similarity matrix plus a fleet-wide isolation score (0-100)
- **Grey-red classification** — weighted adult-content scoring with cross-cluster leak detection
- **Commodity-signal discounting** — "any Cloudflare + Astro site" signals are weighted down, so unrelated brands on the same stack don't read as linked
- **Deploy gate** — `peep check` returns exit 0/1 for CI, with a `--prelaunch` escape hatch; `peep fleet --gate` does the same for the whole fleet
- **Snapshot diffing** — `peep diff` tracks new/resolved findings, analytics and verification-token drift, identity drift (profile URLs, exposed e-mails, form endpoints, favicon, CAA, DNSSEC, TLS issuer, WHOIS registrant) and deploy drift (status, redirects, noindex sources, policy headers, DNS records, robots.txt, security.txt) between audits
- **Derived SEO + security scores** — honest `null` instead of a fabricated 0 when a fetch fails
- **DNS split-brain detection** — catches stale OS negative-cache entries that make a live domain look dead
- **Zero runtime dependencies** — Node built-ins and global `fetch` only

## Requirements

- Node.js >= 20
- `whois` CLI binary (for WHOIS lookups; optional — RDAP fallback used when unavailable)

No runtime npm dependencies. Uses only Node.js built-ins and the global `fetch` API.

## Install

Install straight from GitHub (not published to npm):

```bash
npm install -g github:atre/peep
```

Or from source:

```bash
git clone https://github.com/atre/peep.git
cd peep
npm install
npm run build
npm link        # makes `peep` available globally
```

### mise-managed Node / non-interactive shells

If Node is installed via [mise](https://mise.jdx.dev/) (or asdf, nvm, etc.),
`npm link` installs the `peep` binary under that tool's shim/bin directory —
fine in an interactive shell where the activation hook has run, but **a
non-interactive shell (CI, a cron job, an automation/agent session) often
doesn't source `.zshrc`/`.bashrc`, so PATH never picks up mise's dirs and
`peep` resolves to "not found"** even though `npm link` succeeded.

Fixes, in order of preference:

```bash
# 1. Run mise's activation explicitly for that shell/script
eval "$(mise activate bash)"   # or: zsh, fish, ...
peep scan example.com

# 2. Or run through mise directly, no activation needed
mise exec node -- peep scan example.com

# 3. Fallback that always works, no PATH/link required at all
node ~/git/peep/dist/index.js scan example.com
```

Option 3 is the reliable one for scripts/automation that can't assume any
particular shell setup — alias it if you use it often:

```bash
alias peep='node ~/git/peep/dist/index.js'
```

Or run directly without linking at all:

```bash
node dist/index.js <command> [args]
```

## Quick start

```bash
# Scan a single domain (https:// prefix stripped automatically)
peep scan example.com
peep scan https://example.com

# Scan multiple domains, output JSON
peep scan example.com another.com -j

# Run only specific scanners
peep scan example.com --only dns,tls,http

# Scan all fleet domains from .peeprc
peep fleet

# Cross-site correlation analysis
peep correlate

# Grey-red content classification
peep classify

# Full audit report to file
peep report --out audit.json

# Compare two audit snapshots
peep diff audit-jan.json audit-feb.json

# Preview against production, exit 1 when something got worse
peep diff preview.json prod.json --pair preview.example.com=example.com --fail-on-regression

# Deploy-gate check (exit 0 = ready, exit 1 = blocked, exit 64 = the command itself is wrong)
peep check example.com --cluster clean
```

## Commands

| Command | Description |
|---|---|
| `scan <domain...>` | Scan one or more domains (full fingerprint report) |
| `fleet` | Scan all domains listed in `.peeprc` fleet config |
| `correlate` | Fleet scan + pairwise cross-site correlation matrix |
| `classify [domain...]` | Grey-red content classification only (defaults to fleet) |
| `report` | Full fleet audit — scan + correlate + write report file |
| `diff <fileA> <fileB>` | Compare two JSON scan/report outputs — new/resolved findings, domain changes, analytics and identity drift |
| `check <domain>` | Deploy-gate check — verifies the site answers, noindex removed, no adult on clean cluster, security score >= threshold, optional per-route SEO gates (`--pages`, `--min-seo`, `--require-seo`) |
| `version` | Print version |
| `help` | Show help |

## Flags

| Flag | Short | Description |
|---|---|---|
| `--format <text\|json>` | `-f` | Output format (default: `text`) |
| | `-j` | Shorthand for `--format json` |
| `--out <file>` | `-o` | Write output to file. `scan`/`classify` always write JSON; `correlate`/`report` write JSON for a `.json` path, otherwise the text report (for `report`: the Per-Site Summary, then the correlation report). For `scan`, `correlate`, `report` and `classify` the path must be writable before the scan starts (not a directory, not a read-only file, parent directory present and writable — otherwise exit 64); in particular the directory must exist: a path in a missing directory is a usage error (exit 64) before anything is scanned. |
| `--config <path>` | `-c` | Custom `.peeprc` config path. A path that does not exist, cannot be read, does not parse, does not hold a JSON object, or holds an unknown key or a value that cannot work (`scanning.concurrency: 0`) is a usage error (exit 64) — the run never falls back to the defaults |
| `--only <scanners>` | | Comma-separated list of scanners to run (also accepts derived `seo`). Works on `scan`, `fleet`, `correlate`, `report` and `check`; an unknown scanner name is a usage error (exit 64) and empty entries are ignored; an explicit `whois` here overrides `scanning.whoisEnabled: false`. Under a partial run the SEO headline reads `SEO n/12 evaluated (partial)` and a `not evaluated: <check names>` line names the checks that were left out. Since 0.8.0 `check` requests the root page under any `--only` list: its status and its noindex state (header and robots meta) are always judged |
| `--skip-whois` | | Skip WHOIS lookups. `check` skips them anyway unless `--only` names `whois`; `classify` never runs WHOIS and refuses the flag |
| `--skip-assets` | | Skip asset fetching (favicon/CSS/JS downloads). `correlate` / `report` then print `assets skipped (--skip-assets)` under the isolation score and the score as `N/100 (partial)` (JSON: `assetsSkipped: true`) |
| `--hash-content` | | Fetch and hash CSS/JS file content (deeper template fingerprinting; on by default) |
| `--skip-content-hash` | | Skip CSS/JS content hashing — fingerprint by URL only (overrides the default). Correlation then compares the site's own CSS/JS by path (`shared-js-path` / `shared-css-path`), never as a shared hash; `correlate` prints `content hashes skipped (--skip-content-hash)` under the isolation score and the score as `N/100 (partial)` (JSON: `contentHashSkipped: true`) |
| `--pages <n\|routes>` | | Number: fetch top N sitemap pages, following one level of sitemap index (catches form/booking endpoints on subpages). Routes: comma-separated paths (e.g. `/de,/fr`) get a per-page SEO/hreflang audit (score plus the failing checks under each route, also in JSON as `pageAudits[].seoIssues`) — for i18n routes a homepage scan can't reach. Works on `scan`, `fleet`, `correlate`, `report` and `check` (where each route becomes a gate). Since 0.9.0 `check` refuses a number (exit 64): it audits routes, so pass a list or `all`; `fleet` takes a number, but does not gate-audit the pages it crawls. `all`: every HTML page the sitemap lists (index followed one level), audited like explicit routes, capped at 100 — no sitemap, or one that lists only `/` → root only plus a `pages` entry in `errors[]` naming the sitemap URL that was fetched. A route that answers with something other than an HTML page (a sitemap, a feed, an image) is listed as `(<media type>, not audited)` — no score, no findings (`pageAudits[].notAudited`). After `--pages all` the Sitemap row names the sitemap the routes were read from |
| `--pages-limit <n>` | | Raise the `--pages all` cap (default 100) |

> **`--pages` is per invocation.** `report`, `correlate` and `fleet` without `--pages` correlate homepage markup only — an identifier that lives on a subpage (a form or booking id on `/contact`) is never compared across domains, even if an earlier `scan --pages` saw it. Pass it to them too: `peep report --pages 5`.
| | `-v` | Verbose output — `check`: one line per security check below *good* that costs points (informational rows such as the CORS default are left out); `fleet`: per-domain gate failures (a redirect alias lists only what its site does not); `correlate`/`report`: hash values in findings (report: since 0.8.0), and since 0.9.0 the two content hashes behind a shared path and the signals that raise a pair's similarity without a finding (`also counted: <signal> (+N)`) |
| | `-q` | Quiet output (suppress per-domain lines, show summary only). Works on `scan`, `fleet`, `correlate`; on `check` use `--brief` |
| `--brief` | | Red-only output for gates/hooks: ≤ 10 lines per domain — missing/bad checks, HTTP errors, NOINDEX, scan errors; no good/warning lines. Implies `-q`. Works on `scan`, `check`, `fleet`. Since 0.9.0 `check --brief` also prints a note for every gate you typed that was not evaluated |
| `--lang <xx>` | | Send `Accept-Language: <xx>` on every fetch (incl. `--pages`). Default sends **no** `Accept-Language` at all (matches Googlebot) — a hardcoded `en-US` would audit a DE-default store's EN variant. The header actually sent is printed under `HTTP` |
| `--fleet <path>` | | Read `domains` / `pages` from a `fleet.yaml` (default `./fleet.yaml` if present) — schema shared with looksy/texter/trusty: `domains: [...]`, `pages: [...]`, `locales: [...]`, `viewports: [...]`; peep uses only `domains` + `pages`. An explicit `.peeprc` domains list and an explicit `--pages` always win. When `pages` come from the file, a `Note: pages from <path> (N routes)` line on stderr says so; `scan` under an `--only` list that names neither `html` nor `seo` does not audit them. An explicit `--fleet` path that does not exist, cannot be read or names no domain is a usage error (exit 64) that names the file; the implicit `./fleet.yaml` stays optional and may hold only `pages`. Format: see "fleet.yaml" under Configuration |
| `--cluster <name>` | | Cluster context for `check` / `fleet`: a name that starts with `clean` or `adult`, or a cluster the loaded `.peeprc` defines. Any other name is a usage error. Without it, once clusters are configured, a site in no cluster is judged as clean (since 0.9.0) |
| `--min-score <n>` | | Minimum security score for `check` command (default: 50). A value outside 0–100 is a usage error; the same holds for `--min-seo` |
| `--require-security-txt` | | Fail `check` if `security.txt` is absent, its fetch failed, or it is not valid: no `Contact`, or an `Expires` that is missing, not a date, or in the past (since 0.8.0) |
| `--require-email-auth` | | Fail `check` unless SPF is published with a `-all`/`~all` terminal and DMARC with `p=quarantine\|reject` — a transactional-mail domain without them is spoofable and lands in spam |
| `--min-seo <n>` | | `check`/`fleet`. Fail if the SEO score of the root page or any `--pages` route is below `n`. Since 0.9.0 the failure names the base of a partial score (`SEO score 94/100 on / over 9 of 12 checks (partial) is below --min-seo 95`) |
| `--require-seo <checks>` | | `check`/`fleet`. Comma-separated SEO check names that must rate *good* on the root page and every `--pages` route, e.g. `"Open Graph,Canonical URL"`. A required `robots.txt`/`Sitemap` whose fetch failed also fails. A check rates below *good* on a wrong value too: a canonical on another host or path, an hreflang set with an invalid code, no `x-default`, no self-reference or a one-way link, a robots.txt that blocks all crawlers, a JSON-LD block that does not parse |
| `--expect-hreflang <g>` | | `check`/`fleet`. Comma-separated `glob:none` pairs, e.g. `/blog/*:none` — routes matching the glob (trailing `*` = prefix match) are deliberately untranslated and exempt from the Hreflang check under `--require-seo` / `--min-seo` |
| `--expect-noindex <g>` | | `check`/`fleet`. Comma-separated route globs (trailing `*` = prefix) that are noindex by design, e.g. `/404*` — a NOINDEX there is a note, not a failure; `/` names the root, and the same routes are exempt from `--require-indexable` (since 0.9.0); the site-wide switch stays `--expect noindex` |
| `--expect <state>` | | `check`/`fleet`. Only `noindex` is accepted, any other state is a usage error. `--expect noindex` (aliases `--prelaunch`, `--allow-noindex`, `--stage pre-launch`) converts a noindex failure into a PASS annotated `noindex (declared pre-launch)` — for a site that's public for a payment-provider review but deliberately kept noindex until go-live. On a site that is indexable it still passes, with a note that says so (since 0.9.0). Must be passed explicitly per invocation, never a `.peeprc` default, so it can't mask a forgotten noindex after launch |
| `--require-indexable` | | `check`/`fleet`, since 0.9.0. Fail unless the root page and every `--pages` route can be indexed: no robots.txt `Disallow` that covers the route (for `*` or Googlebot), no noindex in a robots / googlebot meta or `X-Robots-Tag`, no canonical to another host. The failure names the route and the cause. A block for `*` fails also where Googlebot has its own allowing group. On a local target without `--host`, the root's canonical host is taken as the site's; when the root names none, two different hosts across the routes fail and a single one is a note. Routes in `--expect-noindex` are exempt. A source that was not evaluated (`--only` without `robots`, a failed robots.txt fetch, a route that is not an HTML page) fails the gate. Together with `--expect noindex` or one of its aliases it is a usage error |
| `--gate` | | `fleet`, since 0.9.0. Exit 1 when a deploy gate or a scanner fails on any domain, in text and with `-j`; the reason is on stderr (`Exit code 1: deploy gates fail on 2 site(s)`). Without it `fleet` exits 0 |
| `--pair <a=b>` | | `diff`, since 0.9.0. Compare domain `a` of the first file with domain `b` of the second as one site, e.g. a preview with production. Comma-separated for more than one: `a=b,c=d`. A name that is not in its file is a usage error |
| `--fail-on-regression` | | `diff`, since 0.9.0. Exit 1 when the comparison reports a regression, or when nothing could be compared — see "Snapshot Comparison" below |
| `--headers-file <path>` | | All commands except `diff`, since 0.9.0. Overlay a Cloudflare Pages / Netlify `_headers` file on the response headers of the root and of every `--pages` route — grade a local preview with the headers the host will add. The report names the headers that came from the file (`Headers from _headers: X-Frame-Options, …; replaces the server's …`). A file that is missing, unreadable or without a header rule is a usage error; `netlify.toml` is not read. What Cloudflare Pages does not honour is ignored and named on stderr, in the report (`Not applied: …`) and in `headersFile.ignored`: a header line over 2000 characters, a whole rule that starts with `http://`, names a port, has more than one splat or an over-long path line, and every rule after the 100th. An `https://host/…` rule matches the scanned host, or the `--host` name, on any port and protocol |
| `--dns <server>` | | Pin DNS resolution to this server (e.g. `1.1.1.1`) instead of the OS resolver — see [DNS Resolution](#dns-resolution). The scan text echoes it as `Resolver: <server> (--dns)` |

## Scanners

Peep runs 11 scanners across three phases, plus two derived scores (`seo`, `security`) computed from earlier output:

**Phase 1** (parallel): `dns`, `http`, `tls`, `whois`, `robots`
**Phase 2** (needs HTML from phase 1): `html`, `analytics`, `assets`, `content`
**Phase 3** (needs headers from phase 1): `security`, `tech`
**Derived**: `seo` (scored from `html` + `robots`)

| Scanner | What it checks |
|---|---|
| `dns` | A, AAAA, MX, TXT, NS, CNAME, CAA records; Google/Bing/Facebook verification tokens; parsed SPF (`include:`, `ip4:`/`ip6:`, terminal `all`) and `_dmarc` (policy, `rua`/`ruf` mailboxes) with a spoofability verdict (`+ SPF: -all …` / `- DMARC: none — spoofed mail is still delivered`); subdomains without their own `_dmarc` fall back to the organizational domain's record (`dmarcOrg`); CAA is looked up the tree to the organisational domain (`dns.caaInheritedFrom` names the parent the records came from); a name that does not resolve at all is a scanner error (`scan:<domain>/dns`), not an empty record set. Since 0.9.0 also the HTTPS record (`HTTPS: alpn h3,h2 · ECH · ip hints`), MTA-STS / TLS-RPT / BIMI and the DKIM key size, and a failed MX, SPF or DMARC lookup is a scanner error, not a missing record |
| `http` | Status, headers, timing, full redirect chain with each hop's status and HSTS (manual hop-by-hop, max 10), cookies, X-Robots-Tag |
| `tls` | Certificate issuer, SAN list, protocol, cipher, expiry |
| `whois` | Registrar, registrant org, creation/expiration dates (RDAP fallback for .dev, .app, etc.; an RDAP 429 is retried once after `Retry-After`, capped at 5 s). Each WHOIS field is read from its own line — an empty field stays empty. Since 0.9.0 also the updated date, the registrant's state or province and the days to expiry (yellow from 30 days, red from 14); hosts of one registrable domain share one lookup per run |
| `html` | Title, meta/OG tags, Twitter card tags (`twitter:card`, `twitter:image`, etc.), JSON-LD structured data (`@type`, `name`, `sameAs` for cross-site correlation), canonical URL, structure hashes, inline script/style hashes, comments, form/booking endpoints (Formspree, Calendly, Typeform, Tally, etc.); `metaRobots` (every robots / googlebot meta, joined) for noindex detection; `canonicalUrls` when a page has two different canonicals; `jsonLdErrors` when a JSON-LD block does not parse; e-mail addresses, since 0.9.0 also obfuscated ones (`jane [at] example [dot] org`, `Email: jane at example dot org`, HTML entities) |
| `analytics` | GA4, GTM, AdSense, Google Ads conversion, Umami (websiteId), Facebook Pixel, Clarity, Plausible, Cloudflare Analytics, Hotjar, Matomo, ExoClick, JuicyAds; TikTok / LinkedIn / Pinterest / Snap / X / Reddit pixels, Bing UET, Yandex Metrika; Segment, Mixpanel, Amplitude, PostHog, Sentry (org + DSN key), OneSignal; Stripe publishable key, PayPal client id, Shopify store, Klaviyo, Mailchimp account, Trustpilot; Intercom, Crisp, Tawk.to, HubSpot portal, Cookiebot, Disqus; Webflow site, Firebase project, Google API key, reCAPTCHA / hCaptcha / Turnstile site keys, Adobe Launch. 50+ DNS TXT verification tokens (Google, Facebook, Apple, Stripe, DocuSign, Atlassian, Notion, OpenAI, HubSpot, Zoho, Calendly, Shopify, …) land as `DNS:<vendor>`. With `--pages`, IDs found on subpages (checkout, contact, booking) are merged in — that's where Stripe keys and captcha site keys live |
| `assets` | Favicon hash, CSS/JS file hashes (content-based by default; an entry hashed by URL — `--skip-content-hash`, or a file that could not be fetched — carries `hashOf: "url"`; since 0.9.0 every script of the site itself is hashed, off-site scripts only when their URL has `.js`; a script the browser does not run or load, such as `type="text/plain"` or one inside a comment, is not listed, a `type="text/partytown"` script is), font families/sources (including CSS `@font-face`), image count (`<img>` + inline `<svg>` + CSS `background-image`), OG/Twitter card images. Since 0.9.0 four security headers of same-origin assets are compared with the page's: a CSP, HSTS or `X-Content-Type-Options` that both send with different values, or `Access-Control-Allow-Origin: *` on a script or stylesheet of a page that does not send it, is the warn finding `sec:<domain>/header-drift` |
| `robots` | `robots.txt` (blocked agents, `Disallow /`, disallow paths) + affiliate redirect path detection (`/go/`, `/out/`, `/aff/`, etc.); `ads.txt` pub-id parsing; `security.txt` (contacts, `Expires` with RFC 9116 <1y check, PGP signature); `humans.txt`; sitemap URLs |
| `content` | Adult keyword scoring (configurable threshold), meta rating, RTA label, affiliate network detection (adult + clean), ad network detection |
| `security` | Security headers score (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, COEP, CORP, security.txt (a warning when the file has no `Contact` or no valid, future `Expires`), server version disclosure). Since 0.9.0 HSTS sent over plain http is an info row with 0 points, because browsers ignore it there: the score and the finding are those of a site that sends none. Checks that do not move the score: CORS `Access-Control-Allow-Origin: *` wildcard, HTML comments, CSP script allowlist cross-reference (scripts loaded from origins not in `script-src`; since 0.9.0 a pass reads `N/N script origins allowed`). Since 0.9.0 also `Cookies` (no `Secure` on https, a session-like cookie without `HttpOnly`, `SameSite=None` without `Secure`; a missing `SameSite` alone is an info row), `Mixed content` (`http://` scripts, stylesheets, iframes, `<object>`, `<embed>` and form targets on an https page are a warning, images and media an info row), `Access-Control-Allow-Credentials: true` together with a `*` origin, and `CSP vendor hosts` (an API host the page names that `connect-src` blocks). An HTML comment is a warning only when it holds an internal hostname, an IP that does not read as a version number, an email, a credential word with a value (`api_key=abc`; a plain word as in `password: swordfish` is not flagged), a TODO / FIXME or `staging`, and the row shows up to three excerpts; other comments are an info row. Framework markers such as React/Next `<!--$-->` are ignored; licence banners and conditional comments are counted, not judged. Also extracts form/booking providers declared in CSP (`calendly.com`, `formspree.io`, …) and violation-report collectors (CSP `report-uri`, `Report-To`, `Reporting-Endpoints` — e.g. `<account>.report-uri.com`, Sentry ingest) for fleet correlation |
| `tech` | Stack fingerprinting: frameworks (Next.js, Nuxt, Astro, Gatsby, Hugo, WordPress, etc.), CSS (Tailwind CSS via utility class analysis), CDNs (Cloudflare, Vercel, Netlify, AWS CloudFront), hosting (GitHub Pages, Cloudflare Pages — boosted by CNAME to `*.pages.dev`), servers (Nginx, Apache, Caddy), monitoring (NEL/Report-To network error logging) |
| `seo` *(derived)* | SEO score over `html` + `robots`: title, meta description, canonical, Open Graph, Twitter card, language, viewport, JSON-LD, robots.txt, sitemap, hreflang, HTTPS. The canonical is judged against the final URL of the page (another host is bad, another path a warning), an hreflang set is validated (codes, `x-default`, self-reference, one-way links under `--pages`), and a robots.txt that blocks all crawlers or Googlebot is bad unless the page is noindex. Since 0.9.0: the `og:image` is requested and an error status or a non-image makes Open Graph bad (a network failure reads `not verified`; no request under `--skip-assets`); a known JSON-LD type without a required property is a Structured Data warning (`WebSite missing url`), a missing recommended one is only named; Hreflang is `not applicable (single-language site)` when nothing points to a second language (a `<link hreflang>`, a link inside the site in another language, a locale code as first or last path segment, the same name under a country TLD); a 2xx page that reads as an error page is the warn finding `seo:<domain>/soft-404`. Addressable via `--only seo` (runs its source scanners); checks whose source scanner didn't actually produce a result — not selected under a partial `--only`, *or* selected but its fetch failed — are reported as *not evaluated* rather than failing, and the score itself is `null` ("not evaluated") rather than a fabricated 0 or 100 when nothing at all was evaluated. robots.txt and the sitemap are judged per file: only a 404/410 answer (or an HTML page served in place of the file) counts as missing; a fetch that fails (network error, timeout, 5xx, 403/429) leaves that check *not evaluated* |

Use `--only` to run a subset: `peep scan example.com --only dns,tls,security`. Derived scores are selectable too — `peep scan example.com --only seo` runs `html` + `robots` and computes the score.

## DNS Resolution

`http` and `tls` resolve hostnames via `fetch()`/`tls.connect()`, which use the
OS resolver (`dns.lookup()` — getaddrinfo, with its own cache). The `dns`
scanner queries nameservers directly (`dns.resolve4`/etc, c-ares) and doesn't
go through that cache. Normally this is invisible — but right after a domain
is cut over (new nameservers, fresh DNS record), the OS resolver can still
hold a stale negative-cache entry while a direct query already resolves fine.
That split produced a real incident: `dns` scanned clean while `http`/`tls`
both threw `getaddrinfo ENOTFOUND` for the same, already-live domain.

Peep patches `dns.lookup()` process-wide (the one function `fetch()` and
`tls.connect()` both call internally — verified empirically, not just
documented behavior) so every scanner resolves through the same decision:

- **OS resolver succeeds** — used as-is, unchanged from stock Node.
- **OS resolver fails** (`ENOTFOUND`/`ENODATA`) — cross-checked against a
  public/configured resolver (`1.1.1.1` by default, or `--dns <server>`):
  - Disagreement + no `--dns` given (the default) — the OS failure still
    stands (nothing is silently overridden), but the error now reads e.g.
    `getaddrinfo ENOTFOUND example.com — local resolver returned NXDOMAIN but
    1.1.1.1 resolves (192.0.2.1) — likely stale negative cache; retry
    with --dns 1.1.1.1` instead of a bare `ENOTFOUND`.
  - Disagreement + `--dns <server>` given — the public answer is used and the
    scan proceeds normally.
  - Both resolvers agree there's nothing — the original error, untouched.

```bash
peep scan example.com                  # default: OS resolver wins, warns on disagreement
peep scan example.com --dns 1.1.1.1    # bypass a stale OS negative-cache entry
```

`--dns` also pins the `dns` scanner's own record queries to that server. When every record query answers NXDOMAIN, the `dns` scanner reports `name does not resolve (NXDOMAIN)` as a scanner error instead of an empty record set; without `--dns` it first asks the OS resolver, so a name known only to the hosts file or mDNS keeps its (empty) DNS block.

## Noindex / Staging Detection

Peep detects sites that are not yet indexable and marks them as `NOINDEX`. A site is flagged if:

- `<meta name="robots" content="noindex ...">` or `<meta name="googlebot" content="noindex ...">` is present in the HTML
- `X-Robots-Tag: noindex` response header is set

`NOINDEX` status is shown prominently in `scan`, `fleet`, and `report` output. The `check` command will fail if the site is still `NOINDEX`.

On a noindex page — the root or a `--pages` route — four SEO checks are skipped, not scored: Meta Description, Canonical URL, Hreflang and Structured Data. `--min-seo` judges the remaining checks, and `--require-seo` cannot fail on a skipped one. A robots.txt that blocks crawlers is not held against a noindex page.

## Auth-Gated Targets

A host fully behind an identity gate (detected: Cloudflare Access — login-page
final URL, `cf-access-domain` header, or `www-authenticate: Cloudflare-Access`)
makes every fetch land on the IdP challenge page, so HTML-derived checks would
grade that page, not the site. Peep flags this as `AUTH-GATED`: scan output
carries a prominent warning, `--brief` replaces the SEO/security detail lines
with a single "target requires authentication" line, `findings[]` collapses to
one `sec:<domain>/auth-gated` warning, and `check` fails with a distinct
message while skipping the noindex/security/SEO/content gates. DNS-based
email-auth checks still run (a gated subdomain without records of its own is
judged against the organizational domain's DMARC — see *Email authentication*). Raw JSON keeps the login page's
scan data, annotated by `http.authGate`.

## Grey-red Classification

Classification is a **weighted signal score**, not a machine-learning classifier.
`content` collects signals from five sources:

| Source | Detail |
|---|---|
| Body text | 66 keyword patterns (`src/patterns/adult-keywords.ts`), each tagged with a severity and one of 12 categories, matched against de-tagged HTML |
| Domain name | The same patterns (excluding `low` severity) run against the hostname, so an adult domain with a clean landing page still scores |
| Image `alt` text | Same patterns, `low` severity skipped |
| Declared ratings | `<meta name="rating">` and the RTA label — both `critical` |
| Networks | Affiliate links and ad-network scripts flagged `isAdult` in the pattern lists — `critical` |

Each signal contributes by severity — `critical` 25, `high` 15, `medium` 5,
`low` 1 — multiplied by a repetition weight (1× for a single mention, 1.5× at
3+, 2× at 10+), summed, and capped at 100. A site is ADULT when the score meets
`thresholds.adultScore` (default 30).

A cluster whose name starts with `adult` (case-insensitive) is a red cluster.
Adult signals on a site in any other cluster — including one not assigned to a
cluster at all — raise a `critical` cross-cluster finding and exit 2.

> **Limitation:** this is pattern matching without context. A page *about*
> blocking adult content, a parental-control product, or a news article can
> trip `critical` keywords and classify as ADULT. Since `check` gates deploys on
> this, tune `thresholds.adultScore` for your fleet and treat a surprising
> ADULT verdict as "inspect the signals" (`peep classify -j`) rather than
> ground truth.

## Correlation

The `correlate` and `report` commands compute a pairwise similarity matrix across all fleet domains. Findings are categorized by severity:

| Severity | Examples |
|---|---|
| **critical** | Shared GA4/AdSense/GTM/Umami ID, shared Facebook pixel, shared Plausible `data-domain`, shared account-level vendor key (Stripe, PayPal, Google Ads, Mailchimp, Shopify store, Sentry DSN, TikTok/LinkedIn/Pinterest/Snap/X/Reddit pixel, Bing UET, Yandex, Hotjar, Segment, Mixpanel, Amplitude, PostHog, Klaviyo), TLS SAN covering both domains, adult content on clean site, shared Google/Bing/Facebook DNS verification tokens, SPF `include:`/`redirect=` naming another fleet domain, DMARC/CAA reports sent to a mailbox on another fleet domain, shared CAA `accounturi=` |
| **high** | Shared favicon hash, same IP (cross-cluster), shared registrant org, identical ads.txt, shared ads.txt pub-ids across clusters, shared JSON-LD `sameAs` URLs, shared JS content hashes (cross-cluster), shared form/booking endpoints (Formspree, Calendly, etc.), shared Clarity project, shared self-hosted Plausible/Umami instance, shared workspace-level vendor key (Intercom, Crisp, Tawk, HubSpot, reCAPTCHA/hCaptcha/Turnstile site key, Google API key, Firebase, Webflow, Cookiebot, OneSignal, …), same DMARC `rua`/`ruf` or CAA `iodef` mailbox on 2+ sites, shared SPF sender IP (cross-cluster), shared CSP/NEL report collector (`<account>.report-uri.com`, Sentry ingest, identical endpoint), a profile URL or social handle exposed by two or more sites — `security.txt` `Contact:` URL, JSON-LD `sameAs`, `twitter:site` / `twitter:creator` (`shared-profile`; not restated when `sameAs` or `twitter:site` already matches on every one of them) |
| **medium** | Shared MX records (cross-cluster), registration dates within 7 days, shared meta generator (cross-cluster), shared affiliate redirect paths across clusters, shared CSS content hashes (cross-cluster), shared `twitter:site` handle, shared form/booking provider declared in CSP (Calendly/Formspree; pairwise, plus a fleet-wide rollup from three sites), shared non-commodity SPF `include:` (cross-cluster), the same postal address in JSON-LD with a street, PO box or postal code (`shared-postal-address`, cross-cluster), the same `security.txt` contact that no other finding names, such as a phone number (`shared-securitytxt-contact`, cross-cluster), the site's own CSS/JS at the same path with different or unhashed content (`shared-css-path` / `shared-js-path`, cross-cluster), same security-header policy (`shared-header-policy`, cross-cluster) |
| **low** | Shared nameservers, shared robots.txt hash, shared font sources, shared sitemap URL patterns, shared IP (same cluster), shared MX/head structure/generator/CSS/JS/SPF (same cluster — downgraded), same own CSS/JS path or security-header policy (same cluster), the same security.txt form (`shared-securitytxt-shape`), the same JSON-LD keys and `@id` fragments (`shared-jsonld-shape`), the same city and country in JSON-LD without a street, or the same address within one cluster (`shared-postal-address`), the same `security.txt` contact within one cluster |

**Clean↔adult pairs** (since 0.9.0): a finding that links a site of an adult cluster with a site outside one goes up one severity step, and the report names the sites: `[shared-robots] Identical robots.txt (clean↔adult: example.org is in adult-1; example.com is in no cluster, counted as clean) — raised from low`. A high finding there becomes critical, so `correlate` and `report` exit 2. JSON: `cleanAdult`, `raisedFrom`, `adultDomains`, `clusterOf`.

**Same-cluster scoring**: Infrastructure findings (MX, head/body structure, generator, inline scripts, CSS, favicon) between domains in the same cluster are automatically downgraded in severity, since sharing is expected within a cluster. Cross-cluster sharing of the same signals remains at full severity.

**Commodity vs. genuine signals**: Signals shared by "any Cloudflare + Astro" site (nameservers, MX, bulk-mailer SPF includes such as `_spf.google.com`/`sendgrid.net`, the hosted `plausible.io` script, popular webfonts, sitemap/robots templates, generic generator/server/cookie headers) are weighted low in the similarity matrix and discounted in the isolation score, so unrelated brands on the same stack don't read as linked. Operator-specific signals (favicon, TLS SAN, shared form/booking handle, first-party JS, analytics IDs) carry the most weight.

**Coverage caveat**: sites whose fetch failed or that returned an error status contribute only DNS/TLS/WHOIS signals — none of their HTML, analytics or asset fingerprints were observed. The report lists them under `Coverage: n/N sites reachable` (JSON: `unreachable[]`) and the "looks good" verdict is annotated, so 7 dead sites out of 10 can't masquerade as a well-isolated fleet.

**Fleet-wide rollups**: a `sameAs` URL, form endpoint, CSP form provider or `twitter:site` handle shared by three or more sites adds one `fleet-wide-*` finding per value beside the pairwise findings. On two sites only the pairwise finding is reported — one shared fact, one penalty.

**Redirect aliases**: a scanned host whose final URL lands on another scanned host (`www.example.com` → `example.com`) is the same site, not a second one. `correlate` and `report` leave it out of the pairwise matrix. `fleet` counts it once in its rollups: the spoofable, NOINDEX and error-status lists, `same check fails on N/M domains` (M counts sites), and `check.rollup[]` / `findings[]` of `fleet -j`. The `fleet -v` detail folds the same way (since 0.8.0): an alias lists only the failures its site does not list. `classify` and the Per-Site Summary of `report` print one `→ <target> (same site)` line for it. Nothing is hidden: a failure or finding that only the alias has stays listed under the alias's own name, a clean-cluster violation on an alias is always printed, and the per-host data (`results[]`, `check.results[]`, every `classify -j` row) stays complete. When folding leaves fewer than two sites, correlation is skipped: the report says `Not evaluated — correlation skipped.` and prints no verdict and no matrix. In JSON the skipped report carries `"score": null` and `"matrix": {}` (since 0.8.0; 0.7.0 wrote `100` and a 1×1 matrix). Since 0.9.0 a host whose `rel=canonical` names another scanned host (a preview of the site) is folded in the same way and labelled `alias (canonical)`. It is not folded when the page has two canonicals, or when either page does not answer 2xx or reads as an error page. When a chain of canonicals ends on such a page, the live hosts before it are folded with each other. Two hosts in different clusters, or with different adult verdicts, stay a pair, whether the link is a redirect or a canonical. Once clusters are configured, a site in no cluster counts as clean here too: it folds into an adult cluster site only when its own content is adult. A `www` host and its apex fold also when only one of them is in a cluster. A run with no gate failure ends with `deploy gates: N site(s), all pass`; under `--only` the line reads `no failure — only <list> scanned, other gates not evaluated`.

**Security-header policy**: `shared-header-policy` fires when at least two of three hand-set parts are identical on both sites — the `Permissions-Policy` value (5+ directives; case, spacing and order ignored), the CSP policy (4+ directives; nonces, hashes, the site's own host and report collectors ignored) — or, when the policies differ, the CSP directive set (8+ directives: the same directive names and the same directives closed with `'none'`, whatever hosts each site allows) and the complete COOP/COEP/CORP trio. One matching part, or a short common preset, is not reported. The part labels in the finding are `CSP policy (N directives)` and `CSP directive set (N directives)`; one CSP never counts as two parts.

**Asset paths**: a CSS/JS file the site serves itself is compared by content hash. When the content differs or was not hashed (`--skip-content-hash`, a failed fetch), the same path on both sites is `shared-css-path` / `shared-js-path` — a discounted commodity signal, never a shared hash. The same off-site URL on both sites still counts as the same file. Scripts the hosting platform injects (`/cdn-cgi/…`, `/_vercel/insights/…`, `/.netlify/…`) count as commodity, never as `shared-js-hash` or `shared-js-path` (since 0.9.0).

The **isolation score** (0-100, higher = better) uses a normalized penalty formula:

- **Fleet-wide penalties** (shared tracking IDs, cross-cluster violations, DNS verification tokens) apply at full weight: `criticals×25 + highs×10 + mediums×5 + lows×2`
- **Pairwise penalties** (per-pair findings) are normalized by `ceil(C(n,2)/3)` so large fleets don't auto-zero from expected infrastructure overlap
- Formula: `score = max(0, 100 − fleetPenalty − round(pairwisePenalty / normalizer))`

A 9-domain single-cluster fleet sharing only commodity infrastructure (MX + templates) stays well-isolated, since those signals are discounted; the same fleet with a shared GA4 ID still drops to 75. Scores below `correlationWarning` trigger exit code 1; any critical finding triggers exit code 2.

## `peep diff` — Snapshot Comparison

Compare two JSON outputs of `peep` (`scan`, `fleet`, `check`, `correlate` with `-j`, or a `report --out <file>.json` file) to track changes over time. A JSON file that is none of these is refused with exit 64:

```bash
peep diff audit-2026-01.json audit-2026-02.json
peep diff scan-before.json scan-after.json -j
peep diff preview.json prod.json --pair preview.example.com=example.com   # two hosts, one site
peep diff before.json after.json --fail-on-regression                     # exit 1 when something got worse
```

Shows: new/resolved correlation findings, new/removed domains, analytics and third-party ID changes (GA4, AdSense, GTM, Facebook pixel, Clarity, and every vendor key such as a new Stripe key or chat widget appearing on a deploy), SPF/DMARC posture drift, noindex status changes (NOINDEX→LIVE or LIVE→NOINDEX), adult score changes >= 10 points, security-score and SEO-score drift, SEO checks that started/stopped failing, and — for `--pages` route audits present in both files — per-page SEO score, failing checks, canonical and noindex changes (e.g. "/de lost its og:image" between two deploys).

It also compares the identity and linkage surface: JSON-LD types and `sameAs` profile URLs, e-mail addresses and form endpoints found on the page, `exposedIdentifiers` (by kind and value), the root canonical URL, the favicon hash, CAA records, the DNSSEC state, the WHOIS registrant organization, and the TLS issuer and SAN list. A field is compared only when both files carry it, so a baseline written before a field existed never reads as a removal. In `-j` output these entries have `type: "opsec_change"`; the canonical URL is a `page_change`.

Since 0.8.0 it also compares the deploy surface and the rest of what correlation reads: DNS verification tokens (`new verification token: <service>: <token>`), the HTTP status, the final URL, the redirect chain with each hop's status and HSTS, `X-Robots-Tag` and the robots meta, the policy headers (CSP and Permissions-Policy directive by directive; a nonce is not drift), security checks that started or stopped failing, NS / MX / A / TXT records, the WHOIS registrar, the robots.txt hash and whether it blocks every crawler, security.txt and its contacts, third-party script origins, the twitter handles, HTML comments, every analytics vendor, and per-page form endpoints.

Since 0.9.0 it also compares postal addresses, header drift, mixed content, soft 404s, MTA-STS / TLS-RPT / BIMI / HTTPS records, DKIM key sizes, the WHOIS registrant's state and country, robots.txt `Disallow` lines, and findings that no check row stands for. After a failed DNS lookup in either file, what came from it (MX list, SPF / DMARC / DKIM verdicts, TXT records, verification tokens, DMARC mailboxes) is not compared. When only one of the two scans used `--headers-file`, the response headers and security checks are not compared.

**Two hosts as one site** (`--pair a=b`): the entries carry the second name, the header line reads `a ↔ b`, and a value that differs only in the host name (canonical, sitemap URL) is not a change.

**Regressions** (`--fail-on-regression`): exit 1 with `Exit code 1: N regression(s)` on stderr; `-j` always carries the count as `regressions`. A regression is a lower score, a check that went from passing to failing or from warning to bad, a new site or correlation finding, a correlation finding with a higher severity, a new exposed identifier, a root or route that stopped answering, a new noindex, a new `Disallow: /` that closes the site to `*` or Googlebot (for another bot it is printed, not counted), content that turned from CLEAN to ADULT, a soft 404, new header drift, a smaller DKIM key, or new active mixed content. A check the older file did not evaluate is printed but not counted (`not counted: 1 check(s) the older file did not evaluate`). When nothing could be compared the exit code is 1 too (`Exit code 1: nothing was compared`). When only some sections were not compared, a note on stderr names them (`Note: --fail-on-regression did not see html, robots (not compared)`) and the exit code does not change.

**Files of an older peep**: every scan result carries `peepVersion` since 0.9.0. A check that 0.9.0 added is not compared with an older file (`not compared: 1 check(s) new in 0.9.0 (older file predates them): Cookies`). Checks that existed before are compared, some are stricter now, and the script list has changed, so take a new baseline after an upgrade.

A field that is present but not shaped the way peep writes it (a hand-edited file, a much older peep) is skipped, never fatal: the text report prints `skipped: <domain>: <field> (unexpected shape)`, `-j` lists it in `compared.skipped`, and a diff with a skipped field says `No differences in the compared fields — N field(s) skipped.` instead of `No differences found.` A section that only one file scanned (a full scan against `--only dns`, a scan with `--pages` against one without, a report against a scan file) is never read as a removal: the text report prints `not compared: <domain>: <sections> (absent in the first|second file)`, `-j` lists it in `compared.notCompared`, and the result line says `… M not compared.`

The summary line counts a `--pages` route, an id, a token or a list entry that appeared or disappeared as added / removed, not as changed.

`diff` compares only these semantic fields. Volatile data — timestamps, timings, TLS expiry countdowns, per-build asset hashes, page-structure hashes, the sitemap hash — is never compared, so a Next.js redeploy with no real change diffs clean. The footer names what was compared: `compared: index state, analytics ids, … — ignored 12 volatile (…)`.

## `peep check` — Deploy Gate

Run as a CI/CD gate before deploying a domain:

```bash
peep check mysite.com --cluster clean
peep check mysite.com --min-score 70
peep check mysite.com --require-security-txt
peep check mysite.com --require-email-auth              # SPF -all/~all + DMARC quarantine/reject
peep check mysite.com --cluster clean --allow-noindex   # pre-launch: noindex is intentional
peep check mysite.com --only tls,robots                  # gates whose scanner didn't run are noted (naming the gate), not failed; the root's status and noindex are always judged
peep check mysite.com --pages /de,/en --require-seo "Open Graph,Canonical URL" --min-seo 80
peep check mysite.com --pages all --require-indexable           # go-live: every page can be indexed
peep check http://localhost:4321 --headers-file dist/_headers   # local preview with the headers the host will add
peep fleet --gate --min-score 70                                # the same gates over the whole fleet, exit 1 on a failure
```

Exit 0 only if **all** of:
- Root URL answers with a non-error status (a 4xx/5xx — e.g. Cloudflare 526 origin-cert error — fails outright; Cloudflare 52x codes are explained in plain words)
- No adult signals detected (if the site is in a clean cluster or `--cluster clean` is given; since 0.9.0 also for a site in no cluster, once clusters are configured)
- Site is **not** NOINDEX (indexable by search engines) — unless declared
  pre-launch, see below
- robots.txt does not close the site (`Disallow: /` for every crawler or for Googlebot; since 0.9.0 by RFC 9309, where the longest match wins and `Allow` wins a tie; closed for `*` with Googlebot let in by its own group still fails) — unless declared pre-launch (since 0.8.0; judged when the robots scanner ran)
- The root page and every `--pages` route can be indexed: robots.txt rules, noindex, canonical host (if `--require-indexable`)
- Security header score >= `--min-score` (default: 50)
- `security.txt` present and valid — a `Contact`, and an `Expires` that parses and is not in the past (if `--require-security-txt`)
- SPF published with `-all`/`~all` and DMARC with `p=quarantine|reject` (if `--require-email-auth`) — a storefront that sends order mail from a domain with no DMARC is both spoofable and headed for spam
- SEO score of the root page and every `--pages` route >= `--min-seo` (if given); the failure names the checks that dragged it down
- Every check named in `--require-seo` (e.g. `"Open Graph"`) rates *good* on the root page and every `--pages` route — the "a page lost its `og:image` in this deploy" gate
- Every `--pages` route answers 2xx and is not noindex (unless declared pre-launch) (`--pages all` gates every sitemap page) A `/` in `--pages` is the root and is judged once.
- No scanner failed outright (any scanner, not only DNS/HTTP/TLS; deliberate skips such as an explicit `http://` target's TLS/WHOIS are not failures). Since 0.9.0 a failed MX, SPF or DMARC lookup is a `dns` scanner failure

Exit 1 with a clear explanation of what failed. A mistake in the command itself — an unknown flag or command, a flag the command does not read, an unknown `--require-seo` or `--only` name, a malformed flag value, a missing or unusable `--config`, `--fleet` or `--headers-file` file — exits 64 instead, so CI can tell a typo from a failing site.

### Pre-launch noindex

A deliberate pattern before go-live: the site is public (so a payment
provider can review it) but kept `noindex` until launch. The plain gate
correctly fails that — it can't tell "forgot to remove noindex" from
"intentionally not launched yet". `--expect noindex` (alias `--prelaunch`)
disambiguates:

```bash
peep check mysite.com --cluster clean --expect noindex
peep check mysite.com --cluster clean --prelaunch        # same thing
```

The noindex failure becomes a PASS annotated `noindex (declared pre-launch)`;
every other check (adult content, security score, critical errors) still
gates normally. The flag is per-invocation only — it is never read from
`.peeprc` — so it can't quietly keep passing after the site actually launches
and someone forgets to remove noindex.

Since 0.9.0 the flag is not silent on a site that is already indexable: the gate
passes with the note `--expect noindex, but mysite.com is indexable (no noindex
in the header or a robots meta)`, also under `--brief` and in JSON.

## Email authentication (SPF / DMARC / CAA)

The `dns` scanner reads the apex `v=spf1` TXT, the `_dmarc.<domain>` TXT and
CAA records and prints a verdict per record:

```
    CAA: issue letsencrypt.org, iodef mailto:certs@example.com
    + SPF: -all · include: _spf.google.com — hard fail for unlisted senders
    ~ DMARC: p=none rua=dmarc@example.com — monitoring only, spoofed mail is still delivered
```

A host with no CAA of its own inherits the records of the closest parent that has some (RFC 8659), up to the organisational domain; the line then reads `CAA: inherited from example.com — issue letsencrypt.org`. `CAA: none — any CA may issue certificates for this domain` is printed only when no name on that path publishes CAA.

- **SPF** — `-all` / `~all` is good; `?all`, no terminal, or `+all` is weak/bad;
  more than 10 `include:`/`redirect=` terms exceeds the DNS-lookup limit
  (permerror). A domain that never sends mail should still publish
  `v=spf1 -all`.
- **DMARC** — `p=reject`/`quarantine` is good; `p=none` (monitoring) and
  `pct<100` are warnings; missing means SPF/DKIM failures are never enforced.
- **Subdomains** — no `_dmarc.<host>` record → the organizational domain's
  `_dmarc` is consulted (RFC 7489 §6.6.3); its `sp=` (default `p=`) governs the
  subdomain. Enforcing (`reject`/`quarantine`) → `i DMARC: inherited from
  example.com sp=reject` (info — never a finding, passes
  `--require-email-auth`); `sp=none` → warning; no org record → missing. A
  subdomain with **no MX** under an enforcing org policy also reports *SPF* as
  info (`no MX; covered by example.com DMARC sp=reject`) — it sends no mail and
  spoofing is already blocked. Org domain = last two labels (three under
  `co.uk`/`org.uk`/`com.au`/`co.jp`/`com.br`/`co.nz`); JSON: `dns.dmarcOrg`.
- **DKIM** — informational: common selectors (`default`, `google`, `resend`,
  `zoho`, `k1`, `selector1/2`, …) are probed at `<sel>._domainkey.<domain>`;
  a hit lists the selectors, a miss says which were probed (a sender's real
  selector may not be in the list, so this never fails `--require-email-auth`).
  Since 0.9.0 an RSA key under 2048 bits is a warning and one under 1024 bits
  is bad (finding `email:<domain>/dkim`).
  DKIM present + `p=none` adds the hint *safe to move to p=quarantine*, or, when
  every key found is under 1024 bits, the hint to replace the key first.
  A null-sender domain (SPF is exactly `v=spf1 -all` and DMARC is `p=reject` for all mail)
  reports a DKIM miss as info, not a warning — it sends no mail, so no key is
  expected. A host with no MX and no SPF sender (SPF absent, or exactly
  `v=spf1 -all`) gets the same info rating: nothing indicates it sends mail.
  Its missing SPF and DMARC stay findings.
- **No-mail hosts** — the DNS block prints `MX: none` (a null MX reads
  `MX: null MX (0 .) — accepts no mail`). When DMARC is missing on a host with
  no MX and no SPF sender, `check --require-email-auth` suggests the
  null-sender set instead of a mailbox: `_dmarc TXT "v=DMARC1; p=reject;"`,
  `TXT "v=spf1 -all"`, `MX "0 ."`. A `rua=mailto:postmaster@<domain>` is only
  suggested when the domain has an MX to receive it. Only the records the host does not publish yet are listed: a host that already has a null MX gets `no mail exchange and no SPF sender — publish the rest of the null-sender set: …`.
- **Failed lookups** (since 0.9.0) — an SPF, DMARC, DKIM or MX query that ends in
  SERVFAIL or a timeout is *not evaluated*, never *missing*. A failed SPF, DMARC
  or MX lookup is one `dns` scanner error (`scan:<domain>/dns`), so `check` fails.
  A failed DKIM lookup is said on the DKIM row only and fails nothing.
- **MTA-STS, TLS-RPT, BIMI** (since 0.9.0) — info lines: the record, or
  `not published` on a host that receives mail. Never a finding.
- **Platform hosts** (since 0.9.0) — under `pages.dev`, `workers.dev`,
  `vercel.app`, `netlify.app`, `github.io` and similar suffixes the site owner
  cannot publish DNS records. A missing SPF or DMARC there is info, not a
  finding, and nothing is inherited from the platform's own DMARC record.
  A missing record there still fails `--require-email-auth`; the line names the
  platform.

Beyond posture, these records are **ownership signals** the correlation stage
uses: the same `rua=` mailbox on two domains is the same mail administrator; an
`include:` that names another fleet domain, or reports delivered to a mailbox
on another fleet domain, is an explicit cross-domain link written into DNS.
Bulk-mailer includes (`_spf.google.com`, `sendgrid.net`, …) are commodity and
ignored. `peep fleet` lists every spoofable domain in one block, and `peep diff`
reports SPF/DMARC drift between two snapshots.

## Scanning hostile targets

peep's job is pointing itself at domains it doesn't control, so page content is
treated as untrusted input:

- **SSRF guard** — a scanned page controls its own `<link rel="icon">`,
  stylesheet and `<script src>` values. Those subresource URLs are only fetched
  when they resolve to a public address, so a page can't aim peep at
  `169.254.169.254` (cloud metadata), `127.0.0.1`, or RFC1918 space. Non-HTTP
  schemes (`file:`, `javascript:`, `data:`) are rejected outright. IPv4-mapped
  IPv6 (`::ffff:127.0.0.1`) is unwrapped and judged by the embedded address.
- **Target host stays trusted** — the guard only applies to URLs harvested from
  page content. A subresource on the host you asked peep to scan is always
  allowed, so `peep scan http://localhost:3000` against a local build works.
- **Response size caps** — a timeout bounds how *long* a response may take, not
  how much it may send. Bodies are read through a byte ceiling (10 MB for
  pages, 5 MB for assets). Truncation is deterministic, so content hashes stay
  comparable across domains.
- **Bounded patterns** — extractor regexes use bounded spans instead of
  unbounded `.*?`, so a crafted page can't drive quadratic matching and stall a
  fleet scan.

## JSON output

`--json` / `-j` (or `--format json`) emits one of three top-level shapes,
every one carrying a `findings[]` — every non-good security header, SEO
check, SPF/DMARC/DKIM check, and scanner that failed to run, as
`{ id, scope: 'site', severity: 'crit'|'warn', title, detail?, hint? }`
(ids `sec:<domain>/<header>`, `seo:<domain>/<check>`,
`email:<domain>/<spf|dmarc|dkim>`, `scan:<domain>/<scanner>`). `missing`/`bad`
security headers are `crit` unless the header is merely `missing` (then
`warn`) — except HSTS missing on a host that answers plain HTTP, which is
`crit` (since 0.9.0 also when the header is sent over plain http, where browsers
ignore it). A certificate is `crit` from 14 days before expiry, `warn` from 30.
`missing`/`bad` SEO checks are `crit`, except a missing robots.txt or
sitemap, which is `warn` (site-level and `@<route>` alike):

Since 0.6.0: `check:<domain>/<rule>` (deploy-gate failures, crit; on
`fleet -j` / `check -j` — a failed scanner is already reported as
`scan:<domain>/<scanner>` and gets no `check:` twin),
`seo:<domain>/<check>@<route>` (one per `--pages` route issue), and
warning-rated `sec:` rows are now `warn`.

Since 0.8.0: ids are unique within one result's `findings[]`; a `/` in `--pages` adds no `…@/` twin of the root's SEO findings; the `hint` of a `check:` finding is the `peep check` command with the gate flags of the run (`peep check example.com --min-seo 99 --pages /,/404`); new ids `check:<domain>/robots-txt-blocks-crawlers` and `check:<domain>/security-txt-invalid`.

Since 0.6.1: the `robots` block gains `sitemapState` (`present` / `absent` /
`unknown` / `unverified`); `robots.fetchFailed` lists probes that got no
definitive answer. Neither is a finding — read them from the report itself.

Since 0.8.0, all optional: `html.canonicalUrls` (set when a page has two or more different canonicals), `html.jsonLdErrors` (JSON-LD blocks that do not parse), `pageAudits[].notAudited` (the media type of a route that is not an HTML page — `seoScore` is `null`), `robots.sitemapReadUrl` (the sitemap `--pages all` read). `html.metaRobots` joins every robots / googlebot meta with `, `.

Since 0.7.0: `fleet -j` gains an optional top-level
`aliases: [{ from, to }]`, present only when a scanned host redirects to
another scanned host. `check.rollup[]` and the rollup `findings[]` then count
that pair as one site (`totalDomains` is the number of sites); `results[]` and
`check.results[]` keep one entry per host. `classify -j` marks such a row with
`aliasOf: "<target>"`, and `report --out <file>.json` carries the same
optional `aliases`.

- `peep scan <domain> -j` (one domain) — the report itself; `findings[]` is
  a field on it, same as any other `ScanResult` field. Shape since 0.3.0.
- `peep scan <domain1> <domain2> ... -j` (two or more) — `{ results, findings }`:
  `results` is the array of per-domain reports, `findings` is every result's
  `findings[]` concatenated, so a consumer reads one top-level array either way.
  Shape since 0.5.0 (0.4.0 and earlier: a bare array of reports).
- `peep fleet -j` — `{ results, check, findings }`: `results`/`check` as
  before, `findings` is the fleet rollup — an id shared by 2+ domains folds
  into one `sec:fleet/<check>` finding (`count`, `domains`, worst severity
  of the members); a finding unique to one domain stays under its own id.
  Shape since 0.5.0 (0.4.0: `{ results, check }`; 0.3.0 and earlier: a bare
  array of reports).

One real record (`peep scan example.com --json | jq '.findings[] | select(.id | startswith("sec:"))' | head -1`):

```json
{
  "id": "sec:example.com/strict-transport-security",
  "scope": "site",
  "severity": "warn",
  "title": "Strict-Transport-Security: HSTS not set — site can be accessed over plain HTTP",
  "detail": "HSTS not set — site can be accessed over plain HTTP",
  "hint": "peep scan example.com --only security"
}
```

- `whois.expiresIn` — days until the registration expires (negative = expired,
  `null` when unknown), present whenever the whois scanner ran.
- `exposedIdentifiers[]` — `{ kind, value, source }`. `email`: DMARC `rua`/`ruf`,
  CAA `iodef`, `security.txt` and the page itself. Since 0.7.0 also `profile`
  (JSON-LD `sameAs` URLs, a `security.txt` `Contact:` URL) and `handle`
  (`twitter:site`, `twitter:creator`). Since 0.8.0 an address found on the page carries `source: "HTML page"` (was `"HTML mailto"`); since 0.9.0 the source is `HTML mailto`, `HTML text` or `HTML obfuscated`. Since 0.8.0 a `profile` or `handle` exposed by two or more sites is the correlation finding `shared-profile`.
- `assets.cssHashes[]` / `assets.jsHashes[]` — since 0.7.0 an entry whose `hash`
  is a hash of the URL, not of the content, carries `hashOf: "url"` (absent =
  content hash). The `correlate` / `report` JSON carries `assetsSkipped: true`
  when the run used `--skip-assets`. Since 0.8.0 it carries `contentHashSkipped: true` when CSS/JS content was not hashed, and `score` is `null` (with `matrix: {}`) when correlation was skipped.

Since 0.7.0: `http.hops` lists every followed redirect as
`{ url, status, hsts }` — the request that answered, its 3xx status, and
whether it sent `Strict-Transport-Security` — in the same order and length
as `http.redirectChain`, which holds the raw `Location` values (there is no
`http.redirects` key). An HTTPS hop on the scanned host or its `www.` twin
that sends no HSTS, on a host that sends none anywhere else in the chain,
is the `warn` finding `sec:<domain>/hsts-redirect-hop`; the security score
is still computed from the final response only. A host under a TLD that is
HSTS-preloaded as a whole (`.dev`, `.app`, `.page`, …) gets no such finding.
A `--pages` route that
redirected carries `pageAudits[].redirectStatus` (first hop) and
`pageAudits[].redirectedTo` (final URL).

Since 0.8.0, additive: `dns.caaInheritedFrom` (the parent name a subdomain's CAA records were found at; absent when the host has its own CAA or none was found) and `assets.inlineSvgCount` (how many of `assets.imageCount` are inline `<svg>` elements). A name that does not resolve has `dns: null` and an `errors[]` entry for the `dns` scanner.

Since 0.9.0, all optional:

- `peepVersion`: the version of peep that wrote the result.
- `html`: `jsonLdIssues` (missing required properties), `jsonLdHints` (missing recommended ones), `jsonLdShapes`, `errorPage`, `emailSources` (address → `mailto` / `text` / `obfuscated`).
- `seo.soft404`: `{ in, text, statusCode, intended }` when a 2xx page reads as an error page (`intended`: it is noindex).
- `security.mixedContent`: `{ active, passive }`, lists of `{ element, url }`. `security.headers[].info` is `true` on a row that states a fact, not a pass.
- `assets.headerDrift`: `{ url, header, page, asset, cache? }` per differing asset header; empty when they agree.
- `dns`: `mtaSts`, `tlsRpt`, `bimi` (`null` = not published, absent = lookup failed), `https` (records), `dkim[].keyBits`, `mxError` / `txtError` / `dmarcError` / `dmarcOrgError` / `dkimError` (the code of a failed lookup: the empty field then means unknown), `platform`.
- `whois.registrantState`.
- `http.headersFromFile` and the top-level `headersFile` (`{ file, url, applied, overridden, removed, ignored }`), only with `--headers-file`.
- `emailAuth[]`: the SPF / DMARC / DKIM verdicts as `{ name, rating, value, detail }`; empty when email authentication does not apply to the target.
- `jsonLdIds`: `{ undefined, conflicts }`, JSON-LD `@id` problems across the `--pages` routes.
- `pageAudits[]`: `soft404`, `jsonLdHints`, `noindexSource`, `mixedContent`, `headersFromFile`.
- `correlate -j` and the `correlation` of a report: `findings[].cleanAdult`, `findings[].raisedFrom`, `findings[].adultDomains`, `findings[].clusterOf` (domain → cluster, `null` = in no cluster), `alsoCounted[]`; `correlate -j` also `aliases[]`. An alias found through the canonical carries `via: "canonical"` (`aliasVia` in `classify -j`, whose rows can also carry `warning`).
- `diff -j`: `regressions`, and `pairs[]` with `--pair`.

Three findings speak of the root page (since 0.9.0): `scan:<domain>/http-status` (crit, it answers an error status), `seo:<domain>/noindex` (warn) and `content:<domain>/adult` (warn). A declared fact is not a finding: a noindex under `--expect noindex` or a synonym, or when `--expect-noindex` covers `/`; adult content of a site in an `adult*` cluster or under `--cluster adult…`. It stays in `isNoindex` and `content.isAdult`. Where a deploy-gate failure says the same fact, only the `check:` entry is listed.

Other new finding ids: `seo:<domain>/soft-404`, `seo:<domain>/jsonld-id-conflict`, `sec:<domain>/header-drift`, and `sec:<domain>/` with `cookies`, `mixed-content`, `access-control-allow-credentials`, `csp-vendor-hosts`. `robots.txt` and `Sitemap` give one finding per site, not one per route. The `hint` of a `check:` finding also carries `--config`, `--fleet` and `--headers-file`, with the path as typed.

Volatile fields (`timestamp`, `duration`, `http.timing`, TLS expiry, per-build asset hashes, page-structure hashes, the sitemap hash) are never compared by `peep diff`; its footer names the groups it compared and the fields it ignored (`compared.groups`, `compared.ignored`), `compared.skipped` lists any field it could not read (`<domain>: <field>`), and `compared.notCompared` lists what only one file carried. `peep diff` reads all three envelope shapes above, `check -j`, a bare `ScanResult[]` array and a correlation report; any other JSON is a usage error (exit 64).

## Not in scope: is this repo safe to push?

peep scans *domains* — it has no `--staged` flag or diff mode over this
(or any) repo's working tree. Pre-push repo hygiene (secrets, leaked
identifiers) is the `secrets` gate: `gitleaks git . --no-banner --redact`,
plus the identifier rules in `.gitleaks.toml`, run by `snuff`.

## Configuration

Create a `.peeprc` file (JSON). Searched in order:

1. Path given via `--config` (must exist, hold a JSON object, and carry only known keys with usable values — otherwise exit 64)
2. `./.peeprc`
3. `./.peeprc.json`
4. `~/.peeprc`

When the run adopts one of the three implicit files it says so on stderr (`Note: config from ./.peeprc`). In an implicit file an unknown key is a warning (`Warning: unknown key(s) in config ./.peeprc: tresholds — ignored`); a value that cannot work is a usage error in every file (`config ./.peeprc: scanning.concurrency must be an integer of 1 or more (found 0)`, exit 64). The known keys are the ones in the example below plus `scanning.only`, `scanning.scheme`, `scanning.dnsServer`, `scanning.acceptLanguage` and `scanning.hostOverride`.

```json
{
  "fleet": {
    "domains": ["site-a.com", "site-b.com", "site-c.com"],
    "clusters": {
      "clean-1": ["site-a.com", "site-b.com"],
      "adult": ["site-c.com"]
    }
  },
  "thresholds": {
    "adultScore": 30,
    "correlationWarning": 40,
    "correlationCritical": 70
  },
  "scanning": {
    "concurrency": 5,
    "timeout": 25000,
    "userAgent": "Mozilla/5.0 ...",
    "followRedirects": true,
    "whoisEnabled": true,
    "hashContent": true
  }
}
```

- **`fleet.domains`** — list of domains to scan. Domain names are normalized (protocol + trailing slash stripped). If empty but `fleet.clusters` has entries, domains are auto-populated from all cluster values.
- **`fleet.clusters`** — named groups; cluster names starting with `"adult"` are treated as adult clusters
- **`thresholds.adultScore`** — content score >= this classifies a site as ADULT (default: 30) — used by `scan`, `check`, `fleet`, `report` and, since 0.8.0, `classify`
- **`thresholds.correlationWarning`** — isolation score < this triggers exit code 1 (default: 40)
- **`thresholds.correlationCritical`** — used in critical finding logic (default: 70)
- **`scanning.concurrency`** — max parallel domain scans (default: 5; an integer of 1 or more)
- **`scanning.timeout`** — HTTP/TLS/asset fetch timeout in ms (default: 25000 — above a CDN edge's own connect timeout to the origin, so a dead origin shows as the edge's 522 rather than a bare timeout). Must be above 0. A timeout error names the duration (`request timed out after 25s`); after an https timeout the `http://` fallback waits at most 10 s, and when both hang the error names both waits. Since 0.9.0 a WHOIS query waits for this value too, at most 30 s (was 15 s)
- **`scanning.whoisEnabled`** — set `false` to disable WHOIS globally (default: true)
- **`scanning.hashContent`** — fetch and hash CSS/JS content instead of just URLs (default: true; toggle per-run with `--hash-content` / `--skip-content-hash`)

**Local targets.** `http://host:port` targets are supported on every command (scheme and port are kept). An IP literal or explicit `http://` target skips WHOIS and does not judge SPF/DMARC (both show as deliberate skips, not errors); TLS is skipped only for an explicit `http://` target — an `https` IP literal still gets a TLS scan. `fleet.domains` may hold full `http://` URLs — when every entry is `http://`, the fleet scans over plain HTTP:

```json
{ "fleet": { "domains": ["http://127.0.0.1:4321", "http://127.0.0.1:4322"] } }
```

### fleet.yaml

A `fleet.yaml` (shared with looksy) holds up to four top-level keys — `domains`, `pages`, `locales`, `viewports`; peep reads `domains` and `pages`. Each key takes a block list, an inline list or a single value; quotes and `#` comments are stripped:

    domains:
      - "site-a.example"   # apex
      - www.site-a.example
    pages: [/, /about]

A key outside the four is a warning. `test/fixtures/fleet-yaml-cases.json` holds the cases peep and looksy both parse the same way.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | All clear |
| 1 | Warnings — isolation score below `correlationWarning` threshold, or `check` failed, `fleet --gate` found a failing gate, or `diff --fail-on-regression` found a regression or nothing to compare |
| 2 | Critical — shared tracking IDs, cross-cluster violations, adult content on clean sites, a high finding between an adult cluster site and a site outside one (raised to critical, since 0.9.0) |
| 64 | Usage error — unknown command, unknown flag, a flag the command does not read, a flag with no value or an invalid one, unknown check or scanner name, missing argument, `--config` file missing, unparsable or holding an unknown key or an unusable value, an explicit `--fleet` file missing or without domains, a `--headers-file` missing or without a rule, a `diff` input that cannot be read or is not JSON (since 0.9.0, was 1), a `--pair` name that is not in its file. The command did not run |

Per command — `check` is the deploy gate for one domain, `fleet --gate` for the whole fleet:

| Command | Exit code |
|---|---|
| `check` | 0 = every gate passed, 1 = a gate failed (a scanner that failed outright is a failure), 64 = usage error (no domain, a flag `check` does not read, unknown `--require-seo` or `--only` name, malformed `--expect-hreflang`, a number in `--pages`, `--min-score` / `--min-seo` outside 0–100, unknown `--cluster` or `--expect` value) |
| `scan`, `scan -j` | 0 even when a scanner failed outright or findings exist; 2 only for adult content on a clean cluster; 64 with no domain, an unknown `--only` name, a `--format` other than `text` / `json`, or a flag `scan` does not read (`--cluster`, `--min-score`, `-v`) |
| `fleet`, `fleet -j` | 0 even when deploy gates fail or scanners fail (the failures are in the output and in `check`/`findings`); with `--gate` 1 when a deploy gate or a scanner fails on any domain; 64 when no domains are given, a gate flag is invalid, or a flag `fleet` does not read is passed (`--out`) |
| `correlate`, `report` | 1 / 2 by isolation score and critical findings, as above (a high clean↔adult finding is raised to critical, so it exits 2), each with a closing `Exit code N: …` line that says why; a skipped correlation (fewer than two sites) has no score and exits 0 unless a critical finding exists; 64 with no domains, and for `report -j` (no JSON on stdout — use `report --out <file>.json`, `correlate -j` or `fleet -j`); 64 for `--out` into a missing directory |
| `classify` | 2 for adult content on a clean cluster, or on a site in no cluster once clusters are configured (text and `-j`); 64 with no domains or a flag it does not read (`--skip-whois`, `--cluster`, `-v`); else 0 |
| `diff` | 0 with or without changes; 1 only with `--fail-on-regression`, when something got worse or nothing was compared; 64 when a file cannot be read or is not JSON (since 0.9.0, was 1), a file argument is missing, a third file is given, a `--pair` is malformed or names a domain its file does not hold, or a flag `diff` does not read is passed |

An unknown command (`peep scna example.com`) exits 64 with one line; it used to print the help and exit 0.

Gate one domain with `peep check` and the fleet with `peep fleet --gate`; read `fleet`'s `check` block and `findings[]` for the rollup.

## Development

```bash
npm run dev       # tsc --watch
npm test          # compile tests + node --test
npm run lint      # tsc --noEmit (type-check)
```
