# Changelog

## 0.9.0 — 2026-12-25

**What a 0.8.0 user will notice.** `correlate` and `report` exit 2 for a high finding between an adult cluster site and a site outside one: such a finding is raised to critical. Once clusters are configured, adult content on a site in no cluster fails `check` and is a gate failure in `fleet`. `check --pages <number>` exits 64. `diff` exits 64, not 1, on a file it cannot read. An error status, a noindex and adult content on the root are entries in `findings[]`. HSTS sent over plain http earns no points. A failed MX, SPF or DMARC lookup is a `dns` scanner error, so it fails `check`. The Open Graph check fails when the `og:image` answers with an error or is not an image, the Structured Data check warns when a required JSON-LD property is missing, and a site in one language no longer loses points for having no hreflang. A DKIM key under 2048 bits is a warning, and `fleet` lists such a site under weak or missing email authentication. A WHOIS query waits for the scan timeout (25 s by default, was 15 s). **Take a new baseline before you use `diff --fail-on-regression`:** against a file written by 0.8.0 the stricter grading (an `og:image` that answers 404, a raised correlation finding) and the changed script list can show as a change of the site.

### New flags

- `check --require-indexable` and `fleet --require-indexable` fail unless the root page and every `--pages` route can be indexed. The line names the route and the cause: `Route /private/a is not indexable — robots.txt "Disallow: /private" (User-agent: *) covers it; required by --require-indexable`, `Route /other is not indexable — canonical points to another host (https://example.org/other); required by --require-indexable`. A noindex names its source: `Site is NOINDEX (X-Robots-Tag "noindex") — …`. The robots.txt rules are read for `*` and for Googlebot; the longest matching rule wins.
  - Every canonical of a route is judged, not only the first. A block for `*` fails also where Googlebot has a group of its own that lets it in, and the line says so: `… blocked by robots.txt for * (Googlebot is allowed by its own group), rule "Disallow: /blog/"; …`.
  - Routes named in `--expect-noindex` are exempt, and `--expect-noindex "/"` exempts the root. A note names the route, the cause and the flag. Together with `--expect noindex`, `--prelaunch`, `--allow-noindex` or `--stage pre-launch` the flag exits 64.
  - A source that was not evaluated fails the gate: `Indexability not evaluated — robots.txt (robots excluded by --only); required by --require-indexable`. So does a route that is not an HTML page, or that another host serves.
  - On a local target the root's canonical host is taken as the site's host, unless `--host` names it. When the root names none, the routes are compared with each other: two hosts fail (`Canonicals name different hosts — …`), one host gives the note `canonical host not compared (local target — pass --host <production host>)`.
- `fleet --gate` exits 1 when a deploy gate or a scanner fails on any domain, in text and with `-j`. The reason is on stderr: `Exit code 1: deploy gates fail on 2 site(s)`. Without the flag `fleet` still exits 0.
- `diff --pair a=b[,c=d]` compares domain `a` of the first file with domain `b` of the second as one site (preview against production). Values that differ only in the host name are not changes. The report shows `a ↔ b`. A name that is not in its file, or a malformed pair, exits 64. When each file holds one domain and the names differ, `diff` prints `hint: to compare the two as one site, add --pair a=b`.
- `diff --fail-on-regression` exits 1 when something got worse, with `Exit code 1: N regression(s)` on stderr. It also exits 1 when the two files have nothing to compare: `Exit code 1: nothing was compared`. See the Diff group for what counts.
- `--headers-file <path>` (all commands except `diff`) overlays a Cloudflare Pages / Netlify `_headers` file on the response headers of the root and of every `--pages` route, so a local preview is graded with the headers the host will add. See the Headers file group.

### SEO and structured data

- Structured Data judges the properties of known types. A missing required property is a warning worth half the points: `~ Structured Data: JSON-LD: WebSite — WebSite missing url` (was: good for any block that parses). A missing recommended one costs nothing and is appended to the good row: `(recommended: Person missing image)`. Required: `WebSite` name and url; `ProfilePage` mainEntity, and a `name` or `alternateName` on that entity; `FAQPage` mainEntity; `BreadcrumbList` itemListElement; a top-level `Product` name and one of offers / review / aggregateRating; `LocalBusiness` and its common subtypes (`Restaurant`, `Store`, `Dentist`, `Hotel`, …) name and address. Breadcrumb entries need position, name and item (the last may leave item out); FAQ questions need a name and an answer text. A `Person` without a name is a recommendation only. `Organization` and the Article types have no required property.
- A node with an `@id` and other properties is judged; a bare `@id` pointer is not. JSON-LD inside an HTML comment is ignored.
- `--pages` compares JSON-LD `@id`s across the audited pages. One `@id` with types that cannot be the same thing is the warn finding `seo:<domain>/jsonld-id-conflict`. An `@id` that is referenced and defined on no audited page is an info line.
- A page that answers 2xx and whose title or first `<h1>` reads as an error page is a soft 404: `Soft 404: answers 200 but its title reads as an error page ("Page not found | Site") — answer 404, or noindex the page`, warn finding `seo:<domain>/soft-404` (with `@<route>` for a route). On a noindex page it is an info line. The whole title, or the title without its site name, must be an error phrase. A full phrase may stand beside two site-name parts (`Page not found | Docs | Acme`), a bare `Not Found` beside one. `Page not found: a short story` and a bare `404` beside other words do not count. Phrases are known in English, German, French, Spanish, Russian and Ukrainian.
- Hreflang does not apply to a site in one language: `i Hreflang: not applicable (single-language site)`, listed in `seo.skipped`, no cost (was: a missing hreflang cost points on every site). A sign of a second language keeps the check: any `<link hreflang>`, a link inside the site that declares another language (`en` and `en-US` are one), a locale code as the first or last path segment or in the file name (`/de/`, `/about/de`, `index.de.html`), the same in an `<option>` that holds a path or URL, a link to the same name under a country TLD, another `lang` on a `--pages` route, or no `<html lang>`. A code after `tag`, `category`, `user`, `topic`, `label` or `author` is a name (`/tags/ts`), and `.io`, `.ai`, `.co` and similar are no country TLD.
- The `og:image` is requested, once per distinct URL, on the root and on `--pages` routes. An error status or a file that is not an image makes the Open Graph check bad: `! Open Graph: og:image → 404 (https://example.com/og.png)`. A network failure, a 429 or a missing content type reads `og:image not verified (…)` and costs nothing. With `--skip-assets` there is no request. `check` makes the request too.
- Meta description, Open Graph, Twitter, generator, viewport and rating tags are read in any attribute order and quoting, and not inside comments or scripts. The first of a repeated tag wins.
- JSON, additive: `html.jsonLdIssues`, `html.jsonLdHints`, `html.jsonLdShapes`, `html.errorPage`, `seo.soft404`, `jsonLdIds` (`undefined`, `conflicts`), `pageAudits[].jsonLdHints`, `pageAudits[].soft404`, `pageAudits[].noindexSource`.

### Security rows

Only the HSTS change moves the security score.

- HSTS sent over plain http (the final URL is `http://`) is an info row with 0 points: `i Strict-Transport-Security: sent over plain http — browsers ignore it (RFC 6797 §8.1)` (was: graded good). The score and the finding are those of a site that sends none: `sec:<domain>/strict-transport-security`, crit when the host answers plain HTTP. That severity rule is unchanged and now covers the ignored header. `check -v` and `scan --brief` name the row, and `diff` reads it as no HSTS.

- New `Cookies` row over the cookies of the root response. A warning, and one finding, for a cookie without `Secure` on https, a session-like cookie without `HttpOnly`, or `SameSite=None` without `Secure`: `sid: no Secure, no HttpOnly, no SameSite`. A missing `SameSite` alone is an info row (`browsers default to Lax`). Cookies the CDN edge sets (`__cf_bm`, `_cfuvid`) are named, not judged. On plain http `Secure` is not evaluated. Cookie values are not printed.
- New `Mixed content` row for https pages. `http://` scripts, module preloads, stylesheets (also through `@import`), iframes, `<object>`, `<embed>` and form targets (also `formaction`) are a warning; images, media and `url()` in an inline style alone are an info row. Links are not mixed content, and a page with `upgrade-insecure-requests` has none. Read on the root and on named `--pages` routes, not on the numeric `--pages <n>` crawl.
- New `Access-Control-Allow-Credentials` row: a warning when it is `true` together with `Access-Control-Allow-Origin: *`, a pair browsers refuse.
- New `CSP vendor hosts` row: a warning when `connect-src` (or its `default-src` fallback) blocks an API host the page itself names (Sentry DSN, PostHog, Mixpanel, Amplitude, Umami, Plausible). A vendor on its default host is not judged.
- The `CSP script allowlist` row is also printed when it passes: `+ CSP script allowlist: 1/1 script origins allowed`. `'self'` means the origin of the final URL, so a script of the site is no longer reported as `not in CSP` after a redirect to another host. A nonce or an integrity hash allows a script only when the policy holds that value (a hash in base64url equals its base64 form); under `'strict-dynamic'` there is no row.
- HTML comments are judged by content. A comment with an internal hostname, an IP, an email, a credential word, a TODO / FIXME or `staging` is a warning that shows up to three excerpts: `1 of 1 HTML comment(s) may leak internals: "TODO: remove admin.internal" (internal hostname, TODO/FIXME)`. A credential word counts only with a value: `password: hunter2` and `AWS_SECRET_ACCESS_KEY=abc` do, `password: required` does not. A plain word after a colon (`password: swordfish`) is not flagged; that is a known limit. An IP counts unless it reads as a version (`jQuery 1.12.4.1`). An internal hostname is written in one case (`db.internal`, `DB01.CORP.LOCAL`). Other comments are an info row: `… none with an internal hostname, IP address, email, credential value or TODO`. Licence banners and conditional comments are not judged, and the row says how many there are (was: a warning for any comment, without its text).
- `scan --only security` says what needs the page: `HTML comments and CSP script allowlist not evaluated (html excluded by --only)`.
- JSON, additive: `security.mixedContent`, `pageAudits[].mixedContent`, `security.headers[].info` (`true` on a good row that states a fact, not a pass).

### Headers file and assets

- `--headers-file`: the scan names what came from the file: `Headers from _headers: X-Frame-Options; replaces the server's X-Frame-Options; removes x-powered-by`. `! Name` removes a header; splats and `:placeholders` match as on the host. A missing or unreadable file, or one without a header rule (a `netlify.toml`), exits 64 before any request.
- What Cloudflare Pages does not honour is ignored: a header line over 2000 characters (the rest of its rule stays), a whole rule that starts with `http://`, names a port, has more than one splat or has a path line over 2000 characters, every rule after the 100th, and `!Name` without the space. Each is named on stderr and in `headersFile.ignored`; the text report has one line, `Not applied: …`, with the first five. When no rule is left the command exits 64 and names the reasons. An absolute `https://host/…` rule matches the scanned host, or the `--host` name, whatever the protocol, the port and the case of the host.
- Four security headers of same-origin assets are compared with the page's, without an extra request. A CSP, HSTS or `X-Content-Type-Options` that both send with different values, or `Access-Control-Allow-Origin: *` on a script or stylesheet of a page that does not send it, is a line in the security block and the warn finding `sec:<domain>/header-drift`: `Asset headers differ: Access-Control-Allow-Origin — * on /app, /js/m.js, not sent on the page (stale edge cache? age: 8123)`.
- Every script of the site itself is hashed, whatever its name (was: only URLs with `.js`). A script included twice is fetched and listed once. A script the browser does not run or load (`type="text/plain"`, `data-src`, one inside a comment) is not listed or hashed, a `type="text/partytown"` script is; the ad-network check still reads a script that waits for consent. The note reads `N more off-site script(s) without a .js name are not hashed`, and `assets.unnamedScriptCount` counts off-site scripts only.
- The favicon, stylesheet and script tags are found in any attribute order and quoting, and not inside comments.
- When https and the http fallback both hang, the error names both waits: `request timed out after 25s on https://example.com, then after 10s on http://example.com`.
- JSON, additive: `http.headersFromFile`, `pageAudits[].headersFromFile`, top-level `headersFile` (`file`, `url`, `applied`, `overridden`, `removed`, `ignored`), `assets.headerDrift`.

### DNS / WHOIS / email

- The email block lists MTA-STS, TLS-RPT and BIMI: the record, or `not published` on a host that receives mail. Info only.
- The DKIM row gives the RSA key size. Under 2048 bits is a warning (`weak RSA key at selector(s): google 1024-bit — use a 2048-bit key`), under 1024 is bad. Both give the finding `email:<domain>/dkim`. When every key found is under 1024 bits, the DMARC hint and the `check` fix line say to replace the key first (was: `safe to move to p=quarantine`).
- The DNS block prints the HTTPS record: `HTTPS: alpn h3,h2 · ECH · ip hints`. A failed query prints nothing.
- A failed MX, SPF or DMARC lookup (SERVFAIL, timeout) is "not evaluated", not "no record" (was: `MX: none`, `SPF: none`, `DMARC: none`). The verdicts that depend on it give no finding of their own. The scan has one `errors[]` entry for `dns`, `SPF, DMARC lookup failed (ESERVFAIL) — SPF, DMARC records and the email verdicts that depend on them were not evaluated`, and the finding `scan:<domain>/dns`. The MX line reads `MX: not evaluated (lookup failed: ESERVFAIL)`. A failed DKIM lookup is said on the DKIM row only and fails nothing.
- The email lines of the text report say each fact once: `~ DMARC: p=none rua=dmarc@example.com — monitoring only, spoofed mail is still delivered` (was: `… — p=none — monitoring only, …`).
- A host under a platform suffix (`pages.dev`, `workers.dev`, `vercel.app`, `netlify.app`, `github.io`, `web.app`, `firebaseapp.com`, `onrender.com`, `fly.dev`, `herokuapp.com`, `azurewebsites.net`) gets no SPF / DMARC finding and no advice to publish a record: its owner cannot edit that DNS zone. The platform's own DMARC record is not queried and nothing is inherited from it. A missing record there still fails `--require-email-auth`, and the line names the platform.
- Obfuscated addresses (`jane [at] example [dot] org`, `jane(at)example.org`, `E-Mail jane (at) example.org`, `Email: jane at example dot org`, HTML entities) count as exposed identifiers. Prose such as `write code at scale dot dev` does not. `exposedIdentifiers[].source` says how an address is written: `HTML mailto`, `HTML text` or `HTML obfuscated` (was: `HTML page`).
- The WHOIS block prints the updated date, the registrant's state or province, and the days to expiry: `Expires: … (30 days)`, yellow from 30 days, red from 14.
- DNSSEC reported as `Inactive`, `no` or `unsigned` is a warning line at any DNS provider (was: only `unsigned`, and only at a provider with one-click DNSSEC).
- A WHOIS query waits for `scanning.timeout`, at most 30 s (was: 15 s). `www.example.com` and `example.com` share one lookup per run.
- `scanning.dnsServer` in a config is checked like `--dns`: a value that is not an IP address exits 64 and names the key.
- JSON, additive: `dns.mtaSts`, `dns.tlsRpt`, `dns.bimi` (`null` = not published, absent = lookup failed), `dns.https`, `dns.mxError`, `dns.txtError`, `dns.dmarcError`, `dns.dmarcOrgError`, `dns.dkimError`, `dns.platform`, `dns.dkim[].keyBits`, `whois.registrantState`, `html.emailSources`, top-level `emailAuth[]` (the SPF / DMARC / DKIM verdicts of the text output).

### Correlation and classify

- **Breaking for gates:** a finding that links a site of an adult cluster with a site outside one goes up one severity step: `[shared-robots] Identical robots.txt (clean↔adult: example.org is in adult-1; example.com is in no cluster, counted as clean) — raised from low`. The closing `Exit code` line names the sites too. A high finding becomes critical, so `correlate` and `report` exit 2, and the isolation score drops.
- New `shared-securitytxt-shape` (low): the same fields in the same order with the same kind of contact. New `shared-jsonld-shape` (low): the same type, keys and `@id` fragments, whatever the values. Common shapes and SEO-plugin blocks are left out.
- New `shared-securitytxt-contact`: the same contact value in both `security.txt` files, when no other finding names it (a phone number, plain text). Medium across clusters, low inside one.
- New `shared-postal-address`: the same JSON-LD address on two or more sites. Medium with a street, PO box or postal code, low inside one cluster or for a city and country only (`Shared city and country in JSON-LD: Berlin, DE`). The country is not needed for a street address, and an address written as plain text counts when it has 15 or more characters and a digit.
- A host whose `rel=canonical` names another scanned host is the same site, as a redirect is: `preview.example.com → example.com (alias (canonical), counted once)`. This holds in `correlate`, `report`, `classify` and `fleet`. Not folded: a page with two canonicals, or a canonical where either page does not answer 2xx or reads as an error page.
- No alias, by redirect or canonical, direct or through a chain, folds two hosts in different clusters or with different adult verdicts; they stay a pair. Once clusters are configured, a site in no cluster folds into an adult cluster site only when its own content is adult. A `www` host and its apex fold also when only one of the two is in a cluster, by redirect or canonical. When a canonical chain ends on a dead or error page, the live hosts before it fold with each other and nothing folds into the dead one.
- Scripts the host injects (`/cdn-cgi/…`, `/_vercel/insights/…`, `/.netlify/…`) count as commodity, never as `shared-js-hash` or `shared-js-path`.
- Two pages with no structure to hash (an empty body) no longer share a head or body structure.
- `correlate -v` and `report -v` list the signals that raise a pair's similarity without a finding (`also counted: <signal> (+N)`), and path findings show both hashes: `/js/m.js (82bd5d49b269 ≠ 977615a1c31f)` or `(bytes not compared)`.
- `report` accepts `--skip-content-hash` and `--hash-content` (was: exit 64).
- `classify` warns about an adult cluster site that scores 0: `adult cluster site scores 0 — scan blocked, age gate, or wrong cluster?`. The exit code does not change.
- JSON, additive: `findings[].cleanAdult`, `findings[].raisedFrom`, `findings[].adultDomains`, `findings[].clusterOf` (`null` = in no cluster), `alsoCounted[]` and `aliases[]` in the correlation report, `via: "canonical"` on an alias, `aliasVia` and `warning` in `classify -j` rows.

### Gates and findings

- Three new findings about the root page: `scan:<domain>/http-status` (crit, the root answers an error status), `seo:<domain>/noindex` (warn) and `content:<domain>/adult` (warn). Before, only the text and other JSON fields said so. A declared fact is not a finding: the noindex under `--expect noindex` (or a synonym) or when `--expect-noindex` covers `/`, and adult content of a site in an `adult*` cluster or under `--cluster adult…`. It stays in the JSON as `isNoindex` and `content.isAdult`. Where a gate failure says the same, only the `check:` entry is listed.
- **Reverses an earlier decision:** `check --expect noindex` (also `--prelaunch`, `--allow-noindex`, `--stage pre-launch`) on a site that is indexable still passes, but no longer in silence. The note is in the text, under `--brief` and in the JSON: `--expect noindex, but example.com is indexable (no noindex in the header or a robots meta)`. It is printed only for a site peep saw to be indexable: a 2xx root, and a robots.txt that was read and leaves `/` open (a missing robots.txt counts as open).
- `--min-seo` names the base of a partial score: `SEO score 94/100 on / over 9 of 12 checks (partial) is below --min-seo 95 — failing: …`. The routes line of `check` does too: `Routes: /a 94 over 10 of 12 checks (partial)`. What passes and fails is unchanged.
- `fleet` judges the root's status and noindex under any `--only`, as `check` does (was: only what `--only` fetched). `scanning.only` from a config now reaches the gates of `fleet` and `check` too, and the gates it leaves out are named.
- Once clusters are configured, `check` and `fleet` judge a site in no cluster as clean, as `classify` does. Adult content there is a gate failure: `Adult content detected on example.com, a site in no cluster, judged as clean (score: 60) — add it to an adult* cluster if that is intended`. `--cluster adult` overrides it. With no clusters configured nothing changes.
- `check --pages <number>` exits 64: `check audits routes — pass --pages /a,/b or --pages all (cap it with --pages-limit N)` (was: accepted, and the crawled pages were not judged). `fleet` keeps the number and notes on stderr that those pages are not gate-audited when a route gate is given.
- One matcher reads robots.txt for every verdict, by RFC 9309: the longest match wins, `Allow` wins a tie, `*` and `$` are honoured, groups of one agent are merged, and `Googlebot/2.1` is Googlebot. `Disallow: /` with `Allow: /` no longer blocks all crawlers. The `scan` text reads `Disallow / (User-agent: *)` (was: `(all agents)`).
- A robots.txt that closes the site for `*` while Googlebot has its own allowing group still fails, and says so: `robots.txt blocks crawlers for * (Googlebot is allowed by its own group) — remove the "Disallow: /" rule before deploying`. The `Index:` line of `check` reads `BLOCKED (robots.txt for *, Googlebot allowed)`, and the SEO robots.txt row ends in `every other crawler is shut out`.
- The hint of a `check:` finding also carries `--require-indexable`, `--headers-file`, `--config` and `--fleet`, with the path as typed (was: file paths were left out).
- `robots.txt` and `Sitemap` problems are one finding and one gate failure per site (was: one per `--pages` route).
- The `SEO score … on <route>` and required-check lines name the redirect of a route that redirected.
- `check` prints the `--host`, `--dns` and `--headers-file` lines that `scan` prints. `check --brief` keeps the note of every typed gate that was not judged: `SEO check "robots.txt" not evaluated (robots excluded by --only)`.

### Diff

- **Breaking for scripts, reverses the 0.7.0 decision:** `diff` exits 64, not 1, on an input it cannot read or parse: `Fatal: cannot read gone.json: ENOENT: no such file or directory`, `Fatal: text.json is not a JSON file: …`. Exit 1 of `diff` now comes from `--fail-on-regression` only.
- A regression, for `--fail-on-regression` and the JSON field `regressions`, is: a lower score, a check that went from passing to failing or from warning to bad (`SEO check worse — Open Graph: warning → bad`), a new site finding, a new correlation finding, a correlation finding with a higher severity (`SEVERITY: [LOW → MEDIUM] …`), a new exposed identifier, a root or route that stopped answering, a new noindex, a new `Disallow: /` that closes the site to `*` or Googlebot (for another bot it is printed, not counted), content that turned from CLEAN to ADULT, a soft 404, new header drift, a smaller DKIM key, new active mixed content.
- A check the older file did not evaluate is printed as `now failing` and not counted: `not counted: 1 check(s) the older file did not evaluate`, or `… that did not apply in the older file`.
- When a section was not compared, `--fail-on-regression` says so in one line on stderr: `Note: --fail-on-regression did not see html, robots (not compared)`. The exit code does not change.
- Every scan result carries `peepVersion`, and `diff` reads it. A check that 0.9.0 added is not compared with an older file: `not compared: 1 check(s) new in 0.9.0 (older file predates them): Cookies`.
- Added and removed robots.txt `Disallow` lines are named. The hashes that `-v` adds to a correlation finding no longer make it read as new and resolved.
- `diff` also compares the new fields: postal addresses, header drift, mixed content, MTA-STS / TLS-RPT / BIMI / HTTPS records, DKIM key size, WHOIS registrant state and country, soft 404s, the noindex source of a route, and site findings that no check row stands for. An error status, a noindex and adult content are each said once, not again as a finding. With `/` in `--pages`, a fact of the root is not said or counted a second time for the route. Against a file written before 0.9.0, the HSTS points an http site used to get are not a regression: `security score 17 → 7 — not counted: HSTS over plain http is no longer scored (older file predates 0.9.0)`.
- After a failed DNS lookup in either file, what came from it is `not compared`: the MX list, the SPF / DMARC / DKIM verdicts, the TXT records, the verification tokens and the DMARC mailboxes. When only one file used `--headers-file`, response headers and security checks are not compared: `headers overlay differs: --headers-file in the first file only`.
- `&amp;` in a value written by an older peep equals `&`. `VOLATILE_FIELDS` gains `html.jsonLdShapes.keyPaths` (11 → 12).
- JSON, additive: `regressions` and `pairs[]` in `diff -j`, `peepVersion` in every scan result.

### Fixes

- JSON written to a pipe is complete. `check -j`, `classify -j`, `correlate -j`, `scan -j` and `report` could exit before stdout had drained, which cut the output at 64 KiB on macOS. The text of `check` and `fleet --gate` is complete too.
- A timing test that failed under load has a wider time limit.

## 0.8.0 — 2026-12-25

**Breaking for scripts:** a flag the command does not read, an unknown flag and an unknown command now exit 64 instead of being ignored (see CLI strictness). A script that passed a flag peep never read stops with a one-line error; the command does not run. **SEO scores can drop and `check --require-seo` / `--min-seo` can start to fail** on a site whose canonical, hreflang set, robots.txt or JSON-LD carried a wrong value that 0.7.0 counted as present. The security score drops for a `security.txt` that is expired or incomplete (measured: 100 → 98 on a site with every header good).

### Gate values

- The Canonical URL check judges the value, not the presence of the tag. A canonical on another host is `bad`; on another path of the same host it is a warning; two different canonicals on one page are `bad`. A trailing slash, the query and a `www.` prefix are ignored. On a local / preview target the canonical names the production host by design: the root is judged by path only, and a `--pages` route is expected on the host the root's canonical names.
- The Hreflang check validates the set of a page that has one: every code is `x-default` or has BCP 47 shape (`en`, `en-GB`, `zh-Hans`, `es-419`), `x-default` is present, and one alternate points at the page itself. Under `--pages`, a route that the root or another audited route lists, and that has no alternate back, is reported as one-way. Any of these makes the check a warning. A page with no hreflang at all is rated as before.
- A robots.txt with `Disallow: /` for `*` or for `Googlebot` makes the `robots.txt` SEO check `bad` (`robots.txt blocks all crawlers (Disallow: / for *) — the site cannot be crawled`), so `--require-seo "robots.txt"` fails on it. On a noindex page the check stays good and says the block is expected.
- The `security.txt` security row is a warning when the file has no `Contact`, or its `Expires` is missing, not a date, or in the past (RFC 9116 requires both fields): `security.txt published but not valid (RFC 9116): expired 2520d ago`. It then counts 2 of its 5 points and gives the warn finding `sec:<domain>/security-txt`.
- Every `<meta name="robots">` and `<meta name="googlebot">` is read: a `noindex` in any of them makes the page noindex. 0.7.0 read the first robots meta only, so a second meta with `noindex` passed the deploy gate as `Index: LIVE`.
- A `--pages` route that is not an HTML page (a sitemap, a feed, an image) is listed as `(application/xml, not audited)`: no SEO score, no findings, and `--min-seo` does not judge it. 0.7.0 scored such a route as a page with every tag missing (20/100 for `/sitemap.xml`, with crit findings for every missing tag).
- A JSON-LD block that does not parse is said: `~ Structured Data: JSON-LD: WebSite — 1 JSON-LD block does not parse`, or `1 JSON-LD block does not parse — no valid structured data` when it is the only block (was: `No JSON-LD structured data`, or silence).
- The Meta Description length is counted in characters (code points), so an emoji counts once.
- `--pages all`: when the routes came from a sitemap that the robots scanner could not verify (named on another host, as on a preview), the Sitemap row says `present` and names the URL that was read: `Sitemap: present — <named URL> (read for --pages all: <fetched URL>)`.
- JSON, additive (each present only in the case named): `html.canonicalUrls` (two or more different canonicals), `html.jsonLdErrors` (blocks that do not parse), `pageAudits[].notAudited` (media type of a route that is not an HTML page; its `seoScore` is `null`, `seoIssues` empty), `robots.sitemapReadUrl` (the sitemap `--pages all` read). `html.metaRobots` now holds every robots / googlebot meta joined with `, `. `robots.sitemapState` is `present` after `--pages all` read a sitemap that was `unverified`.
- The canonical, the hreflang alternates and the robots / googlebot metas are read in any valid spelling: attributes in any order, unquoted values, a space before `/>`, a line break before `>`. Markup inside an HTML comment or a script is not read as live (a commented-out canonical no longer counts as a second one, a commented-out noindex no longer blocks the page).
- `content="none"` in a robots meta or an `X-Robots-Tag` header counts as noindex.
- An hreflang self-reference on another host fails the Hreflang check (was: the path alone was compared).
- `Disallow: /*` (also `*`, `/**`, `/*$`) for `*` or Googlebot blocks all crawlers, as `Disallow: /` does.
- A security.txt `Expires` must be an RFC 3339 date-time; `Expires: 2030` counts as not valid.

### Check gate

- `peep check` fetches the root page under any `--only` list and judges its status and its index state from the `X-Robots-Tag` header and the robots meta. `check --only dns` (or `tls`, `whois`, `robots`) on a noindex or down site now fails; it printed `PASS` and `Index: LIVE` without requesting the page. No scanner that `--only` left out is reported and the SEO score does not change. A root that could not be fetched fails as `Critical scanner error [http]` and the status line says `Index: UNKNOWN (root not fetched)`. `fleet` is unchanged: it fetches only what `--only` selects.
- **Breaking for gates:** a robots.txt with `Disallow: /` for every crawler (`User-agent: *`) or for Googlebot fails `check` and shows in the `fleet` gate rollup: `robots.txt blocks all crawlers (Disallow: /) — remove the rule before deploying`, finding `check:<domain>/robots-txt-blocks-crawlers`, status line `Index: BLOCKED (robots.txt)`. `--expect noindex` (and its aliases) turns it into a note, as it does for a noindex. Judged when the robots scanner ran.
- **Breaking for gates:** `--require-security-txt` fails a security.txt that has no `Contact`, or whose `Expires` is missing, is not a date, or lies in the past (RFC 9116 requires both fields): `security.txt invalid — expired 2520 days ago; required by --require-security-txt (RFC 9116)`, finding `check:<domain>/security-txt-invalid`. Presence alone passed before.
- A `/` in `--pages` is judged once, as the root: `check --pages "/,/404" --min-seo 99` lists the root's failure one time (was: twice, with the same finding id twice). A route given twice is audited once.
- `findings[]` ids are unique within one result: the same gate failure twice is one finding, and a `/` page audit adds no `seo:<domain>/<check>@/` twin of the root's `seo:<domain>/<check>`.
- The `hint` of a `check:` finding carries the gate flags of the run and `--pages`, so running it reproduces the verdict: `peep check example.com --min-seo 99 --pages /,/404` (was: the bare `peep check example.com`, which passes). `--host` and `--dns` are carried too, since they change which server answers. Flags that hold a local file path (`--config`, `--fleet`) are left out.
- `check` notes name what a gate did not judge: `/404: Meta Description, Canonical URL, Structured Data not evaluated (noindex)` when `--require-seo` names checks that a noindex page skips; the `<route>: Hreflang exempt (--expect-hreflang)` note now prints without `--min-seo` / `--require-seo` too.
- A noindex route that redirected says where: `Route /404.html is NOINDEX (redirects to /404, 308) — remove noindex before deploying`.
- `peep fleet` ends its gate summary with one verdict line when no gate failed: `deploy gates: N site(s), all pass` (also under `--brief`, where a clean run printed nothing). Under `--only` it says `deploy gates: N site(s), no failure — only <list> scanned, other gates not evaluated`. The line is on stderr with the rest of the `fleet` text; `correlate` shows it too, because it scans through `fleet`.
- `fleet -v`: the per-domain gate detail folds a redirect alias like the rollup does. An alias lists only the failures its site does not list, labelled `→ <site> (same site; shared failures are listed there)`, and is left out when none remain.
- The HSTS redirect-hop finding: a target written with a trailing dot (`www.example.dev.`) is recognised as under a preloaded TLD.
- A robots.txt that blocks crawlers is one failure and one `check:` finding under `--require-seo "robots.txt"` (was: the block and the required check, two lines for one fact).
- A route that redirects to an error names the hop: `Route /gone returned HTTP 404 (redirects to /missing, 302)`; the fleet rollup still counts it as `Route unreachable`.
- A root named in `--pages` by its full URL is judged once.

### CLI strictness

- **Breaking for scripts that pass a flag peep never read:** a flag the running command does not read is refused with exit **64**, not ignored. That covers an unknown flag (`--min-se0 99` used to leave the gate on its default and print `PASS`; an unknown flag in front of the targets used to swallow one of them), and a real flag on a command that has no use for it. Invocations that printed a result before and now exit 64:
  - `check --out <file>`, `fleet --out <file>`, `diff a.json b.json --out <file>` (no file was ever written — redirect `-j` instead);
  - `scan --cluster <name>`, `classify --cluster <name>` (the cluster came from `.peeprc` only);
  - `scan --min-score <n>`, `classify --min-score <n>`, `report --min-score <n>`, `correlate --min-score <n>` and the other gate flags outside `check` / `fleet`;
  - `classify --skip-whois`, `classify --require-email-auth`, `classify --pages …`, `classify --only …`;
  - `scan -v`, `check -q`, `classify -q`, `report -q`, `correlate --brief`, `report --hash-content` / `--skip-content-hash`;
  - `diff a.json b.json --config <path>`, `diff … --skip-whois`.
  The message names the commands the flag works on: `--out is not a flag of peep check (it works on: scan, classify, correlate, report)`. `peep <command> --help` lists exactly the flags that command accepts.
- Still accepted, on purpose: `check --skip-whois` (`check` skips WHOIS anyway unless `--only whois` names it, and existing gate scripts pass the flag), `report -f text`, and the aliases `--prelaunch` / `--allow-noindex` on `check` and `fleet`.
- An unknown command exits 64 with one line (`Fatal: unknown command: frobnicate (known: scan, fleet, …)`). It used to print the help and exit 0. `peep`, `peep help` and `peep --version` are unchanged.
- An unknown name in `--only` is a usage error on every command that reads the flag (`unknown scanner(s) in --only: bogus (known: dns, http, …, seo)`); it used to be a warning, and `check --only bogus` then printed `PASS … ready to deploy` with nothing evaluated. Empty entries (`--only "dns,,"`) are ignored.
- `--format` accepts `text` and `json` only, on every command. `scan -f xml` printed 0 bytes and exited 0; `check -f yaml` fell back to text.
- A flag that takes a value needs one: `--out` at the end of the line wrote a file named `true`, and `--pages ""` turned the empty string into a nameless second domain. Both are `--<flag> needs a value` now, and an empty domain or file argument is refused too. A value flag now takes the next token whatever it looks like, so `--min-score -1` reports `invalid --min-score: -1` instead of `(no value)`, and `--out report` writes a file named `report`. A boolean flag given a value (`--skip-whois=false`) is refused instead of being stored and ignored.
- Flag values are checked before anything runs: `--dns` must be an IP address (`check --dns 999.1.1.1` was exit 1 as a scanner error, `scan --dns not-an-ip` was exit 0); `--expect` accepts `noindex` only, as `--stage` accepts `pre-launch` only; `--pages-limit` must be a whole number above 0 (`abc`, `0` and `-3` silently became the default); `peep diff` with a third file is refused instead of ignoring it.
- `--cluster` accepts a name that starts with `clean` or `adult`, or a cluster the loaded config defines. `--cluster nonsense` was judged as a clean cluster without a word.
- Help: the `--only` entry names all five commands that read it, `report --help` lists `-v`, `check --help` lists `--skip-whois`, the `--host` entry no longer points at a section that does not exist ("see below"), and the exit-code list names the new usage errors.
- An empty `--expect-noindex` (`""` or `=`) exits 64 again, as in 0.7.0. A list flag with no entries (`--require-seo ,`, `--pages ,`, `--expect-hreflang ,`) exits 64.
- A single-dash token that is not a short flag (`-min-seo 100`, `-xx`) is an unknown flag, exit 64 (was: read as a domain, so a typo dropped the gate). `peep --bogus`, `help --bogus` and `version --bogus` exit 64.
- Flag names are looked up as own keys only: `--__proto__`, `--constructor` are unknown flags.
- `--min-score` / `--min-seo` take whole numbers in plain digits (`1e2`, `50.5`, `0x10` are refused); a `--dns` port outside 1-65535 is refused.
- `--out` to a path that cannot be written (a directory, a read-only file, a read-only or missing parent directory) exits 64 before the first request, on `scan`, `correlate`, `report` and `classify`.
- `-h` after a command prints that command's help, as `--help` does. A decimal `--min-score` / `--min-seo` is refused with `expected a whole number from 0 to 100`.

### Config files

- **Breaking for a config that holds such a value:** a `.peeprc` value that cannot work is a usage error naming the key (exit 64) — `scanning.concurrency` below 1 or not an integer, a `scanning.timeout` of 0 or less, a threshold that is not a number, and any known key of the wrong type (`fleet.domains` that is not a list, `scanning.whoisEnabled` that is not `true` / `false`). `scanning.concurrency: 0` used to scan nothing and exit 0 on `fleet`, `correlate`, `classify` and `report`. The check covers an explicit `--config` (`--config: <path>: scanning.concurrency must be an integer of 1 or more (found 0)`) and a `./.peeprc`, `./.peeprc.json` or `~/.peeprc` the run adopts (`config ./.peeprc: …`).
- An explicit `--config` must hold a JSON object: `null`, a string, a number or an array is a usage error (`--config: <path> must hold a JSON object (found null)`); it used to be accepted and the run fell back to the defaults. A path that cannot be read (a directory, no permission) now says `cannot read`, not `cannot parse`.
- Unknown config keys are said. Under an explicit `--config` they are a usage error (`--config: unknown key(s) in <path>: tresholds`); in an implicit file they are a stderr warning (`Warning: unknown key(s) in config ./.peeprc: tresholds — ignored`). A misspelt `thresholds` used to drop the correlation gate without a word.
- A run that adopts an implicit config file says so on stderr: `Note: config from ./.peeprc` (also `./.peeprc.json` and `~/.peeprc`). Not printed with `--config`, under `--help`, or for `version` and `diff`.
- `fleet.yaml` is read the way looksy reads it: quotes around a value and `#` comments are stripped, an inline list may carry a trailing comment, a scalar (`domains: a.example`) is one item, and a key given twice keeps the later value. A quoted domain used to be scanned as the literal `"a.example"` and reported as spoofable. The cases both tools must agree on are in `test/fixtures/fleet-yaml-cases.json`.
- **Breaking for a pages-only `--fleet` file:** an explicit `--fleet <path>` that does not exist, cannot be read or names no domain is a usage error naming the file (exit 64), also when a domain is given on the command line (`--fleet: no such file: <path>`, `--fleet: <path> has no domains`). It used to be ignored. A key outside `domains`, `pages`, `locales`, `viewports` is a stderr warning (`Warning: unknown key(s) in ./fleet.yaml: domain — known: domains, pages, locales, viewports`). The implicit `./fleet.yaml` stays optional and may hold only `pages`.
- `mapConcurrent` and `Semaphore` throw a `RangeError` for a cap below 1 (or not an integer) instead of waiting forever — the backstop behind the config check.
- A `fleet.yaml` line the parser cannot read (an unclosed inline list, a line that is neither `key: value` nor a list item) is fatal under an explicit `--fleet`, naming file and line; for the implicit `./fleet.yaml` it is a warning.

### Diff

- `peep diff` compares DNS verification tokens (`google-site-verification` and the like), from `dns.googleVerification` / `facebookVerification` / `microsoftVerification` and from the `DNS:*` entries of `analytics.other`: `new verification token: <service>: <token>`. A comment in the code promised it ("compared separately below"); nothing compared them.
- `peep diff` covers the rest of the deploy and OPSEC surface: the HTTP status, the final URL, the redirect chain with each hop's status and HSTS, `X-Robots-Tag` and the robots meta, eleven policy headers (CSP and Permissions-Policy directive by directive, a CSP nonce is not drift), the security scanner's verdict rows (`security check now failing — …`), `Server` / `X-Powered-By`, cookie names, NS / MX / A / TXT records, the WHOIS registrar, creation date and nameservers, the robots.txt hash and whether it blocks every crawler, sitemap URLs, ads.txt, the security.txt file and its contacts, third-party script origins, the `twitter:site` / `twitter:creator` handles, the meta generator, HTML comments (digits masked), the favicon URL, OG images, fonts, the content rating, affiliate and ad networks, detected technologies, the Plausible / Cloudflare Web Analytics / Umami ids, and per-page form endpoints. A test now fails when correlation reads a scanner field that `diff` neither compares nor lists as volatile.
- `VOLATILE_FIELDS` gains `html.headStructureHash`, `html.bodyStructureHash` and `robots.sitemapHash` (8 → 11): they change with every layout edit or new page.
- A section that only one file scanned is no longer reported as a removal. A full scan against a `--only dns` scan used to print `removed GA4 ID`, `removed exposed identifier` and `route removed` lines; now the sections are named once — `not compared: <domain>: http, html, … (absent in the second file)` — and `-j` carries them in `compared.notCompared` (additive). The same holds for `isNoindex` and the adult score when one file never fetched the page, for `--pages` routes when only one file has them, and for robots.txt / security.txt when either file recorded a failed fetch (unknown, not absent).
- The shape guard of 0.7.0 covers every comparison: `seo.checks`, `pageAudits`, an id set stored as a string and a non-numeric score are skipped with `skipped: <domain>: <field> (unexpected shape)` instead of `Fatal: … is not a function` or one-character ids. A route with one malformed field is skipped whole (`<domain>: pageAudits <route>`).
- `peep diff` refuses a JSON file that is no peep output with a usage error (exit 64) naming the file; `{}` used to print `New domain: undefined`. An unreadable or non-JSON file still exits 1. `check -j` output is now read through its `scanResult`.
- Correlation findings are compared only when both files carry an evaluated correlation. A scan file against a report file used to list every finding of the report as NEW; now the report says `not compared: correlation findings (absent in the first file)`. A skipped correlation counts as not evaluated.
- **Changed output:** the summary counts an id, token or list entry that appeared or disappeared as added / removed (was: changed), so `new GTM ID` is `+1 added`. The footer names what was compared — `compared: index state, analytics ids, … — ignored 11 volatile (…)` — instead of `compared N field(s)`, a number that grew with the size of the input; `-j` gains `compared.groups` (additive) and keeps `compared.fields`. A clean diff with something left out says `No differences in the compared fields — N field(s) skipped, M not compared.`
- A side that did not look is not a change: verification tokens are compared only when both files scanned DNS; a check that one file did not evaluate is listed as not compared, never as fixed (a root that went 200 → 500 no longer reports seven SEO fixes); scores over different check sets are not compared; an input without scan results (a `correlate -j` file) no longer reports every domain as new or removed.

### Correlation, report, classify

- A correlation that compared nothing (one site, or one site left after `www` folding) carries `"score": null` and `"matrix": {}` in `correlate -j` and `report --out <file>.json`, next to `skipped`. It used to carry `score: 100` and a 1×1 matrix, so a consumer reading `.score` saw a clean result. **Breaking for JSON consumers:** `score` can be `null`.
- One shared fact is one penalty on a two-site fleet: the fleet-wide rollups `fleet-wide-jsonld-sameas`, `fleet-wide-form-endpoint`, `fleet-wide-form-provider` and `fleet-wide-twitter-site` are emitted from three sites up. On two sites they repeated the pairwise finding (one shared `sameAs` set of four URLs was five HIGH findings). Three or more sites are scored as before.
- New `shared-profile` (high): a profile URL (`security.txt` `Contact:` URL, JSON-LD `sameAs`) or a social handle (`twitter:site`, `twitter:creator`) exposed by two or more sites. It is not restated when every one of those sites already has the URL in JSON-LD `sameAs` (`shared-jsonld-sameas`) or carries one identical `twitter:site` (`shared-twitter-site`). This replaces the 0.7.0 statement that the `profile` and `handle` identifier kinds add no correlation finding.
- `shared-header-policy`: the CSP part that compares the whole normalised policy is now labelled `CSP policy` (was `CSP skeleton`). New weaker part `CSP directive set` (8+ directives): the same directive names and the same directives closed with `'none'`, whatever hosts each site allows. It counts only when the full policy does not match, so one CSP is still at most one of the two parts the finding needs.
- `correlate --skip-content-hash` (or `scanning.hashContent: false`) prints `content hashes skipped (--skip-content-hash) — CSS/JS compared by path only; a shared path may be identical or different files` under the isolation score; the report JSON carries `contentHashSkipped: true`. `report` prints the same note when the config turns content hashing off.
- A partial comparison no longer reads as a full score: with `--skip-assets` or without content hashes the score is printed as `N/100 (partial)` in the report header, in `Fleet isolation score: N/100 (partial) — looks good` and in the `Exit code 1` line.
- `report` prints the reason for a non-zero exit, as `correlate` does: `Exit code 1: Isolation score N/100 below warning threshold T` or `Exit code 2: N critical findings need immediate attention`.
- `report -v` shows hash values in correlation findings, as the `-v` help has always said (the flag was ignored).
- `correlate`, `report` and `classify` check the `--out` directory before scanning: a path in a missing directory is a usage error (`--out: no such directory: <dir>`, exit 64) instead of `ENOENT` after the whole scan.
- `correlate` names a redirect alias once (the fleet scan's `<from> → <to> (same site, counted once)` line); `correlate` and `report` no longer add `(same site, not correlated)` on stderr.
- `classify`: once clusters are configured, a site in no cluster counts as clean, as in `correlate` — adult content there is a violation (exit 2) and the row shows `[unclustered]`. With no cluster configured the closing line is `No clusters configured — violation check not run` instead of `No cross-cluster violations detected`.
- `classify` explains its number: `CLEAN (adult score 0, threshold 30)` (was `CLEAN (score: 0)`). It now judges by `thresholds.adultScore` from the config, like `scan`, `check`, `fleet` and `report`; it used the built-in 30 whatever the config said.
- Behaviour change: on a two-site fleet that shares `sameAs` URLs, a form endpoint, a CSP form provider or a `twitter:site` handle the isolation score rises (one penalty instead of two or more), and `correlate` / `report` can move from exit 1 to 0 against an unchanged `correlationWarning`. A pair that shares a long CSP directive set, or a profile URL outside JSON-LD, can score lower. `peep diff` of a 0.7.0 report against a 0.8.0 report of the same two sites lists the `fleet-wide-*` findings as resolved.
- `classify -j` rows carry `violationCheckRun: false` when no clusters are configured.

### Scanner accuracy

- A Google Tag Manager or `gtag/js` loader is no longer reported as the "Google Ad Manager" ad network. Ad Manager is matched by its own code only (`securepubads.g.doubleclick.net`, `googletagservices.com/tag/js/gpt`, `googletag.cmd` / `googletag.pubads` / `googletag.defineSlot`). The scan text lists each ad network once, with `×N` when several scripts matched (`content.adNetworks` in JSON keeps one entry per script).
- A GA4 measurement id that appears only in a `googletagmanager.com/gtag/js?id=G-…` URL is extracted. A shared GA4 id is the critical correlation signal, and this spelling was missed.
- Skimlinks redirect links (`go.skimresources.com`) are detected as affiliate links.
- CAA is looked up the tree (RFC 8659): a host without its own CAA takes the records of the closest parent, up to the organisational domain. The DNS block prints `CAA: inherited from <parent> — …` instead of `CAA: none — any CA may issue certificates for this domain`. JSON, additive: `dns.caaInheritedFrom` names the parent; `dns.caa` then holds the parent's records, so `correlate`, `diff` and the exposed-identifier list see them on the subdomain too. A baseline taken with 0.7.0 shows them as new once.
- A name that does not resolve is a dns scanner error, not a domain with missing records: when every record query answers NXDOMAIN (and the OS resolver does not know the name either), `errors[]` gets `{ "scanner": "dns", "error": "name does not resolve (NXDOMAIN) — DNS records and email authentication were not evaluated" }`, the finding is `scan:<domain>/dns`, and `dns` is `null`. Before, the scan reported `SPF missing` and `DMARC missing` for a name that does not exist (a typo, a quoted name in a config file). IP literals, `host:port` targets and single-label names are not affected.
- `exposedIdentifiers[].source` for an address found on the page is `HTML page` (was `HTML mailto`, also for addresses that came from plain text).
- A good DMARC row no longer repeats its policy: `+ DMARC: p=reject sp=reject — spoofed mail is rejected`.
- The null-sender advice of `check --require-email-auth` lists only the records the host does not publish yet, and says "no mail exchange" for a host that has a null MX: `→ fix: no mail exchange and no SPF sender — publish the rest of the null-sender set: _dmarc TXT "v=DMARC1; p=reject;"`.
- Assets: `Images: 6 in page + 4 inline SVG + 1 OG/meta` — inline `<svg>` elements are named apart from image files (JSON, additive: `assets.inlineSvgCount`; `assets.imageCount` is unchanged). `JS files:` says how many scripts have no `.js` in their URL and are therefore not hashed.
- Technology: the Tailwind evidence reads `<n> Tailwind utility-pattern matches` (it counted pattern matches, not classes).
- Under a partial `--only` the report names what it did not evaluate: `DNS verification IDs not evaluated (dns excluded by --only)` in the Analytics block, `identifiers from html, dns not evaluated (excluded by --only)` in the Security block, and `not evaluated: robots.txt, Sitemap, HTTPS` under an `SEO n/12 evaluated (partial)` headline.
- When the scanned host redirects to another host (`www` → apex), the Security Headers and SEO blocks say `headers/SEO from final URL <url>`.
- `--host` and `--dns` are echoed above the DNS block: `Host: <name> (--host) — sent as TLS SNI and HTTP Host; DNS records are those of <domain>` and `Resolver: <server> (--dns)`.
- Relative assets (favicon, CSS, JS) resolve against the final URL after a redirect, not against the scanned host.
- `scan --only assets` keeps the note about scripts without a `.js` name (`assets.unnamedScriptCount`).
- A resolver that answers nothing (unreachable, timeout, SERVFAIL on every query) is a `dns` scanner error, `DNS lookup failed (<code>)`, not `SPF: none` / `DMARC: none`.
- A local target that redirects to another private host name (`localhost` → `127.0.0.1`) keeps its asset hashes; a public target is still never steered at a private address.

## 0.7.0 — 2026-11-23

Fixes from two live-site reviews of 0.6.1, re-checked before release on loopback fixtures and on the reviewed sites. **Breaking for scripts:** a usage error now exits 64, not 1 (see CLI strictness). Isolation scores can drop: own asset paths and a shared security-header template are new correlation signals (see Correlation and identifiers). JSON changes are additive: `http.hops`, `fleet -j` `aliases`, `classify -j` `aliasOf`, `assetsSkipped`, `pageAudits[].redirectStatus` / `redirectedTo`, `assets.*Hashes[].hashOf`, `exposedIdentifiers[].kind` `profile` / `handle`, and in `diff -j` the `opsec_change` type and `compared.skipped`. One new finding id: `sec:<domain>/hsts-redirect-hop`.

### Diff

- `peep diff` compares the identity and linkage surface: JSON-LD types and `sameAs`, exposed e-mail addresses, form endpoints, `exposedIdentifiers`, the root canonical URL, the favicon hash, CAA records, the DNSSEC state, the WHOIS registrant organization, the TLS issuer and SAN list. A field is compared only when both files carry it. In `-j` these entries have the new type `opsec_change` (additive).
- `peep diff` no longer stops on a field of an unexpected shape (for example `dns.dmarc` as a string): the field is skipped, the text report prints `skipped: <domain>: <field> (unexpected shape)`, `-j` carries `compared.skipped` (additive), and a clean diff with a skipped field says `No differences in the compared fields — N field(s) skipped.`
- `peep diff` summary: a `--pages` route that appeared or disappeared counts as added / removed (was: changed). The entries keep `type: "page_change"`.

### WHOIS and email auth

- WHOIS fields are read from their own line: an empty `Registrant Organization:` (or any other field) stays empty instead of taking the next line's text — the registrant value feeds correlation.
- An RDAP `429` is retried once, after the server's `Retry-After` (capped at 5 s; 2 s when the header is absent). A second `429` fails as before.
- A host with no MX and no SPF sender (SPF absent, or exactly `v=spf1 -all`) rates a DKIM miss as info, not a warning, so `fleet` / `correlate` no longer list it as spoofable for "DKIM none". Missing SPF and DMARC stay crit.
- `check --require-email-auth`: for such a host the DMARC fix is the null-sender set (`v=DMARC1; p=reject;`, `v=spf1 -all`, null MX `0 .`); a guessed `rua=mailto:postmaster@<domain>` is only suggested when the domain has an MX.
- The DNS block prints `MX: none`, and names a null MX, instead of leaving the line out.
- The DNSSEC warning states what the registry reports (`unsigned at the registry`) and both possible causes — off at the DNS host, or on but the DS record never reached the registry — instead of "enabling it".
- A null MX (`0 .`) counts as no MX for the SPF row as well: a subdomain with a null MX, no SPF and an enforcing organizational DMARC policy rates SPF as info (`no MX; covered by …`), as it already did with no MX record at all.

### Fleet, classify, report

- `fleet`, `classify` and `report` treat a host that redirects to another scanned host (`www` → apex) as the same site, as `correlate` already did. `fleet` counts it once in the spoofable, NOINDEX and error-status lists and in the deploy-gate rollup (`same check fails on N/M domains` counts sites) and prints `<alias> → <target> (same site, counted once)`; `classify` and the Per-Site Summary of `report` print one `→ <target> (same site)` line. A failure or finding only the alias has stays under the alias's name, and a clean-cluster violation on an alias is never folded.
- JSON, additive: `fleet -j` gains `aliases: [{ from, to }]` when there are any, and its `check.rollup[]` and rollup `findings[]` count sites (`results[]` and `check.results[]` keep one entry per host); `classify -j` marks an alias row with `aliasOf`; `report --out <file>.json` gains the same `aliases`.
- A skipped correlation (fewer than two sites) no longer prints `No correlation findings. Fleet looks clean.` or a 1×1 similarity matrix; the summary says `Not evaluated — correlation skipped.`
- `report --out <file>` with a non-JSON path now holds the Per-Site Summary above the correlation report, as stdout shows it.

### Correlation and identifiers

- A CSS/JS file the site serves itself is never reported as a shared hash when only its URL was hashed (`--skip-content-hash`, or a file that could not be fetched). `--skip-content-hash` used to turn the same path on two sites into `HIGH shared-js-hash` for files with different bytes. Such entries carry `hashOf: "url"` in `assets.cssHashes[]` / `assets.jsHashes[]` (additive; absent = content hash). The same off-site URL on both sites still counts as the same file.
- New `shared-js-path` / `shared-css-path`: the same own path on both sites with different or unhashed content — low in a cluster, medium across clusters, discounted as a commodity signal. Equal content stays `shared-js-hash` / `shared-css-hash` and is not reported twice.
- New `shared-header-policy`: at least two of three hand-set parts are identical — the `Permissions-Policy` value (5+ directives), the CSP directive skeleton (4+ directives; nonces, hashes, the site's own host and report collectors ignored) and the complete COOP/COEP/CORP trio. Low in a cluster, medium across clusters. One part alone, or a short common preset, is not reported. Fleets deployed from one header template will see a lower isolation score.
- `correlate` / `report` with `--skip-assets` print `assets skipped (--skip-assets) — favicon, CSS/JS and font signals not compared` under the isolation score; the report JSON carries `assetsSkipped: true`.
- `exposedIdentifiers[]` gains `kind: "profile"` (JSON-LD `sameAs` URLs, a `security.txt` `Contact:` URL) and `kind: "handle"` (`twitter:site`, `twitter:creator`). They add no correlation finding of their own: `sameAs` and `twitter:site` were already correlated.
- The `Exposed identifiers` line prints each value once with its sources grouped (`email a@b.example (DNS DMARC rua, ruf)`), kinds in the order email, profile, handle.
- Behaviour change: the new path and header findings count in the default mode too, so the isolation score of sites that share own asset paths or a header template drops, and `correlate` / `report` can move from exit 0 to 1 against an unchanged `correlationWarning` threshold.

### Redirects and pages

- `scan`: a redirect hop shows its status — `Status: 301 → 200`, `Redirects: 301 → <Location>`. JSON gains `http.hops` (`{ url, status, hsts }` per followed redirect, same order as `http.redirectChain`).
- An HTTPS redirect hop on the scanned host or its `www.` twin that sends no `Strict-Transport-Security` — on a host that sends none anywhere else in the chain — prints `~ HSTS: redirect hop <url> (<status>) sends no Strict-Transport-Security` in the HTTP block and is the `warn` finding `sec:<domain>/hsts-redirect-hop`. The security score still comes from the final response only.
- A host under a TLD that is on the browser HSTS preload list as a whole (`.dev`, `.app`, `.page` and the other secure-namespace TLDs) gets neither the note nor the finding: browsers never contact it over plain HTTP. `http.hops[].hsts` still records what the hop sent.
- `--pages`: a route that redirects says where and how — `/404.html → /404 (308)`; JSON `pageAudits[].redirectStatus` / `redirectedTo`.
- SEO: Meta Description is skipped on a noindex page (root and `--pages` routes), like Canonical URL, Hreflang and Structured Data. It no longer lowers the score `--min-seo` judges; `seo.skipped` lists it first.
- Text: a per-page `Canonical:` keeps its scheme; `Favicon:` and the other shortened asset URLs keep an explicit port.
- `--pages all`: the note for an empty result names the sitemap URL that was fetched, and tells a sitemap that lists only `/` (`the sitemap at <url> lists no page besides /`) from one that was not found.

### CLI strictness

- **Breaking for scripts that test `== 1`:** a mistake in the command itself now exits **64** (`EX_USAGE`), not 1 — an unknown `--require-seo` name, a malformed `--expect-hreflang`, a bare `--expect-noindex`, an unknown `--stage`, `--json` against `--format text`, and a missing argument on `scan`, `check`, `fleet`, `correlate`, `classify`, `report` and `diff`. A failed gate stays 1, and `diff` on an unreadable file stays 1, so CI can tell a typo from a broken site. 2 was not available: it already means "critical".
- An explicit `--config` path that does not exist or does not parse is a usage error naming the path. It used to fall back to the defaults without a word, so a `check` lost its clusters and thresholds. The implicit search paths (`./.peeprc`, `~/.peeprc`) are still optional.
- `--min-score` and `--min-seo` accept a number from 0 to 100 only. `--min-score 101` was a gate that could never pass; `--min-score abc` silently became the default.
- `peep report -j` (also `--json`, `-f json`) is refused: `report` has no JSON on stdout, and the flag used to be ignored. Use `report --out <file>.json`, `correlate -j` or `fleet -j`.
- `peep <command> --help` lists the flags that command reads, instead of the same 89-line text for every command (`diff --help`: two flags). The flag list of the bare `peep help` is unchanged.
- `correlate --brief` no longer quiets the fleet scan underneath: `--brief` is a mode of `scan`, `check` and `fleet`, and `correlate --help` does not list it. Use `-q`.
- `check -v` lists only the security rows that cost points. Informational rows (the CORS `*` default, HTML comments, the CSP script allowlist) no longer appear under a 100/100 score.
- When `--pages` is not given and the routes come from `fleet.yaml`, a stderr line says so: `Note: pages from ./fleet.yaml (N routes) — pass --pages to override.` `scan` under an `--only` list that names neither `html` nor `seo` does not audit those routes, and the note says that instead (`scan --only whois` no longer grows page audits because a `fleet.yaml` sits in the directory). An explicit `--pages` is always audited; `check`, `fleet`, `correlate` and `report` keep the fleet.yaml routes under any `--only` list.

## 0.6.1 — 2026-11-23

Fixes from a pre-release re-check of 0.6.0 on loopback fixtures. JSON changes are additive: `robots.sitemapState`, `check.rollup[].fetchFailed`, and `check -j --only …` now carries `http` where it was null. No finding id was renamed; `scan` and `fleet` exit codes are unchanged; `check` now exits 1 in the cases its bullets below list. An IP-literal target no longer gets `email:` and `scan:<d>/whois` findings, and `seo:<d>/sitemap` can now appear for a named sitemap that does not exist.

### OPSEC

- RDAP lookups send the generic `User-Agent: rdap-client/1.0` — no tool, repository or account name. The same header reaches the registry's RDAP server when the lookup follows the bootstrap's redirect.

### Deploy gates

- `check --only html` (or any `--only` that fetches the page) now fails on a root page that answers an error status, and on an auth-gated page (the fetched page is the login challenge); scores are unchanged.
- A required gate whose scanner `--only` excluded gets a `note:` naming the gate (`--only html --require-seo robots.txt` was silent); `--only robots --require-seo robots.txt` is judged from the robots result instead of noting "SEO gates not evaluated".
- A sitemap named in robots.txt on the scanned host (same host ignoring `www.` and the port, http or https) is fetched from the target, path and query string: 2xx is present, 404/410 is absent (rated missing, not good), a failed fetch is unknown — not evaluated, listed in `robots.fetchFailed`, and `--require-seo Sitemap` fails with "not evaluated (fetch failed)". An entry on another host or scheme is never contacted and never listed in `fetchFailed`: if nothing verifiable answers or fails, the state is `unverified`, rated good as in 0.6.0 and shown as `Sitemap: not verified (not all named sitemaps were checked)`; the same applies when more than five same-host sitemaps are named and the five fetched all say 404/410 or HTML (the rest were never checked). Present if any verifiable one answers, else unknown if any failed, else unverified if any entry was not verifiable, else absent. A named sitemap that answers with an HTML page counts as absent. Up to five distinct same-host sitemaps are fetched (0.6.0: one); `robots.sitemapHash` comes from the first one that answers (0.6.0: the first named one).
- An IP-literal target (without `http://`) skips WHOIS and does not judge SPF/DMARC, shown as deliberate skips (IPv4 and `[::1]`-style IPv6; `WHOIS: skipped (IP literal target)`, `email auth not evaluated (IP literal target …)`). TLS is still attempted on an `https` IP literal.
- `check` text shows the SEO score next to a partial headline: `SEO 10/12 evaluated (partial), score 85`.

### Fleet

- The rollup says "not evaluated (fetch failed)" or "(fetch failed on N of M, unknown)" instead of "missing" when a domain's security.txt, robots.txt or Sitemap fetch failed; ids are unchanged, and the `check:fleet/…` finding title notes it too.
- The fleet error summary no longer counts deliberate skips (TLS/WHOIS on `http://` targets).
- README exit-code table: `scan` and `fleet` (text or `-j`) exit 0 when gates or scanners fail; `check` is the gate. `--help` says the same.

### Output that claimed more than it did

- `peep diff` reports a changed root page title, not only `--pages` routes.
- The text report prints a `Sitemap: present | absent | unknown (fetch failed) | not verified (not all named sitemaps were checked)` line.
- Favicon hashing needs a non-empty image body (image content-type or magic bytes): an empty 200 or an HTML catch-all no longer hashes, so it cannot score as a shared favicon.
- The TLS timeout error names its duration (`TLS connection timed out after 25s`).

### Docs

- README: the four SEO flags are `check`/`fleet` (not "`check` only"); "No critical scan errors" reworded to any failed scanner; the IP-literal sentence says what is skipped; `--only` gate notes. `.peeprc.example` lists `hashContent`; the lockfile license reads MIT like `package.json`.

### Tests

- Command-level tests (`cmdCheck`, `cmdFleet`, `cmdScan`) for the text report state lines, gate findings attached by `check -j` / `fleet -j`, and the new gate behaviour; tests for the http-fallback cap, the sitemap wait cap and the "TLS handshake OK, no HTTP response" note, on loopback servers with sub-second timeouts. Each new test was run red with its fix reverted.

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
