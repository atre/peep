---
name: opsec-check
description: Fleet OPSEC scanning with the globally installed `peep` CLI — fingerprint detection, cross-site correlation, grey-red classification, deploy gates. TRIGGER before putting any site live, after a production deploy, on "can these sites/domains be linked", periodic fleet audits, or domain fingerprint questions — from any site-fleet repo. SKIP for visual/design QA (use visual-qa) and for full pre-prod site QA inside the sites repo (its precheck skill already includes the peep gate).
---

# OPSEC Check (peep)

Detects signals that could reveal common ownership across a fleet of domains: shared analytics/third-party account IDs, favicon/asset hashes, TLS SAN overlap, WHOIS registrant matches, DNS/SPF/DMARC/CAA patterns, HTML structure fingerprints.

## Deploy gate (the common case)

```bash
peep check <domain> --cluster clean                          # exit 0 = pass, 1 = blocked, 64 = usage error
peep check <domain> --cluster clean --expect noindex          # pre-launch: deliberate noindex passes, annotated
peep check <domain> --cluster clean --stage pre-launch        # same, alias
peep check <domain> --require-email-auth                      # SPF -all/~all + DMARC quarantine/reject enforced
peep check <domain> --pages /de,/en --require-seo "Open Graph" --min-seo 80   # per-route SEO gate
peep check <domain> --cluster clean --pages all --require-indexable   # go-live: every page can be indexed
peep check http://localhost:4321 --headers-file dist/_headers # local preview, graded with the host's _headers
peep fleet --gate --skip-whois                                # same gates over the whole fleet, exit 1 on a failure
```

A required SEO check fails on a wrong value, not only on a missing tag: a canonical on another host, a broken hreflang set, a robots.txt that blocks all crawlers, an `og:image` that answers 404, a JSON-LD type without a required property. Hreflang does not apply to a single-language site and then never fails.

Use `--require-indexable` for go-live, never with `--expect noindex` (exit 64). It fails on a robots.txt rule that covers a route, a noindex, or a canonical to another host, and names the route and the cause. It also fails on what it could not evaluate, so do not combine it with an `--only` list that leaves out `robots` or `html`. Exempt single routes with `--expect-noindex "/404*"` (`/` names the root). Against a local build add `--host <production host>`, so that canonicals are compared with the real host.

`--headers-file <path>` overlays a Cloudflare Pages / Netlify `_headers` file on what a local server sends. Without it a local preview fails the security score for headers only the host adds. Rules Cloudflare Pages does not honour are ignored and named on stderr: read those `Note:` lines.

`check` takes routes in `--pages` (`/de,/en` or `all`); a number exits 64. Once clusters are configured, adult content on a site in no cluster fails `check` and `fleet`: add the site to an `adult*` cluster if that is intended.

Run after every production deploy of a new or changed site. Exit 1 = report the named violations, fix, re-run — do not leave the site live unfixed without flagging it. Exit 64 = the command itself is wrong (unknown flag or command, a flag that command does not read, unknown `--require-seo` or `--only` name, bad flag value, missing or unusable `--config`, `--fleet` or `--headers-file` file): fix the invocation — it says nothing about the site. `--expect noindex` (aliases `--prelaunch`, `--allow-noindex`, `--stage pre-launch`) is per-invocation only — never bake it into config; drop it the moment indexing turns on. When the site is already indexable the gate passes with a note, `--expect noindex, but <domain> is indexable …`: report it, the site is public to search engines. Since 0.8.0 `check` also fails on a robots.txt that disallows the whole site (same pre-launch flag excuses it; closed for `*` while Googlebot has its own allowing group fails too), and `--require-security-txt` on a security.txt without `Contact` or with a missing, unparsable or past `Expires`. `check --only <scanners>` still requests the root page: status and noindex are judged under any `--only`. Since 0.9.0 a failed MX, SPF or DMARC lookup fails `check` as a `dns` scanner error, not as a missing record: re-run before you report it.

**Stale local DNS** (freshly cut-over domain, `getaddrinfo ENOTFOUND` while public DNS resolves): peep detects the mismatch and hints; add `--dns 1.1.1.1` to scan through the public resolver without touching system state. A name that does not exist at all (a typo, a quoted name in a config file) is reported as a `dns` scanner error — `name does not resolve (NXDOMAIN)` — not as missing SPF/DMARC.

## Single-domain fingerprint report

```bash
peep scan <domain>                                   # full text report
peep scan <domain> -j                                # JSON
peep scan <domain> --only dns,tls,analytics,assets   # targeted
peep scan <domain> --brief                            # red-only, ≤ 10 lines, for hooks/gates
peep scan <domain> --lang de                          # send Accept-Language (default: none, matches Googlebot)
peep scan <domain> --pages /de,/fr                    # per-page SEO/hreflang audit
```

Scanners: dns, http, tls, whois, html, analytics, assets, robots, content, security, tech. Derived scores: `security`, `seo` (`n/12 evaluated`; under a partial `--only` the headline is followed by `not evaluated: <check names>`, and the Analytics and Security blocks say which ids and identifier sources were left out; an unevaluated check never fails; noindex pages skip Meta Description / Canonical URL / Hreflang / Structured Data and say so). A `--pages` route that is not an HTML page (for example `/sitemap.xml`) is listed as not audited.

## Fleet operations (`.peeprc`, or `fleet.yaml` shared with looksy/texter/trusty)

```bash
peep fleet                    # scan all fleet domains
peep correlate                # cross-site correlation matrix — THE linkability answer
peep classify                 # grey-red content classification + cross-cluster violations (needs clusters in .peeprc; without them it says the check did not run)
peep report --out audit.json  # full audit: scan + correlate + report file
peep diff audit-jan.json audit-feb.json   # what changed (footer: "compared: <groups> — ignored M volatile"; "not compared:" names what only one file scanned)
peep diff preview.json prod.json --pair preview.example.com=example.com   # preview vs production as one site
peep diff before.json after.json --fail-on-regression   # exit 1 when something got worse
```

`--fleet <path>` reads `domains`/`pages` from `fleet.yaml` (default `./fleet.yaml`) when no `.peeprc` fleet is configured; an explicit `.peeprc` domains list or `--pages` always wins. Pages taken from the file are announced on stderr (`Note: pages from ./fleet.yaml (N routes)`); `scan --only` without `html`/`seo` does not audit them. An explicit `--fleet` file must exist and name at least one domain (exit 64 otherwise). A run that picks up `./.peeprc`, `./.peeprc.json` or `~/.peeprc` prints `Note: config from <file>` on stderr — check that line when a cluster or threshold appears that the command did not name.

A clean `fleet` run ends with `deploy gates: N site(s), all pass` on stderr; under `--only` it says which scanners ran instead of "all pass". `fleet` writes its whole text report to stderr (stdout is empty without `-j`) and exits 0 even when deploy gates fail. To gate the fleet add `--gate`: exit 1 when a deploy gate or a scanner fails on any domain, reason on stderr, also with `-j`. `fleet`, `correlate` and `report` do one WHOIS lookup per domain: pass `--skip-whois` on repeat runs.

A flag is accepted only by the commands that read it — `peep <command> --help` lists them; anything else exits 64 before a request is made.

`peep diff` exits 0 with or without changes, 64 on a file it cannot read, a file that is not JSON or no peep output, or a `--pair` name its file does not hold. Exit 1 comes only from `--fail-on-regression`: on a regression (lower score, a check now failing or worse, a new finding, a finding with a higher severity, a new exposed identifier, a new noindex, a `Disallow: /` that closes the site to `*` or Googlebot) and when nothing could be compared. A `Note: --fail-on-regression did not see …` line on stderr names sections it could not compare: a pass does not cover them. Take a new baseline after upgrading peep: stricter grading against an old file can show as a regression. Use the same flags for both scans; a check the older file did not evaluate is printed, not counted, and a check that 0.9.0 added is not compared with an older file.

`correlate -j` / `report --out x.json`: `score` is `null` when fewer than two sites were compared; `(partial)` after the score means assets or content hashes were skipped.

## Interpreting correlation hits

Highest-risk linkage signals, roughly in order: shared GA4/GTM/AdSense/third-party vendor keys (Stripe, PayPal, Sentry, Meta/TikTok/LinkedIn pixels, 40+ more) → identical favicon/asset hashes → TLS SAN overlap → WHOIS registrant match → shared DMARC/CAA report mailbox, an SPF `include:` naming another fleet domain, or the same profile URL / social handle on two sites (`shared-profile`) → shared HTML structure hashes → same security-header policy or own CSS/JS paths → same hosting/NEL/tech-stack patterns. Since 0.9.0 a finding between an adult-cluster site and a site outside one is raised one severity step (`(clean↔adult: example.org is in adult-1; example.com is in no cluster, counted as clean) — raised from high`), so a high one makes `correlate` and `report` exit 2. A preview host whose canonical names a scanned host is folded as `alias (canonical)`; hosts in different clusters or with different adult verdicts are never folded. Analytics IDs and favicons are the classic mistakes — check those first when a correlation is flagged.

## JSON contract

Every scan JSON carries `findings[]` in pulse's Finding shape (`scope: 'site'`, ids `sec:`/`seo:`/`email:`, plus `scan:<domain>/<scanner>` for a scanner that failed, `scan:<domain>/http-status`, `seo:<domain>/noindex` and `content:<domain>/adult` for the root page (left out when declared by flag or `adult*` cluster, or when a `check:` entry says the same), and `check:` for a deploy-gate verdict, severity `crit`/`warn`, each with a `hint` — the exact `peep scan <domain> --only ...` to re-run for detail, or for a `check:` finding the `peep check <domain> <gate flags>` that reproduces it) and `whois.expiresIn` (days) whenever whois ran. `peep check` skips whois unless `--only whois` is given — use `peep scan <domain> --only whois -j` for domain-expiry checks.

## Workflow for a new site going live

1. `peep scan <domain> -j` on the staging/live URL — fix any identity leaks (comments, security.txt, meta generators, email auth posture).
2. `peep correlate` with the rest of the fleet — confirm no new cross-links.
3. `peep check <domain> --cluster <cluster> --expect noindex` while still pre-launch, then the same command with `--pages all --require-indexable` in place of that flag as the final go-live gate; archive a `peep report --out <file>.json` snapshot for future `diff`.

Source + full docs: `~/git/peep` (`peep --version` prints the running version, always read from package.json).
