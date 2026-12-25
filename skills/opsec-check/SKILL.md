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
```

A required SEO check fails on a wrong value, not only on a missing tag: a canonical on another host, a broken hreflang set, a robots.txt that blocks all crawlers.

Run after every production deploy of a new or changed site. Exit 1 = report the named violations, fix, re-run — do not leave the site live unfixed without flagging it. Exit 64 = the command itself is wrong (unknown flag or command, a flag that command does not read, unknown `--require-seo` or `--only` name, bad flag value, missing or unusable `--config` or `--fleet` file): fix the invocation — it says nothing about the site. `--expect noindex` (aliases `--prelaunch`, `--allow-noindex`, `--stage pre-launch`) is per-invocation only — never bake it into config; drop it the moment indexing turns on. Since 0.8.0 `check` also fails on a robots.txt that disallows the whole site (same pre-launch flag excuses it), and `--require-security-txt` on a security.txt without `Contact` or with a missing, unparsable or past `Expires`. `check --only <scanners>` still requests the root page: status and noindex are judged under any `--only`.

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
```

`--fleet <path>` reads `domains`/`pages` from `fleet.yaml` (default `./fleet.yaml`) when no `.peeprc` fleet is configured; an explicit `.peeprc` domains list or `--pages` always wins. Pages taken from the file are announced on stderr (`Note: pages from ./fleet.yaml (N routes)`); `scan --only` without `html`/`seo` does not audit them. An explicit `--fleet` file must exist and name at least one domain (exit 64 otherwise). A run that picks up `./.peeprc`, `./.peeprc.json` or `~/.peeprc` prints `Note: config from <file>` on stderr — check that line when a cluster or threshold appears that the command did not name.

A clean `fleet` run ends with `deploy gates: N site(s), all pass` on stderr; under `--only` it says which scanners ran instead of "all pass". `fleet` writes its whole text report to stderr (stdout is empty without `-j`) and exits 0 even when deploy gates fail — only `check` gates a deploy. `fleet`, `correlate` and `report` do one WHOIS lookup per domain: pass `--skip-whois` on repeat runs.

A flag is accepted only by the commands that read it — `peep <command> --help` lists them; anything else exits 64 before a request is made.

`peep diff` exits 0 with or without changes, 1 on an unreadable file, 64 on a JSON file that is no peep output.

`correlate -j` / `report --out x.json`: `score` is `null` when fewer than two sites were compared; `(partial)` after the score means assets or content hashes were skipped.

## Interpreting correlation hits

Highest-risk linkage signals, roughly in order: shared GA4/GTM/AdSense/third-party vendor keys (Stripe, PayPal, Sentry, Meta/TikTok/LinkedIn pixels, 40+ more) → identical favicon/asset hashes → TLS SAN overlap → WHOIS registrant match → shared DMARC/CAA report mailbox, an SPF `include:` naming another fleet domain, or the same profile URL / social handle on two sites (`shared-profile`) → shared HTML structure hashes → same security-header policy or own CSS/JS paths → same hosting/NEL/tech-stack patterns. Analytics IDs and favicons are the classic mistakes — check those first when a correlation is flagged.

## JSON contract

Every scan JSON carries `findings[]` in pulse's Finding shape (`scope: 'site'`, ids `sec:`/`seo:`/`email:`, plus `scan:<domain>/<scanner>` for a scanner that failed and `check:` for a deploy-gate verdict, severity `crit`/`warn`, each with a `hint` — the exact `peep scan <domain> --only ...` to re-run for detail, or for a `check:` finding the `peep check <domain> <gate flags>` that reproduces it) and `whois.expiresIn` (days) whenever whois ran. `peep check` skips whois unless `--only whois` is given — use `peep scan <domain> --only whois -j` for domain-expiry checks.

## Workflow for a new site going live

1. `peep scan <domain> -j` on the staging/live URL — fix any identity leaks (comments, security.txt, meta generators, email auth posture).
2. `peep correlate` with the rest of the fleet — confirm no new cross-links.
3. `peep check <domain> --cluster <cluster> --expect noindex` while still pre-launch, then the same command without the flag as the final go-live gate; archive a `peep report --out <file>.json` snapshot for future `diff`.

Source + full docs: `~/git/peep` (`peep --version` prints the running version, always read from package.json).
