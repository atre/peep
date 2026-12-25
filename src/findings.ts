import type { ScanResult, Finding, HttpHop, SecurityHeader } from './types.js';
import { emailAuthChecks, isExplicitHttpTarget, hasNoRegistrableDomain, classifyCheckFailure, isRootAudit, isAdultCluster, isErrorStatus, describeHttpStatus } from './utils.js';
import { noindexSource } from './indexability.js';
import { headerDriftLines } from './header-drift.js';

function slug(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/** missing/bad → crit; warning → warn; anything else (good, info) → no finding.
 *  Independent of the deploy gate: `peep check` fails on SEO checks only via
 *  --min-seo / --require-seo, and on email auth per its own rules. */
function severityFor(rating: string): 'crit' | 'warn' | null {
  if (rating === 'missing' || rating === 'bad') return 'crit';
  if (rating === 'warning') return 'warn';
  return null;
}

/** SEO checks whose absence is warn, not crit: a site without robots.txt or a
 *  sitemap is neither exploitable nor actively wrong (same reasoning as missing
 *  hardening headers). Names as emitted by scanSeo. */
const SEO_MISSING_IS_WARN = new Set(['robots.txt', 'Sitemap']);

/** SEO checks that judge a file of the site, not a page: one finding per site, never one per route. */
const SITE_LEVEL_SEO = new Set(['robots.txt', 'Sitemap']);

/** SEO finding severity (site-level and per-page `@<route>` alike): severityFor,
 *  except a `missing` robots.txt / Sitemap is warn. */
function seoSeverityFor(name: string, rating: string): 'crit' | 'warn' | null {
  if (rating === 'missing' && SEO_MISSING_IS_WARN.has(name)) return 'warn';
  return severityFor(rating);
}

/** The info row of an HSTS header that arrived over plain http (src/scanners/security.ts): browsers
 *  ignore it, it scores 0, and every verdict reads it as a missing header. */
export function isIgnoredHsts(h: Pick<SecurityHeader, 'name' | 'rating' | 'info'>): boolean {
  return h.name === 'Strict-Transport-Security' && h.rating === 'good' && h.info === true;
}

/** Scan target to print in `peep scan …` hints: keeps an explicit http:// scheme. */
export function hintTarget(result: Pick<ScanResult, 'domain' | 'url'>): string {
  return isExplicitHttpTarget(result) ? `http://${result.domain}` : result.domain;
}

/** TLDs that are on the browser HSTS preload list as a whole (the registry's
 *  "secure namespace" TLDs): every name under them is HTTPS-only in a browser
 *  before the first request, so a header missing on one hop changes nothing.
 *  Each entry is a `public-suffix` / `force-https` / `include_subdomains` row of
 *  Chromium's transport_security_state_static.json (checked 2026-11-23). The
 *  brand TLDs of that list are left out; a TLD missing here only keeps the finding. */
export const HSTS_PRELOADED_TLDS: ReadonlySet<string> = new Set([
  'app', 'boo', 'channel', 'dad', 'day', 'dev', 'esq', 'foo', 'ing', 'meme',
  'mov', 'new', 'nexus', 'page', 'phd', 'prof', 'rsvp', 'zip',
]);

/** HTTPS redirect hops on the scanned host (or its `www.` twin) that sent no
 *  Strict-Transport-Security, on a host that sent none anywhere in the chain.
 *  An `http:` hop never counts (browsers ignore HSTS there); a host whose later
 *  hop or final response carries the header is covered and does not count; a
 *  host under a preloaded TLD (HSTS_PRELOADED_TLDS) is covered by the browser. */
export function hopsWithoutHsts(result: Pick<ScanResult, 'domain' | 'http'>): HttpHop[] {
  const http = result.http;
  if (!http?.hops?.length) return [];
  const httpsHost = (url: string | null): string | null => {
    try {
      const u = new URL(url ?? '');
      return u.protocol === 'https:' ? u.hostname.toLowerCase() : null;
    } catch { return null; }
  };
  const bare = (h: string): string => h.replace(/^\[|\]$/g, '').replace(/\.$/, '').replace(/^www\./, '');
  let target: string;
  try { target = bare(new URL(`http://${result.domain}`).hostname.toLowerCase()); } catch { return []; }
  if (HSTS_PRELOADED_TLDS.has(target.slice(target.lastIndexOf('.') + 1))) return [];
  const covered = new Set<string>();
  for (const h of http.hops) {
    const host = httpsHost(h.url);
    if (h.hsts && host) covered.add(host);
  }
  const finalHost = httpsHost(http.finalUrl);
  if (finalHost && http.headers['strict-transport-security']) covered.add(finalHost);
  return http.hops.filter((h) => {
    const host = httpsHost(h.url);
    return !h.hsts && host !== null && bare(host) === target && !covered.has(host);
  });
}

/** One sentence naming the hops above, or null when there are none. */
export function hstsHopNote(result: Pick<ScanResult, 'domain' | 'http'>): string | null {
  const hops = hopsWithoutHsts(result);
  if (hops.length === 0) return null;
  const list = hops.map((h) => `${h.url} (${h.status})`).join(', ');
  return hops.length === 1
    ? `redirect hop ${list} sends no Strict-Transport-Security`
    : `redirect hops ${list} send no Strict-Transport-Security`;
}

/** Rollup key of one deploy-gate failure: `classifyCheckFailure` (src/utils.ts), plus
 *  short stable names for the gate failures added in 0.8.0, whose wording carries
 *  a variable part (which crawler, which field). */
export function gateFailureKey(failure: string): { route: string | null; name: string } {
  if (failure.startsWith('robots.txt blocks ')) return { route: null, name: 'robots.txt blocks crawlers' };
  if (failure.startsWith('security.txt invalid')) return { route: null, name: 'security.txt invalid' };
  let m = /^Route (\S+) is not indexable — (?:blocked by )?(robots\.txt|canonical) /.exec(failure);
  if (m) return { route: m[1], name: `Not indexable (${m[2]})` };
  m = /^(?:Route (\S+) i|I)ndexability not evaluated — /.exec(failure);
  if (m) return { route: m[1] ?? null, name: 'Indexability not evaluated' };
  if (failure.startsWith('Canonicals name different hosts')) return { route: null, name: 'Canonicals name different hosts' };
  // The base of a partial score stands between the route and the threshold.
  m = /^SEO score \d+\/100 on (\S+) over \d+ of \d+ checks /.exec(failure);
  if (m) return { route: m[1], name: 'SEO score below --min-seo' };
  return classifyCheckFailure(failure);
}

/** Id tail of the three facts the text report prints loudest, by the gate failure (`gateFailureKey`) that says the same. */
const LOUD_FACTS: Record<string, string> = {
  'Site unreachable (HTTP error)': 'scan:http-status',
  'Site NOINDEX': 'seo:noindex',
  'Adult content on clean cluster': 'content:adult',
};

/** The root answers an error status, is noindex, or carries adult content. The last two are
 *  read from the page, so a login page in its place says nothing. */
function loudFacts(result: ScanResult): Finding[] {
  const target = hintTarget(result);
  const out: Finding[] = [];
  const add = (prefix: string, name: string, severity: 'crit' | 'warn', title: string, only: string): void => {
    out.push({ id: `${prefix}:${result.domain}/${name}`, scope: 'site', severity, title, hint: `peep scan ${target} --only ${only}` });
  };
  const status = result.http?.statusCode;
  if (status !== undefined && isErrorStatus(status)) add('scan', 'http-status', 'crit', `HTTP ${status} — ${describeHttpStatus(status)}`, 'http');
  if (result.http?.authGate) return out;
  if (result.isNoindex) {
    const source = noindexSource(result.html?.metaRobots, result.http?.xRobotsTag);
    add('seo', 'noindex', 'warn', `NOINDEX${source ? `: ${source}` : ''} — the root page is kept out of search`, 'http,html');
  }
  if (result.content?.isAdult) add('content', 'adult', 'warn', `Adult content: the page is rated ADULT (score: ${result.content.adultScore})`, 'content');
  return out;
}

/** What the run knows about a site and the scan does not. */
export interface FindingContext {
  /** The site's cluster: `--cluster`, else the config. */
  cluster: string | null;
  /** The noindex of the root is declared (`--expect noindex` and its synonyms, `--expect-noindex "/"`). */
  noindexExpected?: boolean;
}

/** A declared fact is information, and information is not a finding (`severityFor`): the noindex of a
 *  declared pre-launch site and the adult content of an `adult*` cluster site leave the list. */
export function withoutDeclared(result: Pick<ScanResult, 'domain' | 'findings'>, ctx: FindingContext): Finding[] {
  return (result.findings ?? []).filter((f) =>
    !(ctx.noindexExpected && f.id === `seo:${result.domain}/noindex`)
    && !(isAdultCluster(ctx.cluster) && f.id === `content:${result.domain}/adult`));
}

/** A site's findings after the deploy gates: declared facts left out, gate failures added, and one
 *  entry per fact — where a failure says what a loud fact says, the `check:` entry stays. */
export function withCheckFindings(result: Pick<ScanResult, 'domain' | 'url' | 'findings'>, failures: string[], ctx: FindingContext, gateFlags = ''): Finding[] {
  const said = new Set(failures.map((f) => LOUD_FACTS[gateFailureKey(f).name]).filter(Boolean).map((k) => k.replace(':', `:${result.domain}/`)));
  return [...withoutDeclared(result, ctx).filter((f) => !said.has(f.id)), ...checkFindings(result, failures, gateFlags)];
}

/**
 * Deploy-gate failures (`peep check` / `fleet`) as crit `check:<domain>/<rule>` findings,
 * one per failure — with one narrow exception: a `Critical scanner error [<scanner>]`
 * failure is skipped when `result.findings` already holds `scan:<domain>/<scanner>`
 * for the same failed scanner (toFindings emits it). One failed scanner is one crit,
 * not two; the gate verdict and `failures[]` are unchanged. Every caller that
 * attaches gate findings goes through here, so the rule lives in one place.
 */
export function checkFindings(result: Pick<ScanResult, 'domain' | 'url' | 'findings'>, failures: string[], gateFlags = ''): Finding[] {
  const existing = new Set((result.findings ?? []).map((f) => f.id));
  // Ids are unique within one call: a failure repeated word for word is one finding,
  // a different failure that maps to a used id gets `-2`, `-3`, … appended.
  const titleById = new Map<string, string>();
  return failures.flatMap((f) => {
    const scanner = /^Critical scanner error \[(\w+)\]:/.exec(f)?.[1];
    if (scanner && existing.has(`scan:${result.domain}/${scanner}`)) return [];
    const { route, name } = gateFailureKey(f);
    const base = `check:${result.domain}/${slug(route ? `${name} ${route}` : name)}`;
    let id = base;
    for (let n = 2; titleById.has(id); n++) {
      if (titleById.get(id) === f) return [];
      id = `${base}-${n}`;
    }
    titleById.set(id, f);
    return [{
      id,
      scope: 'site' as const,
      severity: 'crit' as const,
      title: f,
      hint: `peep check ${hintTarget(result)}${gateFlags ? ` ${gateFlags}` : ''}`,
    }];
  });
}

/**
 * Convert a scan's non-good checks into pulse-shaped findings — additive to
 * the existing JSON, no existing key changes. Covers security headers, SEO
 * checks, SPF/DMARC/DKIM and the three loud facts (`loudFacts`); informational/exploratory signals (exposed
 * identifiers, analytics vendors) are deliberately not findings — they have
 * no pass/fail rating to convert.
 */
export function toFindings(result: ScanResult): Finding[] {
  const findings: Finding[] = [];
  const domain = result.domain;
  const target = hintTarget(result);

  // A scanner that could not run at all is a crit finding, first in the list —
  // a total failure must never render as a shorter (greener-looking) findings
  // list. Deliberate skips (explicit http:// target, --skip-whois) and the
  // informational `pages` note are not failures.
  for (const e of result.errors) {
    if (e.scanner === 'pages' || e.error.startsWith('skipped')) continue;
    findings.push({
      id: `scan:${domain}/${e.scanner}`,
      scope: 'site',
      severity: 'crit',
      title: `${e.scanner} scanner failed: ${e.error}`,
      hint: `peep scan ${target} --only ${e.scanner}`,
    });
  }

  findings.push(...loudFacts(result));

  // An auth-gated target (e.g. whole host behind Cloudflare Access) means the
  // fetched document is the IdP's login page — its security/SEO checks would
  // be artifacts of the wrong document, so emit one finding saying so instead.
  // Email-auth checks are DNS-based and unaffected by an HTTP gate; they stay
  // (a subdomain without its own _dmarc record is judged against the org
  // domain's record — `dns.dmarcOrg` — so a gated staging host is not "missing").
  const gate = result.http?.authGate;
  if (gate) {
    findings.push({
      id: `sec:${domain}/auth-gated`,
      scope: 'site',
      severity: 'warn',
      title: `Target requires authentication (${gate.provider}) — scanned the login challenge, not the site`,
      detail: gate.detail,
      hint: `peep scan ${target} --only http`,
    });
  }

  for (const h of gate ? [] : (result.security?.headers ?? [])) {
    // Missing hardening headers are warn — a default absent on ten fleet
    // domains is not ten crits; `bad` (an actively wrong value, e.g.
    // Referrer-Policy: unsafe-url) stays crit. Exception: HSTS missing on a
    // host that answers plain HTTP is exploitable (no upgrade path), so it's
    // crit too. HSTS sent over plain HTTP protects no more than none: same finding.
    let severity: 'crit' | 'warn' | null = null;
    const missing = h.rating === 'missing' || isIgnoredHsts(h);
    if (h.rating === 'bad') severity = 'crit';
    else if (missing) severity = 'warn';
    else if (h.rating === 'warning') severity = 'warn';
    if (!severity) continue;
    const hstsPlainHttp =
      h.name === 'Strict-Transport-Security' &&
      missing &&
      result.http?.finalUrl?.startsWith('http://');
    if (hstsPlainHttp) severity = 'crit';
    const detail = hstsPlainHttp ? `${h.detail} — host answers plain HTTP` : h.detail;
    findings.push({
      id: `sec:${domain}/${slug(h.name)}`,
      scope: 'site',
      severity,
      title: `${h.name}: ${h.detail}`,
      detail,
      hint: `peep scan ${target} --only security`,
    });
  }

  // A redirect hop is judged on one thing: an HTTPS hop on the scanned host that
  // sends no HSTS. A direct finding, not a security row, so the score (final
  // response only) and `check -v`'s breakdown are untouched.
  const hopNote = gate ? null : hstsHopNote(result);
  if (hopNote) {
    findings.push({
      id: `sec:${domain}/hsts-redirect-hop`,
      scope: 'site',
      severity: 'warn',
      title: `HSTS: ${hopNote}`,
      detail: hopNote,
      hint: `peep scan ${target} --only http`,
    });
  }

  // Same-origin assets whose security headers disagree with the page's: one finding for the site.
  const drift = gate ? [] : headerDriftLines(result.assets?.headerDrift);
  if (drift.length > 0) {
    findings.push({
      id: `sec:${domain}/header-drift`,
      scope: 'site',
      severity: 'warn',
      title: drift.length === 1 ? drift[0]! : `${drift[0]!} (+${drift.length - 1} more header(s))`,
      detail: drift.join('; '),
      hint: `peep scan ${target} --only assets,security`,
    });
  }

  // Certificate expiry — same escalation shape as `check`'s text thresholds
  // (src/commands/scan.ts) but as a finding so fleet tooling sees it too.
  if (result.tls && result.tls.daysUntilExpiry !== null) {
    const d = result.tls.daysUntilExpiry;
    const severity = d <= 14 ? 'crit' : d <= 30 ? 'warn' : null;
    if (severity) {
      findings.push({
        id: `sec:${domain}/tls-expiry`,
        scope: 'site',
        severity,
        title: d < 0 ? `certificate expired ${-d} days ago` : `certificate expires in ${d} days`,
        hint: `peep scan ${target} --only tls`,
      });
    }
  }

  for (const ch of gate ? [] : (result.seo?.checks ?? [])) {
    const severity = seoSeverityFor(ch.name, ch.rating);
    if (!severity) continue;
    findings.push({
      id: `seo:${domain}/${slug(ch.name)}`,
      scope: 'site',
      severity,
      title: `${ch.name}: ${ch.detail}`,
      detail: ch.detail,
      hint: `peep scan ${target} --only seo`,
    });
  }

  // Site-level checks already reported: by the root above, or by the first route that shows them.
  const siteLevelSeen = new Set((gate ? [] : (result.seo?.checks ?? []))
    .filter((ch) => SITE_LEVEL_SEO.has(ch.name) && seoSeverityFor(ch.name, ch.rating)).map((ch) => ch.name));
  for (const p of gate ? [] : (result.pageAudits ?? [])) {
    if (!p.ok) continue;
    // The root in --pages ("/" or its full URL) repeats the root: its checks are listed above without the @route suffix.
    if (result.seo && isRootAudit(p, result.url)) continue;
    for (const ch of p.seoIssues ?? []) {
      const severity = seoSeverityFor(ch.name, ch.rating);
      if (!severity) continue;
      const siteLevel = SITE_LEVEL_SEO.has(ch.name);
      if (siteLevel) {
        if (siteLevelSeen.has(ch.name)) continue;
        siteLevelSeen.add(ch.name);
      }
      findings.push({
        id: `seo:${domain}/${slug(ch.name)}${siteLevel ? '' : `@${p.route}`}`,
        scope: 'site',
        severity,
        title: `${siteLevel ? '' : `${p.route} `}${ch.name}: ${ch.detail}`,
        detail: ch.detail,
        hint: `peep scan ${target} --pages ${p.route} --only seo`,
      });
    }
  }

  for (const ch of emailAuthChecks(result.dns, hasNoRegistrableDomain(result)) ?? []) {
    const severity = severityFor(ch.rating);
    if (!severity) continue;
    findings.push({
      id: `email:${domain}/${slug(ch.name)}`,
      scope: 'site',
      severity,
      title: `${ch.name}: ${ch.detail}`,
      detail: ch.detail,
      hint: `peep scan ${target} --only dns`,
    });
  }

  return findings;
}

/**
 * Fold a `sec:`/`seo:`/`email:`/`scan:` id shared by ≥ 2 domains into one
 * `<prefix>:fleet/<slug>` finding (worst severity, sorted domain list, count)
 * — a fleet's ten identical "CSP missing" findings carry one fact, not ten.
 * Every id whose rollup key (prefix + slug, domain wildcarded) was not
 * shared stays as-is, in input order. Text equivalent: `rollupCheckFailures()`
 * in commands/fleet.ts (that one groups `check` failure strings, not findings).
 */
export function rollupFindings(results: ScanResult[], aliases: Array<{ from: string; to: string }> = []): Finding[] {
  // A host that redirects to another scanned host is the same site: it leaves the
  // denominator, and a finding it shares with that site is counted and listed once.
  const scanned = new Set(results.map((r) => r.domain));
  const siteOf = new Map(aliases.filter((a) => scanned.has(a.to)).map((a) => [a.from, a.to]));
  const totalDomains = results.filter((r) => !siteOf.has(r.domain)).length;
  const ordered = [...results.filter((r) => !siteOf.has(r.domain)), ...results.filter((r) => siteOf.has(r.domain))];
  const firstOnSite = new Map<string, string>();
  const folded = new Set<Finding>();
  const idKey = (id: string): { prefix: string; slug: string } | null => {
    const m = /^([^:]+):[^/]+\/(.+)$/.exec(id);
    return m ? { prefix: m[1], slug: m[2] } : null;
  };

  const groups = new Map<string, { prefix: string; slug: string; members: Array<{ domain: string; finding: Finding }> }>();
  for (const r of ordered) {
    const site = siteOf.get(r.domain) ?? r.domain;
    for (const f of r.findings ?? []) {
      const k = idKey(f.id);
      if (!k) continue;
      const key = `${k.prefix}:*/${k.slug}`;
      const first = firstOnSite.get(`${site}\n${key}`);
      if (first !== undefined && first !== r.domain) { folded.add(f); continue; }
      firstOnSite.set(`${site}\n${key}`, r.domain);
      let g = groups.get(key);
      if (!g) {
        g = { prefix: k.prefix, slug: k.slug, members: [] };
        groups.set(key, g);
      }
      g.members.push({ domain: r.domain, finding: f });
    }
  }

  const rolledKeys = new Set<string>();
  const rollups: Finding[] = [];
  for (const [key, g] of groups) {
    const domains = [...new Set(g.members.map((m) => m.domain))].sort();
    if (domains.length < 2) continue;
    rolledKeys.add(key);
    const severity = g.members.some((m) => m.finding.severity === 'crit') ? 'crit' : 'warn';
    // A member whose title says the fetch failed is unknown, not a confirmed miss —
    // the id keeps its slug, the title must not claim more than was established.
    const failedFetches = new Set(g.members.filter((m) => /fetch failed/.test(m.finding.title)).map((m) => m.domain)).size;
    const fetchNote = failedFetches === 0 ? ''
      : failedFetches >= domains.length ? ' (fetch failed, not confirmed)'
      : ` (fetch failed on ${failedFetches}, not confirmed)`;
    rollups.push({
      id: `${g.prefix}:fleet/${g.slug}`,
      scope: 'site',
      severity,
      title: `${g.slug} on ${domains.length}/${totalDomains} domains${fetchNote}`,
      detail: domains.join(', '),
      count: domains.length,
      domains,
      hint: g.members[0].finding.hint,
    });
  }
  rollups.sort((a, b) => (b.count ?? 0) - (a.count ?? 0) || a.id.localeCompare(b.id));

  const rest: Finding[] = [];
  for (const r of results) {
    for (const f of r.findings ?? []) {
      if (folded.has(f)) continue;
      const k = idKey(f.id);
      const key = k ? `${k.prefix}:*/${k.slug}` : null;
      if (key && rolledKeys.has(key)) continue;
      rest.push(f);
    }
  }

  return [...rollups, ...rest];
}
