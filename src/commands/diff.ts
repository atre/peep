import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { ScanResult, CorrelationReport, DiffReport, DiffEntry, Severity } from '../types.js';
import { c, emailAuthChecks, isRootAudit } from '../utils.js';
import { EXIT_USAGE, UsageError } from '../cli.js';
import { dkimKeyBits } from '../scanners/dns.js';
import { plainDetail } from '../correlation/scoring.js';
import { SCORED_SECURITY_ROWS } from '../scanners/security.js';
import { robotsClosedAgents } from '../robots-rules.js';

const CHANGE_TYPES = new Set<DiffEntry['type']>(['analytics_change', 'noindex_change', 'adult_score_change', 'score_change', 'page_change', 'opsec_change']);

/** Fields buildDiff deliberately never compares — deploy-to-deploy noise
 *  (timestamps, timing, per-build asset hashes, page-structure hashes) that
 *  would make every diff report drift even when nothing semantic changed. */
export const VOLATILE_FIELDS = [
  'timestamp',
  'duration',
  'http.timing',
  'tls.daysUntilExpiry',
  'tls.validTo',
  'assets.cssHashes',
  'assets.jsHashes',
  'html.inlineScriptHashes',
  'html.headStructureHash',
  'html.bodyStructureHash',
  'html.jsonLdShapes.keyPaths',
  'robots.sitemapHash',
];

/** Scanner sections buildDiff reads. A section only one snapshot carries is not
 *  compared and is named in `compared.notCompared` — never read as a removal. */
const SECTIONS = ['dns', 'http', 'tls', 'whois', 'html', 'analytics', 'assets', 'robots', 'content', 'security', 'seo', 'tech'] as const;
type SectionName = (typeof SECTIONS)[number];
type Sections = Record<SectionName, Record<string, unknown> | undefined>;

/** What the footer names instead of a field count, in print order. */
const GROUPS = [
  'index state', 'content', 'analytics ids', 'verification tokens', 'email auth', 'scores',
  'SEO checks', 'security checks', 'page', 'identity', 'http', 'headers', 'dns', 'whois',
  'tls', 'robots', 'assets', 'tech', 'routes', 'correlation findings', 'site findings',
] as const;
type Group = (typeof GROUPS)[number];

/** Response headers compared by value. CSP and Permissions-Policy are compared directive by directive. */
const POLICY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'content-security-policy-report-only',
  'permissions-policy',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'referrer-policy',
  'x-frame-options',
  'x-content-type-options',
  'access-control-allow-origin',
];
const DIRECTIVE_HEADERS: Record<string, { sep: string; label: string }> = {
  'content-security-policy': { sep: ';', label: 'CSP directive' },
  'content-security-policy-report-only': { sep: ';', label: 'CSP report-only directive' },
  'permissions-policy': { sep: ',', label: 'Permissions-Policy directive' },
};

/** DNS result fields that hold one verification token each, under the name the analytics scanner gives the same token. */
const DNS_TOKEN_FIELDS: Array<[string, string]> = [
  ['googleVerification', 'Google Search Console'],
  ['facebookVerification', 'Facebook Domain'],
  ['microsoftVerification', 'Microsoft 365'],
];

/** SEO checks a page audit reads from the robots scan, and the ones it skips on a noindex page. */
const ROBOTS_CHECKS = ['robots.txt', 'Sitemap'];
const NOINDEX_SKIPPED = ['Meta Description', 'Canonical URL', 'Hreflang', 'Structured Data'];

/** Running totals: comparisons made (`fields`), set members that appeared or
 *  disappeared (`added` / `removed`, for the summary), and the groups compared. */
interface DiffStats { fields: number; added: number; removed: number; groups: Set<Group>; norm: Norm }

/** Rewrites a value of the first (`a`) or second (`b`) snapshot to a form without
 *  its own host name, for comparing only. Identity unless `--pair` is in force. */
interface Norm { a: (s: string) => string; b: (s: string) => string }
const NO_NORM: Norm = { a: (s) => s, b: (s) => s };
const PAIR_HOST = 'peep-pair.invalid';

// ── Regressions ──

/** How one change moved something that can be passed or failed: a score, or a
 *  state on the scale 0 = passes, -1 = warning, -2 = fails. `proven` is false
 *  when the older snapshot never evaluated it (unknown → failing); `what: 'n/a'`
 *  is the check it had no reason to evaluate (skipped on a noindex page). */
interface Grade { from: number; to: number; proven: boolean; what: 'check' | 'score' | 'n/a' }

/** Kept beside the entries, not on them, so the JSON of a change is unchanged. */
const grades = new WeakMap<DiffEntry, Grade>();

/** Names of the whole sections a report did not compare; `compared.notCompared` says why. */
const unseen = new WeakMap<DiffReport, string[]>();

function grade(entry: DiffEntry | undefined, from: number, to: number, proven = true, what: Grade['what'] = 'check'): void {
  if (entry) grades.set(entry, { from, to, proven, what });
}

/**
 * The one definition of "regression" (`--fail-on-regression`): a new correlation
 * finding, or a graded change that got worse and that the older snapshot had
 * evaluated. buildDiff grades: the scores, SEO / security / email-auth checks,
 * new site findings, new exposed identifiers, the root status, route
 * reachability, noindex, a content rating that turned ADULT, a new
 * `Disallow: /`, and the severity of a correlation finding both files have. Everything else is neutral. Works on the entries of
 * a report built in this process; for a report read back from JSON use its
 * `regressions` count.
 */
export function isRegression(change: DiffEntry): boolean {
  if (change.type === 'new_finding') return true;
  const g = grades.get(change);
  return g !== undefined && g.proven && g.to < g.from;
}

/** Changes that got worse but are not counted, because the older snapshot did not evaluate the same thing. */
function unprovenRegressions(changes: DiffEntry[], what: Grade['what']): DiffEntry[] {
  return changes.filter((ch) => {
    const g = grades.get(ch);
    return g !== undefined && !g.proven && g.to < g.from && g.what === what;
  });
}

/** A check rating on the Grade scale; `info` passes. */
function rank(rating: string): number {
  return rating === 'good' || rating === 'info' ? 0 : rating === 'warning' ? -1 : -2;
}

/** True when a lower score comes from something the older side evaluated: both
 *  sides hold the same checks, or a check the older side knows got worse. */
function sameBasis(a: CheckRow[] | undefined, b: CheckRow[] | undefined, inA: (name: string) => boolean): boolean {
  const rowsA = new Map((a ?? []).map((ch) => [ch.name, ch]));
  const rowsB = b ?? [];
  if (rowsB.length === rowsA.size && rowsB.every((ch) => rowsA.has(ch.name))) return true;
  return rowsB.some((ch) => {
    const before = rowsA.get(ch.name);
    return before ? rank(ch.rating) < rank(before.rating) : inA(ch.name) && rank(ch.rating) < 0;
  });
}

// ── --pair ──

/** Parse `--pair a=b[,c=d]`. Throws UsageError on anything else. */
export function parsePairs(value: string | boolean | undefined): Array<[string, string]> {
  if (value === undefined) return [];
  const bad = (why: string): never => { throw new UsageError(`--pair ${why} — expected <domain in the first file>=<domain in the second file>, comma-separated for more than one`); };
  if (typeof value !== 'string' || value.trim() === '') return bad('needs a value');
  return value.split(',').map((part) => {
    const names = part.split('=').map((n) => n.trim());
    if (names.length !== 2 || !names[0] || !names[1]) return bad(`"${part.trim()}" is malformed`);
    return [names[0], names[1]];
  });
}

/** Match the names of `--pair` to the domains the two files hold (a scheme, a
 *  trailing slash and capitals are forgiven). Throws UsageError on a name a file
 *  does not hold and on a domain paired twice. */
function resolvePairs(pairs: Array<[string, string]>, a: DiffInput, b: DiffInput, fileA: string, fileB: string): Array<[string, string]> {
  const plain = (s: string): string => s.toLowerCase().replace(/^https?:\/\//, '').replace(/\/$/, '');
  const find = (name: string, input: DiffInput, file: string): string => {
    const has = [...new Set((input.scans ?? []).map((s) => s.domain))];
    const hit = has.find((d) => d === name) ?? has.find((d) => plain(d) === plain(name));
    if (hit === undefined) throw new UsageError(`--pair: ${name} is not in ${file} — ${has.length > 0 ? `it has: ${has.join(', ')}` : 'it holds no scan results'}`);
    return hit;
  };
  const out = pairs.map(([x, y]): [string, string] => [find(x, a, fileA), find(y, b, fileB)]);
  for (const side of [0, 1] as const) {
    const names = out.map((pair) => pair[side]);
    const twice = names.find((n, i) => names.indexOf(n) !== i);
    if (twice !== undefined) throw new UsageError(`--pair: ${twice} is paired twice`);
  }
  return out;
}

/** Replaces `host` wherever it stands as a whole host name (also as `www.host`
 *  and `*.host`). Another subdomain, another port and a mailbox at the host are
 *  different values and stay. */
function hostMask(host: string, mask: string): (s: string) => string {
  const re = new RegExp(`(?<=^|[^\\w.@-]|(?:^|[^\\w.@-])(?:www|\\*)\\.)${host.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-]|\\.\\w|:\\d)`, 'gi');
  return (s) => s.replace(re, mask);
}

/** Members only `b` has and members only `a` has. Under `--pair` each member
 *  matches one of the other side: first the same value apart from the host,
 *  then the identical value. */
function setDelta(norm: Norm, a: Iterable<string>, b: Iterable<string>): { added: string[]; removed: string[] } {
  let added = [...new Set(b)];
  const left = new Set(a);
  if (norm !== NO_NORM) {
    const byKey = new Map([...left].map((v) => [norm.a(v), v]));
    added = added.filter((v) => {
      const hit = byKey.get(norm.b(v));
      return hit === undefined || !left.delete(hit);
    });
  }
  added = added.filter((v) => !left.delete(v));
  return { added, removed: [...left] };
}

// ── Snapshots of different peep versions ──

/** Security rows 0.9.0 added. They exist only when there is something to say. */
const ROWS_0_9 = ['Access-Control-Allow-Credentials', 'Cookies', 'CSP vendor hosts', 'Mixed content'];
/** Detail of the `HTML comments` row up to 0.8.0, which fired on any comment at all. */
const OLD_COMMENT_ROW = /may leak internal structure or names/;

/** Cross-page finding 0.9.0 added; it has no check row. */
const FINDINGS_0_9 = ['seo:jsonld-id-conflict'];

/** Correlation severities, lowest first. */
const SEVERITIES = ['low', 'medium', 'high', 'critical'];

type Generation = 'old' | 'new';

/** Which peep wrote a snapshot: 0.9.0 and later say so (`peepVersion`). Without
 *  it the file is 0.8.0 or older, unless it holds a key only 0.9.0 writes (a
 *  development build of 0.9.0). */
function generation(scan: ScanResult, S: Sections): Generation {
  const pages = Array.isArray(scan.pageAudits) ? scan.pageAudits.map((p) => section(p) ?? {}) : [];
  const rows = Array.isArray(S.security?.headers) ? S.security.headers.map((h) => section(h) ?? {}) : [];
  const has = (o: Record<string, unknown> | undefined, ...keys: string[]): boolean => keys.some((k) => o?.[k] !== undefined);
  if (scan.peepVersion !== undefined || scan.emailAuth !== undefined || scan.headersFile !== undefined
    || has(S.html, 'jsonLdShapes', 'emailSources', 'jsonLdIssues', 'jsonLdHints', 'errorPage')
    || has(S.assets, 'headerDrift') || has(S.security, 'mixedContent') || has(S.http, 'headersFromFile') || has(S.seo, 'soft404')
    || has(S.dns, 'mtaSts', 'tlsRpt', 'bimi', 'https', 'mxError', 'platform') || has(S.whois, 'registrantState')
    || pages.some((p) => has(p, 'mixedContent', 'noindexSource', 'headersFromFile', 'jsonLdHints', 'soft404'))
    || rows.some((h) => ROWS_0_9.includes(String(h.name)))) return 'new';
  return 'old';
}

/** Before 0.9.0 asset and meta values kept `&amp;` as written; both spell one URL. */
const decodeAmp = (s: string): string => s.replace(/&amp;/g, '&');

/** The same value, or the same apart from each side's own host name. */
function same(norm: Norm, a: string | null, b: string | null): boolean {
  return a === b || (a !== null && b !== null && norm.a(a) === norm.b(b));
}

export interface DiffInput {
  // Could be a single scan, array of scans, or a correlation report
  scans?: ScanResult[];
  correlation?: CorrelationReport;
  // Or a flat scan result
  domain?: string;
}

/** Compare two loaded inputs into a DiffReport. Pure (no I/O) so it can be unit-tested.
 *  `pairs` (`--pair`): domain of the first input to compare with a domain of the
 *  second as one site; its entries carry the second name.
 *
 *  To compare one more field, add a line to the per-domain block: `val()` for a
 *  scalar, `list()` for a set, `ids()` for an analytics ID list. */
export function buildDiff(a: DiffInput, b: DiffInput, fileA: string, fileB: string, pairs: Array<[string, string]> = []): DiffReport {
  const changes: DiffEntry[] = [];
  const stats: DiffStats = { fields: 0, added: 0, removed: 0, groups: new Set(), norm: NO_NORM };
  const skipped: string[] = [];
  const notCompared: string[] = [];
  /** What the second file fails and the peep that wrote the first one did not know. */
  const newChecks: string[] = [];
  const unseenSections = new Set<string>();
  let routesAdded = 0;
  let routesRemoved = 0;

  const scansA = a.scans ?? [];
  const scansB = b.scans ?? [];

  const domainsA = new Set(scansA.map((s) => s.domain));
  const domainsB = new Set(scansB.map((s) => s.domain));
  const mapA = new Map(scansA.map((s) => [s.domain, s]));
  const mapB = new Map(scansB.map((s) => [s.domain, s]));

  // An input with no scan results at all (a `correlate -j` file) looked at no
  // site: every domain of the other file would read as new or removed.
  const unscanned = (a.scans === undefined) === (b.scans === undefined) ? null : a.scans === undefined ? 'first' : 'second';
  if (unscanned) {
    notCompared.push(`scans (absent in the ${unscanned} file)`);
    unseenSections.add('scans');
  }

  // A paired domain is neither new nor removed. When its name is in the other file
  // too, that record is left without a counterpart, and is named.
  const pairedA = new Map(pairs);
  const pairedB = new Map(pairs.map(([x, y]) => [y, x]));
  const matched: Array<[string, string]> = [];
  for (const d of domainsB) {
    const from = pairedB.get(d) ?? (domainsA.has(d) && !pairedA.has(d) ? d : undefined);
    if (from !== undefined) matched.push([from, d]);
    else if (domainsA.has(d)) notCompared.push(`${d}: its record in the second file (the first file's is paired with ${pairedA.get(d)})`);
  }
  for (const d of domainsA) {
    if (!pairedA.has(d) && pairedB.has(d) && domainsB.has(d)) notCompared.push(`${d}: its record in the first file (the second file's is paired with ${pairedB.get(d)})`);
  }

  // New domains
  for (const d of unscanned ? [] : domainsB) {
    if (!domainsA.has(d) && !pairedB.has(d)) {
      changes.push({ type: 'new_domain', domain: d, detail: `New domain: ${d}` });
    }
  }

  // Removed domains
  for (const d of unscanned ? [] : domainsA) {
    if (!domainsB.has(d) && !pairedA.has(d)) {
      changes.push({ type: 'removed_domain', domain: d, detail: `Removed domain: ${d}` });
    }
  }

  // Per-domain diffs
  for (const [domainA, domain] of matched) {
    stats.norm = domainA === domain ? NO_NORM : { a: hostMask(domainA, PAIR_HOST), b: hostMask(domain, PAIR_HOST) };
    const sa = mapA.get(domainA)!;
    const sb = mapB.get(domain)!;
    const A = sectionsOf(sa);
    const B = sectionsOf(sb);
    const genA = generation(sa, A);
    const genB = generation(sb, B);
    if (genA !== 'new' || genB !== 'new') {
      const { a: hostA, b: hostB } = stats.norm;
      stats.norm = { a: (v) => hostA(decodeAmp(v)), b: (v) => hostB(decodeAmp(v)) };
    }
    const norm = stats.norm;
    const run = (field: string, fn: () => void): boolean => guarded(changes, stats, skipped, domain, field, fn);
    const val = (group: Group, field: string, label: string, x: unknown, y: unknown, norm: (v: unknown) => string | null | undefined = scalar, type: DiffEntry['type'] = 'opsec_change'): void => {
      run(field, () => diffValue(stats, changes, domain, group, label, norm(x), norm(y), type));
    };
    const list = (group: Group, field: string, label: string, x: unknown, y: unknown, norm: (v: unknown) => string[] | undefined = strList): void => {
      run(field, () => diffSet(stats, changes, domain, group, 'opsec_change', label, norm(x), norm(y)));
    };

    // A section (or the --pages audits) that only one snapshot carries: named, never compared.
    const siteStart = changes.length;
    const pagesCarried = { a: sa.pageAudits !== undefined, b: sb.pageAudits !== undefined };
    const absentIn = (mine: Sections, other: Sections, minePages: boolean, otherPages: boolean): string[] => [
      ...SECTIONS.filter((s) => !mine[s] && other[s]),
      ...(!minePages && otherPages ? ['pageAudits'] : []),
    ];
    const absentA = absentIn(A, B, pagesCarried.a, pagesCarried.b);
    const absentB = absentIn(B, A, pagesCarried.b, pagesCarried.a);
    for (const name of [...absentA, ...absentB]) unseenSections.add(name);
    if (absentA.length > 0) notCompared.push(`${domain}: ${absentA.join(', ')} (absent in the first file)`);
    if (absentB.length > 0) notCompared.push(`${domain}: ${absentB.join(', ')} (absent in the second file)`);

    // `--headers-file` on one side only: its header values, and all that is judged
    // from them, describe the file and not a change of the site.
    const usedFile = (scan: ScanResult, S: Sections): boolean => scan.headersFile !== undefined || S.http?.headersFromFile !== undefined;
    const overlayDiffers = Boolean(A.http) && Boolean(B.http) && usedFile(sa, A) !== usedFile(sb, B);
    const fileNames = (v: unknown): string[] => (Array.isArray(v) ? v.map((n) => String(n).toLowerCase()) : []);
    const overlaysRobots = (v: unknown): boolean => overlayDiffers && fileNames(v).includes('x-robots-tag');
    const rootRobotsOverlay = [sa.headersFile, sb.headersFile].some((o) => overlaysRobots(o?.applied) || overlaysRobots(o?.removed))
      || [A.http, B.http].some((h) => overlaysRobots(h?.headersFromFile));
    if (overlayDiffers) {
      for (const name of ['response headers', 'security']) unseenSections.add(name);
      notCompared.push(`${domain}: response headers, security checks (headers overlay differs: --headers-file in the ${usedFile(sa, A) ? 'first' : 'second'} file only)`);
      for (const S of [A, B]) {
        S.security = undefined;
        S.http = { ...S.http, headers: undefined, xRobotsTag: undefined, serverHeader: undefined, poweredBy: undefined, setCookies: undefined };
        if (S.assets) S.assets = { ...S.assets, headerDrift: undefined };
      }
    }

    // noindex change — isNoindex is derived from the page and its headers, so it
    // means something only when the snapshot fetched them (or, as in a bare
    // record, when neither did).
    if (!rootRobotsOverlay && Boolean(A.http || A.html) === Boolean(B.http || B.html)) {
      count(stats, 'index state');
      if (sa.isNoindex !== sb.isNoindex) {
        if (sa.isNoindex && !sb.isNoindex) {
          changes.push({ type: 'noindex_change', domain, detail: `${domain}: NOINDEX → LIVE (now indexable)` });
        } else {
          const entry: DiffEntry = { type: 'noindex_change', domain, detail: `${domain}: LIVE → NOINDEX (now blocked)` };
          changes.push(entry);
          // A first scan without the page or its headers could not see every noindex source.
          grade(entry, 0, -2, Boolean(A.http || !B.http) && Boolean(A.html || !B.html));
        }
      }
    }
    val('index state', 'http.xRobotsTag', 'X-Robots-Tag', A.http?.xRobotsTag, B.http?.xRobotsTag);
    val('index state', 'html.metaRobots', 'meta robots', A.html?.metaRobots, B.html?.metaRobots);

    // Adult score change
    if (Boolean(A.content) === Boolean(B.content)) {
      run('content.adultScore', () => {
        count(stats, 'content');
        const scoreA = num(A.content?.adultScore) ?? 0;
        const scoreB = num(B.content?.adultScore) ?? 0;
        if (Math.abs(scoreA - scoreB) >= 10) {
          changes.push({
            type: 'adult_score_change',
            domain,
            detail: `${domain}: adult score ${scoreA} → ${scoreB}${scoreB > scoreA ? ' (increased)' : ' (decreased)'}`,
          });
        }
      });
    }
    run('content.isAdult', () => {
      const [x, y] = [adultFlag(A.content?.isAdult), adultFlag(B.content?.isAdult)];
      grade(diffValue(stats, changes, domain, 'content', 'content rating', x, y), x === 'ADULT' ? -2 : 0, y === 'ADULT' ? -2 : 0);
    });
    list('content', 'content.affiliateLinks', 'affiliate network', A.content?.affiliateLinks, B.content?.affiliateLinks, namesOf('network'));
    list('content', 'content.adNetworks', 'ad network', A.content?.adNetworks, B.content?.adNetworks, namesOf('name'));

    // Analytics changes — only when both snapshots ran the analytics scanner.
    if (A.analytics && B.analytics) {
      const ids = (label: string, key: string, norm: (v: unknown) => string[] | undefined = strList): void => {
        run(`analytics.${key}`, () => diffSet(stats, changes, domain, 'analytics ids', 'analytics_change', `${label} ID`, norm(A.analytics![key]), norm(B.analytics![key])));
      };
      ids('GA4', 'ga4');
      ids('AdSense', 'adsense');
      ids('GTM', 'gtm');
      ids('Facebook Pixel', 'facebook');
      ids('Clarity', 'clarity');
      // Third-party account IDs (Stripe key, pixels, chat widgets…) — a new
      // vendor key appearing on a deploy is exactly the drift a baseline should catch.
      // DNS:* entries are DNS TXT tokens, compared as verification tokens below.
      ids('third-party', 'other', (v) => otherIds(v)?.filter((o) => !o.name.startsWith('DNS:')).map((o) => `${o.name}: ${o.id}`));
      ids('Plausible', 'plausible');
      ids('Cloudflare Web Analytics', 'cloudflare');
      ids('Umami', 'umami', namesOf('websiteId'));
    }
    // Verification tokens (google-site-verification and the like): an account
    // link. They come from DNS TXT records, so both snapshots must have scanned
    // `dns`; the `DNS:*` copies in `analytics.other` count only when both
    // snapshots also carry analytics.
    const failedIn = (error: (d: Record<string, unknown>) => unknown): string[] =>
      A.dns && B.dns ? [error(A.dns), error(B.dns)].flatMap((e, i) => (e === undefined ? [] : [i === 0 ? 'first' : 'second'])) : [];
    const lookupFailed = (files: string[]): string => `(lookup failed in the ${files.join(' and the ')} file)`;
    const txtFailed = failedIn((d) => d.txtError);
    run('verification tokens', () => {
      if (!A.dns || !B.dns) return;
      if (txtFailed.length > 0) {
        if ([A, B].some((s) => tokenSet(s.dns, s.analytics).length > 0)) notCompared.push(`${domain}: verification tokens ${lookupFailed(txtFailed)}`);
        return;
      }
      const useAnalytics = Boolean(A.analytics && B.analytics);
      diffSet(stats, changes, domain, 'verification tokens', 'opsec_change', 'verification token',
        tokenSet(A.dns, useAnalytics ? A.analytics : undefined),
        tokenSet(B.dns, useAnalytics ? B.analytics : undefined));
    });
    // Email posture: an SPF/DMARC record that vanished (or appeared) between snapshots
    const badAuth = (['spf', 'dmarc'] as const).find((k) => [sa.dns, sb.dns].some((d) => {
      const v = section(d)?.[k];
      return v != null && (typeof v !== 'object' || Array.isArray(v));
    }));
    if (badAuth) skipped.push(`${domain}: dns.${badAuth}`);
    else run('dns.spf/dns.dmarc', () => {
      // An empty `emailAuth` says email authentication does not apply to the target.
      if ([sa, sb].some((scan) => Array.isArray(scan.emailAuth) && scan.emailAuth.length === 0)) return;
      // `platform` follows from the host name: JSON that lacks it is not a change of the records.
      const platform = domainA === domain ? sa.dns?.platform ?? sb.dns?.platform : undefined;
      const on = (d: ScanResult['dns']): ScanResult['dns'] => (d && platform ? { ...d, platform } : d);
      diffEmailAuth(stats, changes, domain, on(sa.dns), on(sb.dns));
    });

    // Score drift (security headers, SEO) — the deploy-to-deploy regressions a
    // baseline exists to catch. Volatile fields (timestamps, timing, asset
    // hashes of per-build chunks) are deliberately never compared.
    // A score over a different set of checks is not a regression or an
    // improvement, and a check the newer snapshot did not evaluate is not fixed.
    const securityA = (): SecurityRows => securityRows(A, genA === 'new', coversMixed(sa, A, norm.a, sb, norm.b), plainHttp(sa, A));
    const securityB = (): SecurityRows => securityRows(B, genB === 'new', coversMixed(sb, B, norm.b, sa, norm.a), plainHttp(sb, B));
    const partialScores: Array<[string, 'first' | 'second']> = [];
    run('security.score', () => {
      const x = num(A.security?.score);
      const y = num(B.security?.score);
      if (x == null || y == null) return;
      // security.txt is scored only when its fetch got an answer.
      const rowA = rowNames(A.security?.headers).includes('security.txt');
      const rowB = rowNames(B.security?.headers).includes('security.txt');
      if (rowA !== rowB) partialScores.push(['security score', rowA ? 'second' : 'first']);
      else {
        // Rows that move no score cannot explain a drop, nor make it unproven.
        const scored = (rows: CheckRow[] | undefined): CheckRow[] | undefined => rows?.filter((ch) => !UNSCORED_ROWS.includes(ch.name));
        // 0.8.0 gave points for HSTS over plain http: judge its score by the rule of today.
        const today = genA === 'old' && genB === 'new' && plainHttp(sa, A) ? withoutHsts(checkList(A.security?.headers) ?? [], x) : x;
        if (today < x && y < x && y >= today) {
          count(stats, 'scores');
          changes.push({ type: 'score_change', domain, detail: `${domain}: security score ${x} → ${y} — not counted: HSTS over plain http is no longer scored (older file predates 0.9.0)` });
        } else diffScore(stats, changes, domain, 'security score', x, y, 'score_change', sameBasis(scored(securityA().rows), scored(securityB().rows), () => false));
      }
    });
    run('seo.score', () => {
      const x = num(A.seo?.score);
      const y = num(B.seo?.score);
      if (x == null || y == null) return;
      const side = partialSeo(A.seo!, B.seo!);
      if (side) partialScores.push(['SEO score', side]);
      else diffScore(stats, changes, domain, 'SEO score', x, y, 'score_change', sameBasis(checkList(A.seo?.checks), checkList(B.seo?.checks), () => false));
    });
    const unevaluated: string[] = [];
    run('seo.checks', () => {
      const names = diffFailingChecks(stats, changes, domain, '', 'SEO', checkList(A.seo?.checks), checkList(B.seo?.checks), 'score_change', undefined, undefined,
        (name) => (rowNames(A.seo?.skipped).includes(name) ? 'n/a' : undefined));
      if (names.length > 0) unevaluated.push(`SEO checks ${names.join(', ')}`);
    });
    run('security.headers', () => {
      const a = securityA();
      const b = securityB();
      const names = diffFailingChecks(stats, changes, domain, '', 'security', a.rows, b.rows, 'score_change', (name) => b.clean[name] === true, (name) => a.clean[name] === true, (name) => {
        if (genA === 'old' && ROWS_0_9.includes(name)) { newChecks.push(name); return 'skip'; }
        // 0.8.0 judged comments by another rule; the allowlist of a site without a CSP was not a question.
        if (name === 'HTML comments' && a.oldComments) { newChecks.push(name); return 'skip'; }
        return name === 'CSP script allowlist' && Boolean(A.html) ? 'n/a' : undefined;
      });
      if (names.length > 0) unevaluated.push(`security checks ${names.join(', ')}`);
    });
    if (unevaluated.length > 0) notCompared.push(`${domain}: ${unevaluated.join('; ')} (not evaluated in the second file)`);
    for (const [label, side] of partialScores) notCompared.push(`${domain}: ${label} (fewer checks evaluated in the ${side} file)`);

    // Root page title — only when both snapshots scanned the page (a missing
    // html section means "not scanned", not "title removed").
    if (A.html && B.html) {
      run('html.title', () => {
        count(stats, 'page');
        const ta = scalar(A.html!.title) ?? null;
        const tb = scalar(B.html!.title) ?? null;
        if (!same(norm, ta, tb)) changes.push({ type: 'page_change', domain, detail: `${domain}: title ${ta == null ? '(none)' : `"${ta}"`} → ${tb == null ? '(none)' : `"${tb}"`}` });
      });
    }

    // OPSEC surface: identity and linkage fields. Each one is compared only
    // when BOTH snapshots carry it (see section() / strList() / scalar()).
    val('page', 'html.canonicalUrl', 'canonical', A.html?.canonicalUrl, B.html?.canonicalUrl, scalar, 'page_change');
    run('html.jsonLd', () => {
      const ja = jsonLdNodes(A.html?.jsonLd);
      const jb = jsonLdNodes(B.html?.jsonLd);
      diffSet(stats, changes, domain, 'identity', 'opsec_change', 'JSON-LD type', ja?.types, jb?.types);
      diffSet(stats, changes, domain, 'identity', 'opsec_change', 'JSON-LD sameAs', ja?.sameAs, jb?.sameAs);
    });
    // Postal addresses of the JSON-LD items; the key-path shape is per template (VOLATILE_FIELDS).
    run('html.jsonLdShapes', () => {
      diffSet(stats, changes, domain, 'identity', 'opsec_change', 'JSON-LD address', jsonLdAddresses(A.html, genA), jsonLdAddresses(B.html, genB));
    });
    // Obfuscated addresses are read since 0.9.0: against an older file they are not news.
    const unread = genA === 'new' ? [] : obfuscatedOnly(B.html).filter((e) => !(Array.isArray(A.html?.emails) && A.html.emails.includes(e)));
    if (A.html && unread.length > 0) notCompared.push(`${domain}: ${unread.length} obfuscated email(s) in the second file (the peep that wrote the first file did not read them)`);
    list('identity', 'html.emails', 'exposed email', A.html?.emails, B.html?.emails, (v) => strList(v)?.filter((e) => !unread.includes(e)));
    list('identity', 'html.formEndpoints', 'form endpoint', A.html?.formEndpoints, B.html?.formEndpoints);
    // exposedIdentifiers is derived from dns, html and robots: when one snapshot
    // lacks one of those sections, a missing identifier is "not looked for".
    if ((['dns', 'html', 'robots'] as const).every((s) => Boolean(A[s]) === Boolean(B[s]))) {
      // The rua / ruf mailboxes come from the DMARC record: after a failed lookup, on either side,
      // an identifier known from there only is neither new nor gone.
      const dmarcFailed = failedIn((d) => d.dmarcError);
      run('exposedIdentifiers', () => {
        const unknown = new Set(dmarcFailed.length > 0 ? [...dmarcOnly(sa.exposedIdentifiers), ...dmarcOnly(sb.exposedIdentifiers)] : []);
        if (unknown.size > 0) notCompared.push(`${domain}: ${unknown.size} identifier(s) from the DMARC record ${lookupFailed(dmarcFailed)}`);
        const keys = (v: unknown): string[] | undefined => identifierKeys(v)?.filter((k) => !unknown.has(k));
        for (const entry of diffSet(stats, changes, domain, 'identity', 'opsec_change', 'exposed identifier', keys(sa.exposedIdentifiers), keys(sb.exposedIdentifiers)?.filter((k) => !unread.some((e) => k === `email ${e}`)))) grade(entry, 0, -2);
      });
    }
    val('assets', 'assets.faviconHash', 'favicon hash', A.assets?.faviconHash, B.assets?.faviconHash);
    list('dns', 'dns.caa', 'CAA record', A.dns?.caa, B.dns?.caa);
    val('whois', 'whois.dnssec', 'DNSSEC', A.whois?.dnssec, B.whois?.dnssec, (v) => dnssecState(scalar(v)));
    val('whois', 'whois.registrantOrg', 'WHOIS registrant', A.whois?.registrantOrg, B.whois?.registrantOrg);
    val('whois', 'whois.registrantCountry', 'WHOIS registrant country', A.whois?.registrantCountry, B.whois?.registrantCountry);
    val('whois', 'whois.registrantState', 'WHOIS registrant state', A.whois?.registrantState, B.whois?.registrantState);
    val('tls', 'tls.issuer', 'TLS issuer', A.tls?.issuer, B.tls?.issuer);
    list('tls', 'tls.san', 'TLS SAN', A.tls?.san, B.tls?.san);

    // Deploy surface: what the root answers and where it sends the visitor.
    run('http.statusCode', () => {
      const x = text(A.http?.statusCode);
      const y = text(B.http?.statusCode);
      const answers = (v: string | null | undefined): number => (v != null && Number(v) < 400 ? 0 : -2);
      grade(diffValue(stats, changes, domain, 'http', 'HTTP status', x, y), answers(x), answers(y));
    });
    val('http', 'http.finalUrl', 'final URL', A.http?.finalUrl, B.http?.finalUrl);
    run('http.redirectChain', () => {
      const withHops = Array.isArray(A.http?.hops) && Array.isArray(B.http?.hops);
      diffValue(stats, changes, domain, 'http', 'redirects', redirects(A.http, withHops), redirects(B.http, withHops));
    });
    val('http', 'http.serverHeader', 'Server header', A.http?.serverHeader, B.http?.serverHeader);
    val('http', 'http.poweredBy', 'X-Powered-By', A.http?.poweredBy, B.http?.poweredBy);
    list('http', 'http.setCookies', 'cookie', A.http?.setCookies, B.http?.setCookies, (v) => strList(v)?.map((ck) => ck.split('=')[0].trim()));
    run('http.headers', () => {
      const ha = headerMap(A.http?.headers);
      const hb = headerMap(B.http?.headers);
      if (!ha || !hb) return;
      for (const name of POLICY_HEADERS) {
        const x = ha[name] ?? null;
        const y = hb[name] ?? null;
        const split = DIRECTIVE_HEADERS[name];
        if (split && x !== null && y !== null) {
          diffSet(stats, changes, domain, 'headers', 'opsec_change', split.label, directives(x, split.sep), directives(y, split.sep));
        } else {
          diffValue(stats, changes, domain, 'headers', `header ${name}`, x === null ? null : cut(x, 120), y === null ? null : cut(y, 120));
        }
      }
    });
    list('headers', 'security.formProviders', 'CSP form provider', A.security?.formProviders, B.security?.formProviders);
    list('headers', 'security.reportEndpoints', 'report endpoint', A.security?.reportEndpoints, B.security?.reportEndpoints);

    // DNS and registration.
    list('dns', 'dns.ns', 'NS record', A.dns?.ns, B.dns?.ns, lowerList);
    // A failed MX lookup leaves an empty list: unknown, not "no MX".
    const mxFailed = failedIn((d) => d.mxError);
    if (mxFailed.length > 0) notCompared.push(`${domain}: MX ${lookupFailed(mxFailed)}`);
    else list('dns', 'dns.mx', 'MX record', A.dns?.mx, B.dns?.mx, mxList);
    // The same for SPF, DMARC and DKIM (diffEmailAuth leaves the verdict out).
    for (const [name, error] of EMAIL_LOOKUPS) {
      const files = failedIn(error);
      if (files.length > 0) notCompared.push(`${domain}: ${name} ${lookupFailed(files)}`);
    }
    val('dns', 'dns.mtaSts', 'MTA-STS record', A.dns?.mtaSts, B.dns?.mtaSts);
    val('dns', 'dns.tlsRpt', 'TLS-RPT record', A.dns?.tlsRpt, B.dns?.tlsRpt);
    val('dns', 'dns.bimi', 'BIMI record', A.dns?.bimi, B.dns?.bimi);
    list('dns', 'dns.https', 'HTTPS record', A.dns?.https, B.dns?.https, httpsRecords);
    run('dns.dkim', () => {
      const x = dkimBits(A.dns?.dkim);
      const y = dkimBits(B.dns?.dkim);
      if (!x || !y) return;
      count(stats, 'dns');
      for (const [selector, bits] of y) {
        const was = x.get(selector);
        // Under 2048 bits the DKIM verdict above names the size on its own.
        if (was === undefined || was === bits || (bits < 2048 || was < 2048)) continue;
        const entry: DiffEntry = { type: 'opsec_change', domain, detail: `${domain}: DKIM key ${selector} ${was}-bit → ${bits}-bit` };
        changes.push(entry);
        grade(entry, was, bits);
      }
    });
    list('dns', 'dns.a', 'A record', A.dns?.a, B.dns?.a);
    // The SPF record is one of these; a failed lookup leaves the list empty.
    if (txtFailed.length === 0) list('dns', 'dns.txt', 'TXT record', A.dns?.txt, B.dns?.txt);
    val('whois', 'whois.registrar', 'WHOIS registrar', A.whois?.registrar, B.whois?.registrar);
    val('whois', 'whois.createdDate', 'WHOIS created', A.whois?.createdDate, B.whois?.createdDate);
    list('whois', 'whois.nameservers', 'WHOIS nameserver', A.whois?.nameservers, B.whois?.nameservers, lowerList);

    // robots.txt, ads.txt, security.txt. A failed fetch means "unknown", so
    // nothing here is compared when either snapshot recorded one.
    const failedA = fetchFailed(A.robots);
    const failedB = fetchFailed(B.robots);
    if (A.robots && B.robots && (failedA || failedB)) {
      unseenSections.add('robots');
      notCompared.push(`${domain}: robots (a well-known file could not be fetched in the ${failedA ? 'first' : 'second'} file)`);
    } else {
      run('robots.robotsTxtHash', () => {
        const x = scalar(A.robots?.robotsTxtHash);
        const y = scalar(B.robots?.robotsTxtHash);
        // --pair: a `Sitemap:` line that names each side's own host is not a difference.
        const [ra, rb] = [A.robots?.robotsTxt, B.robots?.robotsTxt];
        const sameText = norm !== NO_NORM && typeof ra === 'string' && typeof rb === 'string' && same(norm, ra, rb);
        diffValue(stats, changes, domain, 'robots', 'robots.txt hash', x, sameText && x !== undefined && y !== undefined ? x : y);
      });
      // The hash says that the file changed, these say what a crawler sees of it.
      run('robots.disallow', () => {
        for (const entry of diffSet(stats, changes, domain, 'robots', 'opsec_change', 'robots.txt rule', disallowLines(A.robots?.robotsTxt), disallowLines(B.robots?.robotsTxt))) {
          // The line alone does not close a site: an `Allow` of the same group can win. One matcher decides, as in `check`.
          if (CLOSES_SITE.test(entry.detail) && closesSite(B.robots?.robotsTxt)) grade(entry, 0, -2);
        }
      });
      val('robots', 'robots.robotsSummary', 'robots.txt blocks all crawlers', section(A.robots?.robotsSummary)?.blocksAll, section(B.robots?.robotsSummary)?.blocksAll, yesNo);
      list('robots', 'robots.sitemapUrls', 'sitemap URL', A.robots?.sitemapUrls, B.robots?.sitemapUrls);
      val('robots', 'robots.adsTxtHash', 'ads.txt hash', A.robots?.adsTxtHash, B.robots?.adsTxtHash);
      list('robots', 'robots.adsTxtPubIds', 'ads.txt publisher ID', A.robots?.adsTxtPubIds, B.robots?.adsTxtPubIds);
      list('robots', 'robots.affiliateRedirectPaths', 'affiliate redirect path', A.robots?.affiliateRedirectPaths, B.robots?.affiliateRedirectPaths);
      val('robots', 'robots.securityTxt', 'security.txt', A.robots?.securityTxt, B.robots?.securityTxt, presence);
      list('robots', 'robots.securityTxtSummary', 'security.txt contact', section(A.robots?.securityTxtSummary)?.contacts, section(B.robots?.securityTxtSummary)?.contacts);
    }

    // Page content that names a third party or a tool.
    val('page', 'html.metaGenerator', 'meta generator', A.html?.metaGenerator, B.html?.metaGenerator);
    run('html.comments', () => diffComments(stats, changes, domain, strList(A.html?.comments), strList(B.html?.comments)));
    run('html.scriptSources', () => {
      diffSet(stats, changes, domain, 'page', 'opsec_change', 'third-party script origin', thirdPartyOrigins(A.html?.scriptSources, domainA), thirdPartyOrigins(B.html?.scriptSources, domain));
    });
    for (const key of ['twitter:site', 'twitter:creator']) {
      val('identity', 'html.twitterCards', key, cardValue(A.html?.twitterCards, key), cardValue(B.html?.twitterCards, key));
    }
    val('assets', 'assets.faviconUrl', 'favicon URL', A.assets?.faviconUrl, B.assets?.faviconUrl);
    list('assets', 'assets.ogImages', 'OG image', A.assets?.ogImages, B.assets?.ogImages);
    list('assets', 'assets.fontSources', 'font source', A.assets?.fontSources, B.assets?.fontSources);
    list('assets', 'assets.fontFamilies', 'font family', A.assets?.fontFamilies, B.assets?.fontFamilies);
    list('tech', 'tech.technologies', 'technology', A.tech?.technologies, B.tech?.technologies, namesOf('name'));

    // Site findings no row above stands for (a failed scanner, an auth gate, a
    // redirect hop without HSTS, certificate expiry …).
    run('findings', () => diffSiteFindings(stats, changes, domain, sa, sb, A, B, overlayDiffers, genA === 'old' ? newChecks : null));

    // Assets whose security headers disagree with the page's. A build hash in the
    // file name is masked: the same stale asset under a new name is not news.
    if (genA === 'old' && A.assets && Array.isArray(B.assets?.headerDrift) && B.assets.headerDrift.length > 0) newChecks.push('asset header drift');
    run('assets.headerDrift', () => {
      for (const entry of diffSet(stats, changes, domain, 'headers', 'opsec_change', 'asset header drift', driftKeys(A.assets?.headerDrift), driftKeys(B.assets?.headerDrift))) grade(entry, 0, -1);
    });
    // A page that answers 2xx and reads as an error page. The site's own noindex
    // error page is not a defect: reported, never a regression.
    const soft = (where: string, a: unknown, b: unknown, wasOk: boolean, group: Group): void => {
      if (genA === 'old' && b && !section(b)?.intended) newChecks.push('soft 404');
      if (genA === 'old' || genB === 'old') return;
      count(stats, group);
      if (Boolean(a) === Boolean(b)) return;
      const entry: DiffEntry = { type: 'page_change', domain, detail: b ? `${where}: now a soft 404 (${section(b)?.in} "${section(b)?.text}")` : `${where}: no longer a soft 404` };
      changes.push(entry);
      if (b) grade(entry, wasOk ? 0 : -2, section(b)?.intended ? 0 : -2);
    };
    if (A.seo && B.seo && A.html && B.html) soft(domain, A.seo.soft404, B.seo.soft404, !(Number(A.http?.statusCode) >= 400), 'page');
    // http:// subresources of an https page: read on both sides, or not compared.
    const mixed = (where: string, a: unknown, b: unknown, evaluated: boolean, group: Group): void => {
      if (!evaluated || genA !== 'new' || genB !== 'new') return;
      const [x, y] = [mixedRefs(a), mixedRefs(b)];
      for (const entry of diffSet(stats, changes, where, group, 'page_change', 'mixed content (active)', x.active, y.active, domain)) grade(entry, 0, -1);
      diffSet(stats, changes, where, group, 'page_change', 'mixed content (passive)', x.passive, y.passive, domain);
    };
    run('security.mixedContent', () => mixed(domain, A.security?.mixedContent, B.security?.mixedContent,
      Boolean(A.security && B.security && A.html && B.html) && overHttps(sa, A) && overHttps(sb, B), 'page'));

    // Per-page audits (--pages routes): a page that lost its og:image or
    // flipped to noindex between deploys shows up here. Compared only when
    // both snapshots carry `pageAudits` (a scan without --pages has none).
    if (pagesCarried.a && pagesCarried.b) {
      let pagesA = new Map<string, Record<string, unknown>>();
      let pagesB = new Map<string, Record<string, unknown>>();
      if (run('pageAudits', () => { pagesA = pageMap(sa.pageAudits); pagesB = pageMap(sb.pageAudits); })) {
        stats.groups.add('routes');
        // A route typed as a full URL holds the host: match it without.
        const routesA = new Map([...pagesA].map(([route, p]) => [norm.a(route), p]));
        const seenA = new Set<Record<string, unknown>>();
        for (const [route, pb] of pagesB) {
          const pa = routesA.get(norm.b(route)) ?? pagesA.get(route);
          if (pa) seenA.add(pa);
          if (!pa) { changes.push({ type: 'page_change', domain, detail: `${domain}${route}: route added` }); routesAdded++; continue; }
          const siteEnd = changes.length;
          run(`pageAudits ${route}`, () => {
            stats.fields += 4; // ok, isNoindex, canonicalUrl, title
            const where = `${domain}${route}`;
            if (Boolean(pa.ok) !== Boolean(pb.ok)) {
              const entry: DiffEntry = { type: 'page_change', domain, detail: `${where}: ${pa.ok ? 'OK' : 'unreachable'} → ${pb.ok ? 'OK' : `unreachable (HTTP ${text(pb.statusCode) ?? '?'})`}` };
              changes.push(entry);
              grade(entry, pa.ok ? 0 : -2, pb.ok ? 0 : -2);
              return;
            }
            if (!overlaysRobots(pa.headersFromFile) && !overlaysRobots(pb.headersFromFile) && Boolean(pa.isNoindex) !== Boolean(pb.isNoindex)) {
              const entry: DiffEntry = { type: 'page_change', domain, detail: `${where}: ${pa.isNoindex ? 'NOINDEX → indexable' : 'indexable → NOINDEX'}` };
              changes.push(entry);
              grade(entry, pa.isNoindex ? -2 : 0, pb.isNoindex ? -2 : 0);
            }
            const ca = scalar(pa.canonicalUrl) ?? null;
            const cb = scalar(pb.canonicalUrl) ?? null;
            if (!same(norm, ca, cb)) changes.push({ type: 'page_change', domain, detail: `${where}: canonical ${ca ?? '(none)'} → ${cb ?? '(none)'}` });
            const ta = scalar(pa.title) ?? null;
            const tb = scalar(pb.title) ?? null;
            if (!same(norm, ta, tb)) changes.push({ type: 'page_change', domain, detail: `${where}: title ${ta == null ? '(none)' : `"${ta}"`} → ${tb == null ? '(none)' : `"${tb}"`}` });
            // `seoIssues` lists failing checks only, so what the newer audit did
            // not evaluate has to be worked out: nothing on a page that was not
            // audited, not the noindex-skipped checks, not the robots.txt ones
            // without a robots scan.
            const lostRobots = Boolean(A.robots) && !B.robots;
            // The same question about the older audit. Hreflang is also skipped on a
            // route --expect-hreflang names, which shows only in the check count.
            const ranA = num(pa.seoEvaluated);
            const ranB = num(pb.seoEvaluated);
            const fewerA = ranA != null && ranB != null && ranA < ranB;
            const evaluatedA = (name: string): boolean => pa.seoScore != null
              && !(pa.isNoindex && !pb.isNoindex && NOINDEX_SKIPPED.includes(name))
              && !(!A.robots && B.robots && ROBOTS_CHECKS.includes(name))
              && !(fewerA && name === 'Hreflang');
            const issuesA = checkList(pa.seoIssues);
            const issuesB = checkList(pb.seoIssues);
            if (Boolean(A.robots) === Boolean(B.robots)) {
              const sameChecks = Boolean(pa.isNoindex) === Boolean(pb.isNoindex) && (ranA ?? null) === (ranB ?? null);
              diffScore(stats, changes, domain, `${route} SEO score`, num(pa.seoScore), num(pb.seoScore), 'page_change', sameChecks || sameBasis(issuesA, issuesB, evaluatedA));
            }
            const evaluated = (name: string): boolean => pb.seoScore !== null
              && !(pb.isNoindex && !pa.isNoindex && NOINDEX_SKIPPED.includes(name))
              && !(lostRobots && ROBOTS_CHECKS.includes(name));
            const names = diffFailingChecks(stats, changes, domain, route, 'SEO', issuesA, issuesB, 'page_change', evaluated, evaluatedA,
              (name) => (pa.seoScore != null && !(!A.robots && ROBOTS_CHECKS.includes(name)) ? 'n/a' : undefined));
            if (names.length > 0) notCompared.push(`${where}: SEO checks ${names.join(', ')} (not evaluated in the second file)`);
            diffSet(stats, changes, where, 'routes', 'page_change', 'form endpoint', strList(pa.formEndpoints), strList(pb.formEndpoints), domain);
            if (pa.seoScore != null && pb.seoScore != null) soft(where, pa.soft404, pb.soft404, true, 'routes');
            // Which of the two places says noindex; a flip itself is reported above.
            if (pa.isNoindex && pb.isNoindex && !overlaysRobots(pa.headersFromFile) && !overlaysRobots(pb.headersFromFile)) {
              const [x, y] = [scalar(pa.noindexSource), scalar(pb.noindexSource)];
              if (x !== undefined && y !== undefined && x !== y) changes.push({ type: 'page_change', domain, detail: `${where}: noindex source ${x} → ${y}` });
            }
            mixed(where, pa.mixedContent, pb.mixedContent, !overlayDiffers && pageHttps(pa) && pageHttps(pb), 'routes');
          });
          if (isRootAudit({ route, url: String(pb.url) }, sb.url)) dropRootRepeats(stats, changes, siteStart, siteEnd, domain, route);
        }
        for (const [route, pa] of pagesA) if (!seenA.has(pa)) { changes.push({ type: 'page_change', domain, detail: `${domain}${route}: route removed` }); routesRemoved++; }
      }
    }
  }

  if (newChecks.length > 0) notCompared.push(`${newChecks.length} check(s) new in 0.9.0 (older file predates them): ${[...new Set(newChecks)].join(', ')}`);

  // Correlation findings diff — only when both inputs carry an evaluated
  // correlation. A scan file has none, and a skipped one compared nothing.
  const usable = (r: CorrelationReport | undefined): boolean => Boolean(r) && !r!.skipped;
  if (usable(a.correlation) && usable(b.correlation)) {
    guarded(changes, stats, skipped, 'correlation', 'findings', () => {
      const findingsA = findingList(a.correlation!.findings);
      const findingsB = findingList(b.correlation!.findings);
      count(stats, 'correlation findings');

      const fingerprint = (mask: (s: string) => string) => (f: { type: string; domains: string[]; detail: string }) =>
        `${f.type}:${f.domains.map(mask).sort().join(',')}:${mask(plainDetail(f.detail))}`;
      // --pair: every paired host gets one name on both sides.
      const masks = (side: 0 | 1): ((s: string) => string) => {
        const each = pairs.map((pair, i) => hostMask(pair[side], `pair-${i}.invalid`));
        return (s) => each.reduce((v, mask) => mask(v), s);
      };
      const keyA = fingerprint(masks(0));
      const keyB = fingerprint(masks(1));

      // What `-v` adds to a detail (hashes) is left out of the key. One key found twice: the higher severity.
      const level = (severity: string): number => -SEVERITIES.indexOf(severity);
      const setA = new Map<string, string>();
      for (const f of findingsA) if (level(f.severity) < level(setA.get(keyA(f)) ?? '')) setA.set(keyA(f), f.severity);
      const setB = new Set(findingsB.map(keyB));

      const moved = new Set<string>();
      for (const f of [...findingsB].sort((x, y) => level(x.severity) - level(y.severity))) {
        const was = setA.get(keyB(f));
        if (was === undefined || moved.has(keyB(f))) continue;
        moved.add(keyB(f));
        if (was === f.severity) continue;
        const entry: DiffEntry = { type: 'opsec_change', detail: `SEVERITY: [${was.toUpperCase()} → ${f.severity.toUpperCase()}] ${f.detail} (${f.domains.join(', ')})`, severity: f.severity as Severity };
        changes.push(entry);
        grade(entry, level(was), level(f.severity));
      }

      for (const f of findingsB) {
        if (!setA.has(keyB(f))) {
          changes.push({
            type: 'new_finding',
            detail: `NEW: [${f.severity.toUpperCase()}] ${f.detail} (${f.domains.join(', ')})`,
            severity: f.severity as Severity,
          });
        }
      }

      for (const f of findingsA) {
        if (!setB.has(keyA(f))) {
          changes.push({
            type: 'resolved_finding',
            detail: `RESOLVED: [${f.severity.toUpperCase()}] ${f.detail} (${f.domains.join(', ')})`,
            severity: f.severity as Severity,
          });
        }
      }
    });
  } else if (a.correlation || b.correlation) {
    const why = !a.correlation ? 'absent in the first file'
      : !b.correlation ? 'absent in the second file'
        : `correlation skipped in the ${a.correlation.skipped ? 'first' : 'second'} file`;
    notCompared.push(`correlation findings (${why})`);
    unseenSections.add('correlation findings');
  }

  const added = changes.filter((ch) => ch.type === 'new_domain' || ch.type === 'new_finding').length + routesAdded + stats.added;
  const removed = changes.filter((ch) => ch.type === 'removed_domain' || ch.type === 'resolved_finding').length + routesRemoved + stats.removed;
  const summary = { added, removed, changed: changes.length - added - removed };

  const report: DiffReport = {
    fileA, fileB, timestamp: new Date().toISOString(),
    ...(pairs.length > 0 ? { pairs: pairs.map(([x, y]) => ({ a: x, b: y })) } : {}),
    changes, summary, regressions: changes.filter(isRegression).length,
    compared: { fields: stats.fields, groups: GROUPS.filter((g) => stats.groups.has(g)), ignored: VOLATILE_FIELDS, skipped, notCompared },
  };
  unseen.set(report, [...unseenSections]);
  return report;
}

/** Security rows that never move the score (see src/scanners/security.ts). */
const UNSCORED_ROWS = ['Access-Control-Allow-Origin', 'HTML comments', 'CSP script allowlist', ...ROWS_0_9];

interface SecurityRows { rows: CheckRow[] | undefined; clean: Record<string, boolean>; oldComments: boolean }

/** The security rows of one snapshot, and for each row the scanner writes only
 *  when it has something to report whether its absence means clean: the snapshot
 *  had what the row is read from. Register such a row here. `knowsNew`: the peep
 *  that wrote it had the 0.9.0 rows; `mixedCovered`: see coversMixed(); `overHttp`:
 *  the page came over plain http, where browsers ignore HSTS — sent or not, the
 *  state is the one of the missing row. */
function securityRows(s: Sections, knowsNew: boolean, mixedCovered: boolean, overHttp: boolean): SecurityRows {
  const all = checkList(s.security?.headers)
    ?.map((ch) => (overHttp && ch.name === 'Strict-Transport-Security' ? { ...ch, rating: 'missing' } : ch));
  const noCsp = all?.some((ch) => ch.name === 'Content-Security-Policy' && ch.rating === 'missing');
  const oldComments = all?.some((ch) => ch.name === 'HTML comments' && OLD_COMMENT_ROW.test(ch.detail)) ?? false;
  return {
    oldComments,
    rows: all?.filter((ch) => !(ch.name === 'HTML comments' && oldComments)
      && !(ch.name === 'Mixed content' && !mixedCovered && rank(ch.rating) === 0)),
    clean: {
      'Access-Control-Allow-Origin': true,
      'HTML comments': Boolean(s.html) && !oldComments,
      'CSP script allowlist': Boolean(s.html) && !noCsp,
      'Access-Control-Allow-Credentials': knowsNew,
      'Cookies': knowsNew,
      'CSP vendor hosts': knowsNew && Boolean(s.html) && !noCsp,
      'Mixed content': knowsNew && Boolean(s.html) && mixedCovered,
    },
  };
}

/** A security score without the points of its HSTS row; the weights are those of scanSecurity().
 *  The score itself when the rows do not add up to it (a peep with other weights). */
function withoutHsts(rows: CheckRow[], score: number): number {
  const total = (list: CheckRow[], points: (weight: number, rating: string) => number): number =>
    list.reduce((sum, ch) => sum + points(['Server header', 'X-Powered-By', 'security.txt'].includes(ch.name) ? 5 : 15, ch.rating), 0);
  const scored = rows.filter((ch) => SCORED_SECURITY_ROWS.includes(ch.name));
  const max = total(scored, (weight) => weight);
  const percent = (list: CheckRow[]): number =>
    Math.round((total(list, (weight, rating) => (rating === 'good' ? weight : rating === 'warning' ? Math.floor(weight / 2) : 0)) / max) * 100);
  return max > 0 && percent(scored) === score ? percent(scored.filter((ch) => ch.name !== 'Strict-Transport-Security')) : score;
}

function plainHttp(scan: ScanResult, s: Sections): boolean {
  const url = s.http?.finalUrl ?? scan.url;
  return typeof url === 'string' && /^http:/i.test(url);
}

function overHttps(scan: ScanResult, s: Sections): boolean {
  const url = s.http?.finalUrl ?? scan.url;
  return typeof url === 'string' && /^https:/i.test(url);
}

function pageHttps(page: Record<string, unknown>): boolean {
  const url = page.redirectedTo ?? page.url;
  return Boolean(page.ok) && page.notAudited === undefined && typeof url === 'string' && /^https:/i.test(url);
}

/** True when `mine` looked for mixed content everywhere `other` did: the root and
 *  every route of `other`, all over https. */
function coversMixed(mine: ScanResult, s: Sections, normMine: (r: string) => string, other: ScanResult, normOther: (r: string) => string): boolean {
  if (!overHttps(mine, s)) return false;
  const pages = (scan: ScanResult): Array<Record<string, unknown>> => (Array.isArray(scan.pageAudits) ? scan.pageAudits.map((p) => section(p) ?? {}) : []);
  const seen = new Set(pages(mine).filter(pageHttps).map((p) => normMine(String(p.route))));
  return pages(other).filter((p) => p.ok && p.notAudited === undefined).every((p) => seen.has(normOther(String(p.route))));
}

/** What a site line or a line of the root route states, whatever its words: `down`, `noindex`, `SEO check now failing — Title`. */
function factOf(text: string): string {
  if (/^(?:LIVE|indexable) → NOINDEX/.test(text)) return 'noindex';
  if (/^NOINDEX → /.test(text)) return 'indexable';
  if (/^OK → unreachable/.test(text)) return 'down';
  if (text === 'unreachable → OK') return 'up';
  const status = /^HTTP status (\d+) → (\d+)$/.exec(text);
  if (status) {
    const [before, after] = [Number(status[1]) < 400, Number(status[2]) < 400];
    return before === after ? text : after ? 'up' : 'down';
  }
  return /^SEO score .*\((?:regressed|improved)\)$/.test(text) ? text.replace(/\d+ → \d+/, '') : text.replace(/^(SEO check .+? — [^:]+): .*$/s, '$1');
}

/** `/` in --pages is the root page once more. An entry of that route (the ones from `siteEnd` on) that
 *  states what a site line states is one fact: a mere repeat goes, one with its own numbers or words
 *  stays and is not counted. A regression is dropped only for a site line that is counted itself. */
function dropRootRepeats(stats: DiffStats, changes: DiffEntry[], siteStart: number, siteEnd: number, domain: string, route: string): void {
  const own = `${domain}: `;
  const site = changes.slice(siteStart, siteEnd).filter((ch) => ch.detail.startsWith(own));
  for (const entry of changes.splice(siteEnd)) {
    const prefix = [`${domain}${route}: `, `${own}${route} `].find((p) => entry.detail.startsWith(p));
    const text = entry.detail.slice(prefix?.length ?? 0);
    const twin = prefix === undefined ? undefined
      : site.find((ch) => factOf(ch.detail.slice(own.length)) === factOf(text) && (isRegression(ch) || !isRegression(entry)));
    if (twin && (twin.detail.slice(own.length) === text || ['noindex', 'indexable', 'down', 'up'].includes(factOf(text)))) {
      if (text.startsWith('new ')) stats.added--;
      if (text.startsWith('removed ')) stats.removed--;
      continue;
    }
    if (twin) grades.delete(entry);
    changes.push(entry);
  }
}

/** `mixedContent` as `<element> <url>` lists; absent = none (the caller knows the page was read). */
function mixedRefs(v: unknown): { active: string[]; passive: string[] } {
  const rec = v === undefined ? {} : section(v);
  if (!rec) throw new TypeError('unexpected shape');
  const read = (list: unknown): string[] => {
    if (list === undefined) return [];
    if (!Array.isArray(list)) throw new TypeError('unexpected shape');
    return list.map((item) => {
      const ref = section(item);
      if (!ref || typeof ref.element !== 'string' || typeof ref.url !== 'string') throw new TypeError('unexpected shape');
      return `${ref.element} ${ref.url}`;
    });
  };
  return { active: read(rec.active), passive: read(rec.passive) };
}

/** `assets.headerDrift` as `<header> on <url>`, a build hash in the file name masked. undefined = not carried. */
function driftKeys(v: unknown): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return v.map((item) => {
    const d = section(item);
    if (!d || typeof d.header !== 'string' || typeof d.url !== 'string') throw new TypeError('unexpected shape');
    const url = d.url.replace(/[?#].*$/, '').replace(/([-._/])(?=[\w-]*\d)[\w-]{8,}(?=(?:\.\w+)+$)/, '$1*');
    return `${d.header} on ${url}`;
  });
}

/** Postal addresses in `html.jsonLdShapes`. The key is absent both on a page
 *  without JSON-LD and in older JSON; only the first of the two is an empty list. */
function jsonLdAddresses(html: Record<string, unknown> | undefined, gen: Generation): string[] | undefined {
  if (!html) return undefined;
  const v = html.jsonLdShapes;
  if (v === undefined) return gen === 'new' ? [] : undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return v.flatMap((item) => {
    const shape = section(item);
    if (!shape) throw new TypeError('unexpected shape');
    return strList(shape.addresses) ?? [];
  });
}

/** Emails the page shows in obfuscated form only (`html.emailSources`). */
function obfuscatedOnly(html: Record<string, unknown> | undefined): string[] {
  return Object.entries(section(html?.emailSources) ?? {})
    .filter(([, how]) => Array.isArray(how) && how.length > 0 && how.every((h) => h === 'obfuscated'))
    .map(([email]) => email);
}

/** `findings[]` by id without the host (`sec:hsts-redirect-hop`). Left out: the
 *  twins of check rows (those are compared as checks) and `check:` entries (they
 *  depend on the gate flags of that run). undefined = not carried. */
function siteFindings(v: unknown, rows: Set<string>): Map<string, { severity: string; title: string; source: string }> | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  const out = new Map<string, { severity: string; title: string; source: string }>();
  for (const item of v) {
    const f = section(item);
    if (!f || typeof f.id !== 'string' || typeof f.severity !== 'string' || typeof f.title !== 'string') throw new TypeError('unexpected shape');
    const m = /^([^:]+):[^/]+\/(.+)$/.exec(f.id);
    if (!m || m[1] === 'check' || rows.has(`${m[1]}:${m[2].replace(/@.*$/, '')}`)) continue;
    const source = m[1] === 'scan' ? m[2] : /--only (\w+)/.exec(typeof f.hint === 'string' ? f.hint : '')?.[1] ?? '';
    out.set(`${m[1]}:${m[2]}`, { severity: f.severity, title: f.title, source });
  }
  return out;
}

/** New and resolved site findings. One is compared only when the other snapshot
 *  ran the scanner it is read from; otherwise the section is already named as absent.
 *  `newChecks` (the first file is older than 0.9.0) takes the names of findings its peep did not know. */
function diffSiteFindings(stats: DiffStats, changes: DiffEntry[], domain: string, sa: ScanResult, sb: ScanResult, A: Sections, B: Sections, overlayDiffers: boolean, newChecks: string[] | null): void {
  const slug = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  const rows = new Set([
    'email:spf', 'email:dmarc', 'email:dkim',
    'sec:header-drift', 'seo:soft-404', // compared as assets.headerDrift and soft404
    'scan:http-status', 'seo:noindex', 'content:adult', // as HTTP status, isNoindex and content.isAdult
  ]);
  for (const s of [A, B]) {
    for (const name of rowNames(s.security?.headers)) rows.add(`sec:${slug(name)}`);
    for (const name of rowNames(s.seo?.checks)) rows.add(`seo:${slug(name)}`);
  }
  for (const s of [sa, sb]) {
    for (const p of Array.isArray(s.pageAudits) ? s.pageAudits : []) for (const name of rowNames(section(p)?.seoIssues)) rows.add(`seo:${slug(name)}`);
  }
  const fa = siteFindings(sa.findings, rows);
  const fb = siteFindings(sb.findings, rows);
  if (!fa || !fb) return;
  count(stats, 'site findings');
  const looked = (id: string, source: string, s: Sections, scan: ScanResult): boolean => {
    if (overlayDiffers && !id.startsWith('scan:') && ['http', 'security', 'assets'].includes(source)) return false;
    const route = /@(.*)$/.exec(id)?.[1];
    if (route !== undefined && !rowsHaveRoute(scan.pageAudits, route)) return false;
    if (id === 'sec:hsts-redirect-hop' && !Array.isArray(s.http?.hops)) return false; // JSON before 0.7.0
    const known = (SECTIONS as readonly string[]).includes(source);
    return known ? Boolean(s[source as SectionName]) : SECTIONS.every((name) => Boolean(s[name]) || !(s === A ? B : A)[name]);
  };
  for (const [id, f] of fb) {
    if (fa.has(id) || !looked(id, f.source, A, sa)) continue;
    if (newChecks && FINDINGS_0_9.includes(id)) { newChecks.push(id.split(':')[1]); continue; }
    const entry: DiffEntry = { type: 'opsec_change', domain, detail: `${domain}: new finding: [${f.severity.toUpperCase()}] ${f.title}` };
    changes.push(entry);
    stats.added++;
    grade(entry, 0, f.severity === 'crit' ? -2 : -1);
  }
  for (const [id, f] of fa) {
    if (fb.has(id) || !looked(id, f.source, B, sb)) continue;
    changes.push({ type: 'opsec_change', domain, detail: `${domain}: resolved finding: [${f.severity.toUpperCase()}] ${f.title}` });
    stats.removed++;
  }
}

function rowsHaveRoute(pages: unknown, route: string): boolean {
  return Array.isArray(pages) && pages.some((p) => section(p)?.route === route);
}

/** Count one comparison under its footer group. */
function count(stats: DiffStats, group: Group): void {
  stats.fields++;
  stats.groups.add(group);
}

/** Run one comparison. A field that is present but not shaped the way peep
 *  writes it (hand-edited JSON, a much older peep) is skipped and named in
 *  `compared.skipped` as `<domain>: <field>` instead of crashing the diff;
 *  whatever the comparison had already recorded is taken back. Returns false
 *  when it was skipped. */
function guarded(changes: DiffEntry[], stats: DiffStats, skipped: string[], domain: string, field: string, fn: () => void): boolean {
  const mark = changes.length;
  const saved = { fields: stats.fields, added: stats.added, removed: stats.removed, groups: new Set(stats.groups) };
  try {
    fn();
    return true;
  } catch {
    changes.length = mark;
    Object.assign(stats, saved);
    skipped.push(`${domain}: ${field}`);
    return false;
  }
}

/** A scanner section as a loose record; undefined when the snapshot has none
 *  (scanner skipped or failed), so every field read from it is "not carried". */
function section(s: unknown): Record<string, unknown> | undefined {
  return s !== null && typeof s === 'object' && !Array.isArray(s) ? (s as Record<string, unknown>) : undefined;
}

/** Every scanner section of one scan as a loose record (see section()). */
function sectionsOf(s: ScanResult): Sections {
  const out = {} as Sections;
  for (const name of SECTIONS) out[name] = section((s as unknown as Record<string, unknown>)[name]);
  return out;
}

/** A list-of-strings field. undefined = the snapshot does not carry it; throws on any other shape. */
function strList(v: unknown): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) throw new TypeError('unexpected shape');
  return v as string[];
}

/** strList, lower-cased: host names that one source prints in capitals. */
function lowerList(v: unknown): string[] | undefined {
  return strList(v)?.map((x) => x.toLowerCase());
}

/** A string-or-null field. undefined = the snapshot does not carry it; throws on any other shape. */
function scalar(v: unknown): string | null | undefined {
  if (v === undefined) return undefined;
  if (v !== null && typeof v !== 'string') throw new TypeError('unexpected shape');
  return v as string | null;
}

/** A string, number or null field, as text (a status code). Same rules as scalar(). */
function text(v: unknown): string | null | undefined {
  if (typeof v === 'number') return String(v);
  return scalar(v);
}

/** A number-or-null field. Throws on any other shape. */
function num(v: unknown): number | null | undefined {
  if (v === undefined || v === null) return v;
  if (typeof v !== 'number') throw new TypeError('unexpected shape');
  return v;
}

/** A boolean field as fixed words. undefined = not carried; throws on any other shape. */
function flag(yes: string, no: string): (v: unknown) => string | undefined {
  return (v) => {
    if (v === undefined) return undefined;
    if (typeof v !== 'boolean') throw new TypeError('unexpected shape');
    return v ? yes : no;
  };
}
const yesNo = flag('yes', 'no');
const adultFlag = flag('ADULT', 'CLEAN');

/** A text-file field (security.txt): `present` or null. undefined = not carried. */
function presence(v: unknown): string | null | undefined {
  const s = scalar(v);
  return s == null ? s : 'present';
}

/** A list of records reduced to one string key each (`network`, `name`, `websiteId`); null keys are dropped. */
function namesOf(key: string): (v: unknown) => string[] | undefined {
  return (v) => {
    if (v === undefined) return undefined;
    if (!Array.isArray(v)) throw new TypeError('unexpected shape');
    const out = new Set<string>();
    for (const item of v) {
      const rec = section(item);
      if (!rec) throw new TypeError('unexpected shape');
      const name = scalar(rec[key]);
      if (name) out.add(name);
    }
    return [...out];
  };
}

/** `analytics.other` as `{ name, id }` records. */
function otherIds(v: unknown): Array<{ name: string; id: string }> | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return v.map((item) => {
    const rec = section(item);
    if (!rec || typeof rec.name !== 'string' || typeof rec.id !== 'string') throw new TypeError('unexpected shape');
    return { name: rec.name, id: rec.id };
  });
}

/** Verification tokens of one snapshot as `<service>: <token>`, from the DNS
 *  result fields and from the `DNS:*` entries of `analytics.other`; the same
 *  token found in both places is one entry. */
function tokenSet(dns: Record<string, unknown> | undefined, analytics: Record<string, unknown> | undefined): string[] {
  const out = new Set<string>();
  for (const o of otherIds(analytics?.other) ?? []) {
    if (o.name.startsWith('DNS:')) out.add(`${o.name.slice(4)}: ${o.id}`);
  }
  for (const [key, name] of DNS_TOKEN_FIELDS) {
    const v = scalar(dns?.[key]);
    if (v) out.add(`${name}: ${v}`);
  }
  return [...out];
}

/** MX records as `<priority> <exchange>`. */
function mxList(v: unknown): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return v.map((item) => {
    const rec = section(item);
    if (!rec || typeof rec.exchange !== 'string') throw new TypeError('unexpected shape');
    return `${text(rec.priority) ?? '?'} ${rec.exchange.toLowerCase()}`;
  });
}

/** The redirect chain as one line: `301 https://x/, 302 https://y/` (status of
 *  the hop, then where it sent the request). A hop that answered without HSTS
 *  says so. Hop detail is used only when both snapshots carry `hops` (absent
 *  in JSON written before 0.7.0). null = no redirect. */
function redirects(http: Record<string, unknown> | undefined, withHops: boolean): string | null | undefined {
  const chain = strList(http?.redirectChain);
  if (chain === undefined) return undefined;
  if (chain.length === 0) return null;
  const hops = withHops ? (http!.hops as unknown[]) : [];
  return chain.map((location, i) => {
    const hop = section(hops[i]);
    if (!hop) return location;
    return `${text(hop.status) ?? '?'} ${location}${hop.hsts === false ? ' (no HSTS)' : ''}`;
  }).join(', ');
}

/** Response headers with lower-cased names. undefined = not carried; throws on any other shape. */
function headerMap(v: unknown): Record<string, string> | undefined {
  if (v === undefined) return undefined;
  const rec = section(v);
  if (!rec) throw new TypeError('unexpected shape');
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(rec)) {
    if (typeof value !== 'string') throw new TypeError('unexpected shape');
    out[name.toLowerCase()] = value;
  }
  return out;
}

/** A policy header split into its directives; a per-request CSP nonce is masked so it never reads as drift. */
function directives(value: string, sep: string): string[] {
  return value.split(sep).map((d) => d.trim().replace(/\s+/g, ' ').replace(/'nonce-[^']+'/g, "'nonce-*'")).filter(Boolean);
}

/** Text cut to `max` characters for one report line. */
function cut(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

/** A value of the `twitterCards` record (`twitter:site`); null when the card has no such key. */
function cardValue(cards: unknown, key: string): unknown {
  if (cards === undefined) return undefined;
  const rec = section(cards);
  if (!rec) return cards; // wrong shape: let scalar() refuse it
  return rec[key] ?? null;
}

/** Hosts of scripts loaded from somewhere other than the scanned site (`www.` counts as the site). */
function thirdPartyOrigins(v: unknown, domain: string): string[] | undefined {
  const sources = strList(v);
  if (sources === undefined) return undefined;
  const bare = (h: string): string => h.toLowerCase().replace(/^www\./, '');
  let own: string;
  try { own = bare(new URL(`https://${domain}`).host); } catch { own = bare(domain); }
  const out = new Set<string>();
  for (const src of sources) {
    let host: string;
    try { host = bare(new URL(src, `https://${domain}/`).host); } catch { continue; }
    if (host && host !== own) out.add(host);
  }
  return [...out];
}

/** A `Disallow: /` for everybody or for Googlebot, the two `check` judges. The same for another named bot is a choice. */
const CLOSES_SITE = /: Disallow: \/?\*?(?: \(googlebot\))?$/;

/** True when this robots.txt shuts `*` or Googlebot out of the site, by the matcher `check` uses. */
function closesSite(robotsTxt: unknown): boolean {
  return typeof robotsTxt === 'string' && robotsClosedAgents(robotsTxt).agents.some((agent) => /^(?:\*|googlebot)$/i.test(agent));
}

/** The Disallow lines of a robots.txt, each with the bot it is for unless that is `*`. No file = no lines. */
function disallowLines(v: unknown): string[] | undefined {
  const text = scalar(v);
  if (text === undefined) return undefined;
  const out: string[] = [];
  let agents: string[] = [];
  let inRules = false;
  for (const line of (text ?? '').split(/\r\n?|\n/)) {
    const m = /^\s*(user-agent|disallow|allow)\s*:\s*(.*)$/i.exec(line.replace(/#.*$/, ''));
    if (!m) continue;
    const value = m[2].trim();
    if (m[1].toLowerCase() === 'user-agent') {
      if (inRules) agents = [];
      inRules = false;
      agents.push(value.toLowerCase());
      continue;
    }
    inRules = true;
    if (m[1].toLowerCase() !== 'disallow' || !value) continue;
    for (const agent of agents.length > 0 ? agents : ['*']) out.push(`Disallow: ${value}${agent === '*' ? '' : ` (${agent})`}`);
  }
  return out;
}

/** True when the robots scanner recorded a failed fetch of a well-known file. */
function fetchFailed(robots: Record<string, unknown> | undefined): boolean {
  return Array.isArray(robots?.fetchFailed) && robots.fetchFailed.length > 0;
}

interface CheckRow { name: string; rating: string; detail: string }

/** SEO or security check rows (`name`, `rating`, `detail`). undefined = not carried; throws on any other shape. */
function checkList(v: unknown): CheckRow[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return v.map((item) => {
    const rec = section(item);
    if (!rec || typeof rec.name !== 'string' || typeof rec.rating !== 'string') throw new TypeError('unexpected shape');
    return { name: rec.name, rating: rec.rating, detail: typeof rec.detail === 'string' ? rec.detail : '' };
  });
}

/** Names in a check list (rows or plain strings), for deciding whether two
 *  scores are comparable. A wrong shape gives no names: the check comparison
 *  itself is what reports it. */
function rowNames(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((item) => {
    const name = typeof item === 'string' ? item : section(item)?.name;
    return typeof name === 'string' ? [name] : [];
  });
}

/** `pageAudits` keyed by route. Throws when it is not a list of records with a `route`. */
function pageMap(v: unknown): Map<string, Record<string, unknown>> {
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  const out = new Map<string, Record<string, unknown>>();
  for (const item of v) {
    const rec = section(item);
    if (!rec || typeof rec.route !== 'string') throw new TypeError('unexpected shape');
    out.set(rec.route, rec);
  }
  return out;
}

/** Correlation findings in the shape the fingerprint needs. Throws on any other shape. */
function findingList(v: unknown): Array<{ type: string; severity: string; domains: string[]; detail: string }> {
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return v.map((item) => {
    const rec = section(item);
    if (!rec || typeof rec.type !== 'string' || typeof rec.severity !== 'string' || typeof rec.detail !== 'string') throw new TypeError('unexpected shape');
    return { type: rec.type, severity: rec.severity, domains: strList(rec.domains) ?? [], detail: rec.detail };
  });
}

/** JSON-LD nodes folded into the two lists diff compares: every non-null `type`, every `sameAs` URL. */
function jsonLdNodes(v: unknown): { types: string[]; sameAs: string[] } | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  const types: string[] = [];
  const sameAs: string[] = [];
  for (const n of v) {
    const node = section(n);
    if (!node) throw new TypeError('unexpected shape');
    const type = scalar(node.type);
    if (type) types.push(type);
    sameAs.push(...(strList(node.sameAs) ?? []));
  }
  return { types, sameAs };
}

/** `exposedIdentifiers` as `<kind> <value>` keys: the source is left out, so the
 *  same mailbox seen in a second place is not a new identifier. */
function identifierKeys(v: unknown): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return v.map((i) => {
    const id = section(i);
    if (!id || typeof id.kind !== 'string' || typeof id.value !== 'string') throw new TypeError('unexpected shape');
    return `${id.kind} ${id.value}`;
  });
}

/** Keys of `exposedIdentifiers` whose every source is the DMARC record. */
function dmarcOnly(v: unknown): string[] {
  const keys = identifierKeys(v) ?? [];
  const fromDmarc = (Array.isArray(v) ? v : []).map((i) => String(section(i)?.source ?? '').startsWith('DNS DMARC'));
  const elsewhere = new Set(keys.filter((_, i) => !fromDmarc[i]));
  return keys.filter((k) => !elsewhere.has(k));
}

/** WHOIS prints `signedDelegation`, RDAP gives `signed`: one state, so a lookup
 *  that falls back from one source to the other does not read as drift. */
function dnssecState(v: string | null | undefined): string | null | undefined {
  if (v == null) return v;
  return /unsigned/i.test(v) ? 'unsigned' : /sign/i.test(v) ? 'signed' : v.trim().toLowerCase();
}

/** Added / removed members of a set field (never index-wise): `<where>: new
 *  <noun>: <value>` / `<where>: removed <noun>: <value>`. Each one counts as
 *  added / removed in the summary. Not compared and not counted when either
 *  snapshot does not carry the field. Returns the entries of the new members. */
function diffSet(
  stats: DiffStats,
  changes: DiffEntry[],
  where: string,
  group: Group,
  type: DiffEntry['type'],
  noun: string,
  a: string[] | undefined,
  b: string[] | undefined,
  domain: string = where,
): DiffEntry[] {
  if (a === undefined || b === undefined) return [];
  count(stats, group);
  const { added, removed } = setDelta(stats.norm, a, b);
  const entries = added.map((v): DiffEntry => ({ type, domain, detail: `${where}: new ${noun}: ${v}` }));
  changes.push(...entries, ...removed.map((v): DiffEntry => ({ type, domain, detail: `${where}: removed ${noun}: ${v}` })));
  stats.added += added.length;
  stats.removed += removed.length;
  return entries;
}

/** HTML comments, compared with every digit run masked (a build number or a
 *  cache timestamp is not drift) and printed cut to 80 characters. */
function diffComments(stats: DiffStats, changes: DiffEntry[], domain: string, a: string[] | undefined, b: string[] | undefined): void {
  if (a === undefined || b === undefined) return;
  count(stats, 'page');
  const key = (s: string): string => s.replace(/\d+/g, '#').replace(/\s+/g, ' ').trim();
  const delta = setDelta(stats.norm, a.map(key), b.map(key));
  const added = new Set(delta.added);
  const removed = new Set(delta.removed);
  const seen = new Set<string>();
  for (const s of b) {
    const k = key(s);
    if (!added.has(k) || seen.has(k)) continue;
    seen.add(k);
    changes.push({ type: 'opsec_change', domain, detail: `${domain}: new HTML comment: ${cut(s.replace(/\s+/g, ' ').trim(), 80)}` });
    stats.added++;
  }
  seen.clear();
  for (const s of a) {
    const k = key(s);
    if (!removed.has(k) || seen.has(k)) continue;
    seen.add(k);
    changes.push({ type: 'opsec_change', domain, detail: `${domain}: removed HTML comment: ${cut(s.replace(/\s+/g, ' ').trim(), 80)}` });
    stats.removed++;
  }
}

/** A changed string-or-null field; null prints as `(none)`. Same both-sides rule as diffSet. */
function diffValue(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  group: Group,
  label: string,
  a: string | null | undefined,
  b: string | null | undefined,
  type: DiffEntry['type'] = 'opsec_change',
): DiffEntry | undefined {
  if (a === undefined || b === undefined) return undefined;
  count(stats, group);
  if (same(stats.norm, a, b)) return undefined;
  const entry: DiffEntry = { type, domain, detail: `${domain}: ${label} ${a ?? '(none)'} → ${b ?? '(none)'}` };
  changes.push(entry);
  return entry;
}

/** `proven`: a drop comes from checks the older snapshot evaluated (see sameBasis). */
function diffScore(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  label: string,
  a: number | null | undefined,
  b: number | null | undefined,
  type: DiffEntry['type'] = 'score_change',
  proven = true,
): void {
  if (a == null || b == null) return;
  count(stats, type === 'page_change' ? 'routes' : 'scores');
  if (a === b) return;
  const entry: DiffEntry = {
    type,
    domain,
    detail: `${domain}: ${label} ${a} → ${b}${b < a ? ' (regressed)' : ' (improved)'}`,
  };
  changes.push(entry);
  grade(entry, a, b, proven, 'score');
}

/**
 * Compare the set of non-good checks by name (`kind` is `SEO` or `security`).
 * Only the failing set is compared (not detail text) so a title that changed
 * wording but stayed "good" doesn't register — while "Open Graph: good →
 * warning" does. A failing check counts as fixed only when `fixedIfAbsent`
 * says so or the second list rates it `good`; the names that fail that test are
 * returned as not evaluated. A check only the second list has is reported; it
 * counts as a regression only when `cleanInA` says the older side looked.
 * `absentInA` says why it did not: `n/a` = the check did not apply there, `skip` =
 * the caller reports the check itself. A check that fails on both sides is named
 * when its rating moved (`warning → bad` is worse).
 */
function diffFailingChecks(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  route: string,
  kind: 'SEO' | 'security',
  checksA: CheckRow[] | undefined,
  checksB: CheckRow[] | undefined,
  type: DiffEntry['type'] = 'score_change',
  fixedIfAbsent: (name: string) => boolean = () => false,
  cleanInA: (name: string) => boolean = () => false,
  absentInA: (name: string) => 'skip' | 'n/a' | undefined = () => undefined,
): string[] {
  if (!checksA || !checksB) return [];
  stats.fields += checksB.length;
  stats.groups.add(type === 'page_change' ? 'routes' : kind === 'SEO' ? 'SEO checks' : 'security checks');
  const failA = new Map(checksA.filter((ch) => rank(ch.rating) < 0).map((ch) => [ch.name, ch]));
  const failB = new Map(checksB.filter((ch) => rank(ch.rating) < 0).map((ch) => [ch.name, ch]));
  const where = `${domain}${route}`;
  const inA = new Set(checksA.map((ch) => ch.name));
  for (const [name, ch] of failB) {
    const before = failA.get(name);
    if (before) {
      const [x, y] = [rank(before.rating), rank(ch.rating)];
      if (x === y) continue;
      const entry: DiffEntry = { type, domain, detail: `${where}: ${kind} check ${y < x ? 'worse' : 'better'} — ${name}: ${before.rating} → ${ch.rating}` };
      changes.push(entry);
      grade(entry, x, y);
      continue;
    }
    const proven = inA.has(name) || cleanInA(name);
    const why = proven ? undefined : absentInA(name);
    if (why === 'skip') continue;
    const entry: DiffEntry = { type, domain, detail: `${where}: ${kind} check now failing — ${name}: ${ch.detail}` };
    changes.push(entry);
    grade(entry, 0, rank(ch.rating), proven, why ?? 'check');
  }
  const notEvaluated: string[] = [];
  const inB = new Set(checksB.map((ch) => ch.name));
  for (const name of failA.keys()) {
    if (failB.has(name)) continue;
    if (inB.has(name) || fixedIfAbsent(name)) changes.push({ type, domain, detail: `${where}: ${kind} check fixed — ${name}` });
    else notEvaluated.push(name);
  }
  return notEvaluated;
}

/** Which snapshot's SEO score covers fewer checks than a full run, when the two
 *  did not consider the same ones; null when the scores are comparable. A check
 *  skipped on purpose (noindex, legal page) counts as considered. */
function partialSeo(a: Record<string, unknown>, b: Record<string, unknown>): 'first' | 'second' | null {
  const considered = (seo: Record<string, unknown>): Set<string> =>
    new Set([...rowNames(seo.checks), ...rowNames(seo.skipped)]);
  const x = considered(a);
  const y = considered(b);
  if (x.size === y.size && [...x].every((name) => y.has(name))) return null;
  const partial = (seo: Record<string, unknown>): boolean => {
    const total = num(seo.total);
    const evaluated = num(seo.evaluated);
    return total != null && evaluated != null && evaluated + rowNames(seo.skipped).length < total;
  };
  return partial(b) ? 'second' : partial(a) ? 'first' : null;
}

/** Email verdict → the marker of a failed lookup behind it. */
const EMAIL_LOOKUPS: Array<[string, (d: Record<string, unknown>) => unknown]> = [
  ['SPF', (d) => d.txtError],
  ['DMARC', (d) => d.dmarcError ?? d.dmarcOrgError],
  ['DKIM', (d) => d.dkimError],
];

/** SPF/DMARC drift between two dns results — only when both snapshots carry the fields. */
function diffEmailAuth(stats: DiffStats, changes: DiffEntry[], domain: string, a: ScanResult['dns'], b: ScanResult['dns']): void {
  const ca = emailAuthChecks(a);
  const cb = emailAuthChecks(b);
  if (!ca || !cb) return;
  stats.fields += cb.length;
  stats.groups.add('email auth');
  for (const after of cb) {
    const before = ca.find((x) => x.name === after.name);
    const error = EMAIL_LOOKUPS.find(([name]) => name === after.name)?.[1];
    if (error && [a, b].some((d) => d && error(d as unknown as Record<string, unknown>) !== undefined)) continue;
    // A verdict that waits for another failed lookup (MX) is unknown, on either side.
    if (before && [before, after].some((x) => x.rating === 'info' && x.detail.startsWith('not evaluated'))) continue;
    if (!before || (before.rating === after.rating && same(stats.norm, before.value, after.value))) continue;
    const entry: DiffEntry = {
      type: 'score_change',
      domain,
      detail: `${domain}: ${after.name} ${before.rating} → ${after.rating} (${before.value} → ${after.value})`,
      severity: after.rating === 'good' || after.rating === 'info' ? undefined : after.rating === 'bad' || after.rating === 'missing' ? 'high' : 'medium',
    };
    changes.push(entry);
    // A weaker DKIM key within one verdict (1536 → 1024 bits) got worse too.
    const smaller = after.name === 'DKIM' && before.rating === after.rating && weakerKey(a?.dkim, b?.dkim);
    grade(entry, rank(before.rating), smaller ? rank(before.rating) - 1 : rank(after.rating));
  }
}

/** DKIM selector → RSA key size; a key without one is left out. The size is read
 *  from the record when the JSON is older than `keyBits`. */
function dkimBits(v: unknown): Map<string, number> | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return new Map(v.flatMap((item): Array<[string, number]> => {
    const rec = section(item);
    if (!rec || typeof rec.selector !== 'string' || typeof rec.raw !== 'string') throw new TypeError('unexpected shape');
    const bits = num(rec.keyBits) ?? dkimKeyBits(rec.raw);
    return bits === null ? [] : [[rec.selector, bits]];
  }));
}

function weakerKey(a: unknown, b: unknown): boolean {
  const before = dkimBits(a);
  return [...(dkimBits(b) ?? [])].some(([selector, bits]) => bits < (before?.get(selector) ?? 0));
}

/** HTTPS (TYPE65) records as `1 . alpn=h3,h2 ech`. The address hints are left out: they repeat the A records. */
function httpsRecords(v: unknown): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return v.map((item) => {
    const rec = section(item);
    if (!rec || typeof rec.priority !== 'number' || typeof rec.target !== 'string') throw new TypeError('unexpected shape');
    const alpn = strList(rec.alpn) ?? [];
    return `${rec.priority} ${rec.target.toLowerCase()}${alpn.length > 0 ? ` alpn=${alpn.join(',')}` : ''}${rec.ech ? ' ech' : ''}`;
  });
}

/** A scan record: an object that names its domain. */
function isScan(v: unknown): boolean {
  return typeof section(v)?.domain === 'string';
}

/** Read one input file and work out which peep output it is. Every input diff
 *  cannot use is a usage error (exit 64): a file that cannot be read, one that is
 *  not JSON (both exit 1 before 0.9.0), and JSON of no shape peep writes. */
function loadFile(filePath: string): DiffInput {
  const fullPath = resolve(process.cwd(), filePath);
  let raw: string;
  let parsed: unknown;
  try {
    raw = readFileSync(fullPath, 'utf-8');
  } catch (e) {
    // `ENOENT: no such file or directory, open '/abs/path'`: the path is named already.
    throw new UsageError(`cannot read ${filePath}: ${(e as Error).message.replace(/, \w+(?: '.*')?$/s, '')}`);
  }
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    throw new UsageError(`${filePath} is not a JSON file: ${(e as Error).message.replace(/\s+/g, ' ')}`);
  }
  const refuse = (): never => {
    throw new UsageError(`${filePath}: not a peep JSON file — expected the -j output of scan, fleet, check or correlate, or a "report --out <file>.json" file`);
  };
  const scans = (v: unknown[]): ScanResult[] => (v.every(isScan) ? (v as ScanResult[]) : refuse());

  // Bare array of scan results
  if (Array.isArray(parsed)) return { scans: scans(parsed) };
  const rec = section(parsed);
  if (!rec) return refuse();
  if (Array.isArray(rec.scans)) {
    // Full report: { scans, correlation }
    return { scans: scans(rec.scans), ...(section(rec.correlation) ? { correlation: rec.correlation as CorrelationReport } : {}) };
  }
  if (isScan(rec.scanResult)) {
    // check -j: { domain, passed, failures, notes, scanResult }
    return { scans: [rec.scanResult as ScanResult] };
  }
  if (Array.isArray(rec.results)) {
    // scanEnvelope/fleetEnvelope: { results, findings } or { results, check, findings }
    return { scans: scans(rec.results) };
  }
  if (Array.isArray(rec.findings) && Array.isArray(rec.domains)) {
    // Correlation report only
    return { correlation: parsed as CorrelationReport };
  }
  if (isScan(rec)) {
    // Single scan result
    return { scans: [parsed as ScanResult] };
  }
  return refuse();
}

export async function cmdDiff(
  file1: string,
  file2: string,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const format = flags.format === 'json' || flags.j === true ? 'json' : 'text';
  const failOnRegression = flags['fail-on-regression'] === true;
  const wanted = parsePairs(flags.pair);

  if (!file1 || !file2) {
    console.error('Usage: peep diff <file1.json> <file2.json>');
    process.exit(EXIT_USAGE);
  }

  const a = loadFile(file1);
  const b = loadFile(file2);
  const pairs = resolvePairs(wanted, a, b, file1, file2);
  const report = buildDiff(a, b, file1, file2, pairs);

  if (format === 'json') console.log(JSON.stringify(report, null, 2));
  else printReport(report);

  if (failOnRegression) {
    // stdout holds the JSON document with -j: the note goes to stderr there.
    const note = format === 'json' ? console.error : console.log;
    const checks = unprovenRegressions(report.changes, 'check').length;
    const notApplied = unprovenRegressions(report.changes, 'n/a').length;
    const scores = unprovenRegressions(report.changes, 'score').length;
    if (checks > 0) note(`  not counted: ${checks} check(s) the older file did not evaluate`);
    if (notApplied > 0) note(`  not counted: ${notApplied} check(s) that did not apply in the older file`);
    if (scores > 0) note(`  not counted: ${scores} score drop(s) over a different set of checks`);
  }

  if (format === 'text' && pairs.length === 0) {
    const [only1, only2] = [a, b].map((input) => [...new Set((input.scans ?? []).map((s) => s.domain))]);
    if (only1.length === 1 && only2.length === 1 && only1[0] !== only2[0]) {
      console.log(`  hint: to compare the two as one site, add --pair ${only1[0]}=${only2[0]}`);
    }
  }

  if (failOnRegression) {
    // Said on stderr whatever the verdict: a passing gate must not read as "all of it passed".
    const names = unseen.get(report) ?? [];
    if (names.length > 0 && report.compared?.fields !== 0) console.error(`Note: --fail-on-regression did not see ${names.join(', ')} (not compared)`);
    const n = report.regressions ?? 0;
    if (n > 0) {
      console.error(`Exit code 1: ${n} regression(s)`);
      process.exitCode = 1; // not process.exit(): a piped JSON document must drain first
    } else if (report.compared?.fields === 0) {
      // Fail closed: a gate that judged nothing has not passed.
      console.error('Exit code 1: nothing was compared');
      process.exitCode = 1;
    }
  }
}

function printReport(report: DiffReport): void {
  const { fileA: file1, fileB: file2, changes, summary } = report;

  // Text output
  console.log(`\n${c('bold', 'PEEP Diff Report')}`);
  console.log(`  ${file1}  →  ${file2}`);
  for (const p of report.pairs ?? []) console.log(`  ${p.a} ↔ ${p.b}`);
  console.log(`  ${changes.length} change(s): +${summary.added} added, -${summary.removed} removed, ~${summary.changed} changed\n`);

  const skipped = report.compared?.skipped ?? [];
  const notCompared = report.compared?.notCompared ?? [];
  for (const s of skipped) console.log(c('yellow', `  skipped: ${s} (unexpected shape)`));
  for (const s of notCompared) console.log(c('yellow', `  not compared: ${s}`));
  if (skipped.length + notCompared.length > 0) console.log('');

  const groups = report.compared?.groups ?? [];
  const comparedFooter = report.compared
    ? `  compared: ${groups.length > 0 ? groups.join(', ') : 'nothing'} — ignored ${report.compared.ignored.length} volatile (${report.compared.ignored.join(', ')})`
    : '';

  if (changes.length === 0) {
    const gaps = [
      ...(skipped.length > 0 ? [`${skipped.length} field(s) skipped`] : []),
      ...(notCompared.length > 0 ? [`${notCompared.length} not compared`] : []),
    ];
    console.log(gaps.length > 0
      ? c('yellow', `  No differences in the compared fields — ${gaps.join(', ')}.`)
      : c('green', '  No differences found.'));
    if (comparedFooter) console.log(c('dim', comparedFooter));
    return;
  }

  // Group by type
  const newFindings = changes.filter((ch) => ch.type === 'new_finding');
  const resolved = changes.filter((ch) => ch.type === 'resolved_finding');
  const domainChanges = changes.filter((ch) => ch.type === 'new_domain' || ch.type === 'removed_domain');
  const other = changes.filter((ch) => CHANGE_TYPES.has(ch.type));

  if (newFindings.length > 0) {
    console.log(c('red', `  New Findings (${newFindings.length})`));
    for (const ch of newFindings) {
      console.log(`    ${ch.detail}`);
    }
    console.log('');
  }

  if (resolved.length > 0) {
    console.log(c('green', `  Resolved Findings (${resolved.length})`));
    for (const ch of resolved) {
      console.log(`    ${ch.detail}`);
    }
    console.log('');
  }

  if (domainChanges.length > 0) {
    console.log(c('cyan', `  Domain Changes (${domainChanges.length})`));
    for (const ch of domainChanges) {
      console.log(`    ${ch.detail}`);
    }
    console.log('');
  }

  if (other.length > 0) {
    console.log(c('yellow', `  Other Changes (${other.length})`));
    for (const ch of other) {
      console.log(`    ${ch.detail}`);
    }
    console.log('');
  }

  if (comparedFooter) console.log(c('dim', comparedFooter));
}
