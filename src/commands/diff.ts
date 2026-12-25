import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { ScanResult, CorrelationReport, DiffReport, DiffEntry, Severity } from '../types.js';
import { c, emailAuthChecks } from '../utils.js';
import { EXIT_USAGE, UsageError } from '../cli.js';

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
  'tls', 'robots', 'assets', 'tech', 'routes', 'correlation findings',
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
interface DiffStats { fields: number; added: number; removed: number; groups: Set<Group> }

export interface DiffInput {
  // Could be a single scan, array of scans, or a correlation report
  scans?: ScanResult[];
  correlation?: CorrelationReport;
  // Or a flat scan result
  domain?: string;
}

/** Compare two loaded inputs into a DiffReport. Pure (no I/O) so it can be unit-tested. */
export function buildDiff(a: DiffInput, b: DiffInput, fileA: string, fileB: string): DiffReport {
  const changes: DiffEntry[] = [];
  const stats: DiffStats = { fields: 0, added: 0, removed: 0, groups: new Set() };
  const skipped: string[] = [];
  const notCompared: string[] = [];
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
  if (unscanned) notCompared.push(`scans (absent in the ${unscanned} file)`);

  // New domains
  for (const d of unscanned ? [] : domainsB) {
    if (!domainsA.has(d)) {
      changes.push({ type: 'new_domain', domain: d, detail: `New domain: ${d}` });
    }
  }

  // Removed domains
  for (const d of unscanned ? [] : domainsA) {
    if (!domainsB.has(d)) {
      changes.push({ type: 'removed_domain', domain: d, detail: `Removed domain: ${d}` });
    }
  }

  // Per-domain diffs
  for (const domain of domainsB) {
    if (!domainsA.has(domain)) continue;
    const sa = mapA.get(domain)!;
    const sb = mapB.get(domain)!;
    const A = sectionsOf(sa);
    const B = sectionsOf(sb);
    const run = (field: string, fn: () => void): boolean => guarded(changes, stats, skipped, domain, field, fn);
    const val = (group: Group, field: string, label: string, x: unknown, y: unknown, norm: (v: unknown) => string | null | undefined = scalar, type: DiffEntry['type'] = 'opsec_change'): void => {
      run(field, () => diffValue(stats, changes, domain, group, label, norm(x), norm(y), type));
    };
    const list = (group: Group, field: string, label: string, x: unknown, y: unknown, norm: (v: unknown) => string[] | undefined = strList): void => {
      run(field, () => diffSet(stats, changes, domain, group, 'opsec_change', label, norm(x), norm(y)));
    };

    // A section (or the --pages audits) that only one snapshot carries: named, never compared.
    const pagesCarried = { a: sa.pageAudits !== undefined, b: sb.pageAudits !== undefined };
    const absentIn = (mine: Sections, other: Sections, minePages: boolean, otherPages: boolean): string[] => [
      ...SECTIONS.filter((s) => !mine[s] && other[s]),
      ...(!minePages && otherPages ? ['pageAudits'] : []),
    ];
    const absentA = absentIn(A, B, pagesCarried.a, pagesCarried.b);
    const absentB = absentIn(B, A, pagesCarried.b, pagesCarried.a);
    if (absentA.length > 0) notCompared.push(`${domain}: ${absentA.join(', ')} (absent in the first file)`);
    if (absentB.length > 0) notCompared.push(`${domain}: ${absentB.join(', ')} (absent in the second file)`);

    // noindex change — isNoindex is derived from the page and its headers, so it
    // means something only when the snapshot fetched them (or, as in a bare
    // record, when neither did).
    if (Boolean(A.http || A.html) === Boolean(B.http || B.html)) {
      count(stats, 'index state');
      if (sa.isNoindex !== sb.isNoindex) {
        if (sa.isNoindex && !sb.isNoindex) {
          changes.push({ type: 'noindex_change', domain, detail: `${domain}: NOINDEX → LIVE (now indexable)` });
        } else {
          changes.push({ type: 'noindex_change', domain, detail: `${domain}: LIVE → NOINDEX (now blocked)` });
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
    val('content', 'content.isAdult', 'content rating', A.content?.isAdult, B.content?.isAdult, adultFlag);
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
    run('verification tokens', () => {
      if (!A.dns || !B.dns) return;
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
    else run('dns.spf/dns.dmarc', () => diffEmailAuth(stats, changes, domain, sa.dns, sb.dns));

    // Score drift (security headers, SEO) — the deploy-to-deploy regressions a
    // baseline exists to catch. Volatile fields (timestamps, timing, asset
    // hashes of per-build chunks) are deliberately never compared.
    // A score over a different set of checks is not a regression or an
    // improvement, and a check the newer snapshot did not evaluate is not fixed.
    const partialScores: Array<[string, 'first' | 'second']> = [];
    run('security.score', () => {
      const x = num(A.security?.score);
      const y = num(B.security?.score);
      if (x == null || y == null) return;
      // security.txt is scored only when its fetch got an answer.
      const rowA = rowNames(A.security?.headers).includes('security.txt');
      const rowB = rowNames(B.security?.headers).includes('security.txt');
      if (rowA !== rowB) partialScores.push(['security score', rowA ? 'second' : 'first']);
      else diffScore(stats, changes, domain, 'security score', x, y);
    });
    run('seo.score', () => {
      const x = num(A.seo?.score);
      const y = num(B.seo?.score);
      if (x == null || y == null) return;
      const side = partialSeo(A.seo!, B.seo!);
      if (side) partialScores.push(['SEO score', side]);
      else diffScore(stats, changes, domain, 'SEO score', x, y);
    });
    const unevaluated: string[] = [];
    run('seo.checks', () => {
      const names = diffFailingChecks(stats, changes, domain, '', 'SEO', checkList(A.seo?.checks), checkList(B.seo?.checks));
      if (names.length > 0) unevaluated.push(`SEO checks ${names.join(', ')}`);
    });
    run('security.headers', () => {
      const checksB = checkList(B.security?.headers);
      // Rows the security scanner writes only when it has something to report:
      // absence means fixed, provided the snapshot had what the row is read from.
      const noCsp = checksB?.some((ch) => ch.name === 'Content-Security-Policy' && ch.rating === 'missing');
      const clean: Record<string, boolean> = {
        'Access-Control-Allow-Origin': true,
        'HTML comments': Boolean(B.html),
        'CSP script allowlist': Boolean(B.html) && !noCsp,
      };
      const names = diffFailingChecks(stats, changes, domain, '', 'security', checkList(A.security?.headers), checksB, 'score_change', (name) => clean[name] === true);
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
        if (ta !== tb) changes.push({ type: 'page_change', domain, detail: `${domain}: title ${ta == null ? '(none)' : `"${ta}"`} → ${tb == null ? '(none)' : `"${tb}"`}` });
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
    list('identity', 'html.emails', 'exposed email', A.html?.emails, B.html?.emails);
    list('identity', 'html.formEndpoints', 'form endpoint', A.html?.formEndpoints, B.html?.formEndpoints);
    // exposedIdentifiers is derived from dns, html and robots: when one snapshot
    // lacks one of those sections, a missing identifier is "not looked for".
    if ((['dns', 'html', 'robots'] as const).every((s) => Boolean(A[s]) === Boolean(B[s]))) {
      list('identity', 'exposedIdentifiers', 'exposed identifier', sa.exposedIdentifiers, sb.exposedIdentifiers, identifierKeys);
    }
    val('assets', 'assets.faviconHash', 'favicon hash', A.assets?.faviconHash, B.assets?.faviconHash);
    list('dns', 'dns.caa', 'CAA record', A.dns?.caa, B.dns?.caa);
    val('whois', 'whois.dnssec', 'DNSSEC', A.whois?.dnssec, B.whois?.dnssec, (v) => dnssecState(scalar(v)));
    val('whois', 'whois.registrantOrg', 'WHOIS registrant', A.whois?.registrantOrg, B.whois?.registrantOrg);
    val('tls', 'tls.issuer', 'TLS issuer', A.tls?.issuer, B.tls?.issuer);
    list('tls', 'tls.san', 'TLS SAN', A.tls?.san, B.tls?.san);

    // Deploy surface: what the root answers and where it sends the visitor.
    val('http', 'http.statusCode', 'HTTP status', A.http?.statusCode, B.http?.statusCode, text);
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
    list('dns', 'dns.mx', 'MX record', A.dns?.mx, B.dns?.mx, mxList);
    list('dns', 'dns.a', 'A record', A.dns?.a, B.dns?.a);
    list('dns', 'dns.txt', 'TXT record', A.dns?.txt, B.dns?.txt);
    val('whois', 'whois.registrar', 'WHOIS registrar', A.whois?.registrar, B.whois?.registrar);
    val('whois', 'whois.createdDate', 'WHOIS created', A.whois?.createdDate, B.whois?.createdDate);
    list('whois', 'whois.nameservers', 'WHOIS nameserver', A.whois?.nameservers, B.whois?.nameservers, lowerList);

    // robots.txt, ads.txt, security.txt. A failed fetch means "unknown", so
    // nothing here is compared when either snapshot recorded one.
    const failedA = fetchFailed(A.robots);
    const failedB = fetchFailed(B.robots);
    if (A.robots && B.robots && (failedA || failedB)) {
      notCompared.push(`${domain}: robots (a well-known file could not be fetched in the ${failedA ? 'first' : 'second'} file)`);
    } else {
      val('robots', 'robots.robotsTxtHash', 'robots.txt hash', A.robots?.robotsTxtHash, B.robots?.robotsTxtHash);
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
    list('page', 'html.scriptSources', 'third-party script origin', A.html?.scriptSources, B.html?.scriptSources, (v) => thirdPartyOrigins(v, domain));
    for (const key of ['twitter:site', 'twitter:creator']) {
      val('identity', 'html.twitterCards', key, cardValue(A.html?.twitterCards, key), cardValue(B.html?.twitterCards, key));
    }
    val('assets', 'assets.faviconUrl', 'favicon URL', A.assets?.faviconUrl, B.assets?.faviconUrl);
    list('assets', 'assets.ogImages', 'OG image', A.assets?.ogImages, B.assets?.ogImages);
    list('assets', 'assets.fontSources', 'font source', A.assets?.fontSources, B.assets?.fontSources);
    list('assets', 'assets.fontFamilies', 'font family', A.assets?.fontFamilies, B.assets?.fontFamilies);
    list('tech', 'tech.technologies', 'technology', A.tech?.technologies, B.tech?.technologies, namesOf('name'));

    // Per-page audits (--pages routes): a page that lost its og:image or
    // flipped to noindex between deploys shows up here. Compared only when
    // both snapshots carry `pageAudits` (a scan without --pages has none).
    if (pagesCarried.a && pagesCarried.b) {
      let pagesA = new Map<string, Record<string, unknown>>();
      let pagesB = new Map<string, Record<string, unknown>>();
      if (run('pageAudits', () => { pagesA = pageMap(sa.pageAudits); pagesB = pageMap(sb.pageAudits); })) {
        stats.groups.add('routes');
        for (const [route, pb] of pagesB) {
          const pa = pagesA.get(route);
          if (!pa) { changes.push({ type: 'page_change', domain, detail: `${domain}${route}: route added` }); routesAdded++; continue; }
          run(`pageAudits ${route}`, () => {
            stats.fields += 4; // ok, isNoindex, canonicalUrl, title
            const where = `${domain}${route}`;
            if (Boolean(pa.ok) !== Boolean(pb.ok)) {
              changes.push({ type: 'page_change', domain, detail: `${where}: ${pa.ok ? 'OK' : 'unreachable'} → ${pb.ok ? 'OK' : `unreachable (HTTP ${text(pb.statusCode) ?? '?'})`}` });
              return;
            }
            if (Boolean(pa.isNoindex) !== Boolean(pb.isNoindex)) {
              changes.push({ type: 'page_change', domain, detail: `${where}: ${pa.isNoindex ? 'NOINDEX → indexable' : 'indexable → NOINDEX'}` });
            }
            const ca = scalar(pa.canonicalUrl) ?? null;
            const cb = scalar(pb.canonicalUrl) ?? null;
            if (ca !== cb) changes.push({ type: 'page_change', domain, detail: `${where}: canonical ${ca ?? '(none)'} → ${cb ?? '(none)'}` });
            const ta = scalar(pa.title) ?? null;
            const tb = scalar(pb.title) ?? null;
            if (ta !== tb) changes.push({ type: 'page_change', domain, detail: `${where}: title ${ta == null ? '(none)' : `"${ta}"`} → ${tb == null ? '(none)' : `"${tb}"`}` });
            // `seoIssues` lists failing checks only, so what the newer audit did
            // not evaluate has to be worked out: nothing on a page that was not
            // audited, not the noindex-skipped checks, not the robots.txt ones
            // without a robots scan.
            const lostRobots = Boolean(A.robots) && !B.robots;
            if (Boolean(A.robots) === Boolean(B.robots)) diffScore(stats, changes, domain, `${route} SEO score`, num(pa.seoScore), num(pb.seoScore), 'page_change');
            const evaluated = (name: string): boolean => pb.seoScore !== null
              && !(pb.isNoindex && !pa.isNoindex && NOINDEX_SKIPPED.includes(name))
              && !(lostRobots && ROBOTS_CHECKS.includes(name));
            const names = diffFailingChecks(stats, changes, domain, route, 'SEO', checkList(pa.seoIssues), checkList(pb.seoIssues), 'page_change', evaluated);
            if (names.length > 0) notCompared.push(`${where}: SEO checks ${names.join(', ')} (not evaluated in the second file)`);
            diffSet(stats, changes, where, 'routes', 'page_change', 'form endpoint', strList(pa.formEndpoints), strList(pb.formEndpoints), domain);
          });
        }
        for (const route of pagesA.keys()) if (!pagesB.has(route)) { changes.push({ type: 'page_change', domain, detail: `${domain}${route}: route removed` }); routesRemoved++; }
      }
    }
  }

  // Correlation findings diff — only when both inputs carry an evaluated
  // correlation. A scan file has none, and a skipped one compared nothing.
  const usable = (r: CorrelationReport | undefined): boolean => Boolean(r) && !r!.skipped;
  if (usable(a.correlation) && usable(b.correlation)) {
    guarded(changes, stats, skipped, 'correlation', 'findings', () => {
      const findingsA = findingList(a.correlation!.findings);
      const findingsB = findingList(b.correlation!.findings);
      count(stats, 'correlation findings');

      const fingerprintFinding = (f: { type: string; domains: string[]; detail: string }) =>
        `${f.type}:${[...f.domains].sort().join(',')}:${f.detail}`;

      const setA = new Set(findingsA.map(fingerprintFinding));
      const setB = new Set(findingsB.map(fingerprintFinding));

      for (const f of findingsB) {
        if (!setA.has(fingerprintFinding(f))) {
          changes.push({
            type: 'new_finding',
            detail: `NEW: [${f.severity.toUpperCase()}] ${f.detail} (${f.domains.join(', ')})`,
            severity: f.severity as Severity,
          });
        }
      }

      for (const f of findingsA) {
        if (!setB.has(fingerprintFinding(f))) {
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
  }

  const added = changes.filter((ch) => ch.type === 'new_domain' || ch.type === 'new_finding').length + routesAdded + stats.added;
  const removed = changes.filter((ch) => ch.type === 'removed_domain' || ch.type === 'resolved_finding').length + routesRemoved + stats.removed;
  const summary = { added, removed, changed: changes.length - added - removed };

  return {
    fileA, fileB, timestamp: new Date().toISOString(), changes, summary,
    compared: { fields: stats.fields, groups: GROUPS.filter((g) => stats.groups.has(g)), ignored: VOLATILE_FIELDS, skipped, notCompared },
  };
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

/** True when the robots scanner recorded a failed fetch of a well-known file. */
function fetchFailed(robots: Record<string, unknown> | undefined): boolean {
  return Array.isArray(robots?.fetchFailed) && robots.fetchFailed.length > 0;
}

/** SEO or security check rows (`name`, `rating`, `detail`). undefined = not carried; throws on any other shape. */
function checkList(v: unknown): Array<{ name: string; rating: string; detail: string }> | undefined {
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

/** WHOIS prints `signedDelegation`, RDAP gives `signed`: one state, so a lookup
 *  that falls back from one source to the other does not read as drift. */
function dnssecState(v: string | null | undefined): string | null | undefined {
  if (v == null) return v;
  return /unsigned/i.test(v) ? 'unsigned' : /sign/i.test(v) ? 'signed' : v.trim().toLowerCase();
}

/** Added / removed members of a set field (never index-wise): `<where>: new
 *  <noun>: <value>` / `<where>: removed <noun>: <value>`. Each one counts as
 *  added / removed in the summary. Not compared and not counted when either
 *  snapshot does not carry the field. */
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
): void {
  if (a === undefined || b === undefined) return;
  count(stats, group);
  const setA = new Set(a);
  const setB = new Set(b);
  for (const v of setB) if (!setA.has(v)) { changes.push({ type, domain, detail: `${where}: new ${noun}: ${v}` }); stats.added++; }
  for (const v of setA) if (!setB.has(v)) { changes.push({ type, domain, detail: `${where}: removed ${noun}: ${v}` }); stats.removed++; }
}

/** HTML comments, compared with every digit run masked (a build number or a
 *  cache timestamp is not drift) and printed cut to 80 characters. */
function diffComments(stats: DiffStats, changes: DiffEntry[], domain: string, a: string[] | undefined, b: string[] | undefined): void {
  if (a === undefined || b === undefined) return;
  count(stats, 'page');
  const key = (s: string): string => s.replace(/\d+/g, '#').replace(/\s+/g, ' ').trim();
  const keysA = new Set(a.map(key));
  const keysB = new Set(b.map(key));
  const seen = new Set<string>();
  for (const s of b) {
    const k = key(s);
    if (keysA.has(k) || seen.has(k)) continue;
    seen.add(k);
    changes.push({ type: 'opsec_change', domain, detail: `${domain}: new HTML comment: ${cut(s.replace(/\s+/g, ' ').trim(), 80)}` });
    stats.added++;
  }
  seen.clear();
  for (const s of a) {
    const k = key(s);
    if (keysB.has(k) || seen.has(k)) continue;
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
): void {
  if (a === undefined || b === undefined) return;
  count(stats, group);
  if (a === b) return;
  changes.push({ type, domain, detail: `${domain}: ${label} ${a ?? '(none)'} → ${b ?? '(none)'}` });
}

function diffScore(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  label: string,
  a: number | null | undefined,
  b: number | null | undefined,
  type: DiffEntry['type'] = 'score_change',
): void {
  if (a == null || b == null) return;
  count(stats, type === 'page_change' ? 'routes' : 'scores');
  if (a === b) return;
  changes.push({
    type,
    domain,
    detail: `${domain}: ${label} ${a} → ${b}${b < a ? ' (regressed)' : ' (improved)'}`,
  });
}

/**
 * Compare the set of non-good checks by name (`kind` is `SEO` or `security`).
 * Only the failing set is compared (not detail text) so a title that changed
 * wording but stayed "good" doesn't register — while "Open Graph: good →
 * warning" does. A failing check counts as fixed only when `fixedIfAbsent`
 * says so or the second list rates it `good`; the names that fail that test are
 * returned as not evaluated. A check only the second list has is reported.
 */
function diffFailingChecks(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  route: string,
  kind: 'SEO' | 'security',
  checksA: Array<{ name: string; rating: string; detail: string }> | undefined,
  checksB: Array<{ name: string; rating: string; detail: string }> | undefined,
  type: DiffEntry['type'] = 'score_change',
  fixedIfAbsent: (name: string) => boolean = () => false,
): string[] {
  if (!checksA || !checksB) return [];
  stats.fields += checksB.length;
  stats.groups.add(type === 'page_change' ? 'routes' : kind === 'SEO' ? 'SEO checks' : 'security checks');
  const failA = new Map(checksA.filter((ch) => ch.rating !== 'good').map((ch) => [ch.name, ch]));
  const failB = new Map(checksB.filter((ch) => ch.rating !== 'good').map((ch) => [ch.name, ch]));
  const where = `${domain}${route}`;
  for (const [name, ch] of failB) {
    if (!failA.has(name)) changes.push({ type, domain, detail: `${where}: ${kind} check now failing — ${name}: ${ch.detail}` });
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

/** SPF/DMARC drift between two dns results — only when both snapshots carry the fields. */
function diffEmailAuth(stats: DiffStats, changes: DiffEntry[], domain: string, a: ScanResult['dns'], b: ScanResult['dns']): void {
  const ca = emailAuthChecks(a);
  const cb = emailAuthChecks(b);
  if (!ca || !cb) return;
  stats.fields += cb.length;
  stats.groups.add('email auth');
  for (const after of cb) {
    const before = ca.find((x) => x.name === after.name);
    if (!before || (before.rating === after.rating && before.value === after.value)) continue;
    changes.push({
      type: 'score_change',
      domain,
      detail: `${domain}: ${after.name} ${before.rating} → ${after.rating} (${before.value} → ${after.value})`,
      severity: after.rating === 'good' || after.rating === 'info' ? undefined : after.rating === 'bad' || after.rating === 'missing' ? 'high' : 'medium',
    });
  }
}

/** A scan record: an object that names its domain. */
function isScan(v: unknown): boolean {
  return typeof section(v)?.domain === 'string';
}

/** Read one input file and work out which peep output it is. A file that is
 *  valid JSON but none of the shapes peep writes is a usage error (exit 64);
 *  an unreadable file or broken JSON throws as before (exit 1 in cmdDiff). */
function loadFile(filePath: string): DiffInput {
  const fullPath = resolve(process.cwd(), filePath);
  const raw = readFileSync(fullPath, 'utf-8');
  const parsed: unknown = JSON.parse(raw);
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

  if (!file1 || !file2) {
    console.error('Usage: peep diff <file1.json> <file2.json>');
    process.exit(EXIT_USAGE);
  }

  let a: DiffInput;
  let b: DiffInput;

  try {
    a = loadFile(file1);
  } catch (e) {
    if (e instanceof UsageError) throw e;
    console.error(`Failed to read ${file1}: ${(e as Error).message}`);
    process.exit(1);
  }

  try {
    b = loadFile(file2);
  } catch (e) {
    if (e instanceof UsageError) throw e;
    console.error(`Failed to read ${file2}: ${(e as Error).message}`);
    process.exit(1);
  }

  const report = buildDiff(a, b, file1, file2);
  const { changes, summary } = report;

  if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  // Text output
  console.log(`\n${c('bold', 'PEEP Diff Report')}`);
  console.log(`  ${file1}  →  ${file2}`);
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
