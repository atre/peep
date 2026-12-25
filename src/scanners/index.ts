import { readCapped } from '../fetch-guard.js';
import { scanDns } from './dns.js';
import { scanHttp, buildRequestHeaders, HttpTimeoutError } from './http.js';
import { scanTls } from './tls.js';
import { scanWhois } from './whois.js';
import { scanHtml, extractTags, hasRel } from './html.js';
import { extractJsonLdShapes } from '../correlation/shapes.js';
import { scanAnalytics, mergeAnalytics } from './analytics.js';
import { scanAssets } from './assets.js';
import { scanRobotsDetailed } from './robots.js';
import { scanContent } from './content.js';
import { scanSecurity, annotateHostDefaults } from './security.js';
import { findMixedContent, addPageMixedContent } from './mixed-content.js';
import { readPageScripts } from './security-rows.js';
import { scanSeo, pagePathKey, rescoreWithLanguages, type SeoInput } from './seo.js';
import { SiteChecks } from './site-checks.js';
import { softNotFoundFindings } from './soft-404.js';
import { jsonLdIdFindings } from './jsonld.js';
import { scanTech } from './tech.js';
import type { ScanResult, ScanningConfig, RobotsResult, PageAudit, HreflangAlternate, AnalyticsResult, HtmlResult } from '../types.js';
import { collectExposedIdentifiers, emailAuthChecks, emailLookupError, hasNoRegistrableDomain, EXPLICIT_HTTP_TARGET_SKIP_REASON, IP_LITERAL_SKIP_REASON, isIpLiteralDomain, isLocalTarget, rebaseToTarget, origin, DEFAULT_PAGES_LIMIT, routeMatchesGlob, isRootAudit } from '../utils.js';
import { mapConcurrent } from '../concurrency.js';
import { loadHeadersFile, overlayHeaders } from '../headers-file.js';
import { noindexSource } from '../indexability.js';
import { toFindings } from '../findings.js';
import { PEEP_VERSION } from '../version.js';

export interface ScanOptions {
  config: ScanningConfig;
  adultScoreThreshold?: number;
  skipWhois?: boolean;
  skipAssets?: boolean;
  only?: string[];
  /** Fetch top N pages from sitemap and merge form endpoints + analytics */
  pages?: number;
  /** Explicit routes (e.g. ["/de", "/fr"]) to audit for SEO/hreflang per page. */
  pageRoutes?: string[];
  /** `--pages all`: audit every HTML page the sitemap lists (index → children), as pageRoutes. */
  allPages?: boolean;
  /** Cap for allPages routes; default DEFAULT_PAGES_LIMIT. */
  pagesLimit?: number;
  expectHreflang?: Array<{ glob: string; value: 'none' }>;
  /** The deploy gate: fetch the root whatever `--only` selected, keep `result.http`
   *  (the root status) and judge `isNoindex` from the X-Robots-Tag header and the
   *  robots meta. No other scanner result appears, and scoring still sees the http
   *  result only when http was selected, so no SEO score changes. */
  retainHttp?: boolean;
  /** Ask for the og:image even with `skipAssets`: for a caller that skips assets on its own account, not on the user's. */
  probeOgImage?: boolean;
}

export const KNOWN_SCANNERS = ['dns', 'http', 'tls', 'whois', 'html', 'analytics', 'assets', 'robots', 'content', 'security', 'tech'] as const;

/**
 * Derived scanners are addressable via --only but own no scanner of their own —
 * they are scores computed over other scanners' output. Selecting one runs its
 * source scanners and then the derivation. `security` is NOT here: it is a
 * first-class scanner already in KNOWN_SCANNERS.
 */
export const DERIVED_SCANNERS: Record<string, readonly string[]> = {
  seo: ['html', 'robots', 'http'],
};

/** Every name that --only accepts: real scanners plus derived scores. */
export const SELECTABLE_SCANNERS: string[] = [...KNOWN_SCANNERS, ...Object.keys(DERIVED_SCANNERS)];

/** `noindex`, or `none` (= noindex, nofollow) as a directive of its own, also
 *  behind a user-agent prefix (`googlebot: none`). The value of a `max-*`
 *  directive (`max-image-preview:none`) is not one. */
export function containsNoindex(value: string | null | undefined): boolean {
  if (!value) return false;
  return /noindex/i.test(value)
    || value.split(',').some((d) => /^\s*(?:(?!max-)[\w-]+\s*:\s*)?none\s*$/i.test(d));
}

/** Hostname of an absolute URL; undefined for a relative, missing or unparsable one. */
function hostOf(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  try { return new URL(url).hostname; } catch { return undefined; }
}

export function validateScannerNames(names: string[]): string[] {
  const known = new Set<string>(SELECTABLE_SCANNERS);
  return names.filter((n) => !known.has(n));
}

/**
 * Expand derived scanner names (e.g. 'seo') into the underlying source scanners
 * that must run, preserving the original selections. Unknown names pass through
 * unchanged (validateScannerNames surfaces those separately).
 */
export function expandScanners(only: string[]): string[] {
  const out = new Set<string>();
  for (const name of only) {
    out.add(name);
    const deps = DERIVED_SCANNERS[name];
    if (deps) for (const d of deps) out.add(d);
  }
  return [...out];
}

/** Suffix for an http timeout when the TLS scanner completed a handshake with
 *  the same https host:port in this scan — the host is up at the TLS layer but
 *  never answered HTTP. '' when TLS failed/didn't run or the request that hung
 *  was on another host or scheme (e.g. after a redirect). */
export function tlsHandshakeNote(timedOutUrl: string, domain: string, tlsOk: boolean): string {
  if (!tlsOk) return '';
  try {
    const hung = new URL(timedOutUrl);
    if (hung.protocol !== 'https:' || hung.host !== new URL(`https://${domain}`).host) return '';
  } catch {
    return '';
  }
  return ' — TLS handshake OK, no HTTP response';
}

export async function scanDomain(domain: string, opts: ScanOptions): Promise<ScanResult> {
  const start = Date.now();
  const result: ScanResult = {
    domain,
    url: `${opts.config.scheme ?? 'https'}://${domain}`,
    timestamp: new Date().toISOString(),
    peepVersion: PEEP_VERSION,
    duration: 0,
    isNoindex: false,
    dns: null,
    http: null,
    tls: null,
    whois: null,
    html: null,
    analytics: null,
    assets: null,
    robots: null,
    content: null,
    security: null,
    seo: null,
    tech: null,
    errors: [],
  };

  // Expand derived selections (e.g. --only seo → html, robots, http) before gating.
  const selected = opts.only ? expandScanners(opts.only) : null;
  const should = (name: string) => !selected || selected.includes(name);

  // Phase 1: Network scans (parallel) — HTTP now returns the body for reuse
  let htmlBody: string | null = null;
  // HTTP result stored separately so downstream scanners can use headers
  // even when 'http' isn't in --only
  let httpHeaders: Record<string, string> | null = null;
  let setCookies: string[] = [];
  let xRobotsTag: string | null = null;
  // Final URL of the root response: the canonical and hreflang self-reference are judged against it.
  let finalUrl: string | null = null;
  // Status of the root response, whatever --only selected: read by the soft-404 note only.
  let rootStatus: number | null = null;
  const phase1: Promise<void>[] = [];

  if (should('dns')) {
    phase1.push(
      scanDns(domain, opts.config.dnsServer)
        .then((r) => {
          result.dns = r;
          const failed = opts.config.scheme !== 'http' ? emailLookupError(r) : null;
          if (failed) result.errors.push({ scanner: 'dns', error: failed });
        })
        .catch((e) => { result.errors.push({ scanner: 'dns', error: (e as Error).message }); }),
    );
  }

  const needsHttp = opts.retainHttp === true || should('http') || should('html') || should('analytics') || should('assets') || should('content') || should('security') || should('tech');
  // Set when the http scan failed by timing out; read after phase 1 (TLS runs in parallel).
  const httpTimeout: { error: HttpTimeoutError | null } = { error: null };
  if (needsHttp) {
    phase1.push(
      scanHttp(domain, opts.config)
        .then(({ result: httpResult, body, overlay }) => {
          if (overlay) {
            const { problems } = loadHeadersFile(overlay.file);
            result.headersFile = problems.length > 0 ? { ...overlay, ignored: problems } : overlay;
          }
          if (should('http') || opts.retainHttp) result.http = httpResult;
          httpHeaders = httpResult.headers;
          setCookies = httpResult.setCookies;
          xRobotsTag = httpResult.xRobotsTag;
          finalUrl = httpResult.finalUrl;
          rootStatus = httpResult.statusCode;
          htmlBody = body;
        })
        .catch((e) => {
          if (e instanceof HttpTimeoutError) httpTimeout.error = e;
          result.errors.push({ scanner: 'http', error: (e as Error).message });
        }),
    );
  }

  // An explicit http:// target (e.g. `localhost:9999`) was never expected to
  // have TLS at all — attempting the connection just produces a raw ENOTFOUND.
  // Skip outright and record why, same convention as WHOIS below.
  const explicitHttpTarget = opts.config.scheme === 'http';
  if (should('tls')) {
    if (explicitHttpTarget) {
      result.errors.push({ scanner: 'tls', error: EXPLICIT_HTTP_TARGET_SKIP_REASON });
    } else {
      phase1.push(
        scanTls(domain, opts.config.timeout, opts.config.hostOverride)
          .then((r) => { result.tls = r; })
          .catch((e) => { result.errors.push({ scanner: 'tls', error: (e as Error).message }); }),
      );
    }
  }

  // An explicit `--only whois` outranks `scanning.whoisEnabled: false` in .peeprc —
  // the config default exists to keep routine fleet scans fast, not to silently
  // swallow a scanner the user just asked for by name. `--skip-whois` still wins,
  // but then says so instead of leaving the section silently absent.
  const whoisExplicit = opts.only?.includes('whois') ?? false;
  if (should('whois') && !opts.skipWhois && (opts.config.whoisEnabled || whoisExplicit)) {
    // Same reasoning as TLS above: `localhost:9999` is not a registrable
    // domain — WHOIS would otherwise fail raw with "Invalid domain for WHOIS".
    if (explicitHttpTarget) {
      result.errors.push({ scanner: 'whois', error: EXPLICIT_HTTP_TARGET_SKIP_REASON });
    } else if (isIpLiteralDomain(domain)) {
      result.errors.push({ scanner: 'whois', error: IP_LITERAL_SKIP_REASON });
    } else {
      phase1.push(
        scanWhois(domain, opts.config.timeout)
          .then((r) => { result.whois = r; })
          .catch((e) => { result.errors.push({ scanner: 'whois', error: (e as Error).message }); }),
      );
    }
  }

  // Fetch-failed (not absent) robots.txt / sitemap: SEO omits those checks.
  const robotsUnknown: { robotsTxtUnknown: boolean; sitemapUnknown: boolean; sitemapState?: 'found' | 'absent' | 'unknown' | 'unverified' } = { robotsTxtUnknown: false, sitemapUnknown: false };
  // Same for security.txt: a failed fetch is not "no security.txt".
  const securityTxtProbe = { unknown: false };
  if (should('robots')) {
    phase1.push(
      scanRobotsDetailed(domain, opts.config)
        .then((r) => {
          result.robots = r.result;
          robotsUnknown.robotsTxtUnknown = r.robotsTxt === 'unknown';
          robotsUnknown.sitemapUnknown = r.sitemap === 'unknown';
          robotsUnknown.sitemapState = r.sitemap;
          securityTxtProbe.unknown = r.securityTxt === 'unknown';
        })
        .catch((e) => { result.errors.push({ scanner: 'robots', error: (e as Error).message }); }),
    );
  }

  if (whoisExplicit && opts.skipWhois) {
    result.errors.push({ scanner: 'whois', error: 'skipped — --skip-whois overrides --only whois' });
  }

  await Promise.all(phase1);

  if (httpTimeout.error) {
    const note = tlsHandshakeNote(httpTimeout.error.url, domain, result.tls != null);
    const entry = note ? result.errors.find((e) => e.scanner === 'http') : undefined;
    if (entry) entry.error += note;
  }

  // Phase 2: HTML-dependent scans (reuse body from HTTP scanner)
  if (htmlBody) {
    if (should('html')) {
      try {
        result.html = scanHtml(htmlBody);
        const jsonLdShapes = extractJsonLdShapes(htmlBody);
        if (jsonLdShapes.length > 0) result.html.jsonLdShapes = jsonLdShapes;
      }
      catch (e) { result.errors.push({ scanner: 'html', error: (e as Error).message }); }
    }

    if (should('analytics')) {
      try { result.analytics = scanAnalytics(htmlBody, result.dns); }
      catch (e) { result.errors.push({ scanner: 'analytics', error: (e as Error).message }); }
    }

    if (should('assets') && !opts.skipAssets) {
      try { result.assets = await scanAssets(domain, htmlBody, opts.config, finalUrl ?? undefined, httpHeaders ?? undefined); }
      catch (e) { result.errors.push({ scanner: 'assets', error: (e as Error).message }); }
    }

    if (should('content')) {
      try { result.content = scanContent(htmlBody, domain, opts.adultScoreThreshold); }
      catch (e) { result.errors.push({ scanner: 'content', error: (e as Error).message }); }
    }
  }

  // Phase 3: Header-based scans (only need HTTP headers, not HTML body)
  if (should('security') && httpHeaders) {
    try {
      result.security = scanSecurity(httpHeaders, {
        // undefined = not judged: robots scanner didn't run, or the fetch failed.
        hasSecurityTxt: result.robots != null && !securityTxtProbe.unknown ? result.robots.securityTxt != null : undefined,
        securityTxt: result.robots?.securityTxtSummary ?? null,
        comments: result.html?.comments ?? [],
        scriptSources: result.html?.scriptSources ?? [],
        domain,
        pageUrl: finalUrl ?? result.url,
        setCookies,
        mixedContent: htmlBody ? findMixedContent(htmlBody, finalUrl, httpHeaders['content-security-policy']) : null,
        pageScripts: htmlBody ? readPageScripts(htmlBody) : null,
      });
    }
    catch (e) { result.errors.push({ scanner: 'security', error: (e as Error).message }); }
  }

  // Compute isNoindex from HTML meta robots + X-Robots-Tag header (needed by SEO scoring below)
  // The deploy gate (retainHttp) judges the index state whatever --only selected:
  // read the robots meta from the fetched body without reporting an html result.
  let gateMetaRobots: string | null = null;
  if (opts.retainHttp && !result.html && htmlBody) {
    try { gateMetaRobots = scanHtml(htmlBody).metaRobots; } catch { /* an html scanner error is reported only when html was selected */ }
  }
  result.isNoindex = containsNoindex(result.html?.metaRobots ?? gateMetaRobots) || containsNoindex(xRobotsTag);

  // SEO scoring (uses html + robots results; the one extra request asks for the og:image)
  const site = new SiteChecks({ domain, config: opts.config, skipAssets: opts.skipAssets && !opts.probeOgImage });
  let rootSeoInput: SeoInput | null = null;
  if (result.html || result.robots) {
    try {
      const hasHreflang = htmlBody ? hasHreflangLink(htmlBody) : false;
      const rootFacts = result.html && htmlBody && !result.http?.authGate
        ? await site.root({ html: htmlBody, pageHtml: result.html, finalUrl: finalUrl ?? result.url })
        : {};
      rootSeoInput = {
        html: result.html,
        robots: result.robots,
        hasHreflang,
        hreflang: htmlBody ? extractHreflang(htmlBody) : undefined,
        pageUrl: finalUrl ?? undefined,
        // A local / preview target names the production host in its canonical: no host to compare on the root.
        canonicalHost: isLocalTarget(domain, opts.config.scheme) ? undefined : hostOf(finalUrl),
        // Only a user-selected http scan feeds the HTTPS check: a status kept for
        // the gate (retainHttp) must not change the score --min-seo judges.
        statusCode: should('http') ? result.http?.statusCode : undefined,
        finalScheme: !should('http') ? undefined : result.http?.finalUrl?.startsWith('http://') ? 'http' : (result.http?.finalUrl ? 'https' : undefined),
        // Tell the scorer which sources actually produced a result — NOT just
        // whether they were selected via --only. A selected scanner whose
        // upstream fetch failed (result.html/robots still null) must read as
        // "not evaluated", never as a page that was fetched and found empty
        // (that was the false "No <title> tag" / 0-score bug: should('html')
        // stayed true even when the HTTP fetch it depends on had errored).
        htmlScanned: result.html != null,
        robotsScanned: result.robots != null,
        ...robotsUnknown,
        noindex: result.isNoindex,
        ...rootFacts,
        responseStatus: rootStatus ?? undefined,
      };
      result.seo = scanSeo(rootSeoInput);
    }
    catch (e) { result.errors.push({ scanner: 'seo', error: (e as Error).message }); }
  }

  if (should('tech') && httpHeaders) {
    try { result.tech = scanTech(htmlBody ?? '', httpHeaders, result.html, result.dns); }
    catch (e) { result.errors.push({ scanner: 'tech', error: (e as Error).message }); }
  }

  if (result.security && result.tech) {
    annotateHostDefaults(result.security.headers, result.tech.technologies.map((t) => t.name));
  }

  result.exposedIdentifiers = collectExposedIdentifiers(result);
  // Multi-page scanning: fetch top N sitemap pages and merge form endpoints
  if (opts.pages && opts.pages > 0 && result.robots?.sitemapUrls.length) {
    try {
      const extra = await scanExtraPages(domain, result.robots.sitemapUrls, opts.pages, opts.config, result.analytics != null);
      const extraEndpoints = extra.formEndpoints;
      if (result.analytics) for (const a of extra.analytics) mergeAnalytics(result.analytics, a);
      if (result.html && extraEndpoints.length > 0) {
        const existing = new Set(result.html.formEndpoints);
        for (const ep of extraEndpoints) {
          if (!existing.has(ep)) {
            result.html.formEndpoints.push(ep);
            existing.add(ep);
          }
        }
      }
    } catch {
      // Multi-page scan failed — non-fatal
    }
  }

  // Per-page audit: explicit routes (e.g. /de) get a full SEO/hreflang pass that a
  // single homepage scan can't reach — the i18n gap. Form endpoints found here are
  // also merged into correlation, same as the sitemap crawl above.
  // --pages all: every HTML page the sitemap lists, audited exactly like explicit
  // routes. No sitemap (or robots scanner not run) → root-only, recorded in errors.
  let pageRoutes = [...new Set(opts.pageRoutes ?? [])];
  if (opts.allPages) {
    if (!result.robots) {
      result.errors.push({ scanner: 'pages', error: '--pages all needs the robots scanner for sitemap discovery — include robots in --only' });
    } else {
      const sitemapUrl = result.robots.sitemapUrls[0];
      const limit = opts.pagesLimit ?? DEFAULT_PAGES_LIMIT;
      const sitemapInfo: SitemapFetchInfo = {};
      const urls = sitemapUrl ? await collectSitemapPageUrls(sitemapUrl, domain, limit, opts.config, sitemapInfo) : [];
      if (sitemapInfo.fetched === true && sitemapInfo.fetchedUrl) {
        // The Sitemap row must agree with what was just read: a sitemap named on
        // another host is "not verified" for the robots scanner, and --pages all read it.
        result.robots.sitemapReadUrl = sitemapInfo.fetchedUrl;
        if (result.robots.sitemapState === 'unverified') {
          result.robots.sitemapState = 'present';
          robotsUnknown.sitemapState = 'found';
          const sitemapCheck = result.seo?.checks.find((ch) => ch.name === 'Sitemap');
          if (sitemapCheck) sitemapCheck.detail = `${sitemapInfo.fetchedUrl} (read for --pages all)`;
        }
      }
      if (urls.length === 0) {
        result.errors.push({ scanner: 'pages', error: pagesAllEmptyNote(sitemapInfo.fetchedUrl ?? sitemapUrl ?? `${origin(domain, opts.config.scheme)}/sitemap.xml`, sitemapInfo.fetched === true) });
      }
      pageRoutes = [...new Set([...pageRoutes, ...sitemapUrlsToRoutes(urls, domain)])];
    }
  }
  if (pageRoutes.length) {
    try {
      const siteHreflang = [...new Set((htmlBody ? extractHreflang(htmlBody) : []).map((h) => h.lang))];
      const { audits, analytics: pageAnalytics } = await auditPages(domain, pageRoutes, result.robots, opts.config, result.analytics != null, siteHreflang, opts.expectHreflang ?? [], robotsUnknown, htmlBody && finalUrl ? { url: finalUrl, alternates: extractHreflang(htmlBody) } : null, isLocalTarget(domain, opts.config.scheme), hostOf(result.html?.canonicalUrl), site);
      result.pageAudits = audits;
      const jsonLdIds = site.jsonLdIds();
      if (jsonLdIds) result.jsonLdIds = jsonLdIds;
      if (result.seo && rootSeoInput?.singleLanguage && !site.singleLanguage) result.seo = rescoreWithLanguages(result.seo, { ...rootSeoInput, ...robotsUnknown });
      addPageMixedContent(result.security, audits, (a) => isRootAudit(a, result.url));
      if (result.analytics) for (const a of pageAnalytics) mergeAnalytics(result.analytics, a);
      if (result.html) {
        const existing = new Set(result.html.formEndpoints);
        for (const a of audits) {
          for (const ep of a.formEndpoints) {
            if (!existing.has(ep)) {
              result.html.formEndpoints.push(ep);
              existing.add(ep);
            }
          }
        }
      }
    } catch {
      // Per-page audit failed — non-fatal
    }
  }

  const emailAuth = emailAuthChecks(result.dns, hasNoRegistrableDomain(result));
  if (emailAuth) result.emailAuth = emailAuth;
  result.findings = toFindings(result);
  result.findings.push(...softNotFoundFindings(result), ...jsonLdIdFindings(result));
  result.duration = Date.now() - start;
  return result;
}

/** Resolve a CLI route ("/de", "de/contact", or a full URL) to an absolute URL. */
export function resolvePageUrl(domain: string, route: string, scheme?: 'https' | 'http'): string {
  const base = scheme ?? 'https';
  if (/^https?:\/\//i.test(route)) return route;
  try {
    return new URL(route, `${base}://${domain}/`).toString();
  } catch {
    return `${base}://${domain}${route.startsWith('/') ? route : `/${route}`}`;
  }
}

/** Extract <link rel="alternate" hreflang="…" href="…"> pairs from page HTML. */
export function extractHreflang(html: string): HreflangAlternate[] {
  const out: HreflangAlternate[] = [];
  for (const attrs of extractTags(html, 'link')) {
    const lang = attrs.get('hreflang');
    const href = attrs.get('href');
    if (hasRel(attrs, 'alternate') && lang && href) out.push({ lang, href });
  }
  return out;
}

/** Any live `<link>` with an hreflang attribute, `rel="alternate"` or not. */
function hasHreflangLink(html: string): boolean {
  return extractTags(html, 'link').some((attrs) => attrs.has('hreflang'));
}

const PAGE_AUDIT_CONCURRENCY = 8;

/** Fetch and audit each explicit route for SEO/hreflang signals. */
async function auditPages(
  domain: string,
  routes: string[],
  robots: RobotsResult | null,
  config: ScanningConfig,
  wantAnalytics = true,
  siteHreflang: string[] = [],
  expectHreflang: Array<{ glob: string; value: 'none' }> = [],
  robotsUnknown: { robotsTxtUnknown: boolean; sitemapUnknown: boolean; sitemapState?: 'found' | 'absent' | 'unknown' | 'unverified' } = { robotsTxtUnknown: false, sitemapUnknown: false },
  /** The root page (final URL + its hreflang alternates): a lister for the one-way check, never scored here. */
  root: { url: string; alternates: HreflangAlternate[] } | null = null,
  /** Local / preview target: a page's canonical is expected on the host the root's canonical names. */
  localTarget = false,
  rootCanonicalHost?: string,
  /** Holds what the root page already said about languages, JSON-LD ids and its og:image. */
  site: SiteChecks = new SiteChecks({ domain, config }),
): Promise<{ audits: PageAudit[]; analytics: AnalyticsResult[] }> {
  const analytics: AnalyticsResult[] = [];
  // Phase 1 fetches every route; scoring waits until all pages are in, because a
  // one-way hreflang link only shows across pages.
  const fetched = new Map<PageAudit, { html: string; pageHtml: HtmlResult; xRobotsTag: string | null; finalUrl: string; status: number }>();
  const headerRules = config.headersFile ? loadHeadersFile(config.headersFile).rules : null;
  const audits = await mapConcurrent(routes, PAGE_AUDIT_CONCURRENCY, async (route) => {
    const url = resolvePageUrl(domain, route, config.scheme);
    const audit: PageAudit = {
      route, url, statusCode: null, ok: false, title: null, htmlLang: null,
      canonicalUrl: null, isNoindex: false, hreflang: [], seoScore: null, seoIssues: [], formEndpoints: [],
    };
    try {
      let resp = await fetch(url, {
        signal: AbortSignal.timeout(config.timeout),
        headers: buildRequestHeaders(config),
        redirect: 'manual',
      });
      const location = resp.status >= 300 && resp.status < 400 ? resp.headers.get('location') : null;
      if (location) {
        audit.redirectStatus = resp.status;
        let next = location;
        try { next = new URL(location, url).toString(); } catch { /* keep the raw Location */ }
        try { await resp.body?.cancel(); } catch { /* nothing to release */ }
        resp = await fetch(next, {
          signal: AbortSignal.timeout(config.timeout),
          headers: buildRequestHeaders(config),
          redirect: 'follow',
        });
        audit.redirectedTo = resp.url || next;
      }
      audit.statusCode = resp.status;
      audit.ok = resp.ok;
      // --headers-file: the page is judged by the headers the host will send for it.
      let headers = Object.fromEntries(resp.headers);
      if (headerRules && config.headersFile) {
        const o = overlayHeaders(config.headersFile, headerRules, headers, { domain, url: resp.url || url, scheme: config.scheme, hostOverride: config.hostOverride });
        headers = o.headers;
        audit.headersFromFile = o.overlay.applied;
      }
      if (!resp.ok) return audit;

      // A route that is not an HTML page (a sitemap, a feed, an image) is listed,
      // never scored as a page with every tag missing. The declared type decides,
      // unless the body is an HTML document all the same.
      const mediaType = (headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
      const declaredHtml = mediaType === '' || mediaType === 'text/html' || mediaType === 'application/xhtml+xml';
      if (!declaredHtml && /^(?:image|audio|video|font)\//.test(mediaType)) {
        audit.notAudited = mediaType;
        try { await resp.body?.cancel(); } catch { /* nothing to release */ }
        return audit;
      }
      const html = await readCapped(resp);
      if (!declaredHtml && !/^\s*(?:<!doctype html|<html[\s>])/i.test(html)) {
        audit.notAudited = mediaType;
        return audit;
      }
      audit.hreflang = extractHreflang(html);
      const mixed = findMixedContent(html, resp.url || url, headers['content-security-policy']);
      if (mixed && mixed.active.length + mixed.passive.length > 0) audit.mixedContent = mixed;
      fetched.set(audit, { html, pageHtml: scanHtml(html), xRobotsTag: headers['x-robots-tag'] ?? null, finalUrl: resp.url || url, status: resp.status });
    } catch {
      // Individual route fetch failed — return the shell with ok=false.
    }
    return audit;
  });

  // Phase 2: score each fetched page. `listers` = the root page plus every audited
  // page with its own alternates; a page one of them lists, which has no alternate
  // back to that lister, has a one-way hreflang link.
  const listers = [
    ...(root ? [{ label: '/', url: root.url, alternates: root.alternates }] : []),
    ...[...fetched].map(([a, f]) => ({ label: a.route, url: f.finalUrl, alternates: a.hreflang })),
  ];
  const facts = await site.pages([...fetched].map(([a, f]) => ({ route: a.route, ...f })));
  for (const [i, [audit, f]] of [...fetched].entries()) {
    const self = pagePathKey(f.finalUrl);
    const oneWay = [...new Set(listers
      .filter((l) => pagePathKey(l.url) !== self
        && l.alternates.some((h) => pagePathKey(h.href, l.url) === self)
        && !audit.hreflang.some((h) => pagePathKey(h.href, f.finalUrl) === pagePathKey(l.url)))
      .map((l) => l.label))];
    const isNoindex = containsNoindex(f.pageHtml.metaRobots) || containsNoindex(f.xRobotsTag);
    const seo = scanSeo({
      html: f.pageHtml,
      robots,
      hasHreflang: hasHreflangLink(f.html),
      hreflang: audit.hreflang,
      hreflangOneWay: oneWay,
      pageUrl: f.finalUrl,
      canonicalHost: localTarget ? rootCanonicalHost : hostOf(f.finalUrl),
      siteHreflang,
      statusCode: f.status,
      finalScheme: f.finalUrl.startsWith('http://') ? 'http' : 'https',
      htmlScanned: true,
      robotsScanned: robots != null,
      ...robotsUnknown,
      noindex: isNoindex,
      hreflangExpectedNone: expectHreflang.some((e) => routeMatchesGlob(audit.route, e.glob)),
      route: audit.route,
      ...facts[i],
      responseStatus: f.status,
    });
    if (seo.soft404) audit.soft404 = seo.soft404;
    // Kept only where Structured Data was scored: on a noindex or legal page the advice does not apply.
    if (f.pageHtml.jsonLdHints && !seo.skipped?.includes('Structured Data')) audit.jsonLdHints = f.pageHtml.jsonLdHints;

    audit.title = f.pageHtml.title;
    audit.htmlLang = f.pageHtml.htmlLang;
    audit.canonicalUrl = f.pageHtml.canonicalUrl;
    if (f.pageHtml.canonicalUrls) audit.canonicalUrls = f.pageHtml.canonicalUrls;
    audit.isNoindex = isNoindex;
    if (isNoindex) audit.noindexSource = noindexSource(f.pageHtml.metaRobots, f.xRobotsTag) ?? undefined;
    audit.seoScore = seo.score;
    audit.seoEvaluated = seo.evaluated;
    audit.seoIssues = seo.checks.filter((ch) => ch.rating !== 'good');
    audit.formEndpoints = f.pageHtml.formEndpoints;
    if (wantAnalytics) analytics.push(scanAnalytics(f.html));
  }
  return { audits, analytics };
}

/** Sitemap page URLs → `--pages` routes: same-host entries collapse to `pathname + search`
 *  (what the audit prints as the route), other hosts stay absolute (`resolvePageUrl` takes
 *  full URLs), unparseable entries are skipped, duplicates dropped, order kept. */
export function sitemapUrlsToRoutes(urls: string[], domain: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of urls) {
    let route: string;
    try {
      const u = new URL(raw);
      route = (u.host === domain || u.hostname === domain) ? `${u.pathname || '/'}${u.search}` : raw;
    } catch {
      continue;
    }
    if (!seen.has(route)) {
      seen.add(route);
      out.push(route);
    }
  }
  return out;
}

/** Most child sitemaps to follow from a <sitemapindex> before giving up. */
const MAX_CHILD_SITEMAPS = 5;

export interface SitemapParse {
  /** True when this document is a <sitemapindex> whose locs are child sitemaps. */
  isIndex: boolean;
  /** Raw <loc> values in document order (child sitemaps for an index, pages otherwise). */
  locs: string[];
  /** locs filtered to fetchable HTML pages — only meaningful when !isIndex. */
  pageUrls: string[];
}

/** Extract all <loc> values from sitemap/sitemapindex XML. */
export function extractSitemapLocs(xml: string): string[] {
  const locRe = /<loc>\s*([^<\s]+)\s*<\/loc>/gi;
  const out: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = locRe.exec(xml)) !== null) {
    if (match[1]) out.push(match[1]);
  }
  return out;
}

/** True when a URL points at a fetchable HTML page (not the already-scanned apex,
 *  a nested sitemap, or a binary/asset resource). */
export function isHtmlPageUrl(url: string, domain: string): boolean {
  if (url.endsWith(`${domain}/`) || url.endsWith(`${domain}`)) return false;
  return !/\.(xml|xml\.gz|gz|txt|pdf|jpe?g|png|svg|gif|webp|ico|css|js|json|rss|atom)$/i.test(url);
}

/**
 * Parse a single sitemap document. Detecting <sitemapindex> is the fix for the
 * Astro/standard layout where sitemap-index.xml's children all end in .xml and
 * were previously discarded by the page filter, yielding zero subpages.
 */
export function parseSitemap(xml: string, domain: string): SitemapParse {
  const isIndex = /<sitemapindex[\s>]/i.test(xml);
  const locs = extractSitemapLocs(xml);
  const pageUrls = isIndex ? [] : locs.filter((u) => isHtmlPageUrl(u, domain));
  return { isIndex, locs, pageUrls };
}

async function fetchSitemap(url: string, config: ScanningConfig): Promise<string | null> {
  try {
    const resp = await fetch(url, {
      signal: AbortSignal.timeout(config.timeout),
      headers: { 'User-Agent': config.userAgent },
    });
    if (!resp.ok) return null;
    return await readCapped(resp);
  } catch {
    return null;
  }
}

/** What `collectSitemapPageUrls` actually did, for the `--pages all` note. */
export interface SitemapFetchInfo {
  /** The sitemap URL that was requested (rebased onto the target for a local scan). */
  fetchedUrl?: string;
  /** True once a document that lists pages was read (the sitemap itself, or a child of an index). */
  fetched?: boolean;
}

/** The `pages` note of a `--pages all` run that found no route to audit. */
export function pagesAllEmptyNote(fetchedUrl: string, fetched: boolean): string {
  return fetched
    ? `--pages all: the sitemap at ${fetchedUrl} lists no page besides / — audited / only`
    : `--pages all: no sitemap pages found at ${fetchedUrl} — audited / only`;
}

/** Collect up to maxPages HTML page URLs from a sitemap, following one level of
 *  <sitemapindex> into child sitemaps when needed. */
async function collectSitemapPageUrls(
  sitemapUrl: string,
  domain: string,
  maxPages: number,
  config: ScanningConfig,
  info: SitemapFetchInfo = {},
): Promise<string[]> {
  const local = isLocalTarget(domain, config.scheme);
  const rb = (x: string): string => (local ? rebaseToTarget(x, domain, config.scheme ?? 'https') : x);
  info.fetchedUrl = rb(sitemapUrl);
  const xml = await fetchSitemap(info.fetchedUrl, config);
  if (!xml) return [];

  const parsed = parseSitemap(xml, domain);
  if (!parsed.isIndex) {
    info.fetched = true;
    return parsed.pageUrls.map(rb).filter((x) => isHtmlPageUrl(x, domain)).slice(0, maxPages);
  }

  // Sitemap index — recurse one level into child sitemaps (no deeper).
  const pages: string[] = [];
  for (const childUrl of parsed.locs.slice(0, MAX_CHILD_SITEMAPS)) {
    const childXml = await fetchSitemap(rb(childUrl), config);
    if (!childXml) continue;
    info.fetched = true;
    for (const pageUrl of parseSitemap(childXml, domain).pageUrls.map(rb).filter((x) => isHtmlPageUrl(x, domain))) {
      pages.push(pageUrl);
      if (pages.length >= maxPages) return pages;
    }
  }
  return pages;
}

async function scanExtraPages(
  domain: string,
  sitemapUrls: string[],
  maxPages: number,
  config: ScanningConfig,
  wantAnalytics = true,
): Promise<{ formEndpoints: string[]; analytics: AnalyticsResult[] }> {
  const empty = { formEndpoints: [], analytics: [] };
  const sitemapUrl = sitemapUrls[0];
  if (!sitemapUrl) return empty;

  const pageUrls = await collectSitemapPageUrls(sitemapUrl, domain, maxPages, config);
  if (pageUrls.length === 0) return empty;

  // Fetch pages in parallel and extract form endpoints + tracking IDs
  const allEndpoints: string[] = [];
  const analytics: AnalyticsResult[] = [];
  await Promise.all(pageUrls.map(async (url) => {
    try {
      const resp = await fetch(url, {
        signal: AbortSignal.timeout(config.timeout),
        headers: buildRequestHeaders(config),
      });
      if (!resp.ok) return;
      const html = await readCapped(resp);
      const pageResult = scanHtml(html);
      allEndpoints.push(...pageResult.formEndpoints);
      if (wantAnalytics) analytics.push(scanAnalytics(html));
    } catch {
      // Individual page fetch failed — skip
    }
  }));

  return { formEndpoints: allEndpoints, analytics };
}
