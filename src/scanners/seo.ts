import type { SeoResult, SeoCheck, HtmlResult, RobotsResult, HreflangAlternate } from '../types.js';
import { ogImageNote, type OgImageState } from './og-image.js';
import { softNotFound } from './soft-404.js';
import { robotsDisallows } from '../indexability.js';

export interface SeoInput {
  html: HtmlResult | null;
  robots: RobotsResult | null;
  hasHreflang?: boolean;
  /** Hreflang langs found on the site's root page, when scoring a non-root
   *  page (e.g. via `--pages`) — distinguishes "this page has none" (fine if
   *  deliberately untranslated) from "site isn't i18n at all". */
  siteHreflang?: string[];
  statusCode?: number;
  /**
   * Whether the html scanner actually ran. When false, HTML-derived checks are
   * not evaluated (omitted from both the score and the check list) rather than
   * counted as failures — "not scanned" must never read as "absent".
   */
  htmlScanned?: boolean;
  /** Whether the robots scanner actually ran (gates robots.txt + sitemap checks). */
  robotsScanned?: boolean;
  /** The robots.txt / sitemap fetch failed (network error, timeout, 5xx) — the
   *  check is not evaluated (omitted), never reported as missing. */
  robotsTxtUnknown?: boolean;
  sitemapUnknown?: boolean;
  /** The sitemap probe outcome when known (robots scanner ran): `absent` also
   *  covers a sitemap robots.txt names that answers 404/410 — never rated good. */
  sitemapState?: 'found' | 'absent' | 'unknown' | 'unverified';
  /** Scheme of the final observed response ('http' when the site was actually
   *  served over plain HTTP — via explicit http:// target or https→http fallback). */
  finalScheme?: 'https' | 'http';
  /** True when the page is noindex (meta robots / X-Robots-Tag). Canonical URL,
   *  Hreflang, and Structured Data don't apply — they're skipped, not scored. */
  noindex?: boolean;
  /** Path or full URL of the page being scored (e.g. '/privacy', '/products/x',
   *  or 'https://example.com/privacy' — mirrors `PageAudit.route`). Used only
   *  to detect legal/utility routes (privacy, terms, legal, imprint, cookies)
   *  where Structured Data is skipped rather than scored: a privacy policy was
   *  never going to earn a rich snippet, so `--min-seo` shouldn't force schema
   *  onto it. Optional — when omitted, Structured Data scores normally. */
  route?: string;
  /** --expect-hreflang matched this route: Hreflang is skipped, not scored. */
  hreflangExpectedNone?: boolean;
  /** Final URL of the page being scored. With it the canonical and the hreflang
   *  self-reference are judged against the page; without it both stay presence-only. */
  pageUrl?: string;
  /** Host the canonical is expected on: the page's own host, or — on a local /
   *  preview target, whose canonical names the production host by design — the
   *  host the root page's canonical names. Undefined = the host is not compared. */
  canonicalHost?: string;
  /** The page's `<link rel="alternate" hreflang>` pairs. Validated when non-empty. */
  hreflang?: HreflangAlternate[];
  /** Routes that list this page as an hreflang alternate while this page has no
   *  alternate back to them (known under `--pages` only). */
  hreflangOneWay?: string[];
  /** The scan found one language and no sign of another (`isSingleLanguage`): a page
   *  without hreflang then skips the check. Unset or false = scored as before. */
  singleLanguage?: boolean;
  /** Outcome of the og:image request. Undefined = nothing is said about the file. */
  ogImage?: OgImageState;
  /** Status of the page's answer, for the soft-404 note. Separate from `statusCode`,
   *  which also decides whether HTTPS is scored. */
  responseStatus?: number;
}

/** Path of a URL for page comparison: no host, query or hash, and a trailing
 *  slash is ignored. Null when the URL cannot be parsed. */
export function pagePathKey(href: string, base?: string): string | null {
  try {
    const path = new URL(href, base).pathname.replace(/\/+$/, '');
    return path === '' ? '/' : path;
  } catch {
    return null;
  }
}

/** An hreflang value: `x-default`, or language[-Script][-REGION] in BCP 47 shape
 *  (`en`, `en-GB`, `zh-Hans`, `es-419`). Shape only — no registry lookup. */
export function isValidHreflangCode(code: string): boolean {
  return /^x-default$/i.test(code) || /^[a-z]{2,3}(-[a-z]{4})?(-(?:[a-z]{2}|\d{3}))?$/i.test(code);
}

/** What is wrong with a page's hreflang set. Empty = valid. `expectedHost` is the
 *  host the self-reference must be on, as for the canonical; undefined = not compared. */
export function hreflangProblems(alternates: HreflangAlternate[], pageUrl: string | undefined, oneWay: string[], expectedHost?: string): string[] {
  const problems: string[] = [];
  const invalid = [...new Set(alternates.map((h) => h.lang).filter((l) => !isValidHreflangCode(l)))];
  if (invalid.length) problems.push(`invalid code ${invalid.join(', ')}`);
  if (!alternates.some((h) => /^x-default$/i.test(h.lang))) problems.push('no x-default');
  const self = pageUrl ? pagePathKey(pageUrl) : null;
  if (self) {
    const samePath = alternates.filter((h) => pagePathKey(h.href, pageUrl) === self);
    if (!samePath.length) {
      problems.push('no self-reference (no alternate points at this page)');
    } else if (expectedHost && samePath.every((h) => isAbsoluteUrl(h.href) && bareHost(new URL(h.href, pageUrl).hostname) !== bareHost(expectedHost))) {
      problems.push(`no self-reference (${samePath[0]!.href} is on another host, expected ${expectedHost})`);
    }
  }
  if (oneWay.length) problems.push(`one-way: listed by ${oneWay.join(', ')} with no link back`);
  return problems;
}

const bareHost = (h: string): string => h.toLowerCase().replace(/^www\./, '');
/** True for a URL that names its host (with a scheme or protocol-relative). */
const isAbsoluteUrl = (url: string): boolean => /^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(url);

/** Canonical against the page it sits on: another host is bad, another path a
 *  warning. Without a page URL (or with one that does not parse) it is not judged.
 *  A relative canonical is on the page's host by definition, so only its path is compared. */
function judgeCanonical(canonical: string, pageUrl: string | undefined, expectedHost: string | undefined): { rating: 'good' | 'warning' | 'bad'; detail: string } {
  if (!pageUrl) return { rating: 'good', detail: canonical };
  let page: URL;
  try { page = new URL(pageUrl); } catch { return { rating: 'good', detail: canonical }; }
  let target: URL;
  try { target = new URL(canonical, page); } catch { return { rating: 'bad', detail: `${canonical} — not a valid URL` }; }
  if (isAbsoluteUrl(canonical) && expectedHost && bareHost(target.hostname) !== bareHost(expectedHost)) {
    return { rating: 'bad', detail: `${canonical} — points to another host (expected ${expectedHost})` };
  }
  const pagePath = pagePathKey(page.href) ?? '/';
  if (pagePathKey(target.href) !== pagePath) {
    return { rating: 'warning', detail: `${canonical} — points to another path (this page is ${pagePath})` };
  }
  return { rating: 'good', detail: canonical };
}

/** Path segments that mark a legal/utility page, where Structured Data isn't
 *  realistically achievable and shouldn't be scored like a content page.
 *  Anchored per-segment (not a substring match anywhere in the path) so
 *  `/products/legal-eagle-brand` doesn't false-positive on "legal". */
const LEGAL_ROUTE_SEGMENT = /^(privacy(-policy)?|terms(-of-service|-and-conditions)?|legal|imprint|cookies?(-policy)?)$/i;

/** True when `route` (a path or full URL) has a legal/utility page segment. */
function isLegalUtilityRoute(route: string): boolean {
  let path = route;
  if (/^https?:\/\//i.test(route)) {
    try { path = new URL(route).pathname; } catch { /* not a real URL — fall through, treat as a raw path */ }
  }
  path = path.split(/[?#]/)[0] ?? '';
  return path.split('/').some((seg) => LEGAL_ROUTE_SEGMENT.test(seg));
}

export function scanSeo(input: SeoInput): SeoResult {
  const checks: SeoCheck[] = [];
  let points = 0;
  let maxPoints = 0;

  const { html, robots } = input;
  const htmlScanned = input.htmlScanned ?? true;
  const robotsScanned = input.robotsScanned ?? true;
  const noindex = input.noindex ?? false;
  const isLegalRoute = input.route ? isLegalUtilityRoute(input.route) : false;

  const hreflangNotApplicable = input.singleLanguage === true && !input.hasHreflang && !input.hreflang?.length && !input.siteHreflang?.length;

  // ── HTML-derived checks — only evaluated when the html scanner ran ──
  if (htmlScanned) {
    // ── Title ──
    const titleWeight = 15;
    maxPoints += titleWeight;
    if (!html?.title) {
      checks.push({ name: 'Title', present: false, value: null, rating: 'missing', detail: 'No <title> tag — critical for search rankings' });
    } else {
      const len = html.title.length;
      if (len >= 30 && len <= 60) {
        points += titleWeight;
        checks.push({ name: 'Title', present: true, value: `${len} chars`, rating: 'good', detail: `"${html.title.slice(0, 60)}" (${len} chars — optimal)` });
      } else if ((len >= 25 && len < 30) || (len > 60 && len <= 65)) {
        // Within ±5 of optimal — SERPs render this fine, not worth a warning.
        points += titleWeight;
        checks.push({ name: 'Title', present: true, value: `${len} chars`, rating: 'good', detail: `"${html.title.slice(0, 60)}" (${len} chars — borderline, aim for 30-60)` });
      } else if (len < 25) {
        points += Math.floor(titleWeight / 2);
        checks.push({ name: 'Title', present: true, value: `${len} chars`, rating: 'warning', detail: `"${html.title}" (${len} chars — too short, aim for 30-60)` });
      } else {
        points += Math.floor(titleWeight / 2);
        checks.push({ name: 'Title', present: true, value: `${len} chars`, rating: 'warning', detail: `"${html.title.slice(0, 57)}..." (${len} chars — may truncate in SERPs, aim for 30-60)` });
      }
    }

    // ── Meta Description ── (skipped on noindex pages — no search snippet is shown)
    if (!noindex) {
    const descWeight = 15;
    maxPoints += descWeight;
    if (!html?.metaDescription) {
      checks.push({ name: 'Meta Description', present: false, value: null, rating: 'missing', detail: 'No meta description — Google may generate its own snippet' });
    } else {
      const len = [...html.metaDescription].length; // code points: an emoji is one character, not two UTF-16 units
      if (len >= 120 && len <= 160) {
        points += descWeight;
        checks.push({ name: 'Meta Description', present: true, value: `${len} chars`, rating: 'good', detail: `${len} chars — optimal length` });
      } else if ((len >= 115 && len < 120) || (len > 160 && len <= 165)) {
        points += descWeight;
        checks.push({ name: 'Meta Description', present: true, value: `${len} chars`, rating: 'good', detail: `${len} chars — borderline, aim for 120-160` });
      } else if (len < 115) {
        points += Math.floor(descWeight / 2);
        checks.push({ name: 'Meta Description', present: true, value: `${len} chars`, rating: 'warning', detail: `${len} chars — short, aim for 120-160` });
      } else {
        points += Math.floor(descWeight / 2);
        checks.push({ name: 'Meta Description', present: true, value: `${len} chars`, rating: 'warning', detail: `${len} chars — may truncate in SERPs, aim for 120-160` });
      }
    }

    }

    // ── Canonical URL ── (skipped on noindex pages — doesn't apply)
    if (!noindex) {
      const canonicalWeight = 10;
      maxPoints += canonicalWeight;
      const canonical = html?.canonicalUrl ?? null;
      const distinctCanonicals = html?.canonicalUrls ?? [];
      if (!canonical) {
        checks.push({ name: 'Canonical URL', present: false, value: null, rating: 'missing', detail: 'No canonical URL — risk of duplicate content issues' });
      } else if (distinctCanonicals.length > 1) {
        checks.push({ name: 'Canonical URL', present: true, value: canonical, rating: 'bad', detail: `${distinctCanonicals.length} different canonical URLs (${distinctCanonicals.join(', ')}) — search engines ignore conflicting canonicals` });
      } else {
        const verdict = judgeCanonical(canonical, input.pageUrl, input.canonicalHost);
        if (verdict.rating === 'good') points += canonicalWeight;
        else if (verdict.rating === 'warning') points += Math.floor(canonicalWeight / 2);
        checks.push({ name: 'Canonical URL', present: true, value: canonical, rating: verdict.rating, detail: verdict.detail });
      }
    }

    // ── Open Graph ──
    const ogWeight = 10;
    maxPoints += ogWeight;
    if (html) {
      const og = html.ogTags;
      const required = ['og:title', 'og:description', 'og:image', 'og:type'];
      const present = required.filter((k) => og[k]);
      const missing = required.filter((k) => !og[k]);
      const imageNote = og['og:image'] ? ogImageNote(input.ogImage) : '';
      if (og['og:image'] && input.ogImage?.state === 'broken') {
        const also = missing.length ? `; missing: ${missing.join(', ')}` : '';
        checks.push({ name: 'Open Graph', present: true, value: `${present.length}/${required.length}`, rating: 'bad', detail: `og:image → ${input.ogImage.detail}${also}` });
      } else if (missing.length === 0) {
        points += ogWeight;
        checks.push({ name: 'Open Graph', present: true, value: `${present.length}/${required.length}`, rating: 'good', detail: `All required OG tags present (title, description, image, type)${imageNote}` });
      } else if (present.length > 0) {
        points += Math.floor(ogWeight / 2);
        checks.push({ name: 'Open Graph', present: true, value: `${present.length}/${required.length}`, rating: 'warning', detail: `Missing: ${missing.join(', ')}${imageNote}` });
      } else {
        checks.push({ name: 'Open Graph', present: false, value: null, rating: 'missing', detail: 'No OG tags — social media shares will lack rich previews' });
      }
    }

    // ── Twitter Cards ──
    const twWeight = 5;
    maxPoints += twWeight;
    // `twitterCards` is always an object — `{}` was truthy and every page with
    // zero twitter:* tags scored as "partially configured".
    if (html?.twitterCards && Object.keys(html.twitterCards).length > 0) {
      const tw = html.twitterCards;
      const hasCard = tw['twitter:card'];
      const hasTitle = tw['twitter:title'];
      if (hasCard && hasTitle) {
        points += twWeight;
        checks.push({ name: 'Twitter Card', present: true, value: tw['twitter:card'], rating: 'good', detail: `${tw['twitter:card']} — title and image set` });
      } else {
        points += Math.floor(twWeight / 2);
        checks.push({ name: 'Twitter Card', present: true, value: 'partial', rating: 'warning', detail: 'Twitter card partially configured' });
      }
    } else {
      checks.push({ name: 'Twitter Card', present: false, value: null, rating: 'missing', detail: 'No Twitter card tags' });
    }

    // ── Language ──
    const langWeight = 5;
    maxPoints += langWeight;
    if (html?.htmlLang) {
      points += langWeight;
      checks.push({ name: 'Language', present: true, value: html.htmlLang, rating: 'good', detail: `lang="${html.htmlLang}"` });
    } else {
      checks.push({ name: 'Language', present: false, value: null, rating: 'missing', detail: 'No lang attribute on <html> — hurts accessibility and i18n SEO' });
    }

    // ── Viewport ──
    const vpWeight = 5;
    maxPoints += vpWeight;
    if (html?.metaViewport) {
      points += vpWeight;
      checks.push({ name: 'Viewport', present: true, value: html.metaViewport, rating: 'good', detail: 'Mobile viewport configured' });
    } else {
      checks.push({ name: 'Viewport', present: false, value: null, rating: 'missing', detail: 'No viewport meta — not mobile-friendly (hurts mobile rankings)' });
    }

    // ── JSON-LD Structured Data ── (skipped on noindex pages — doesn't apply;
    // also skipped on legal/utility routes — /privacy, /terms, /legal,
    // /imprint, /cookies — where a rich snippet was never realistically in
    // play, so a bare score doesn't force schema onto a page where it'd be
    // cargo-cult)
    if (!noindex && !isLegalRoute) {
      const ldWeight = 10;
      maxPoints += ldWeight;
      const ldErrors = html?.jsonLdErrors ?? 0;
      const ldErrorText = `${ldErrors} JSON-LD block${ldErrors === 1 ? ' does' : 's do'} not parse`;
      if (html?.jsonLd?.length && ldErrors > 0) {
        points += Math.floor(ldWeight / 2);
        const types = html.jsonLd.map((j) => j.type).filter(Boolean);
        checks.push({ name: 'Structured Data', present: true, value: `${html.jsonLd.length} item(s)`, rating: 'warning', detail: `JSON-LD: ${types.join(', ') || 'present'} — ${[ldErrorText, ...(html.jsonLdIssues ?? [])].join(', ')}` });
      } else if (html?.jsonLd?.length) {
        const types = html.jsonLd.map((j) => j.type).filter(Boolean);
        const listed = `JSON-LD: ${types.join(', ') || 'present'}`;
        const issues = html.jsonLdIssues ?? [];
        points += issues.length ? Math.floor(ldWeight / 2) : ldWeight;
        const detail = issues.length ? `${listed} — ${issues.join(', ')}`
          : html.jsonLdHints?.length ? `${listed} (recommended: ${html.jsonLdHints.join(', ')})` : listed;
        checks.push({ name: 'Structured Data', present: true, value: `${html.jsonLd.length} item(s)`, rating: issues.length ? 'warning' : 'good', detail });
      } else if (ldErrors > 0) {
        checks.push({ name: 'Structured Data', present: true, value: null, rating: 'warning', detail: `${ldErrorText} — no valid structured data` });
      } else {
        checks.push({ name: 'Structured Data', present: false, value: null, rating: 'missing', detail: 'No JSON-LD structured data — limits rich snippet eligibility' });
      }
    }

    // ── Hreflang ── (derived from the HTML <head>, so gated with the HTML checks;
    // skipped on noindex pages — doesn't apply)
    if (!noindex && !input.hreflangExpectedNone && !hreflangNotApplicable) {
      const hreflangWeight = 5;
      maxPoints += hreflangWeight;
      const alternates = input.hreflang ?? [];
      const hreflangIssues = alternates.length ? hreflangProblems(alternates, input.pageUrl, input.hreflangOneWay ?? [], input.canonicalHost) : [];
      if (hreflangIssues.length) {
        checks.push({ name: 'Hreflang', present: true, value: `${alternates.length} alternate(s)`, rating: 'warning', detail: `hreflang (${alternates.length}): ${hreflangIssues.join('; ')}` });
      } else if (input.hasHreflang || alternates.length) {
        points += hreflangWeight;
        checks.push({ name: 'Hreflang', present: true, value: 'present', rating: 'good', detail: 'hreflang alternate links configured for i18n' });
      } else if (input.siteHreflang?.length) {
        // The site is known i18n (root has hreflang) but this specific page
        // doesn't — could be a deliberately untranslated page, not a bug.
        checks.push({ name: 'Hreflang', present: false, value: null, rating: 'warning', detail: `site is i18n (root: ${input.siteHreflang.join(', ')}) — this page has none: fine if untranslated, else add self-ref + x-default` });
      } else {
        // Not missing per se — only matters for multilingual sites
        checks.push({ name: 'Hreflang', present: false, value: null, rating: 'warning', detail: 'No hreflang — add if site has multiple language versions' });
      }
    }
  }

  // ── robots.txt + sitemap — only evaluated when the robots scanner ran ──
  if (robotsScanned) {
    // ── Robots.txt ──
    const robotsWeight = 5;
    if (robots?.robotsTxt) {
      maxPoints += robotsWeight;
      const summary = robots.robotsSummary;
      // `*` closed while Googlebot's own group lets it in (RFC 9309: a crawler follows its most specific group)
      const googlebotIn = summary?.blocksAll === true && robotsDisallows(robots.robotsTxt, '/')?.googlebotAllowed === true;
      const blocked = googlebotIn ? 'crawlers for * (Googlebot is allowed by its own group)'
        : summary?.blocksAll ? 'all crawlers (Disallow: / for *)'
        : summary?.blockedAgents.some((a) => /^googlebot$/i.test(a)) ? 'Googlebot (Disallow: /)' : null;
      if (blocked && !noindex) {
        // An indexable page behind a robots.txt that shuts the crawler out: it cannot be crawled at all.
        checks.push({ name: 'robots.txt', present: true, value: 'blocks crawlers', rating: 'bad', detail: `robots.txt blocks ${blocked} — ${googlebotIn ? 'every other crawler is shut out' : 'the site cannot be crawled'}` });
      } else {
        points += robotsWeight;
        checks.push({ name: 'robots.txt', present: true, value: 'present', rating: 'good', detail: blocked ? `robots.txt found — blocks ${blocked}, as expected on a noindex page` : 'robots.txt found' });
      }
    } else if (!input.robotsTxtUnknown) {
      maxPoints += robotsWeight;
      checks.push({ name: 'robots.txt', present: false, value: null, rating: 'missing', detail: 'No robots.txt — crawlers have no directives' });
    }

    // ── Sitemap ──
    const sitemapWeight = 10;
    const sitemapState = input.sitemapState ?? (robots?.sitemapUrls?.length ? 'found' : input.sitemapUnknown ? 'unknown' : 'absent');
    if ((sitemapState === 'found' || sitemapState === 'unverified') && robots?.sitemapUrls?.length) {
      maxPoints += sitemapWeight;
      points += sitemapWeight;
      checks.push({ name: 'Sitemap', present: true, value: `${robots.sitemapUrls.length} URL(s)`, rating: 'good', detail: sitemapState === 'unverified' ? `${robots.sitemapUrls[0]} (not verified: some named sitemaps are on another host or beyond the first five, not fetched)` : robots.sitemapUrls[0] });
    } else if (sitemapState === 'absent') {
      maxPoints += sitemapWeight;
      checks.push({
        name: 'Sitemap', present: false, value: null, rating: 'missing',
        detail: robots?.sitemapUrls?.length
          ? `Sitemap named in robots.txt (${robots.sitemapUrls[0]}) is not there — no sitemap is served at that address`
          : 'No sitemap referenced in robots.txt — slower crawl discovery',
      });
    }
  }

  // ── HTTPS ── (self-gating: only scored when a status code was actually observed)
  const httpsWeight = 5;
  if (input.statusCode && input.statusCode >= 200 && input.statusCode < 400) {
    maxPoints += httpsWeight;
    if (input.finalScheme === 'http') {
      // Reached over plain HTTP — never claim "served over HTTPS" (the old check
      // did, purely because a 2xx arrived). No points: fine for LAN/staging,
      // must be HTTPS before production.
      checks.push({ name: 'HTTPS', present: false, value: 'http', rating: 'warning', detail: 'Served over plain HTTP — acceptable for LAN/staging only, must be HTTPS in production' });
    } else {
      points += httpsWeight;
      checks.push({ name: 'HTTPS', present: true, value: 'yes', rating: 'good', detail: 'Site served over HTTPS' });
    }
  } else if (input.statusCode) {
    maxPoints += httpsWeight;
    checks.push({ name: 'HTTPS', present: true, value: `HTTP ${input.statusCode}`, rating: 'warning', detail: `Unexpected status: ${input.statusCode}` });
  }

  // maxPoints is 0 only when neither source scanner produced a result (e.g. the
  // HTTP fetch both html and robots depend on failed) — that's "not evaluated",
  // not a perfect (nor a zero) score. Don't fabricate either.
  const score = maxPoints === 0 ? null : Math.round((points / maxPoints) * 100);
  let skipped: string[] | undefined;
  let skipReasons: Record<string, string> | undefined;
  if (noindex && htmlScanned) {
    skipped = ['Meta Description', 'Canonical URL', 'Hreflang', 'Structured Data'];
  } else if (isLegalRoute && htmlScanned) {
    skipped = ['Structured Data'];
    skipReasons = { 'Structured Data': 'legal/utility page — schema not expected' };
  }
  if (input.hreflangExpectedNone && htmlScanned && !noindex) { skipped = [...(skipped ?? []), 'Hreflang']; skipReasons = { ...(skipReasons ?? {}), Hreflang: 'expected none (--expect-hreflang)' }; }
  else if (hreflangNotApplicable && htmlScanned && !noindex) { skipped = [...(skipped ?? []), 'Hreflang']; skipReasons = { ...(skipReasons ?? {}), Hreflang: 'not applicable (single-language site)' }; }
  const soft404 = htmlScanned ? softNotFound(html?.errorPage, input.responseStatus, noindex) : undefined;
  return {
    score, checks, evaluated: checks.length, total: SEO_TOTAL_CHECKS,
    ...(skipped ? { skipped } : {}),
    ...(skipReasons ? { skipReasons } : {}),
    ...(soft404 ? { soft404 } : {}),
  };
}

/** Score again after `--pages` found a second language. The Sitemap row keeps what
 *  `--pages all` wrote into it meanwhile. */
export function rescoreWithLanguages(previous: SeoResult, input: SeoInput): SeoResult {
  const next = scanSeo({ ...input, singleLanguage: false });
  const sitemap = previous.checks.find((c) => c.name === 'Sitemap');
  return { ...next, checks: next.checks.map((c) => (c.name === 'Sitemap' && sitemap ? sitemap : c)) };
}

/** Checks a full scan evaluates: 9 HTML-derived + 2 robots-derived + HTTPS. */
export const SEO_CHECK_NAMES: string[] = ['Title', 'Meta Description', 'Canonical URL', 'Open Graph', 'Twitter Card', 'Language', 'Viewport', 'Structured Data', 'Hreflang', 'robots.txt', 'Sitemap', 'HTTPS'];
export const SEO_TOTAL_CHECKS = 12;
