import { platformSuffix } from '../platform-hosts.js';
import { orgDomain } from './dns.js';
import { extractTags } from './markup.js';

/** What one page says about the languages of its site. */
export interface LanguageSigns {
  /** `<html lang>` lower-cased, or null. */
  lang: string | null;
  /** The page shows that another language version may exist. */
  variant: boolean;
}

const languageNames = new Intl.DisplayNames(['en'], { type: 'language', fallback: 'none' });

/** `de`, `en-us`, `zh-hans`: a language code, alone in a path segment or a host label. */
function isLocaleCode(s: string): boolean {
  const m = /^([a-z]{2})(?:[-_](?:[a-z]{2}|[a-z]{4}|\d{3}))?$/i.exec(s);
  return m !== null && languageNames.of(m[1]!.toLowerCase()) !== undefined;
}

const bare = (h: string): string => h.toLowerCase().replace(/^www\./, '');

/** What follows one of these is a name, not a language: `/tags/ts`, `/category/it/`. */
const NAME_PARENT = /^(?:tags?|categor(?:y|ies)|users?|topics?|labels?|authors?)$/i;

/** True when the first or the last segment of `path` is a locale code (`/de/`,
 *  `/about/de`), or a file name ends in one (`/index.de.html`, `/index-de.html`). */
export function hasLocaleSegment(path: string): boolean {
  const segments = path.split('/').filter(Boolean);
  const last = segments.at(-1);
  if (last === undefined) return false;
  if (isLocaleCode(segments[0]!)) return true;
  const isName = NAME_PARENT.test(segments.at(-2) ?? '');
  if (isLocaleCode(last)) return !isName;
  const file = /^(.*)\.[a-z][a-z\d]{1,4}$/i.exec(last)?.[1];
  if (!file || (isName && isLocaleCode(file))) return false;
  // `log-in.html` holds a word, not a language: a hyphen counts after an index name only.
  return isLocaleCode(file.replace(/^.*\./, ''))
    // `sign_in.php` is no Indonesian page, though `in` is its old code.
    || (!/_in$/i.test(file) && (isLocaleCode(file.replace(/^[^_]*_/, '')) || isLocaleCode(file.replace(/^.*_/, ''))))
    || isLocaleCode(file.replace(/^(?:index|home|default|start)-/i, ''));
}

/** Two-letter domains sold to everybody: `site.io` is no country version of `site.com`. */
const GENERIC_CC = new Set(['io', 'ai', 'co', 'me', 'tv', 'cc', 'fm', 'ly', 'gg', 'sh', 'to']);
const isCountryHost = (host: string): boolean => /\.[a-z]{2}$/.test(host) && !GENERIC_CC.has(host.slice(-2));

/** `site.de` for `site.com`: the same name under another top-level domain, a country's
 *  on at least one side. */
function isOtherTld(host: string, page: string): boolean {
  if (!isCountryHost(host) && !isCountryHost(page)) return false;
  // `jane.github.io` and `github.com` are not one site.
  if (platformSuffix(host) || platformSuffix(page)) return false;
  const [a, b] = [orgDomain(host) ?? host, orgDomain(page) ?? page];
  return a !== b && a.split('.')[0] === b.split('.')[0];
}

const LANGUAGE_PARAMS = ['lang', 'locale', 'hl', 'language'];
/** `en` for `en-US`: a region is not another language. */
const primaryLang = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase().split(/[-_]/)[0]!;

/** Read the signs of one page. Any doubt counts as a variant: the Hreflang check
 *  then stays as it is. `siteHosts` are the hosts whose links are internal. */
export function languageSigns(html: string, lang: string | null, pageUrl: string, siteHosts: Array<string | undefined>): LanguageSigns {
  const signs: LanguageSigns = { lang: lang?.trim().toLowerCase() || null, variant: false };
  const anchors = extractTags(html, 'a');
  const links = extractTags(html, 'link');
  signs.variant = links.some((a) => a.has('hreflang'))
    || extractTags(html, 'meta').some((a) => (a.get('property') ?? a.get('name') ?? '').toLowerCase() === 'og:locale:alternate');
  if (signs.variant) return signs;

  let page: URL;
  try { page = new URL(pageUrl); } catch { return { ...signs, variant: true }; }
  const hosts = [page.hostname, ...siteHosts].filter((h): h is string => !!h).map(bare);
  const resolve = (href: string): URL | null => {
    try {
      const u = new URL(href, page);
      return u.protocol === 'http:' || u.protocol === 'https:' ? u : null;
    } catch { return null; }
  };
  const isOwnSite = (host: string): boolean =>
    hosts.some((h) => host === h || host.endsWith(`.${h}`) || (h.endsWith(`.${host}`) && !platformSuffix(h)) || isOtherTld(host, h));

  // The language a link declares says something about this site only when it stays on it.
  const declared = [...links, ...anchors].some((a) => {
    const own = primaryLang(lang);
    if (![a.get('lang'), a.get('hreflang')].some((l) => primaryLang(l) !== '' && primaryLang(l) !== own)) return false;
    const u = resolve(a.get('href') ?? '');
    return u !== null && isOwnSite(bare(u.hostname));
  });
  const targets = [
    ...anchors.map((a) => a.get('href')),
    // `de`, `US/CA` or `01/no/2024` may be a country or a filter; a path is a page.
    ...extractTags(html, 'option').map((o) => o.get('value')).filter((v) => v !== undefined && /^(?:\/|\?|https?:)/i.test(v)),
  ];
  signs.variant = declared || hasLocaleSegment(page.pathname) || targets.some((href) => {
    const u = href ? resolve(href) : null;
    if (!u) return false;
    const host = bare(u.hostname);
    // `de.site.example` is a language version of `site.example`.
    const sub = hosts.map((h) => (host.endsWith(`.${h}`) ? host.slice(0, -h.length - 1) : '')).find(Boolean);
    if (sub && isLocaleCode(sub)) return true;
    if (!hosts.includes(host)) return hosts.some((h) => isOtherTld(host, h));
    return hasLocaleSegment(u.pathname) || LANGUAGE_PARAMS.some((q) => u.searchParams.has(q));
  });
  return signs;
}

/** One declared language on every page and no sign of another. A root without
 *  `<html lang>` proves nothing, so the answer is then false. */
export function isSingleLanguage(root: LanguageSigns | null, pages: LanguageSigns[] = []): boolean {
  if (!root?.lang || root.variant) return false;
  return pages.every((p) => !p.variant && (p.lang === null || p.lang === root.lang));
}
