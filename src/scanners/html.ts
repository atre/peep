import { shortHash } from '../utils.js';
import type { HtmlResult, JsonLdData } from '../types.js';
import { decodeHtmlEntities, extractTags } from './markup.js';
import { extractEmails } from './emails.js';
import { jsonLdBlocks, jsonLdProperties } from './jsonld.js';
import { loadedScriptSources } from './page-tags.js';
import { errorPageText } from './soft-404.js';

export { extractTags } from './markup.js';

/** True when a `<link>`'s `rel`, a space-separated token list, holds `rel`. */
export function hasRel(attrs: Map<string, string>, rel: string): boolean {
  return (attrs.get('rel') ?? '').toLowerCase().split(/\s+/).includes(rel);
}

export function scanHtml(html: string): HtmlResult {
  const metas = extractTags(html, 'meta');
  const metaRobots = extractRobotsMetas(metas);
  const canonicals = extractLinks(html, 'canonical');
  const jsonLd = extractJsonLd(html);
  const { issues: jsonLdIssues, hints: jsonLdHints } = jsonLdProperties(html);
  const rawTitle = extractMeta(html, /<title[^>]*>([^<]+)<\/title>/i);
  const title = rawTitle ? decodeHtmlEntities(rawTitle) : null;
  const errorPage = errorPageText(html, title);
  const { emails, sources: emailSources } = extractEmails(html);
  return {
    title,
    metaGenerator: metaContent(metas, 'generator'),
    metaViewport: metaContent(metas, 'viewport'),
    metaRating: metaContent(metas, 'rating'),
    metaDescription: metaContent(metas, 'description'),
    metaRobots: metaRobots ?? null,
    ogTags: metaMap(metas, 'property', 'og:'),
    twitterCards: metaMap(metas, 'name', 'twitter:'),
    canonicalUrl: canonicals[0] ?? null,
    ...(canonicals.length > 1 ? { canonicalUrls: canonicals } : {}),
    scriptSources: loadedScriptSources(html),
    stylesheetSources: extractStylesheets(html),
    htmlLang: extractHtmlLang(html),
    headStructureHash: hashHeadStructure(html),
    bodyStructureHash: hashBodyStructure(html),
    inlineScriptHashes: extractInlineHashes(
      html,
      /<script(?![^>]*src)[^>]*>([\s\S]*?)<\/script>/gi,
    ),
    inlineStyleHashes: extractInlineHashes(html, /<style[^>]*>([\s\S]*?)<\/style>/gi),
    comments: extractComments(html),
    jsonLd: jsonLd.items,
    ...(jsonLd.errors > 0 ? { jsonLdErrors: jsonLd.errors } : {}),
    formEndpoints: extractFormEndpoints(html),
    emails,
    ...(emails.length ? { emailSources } : {}),
    ...(jsonLdIssues.length ? { jsonLdIssues } : {}),
    ...(jsonLdHints.length ? { jsonLdHints } : {}),
    ...(errorPage ? { errorPage } : {}),
  };
}

function extractMeta(html: string, pattern: RegExp): string | null {
  const match = html.match(pattern);
  return match?.[1]?.trim() ?? null;
}

type Tags = ReturnType<typeof extractTags>;

/** Content of the first non-empty `<meta name="…">` with this name, or null. */
function metaContent(metas: Tags, name: string): string | null {
  return metas.find((a) => a.get('name')?.toLowerCase() === name && a.get('content'))?.get('content') ?? null;
}

/** `<meta property|name="<prefix>…">` tags as name → content. Empty ones are left out
 *  and the first of a repeated tag wins, as Open Graph prescribes. */
function metaMap(metas: Tags, attr: 'property' | 'name', prefix: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const a of metas) {
    const key = a.get(attr)?.toLowerCase() ?? '';
    const content = a.get('content');
    if (key.startsWith(prefix) && key.length > prefix.length && content) tags[key] ??= content;
  }
  return tags;
}

/** Every `<meta name="robots">` and `<meta name="googlebot">` content in document
 *  order, joined with ", " — a `noindex` in any one of them is in the result, so
 *  the most restrictive directive wins. Null when the page has none. */
function extractRobotsMetas(metas: Tags): string | null {
  const values = metas
    .filter((attrs) => /^(?:robots|googlebot)$/i.test(attrs.get('name') ?? ''))
    .map((attrs) => attrs.get('content') ?? '')
    .filter(Boolean);
  return values.length ? values.join(', ') : null;
}

/** Every distinct href of `<link rel="…">` tags with this rel, in document order. */
function extractLinks(html: string, rel: string): string[] {
  const hrefs = extractTags(html, 'link')
    .filter((attrs) => hasRel(attrs, rel))
    .map((attrs) => attrs.get('href') ?? '')
    .filter(Boolean);
  return [...new Set(hrefs)];
}

function extractStylesheets(html: string): string[] {
  const results: string[] = [];
  // Match <link> tags that have rel="stylesheet" — handle any attribute order
  const linkRe = /<link\b([^>]*)>/gi;
  let match: RegExpExecArray | null;
  while ((match = linkRe.exec(html)) !== null) {
    const attrs = match[1] ?? '';
    if (/rel=['"]stylesheet['"]/i.test(attrs)) {
      const href = attrs.match(/href=['"]([^'"]+)['"]/i);
      if (href?.[1]) results.push(href[1]);
    }
  }
  return results;
}

/** Language of the `<html>` tag; `xml:lang` stands in on an XHTML page without `lang`. */
function extractHtmlLang(html: string): string | null {
  const attrs = extractTags(html, 'html')[0];
  return attrs?.get('lang') || attrs?.get('xml:lang') || null;
}

function hashHeadStructure(html: string): string {
  const head = html.match(/<head[^>]*>([\s\S]*?)<\/head>/i)?.[1] ?? '';
  // Extract tag names in order (structure, not content)
  const tags = head.match(/<[a-z][a-z0-9]*/gi)?.join(',') ?? '';
  return shortHash(tags);
}

function hashBodyStructure(html: string): string {
  const body = html.match(/<body[^>]*>([\s\S]*?)<\/body>/i)?.[1] ?? '';
  // Extract top-level structural elements
  const structure =
    body
      .replace(/<!--[\s\S]*?-->/g, '')
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .match(/<(?:header|nav|main|section|article|aside|footer|div)[^>]*/gi)
      ?.map((tag) => {
        // Keep tag name + class/id for structure fingerprinting
        const name = tag.match(/<([a-z]+)/i)?.[1] ?? '';
        const cls = tag.match(/class=['"]([^'"]+)['"]/i)?.[1] ?? '';
        const id = tag.match(/id=['"]([^'"]+)['"]/i)?.[1] ?? '';
        return `${name}:${cls}:${id}`;
      })
      .join('|') ?? '';
  return shortHash(structure);
}

function extractInlineHashes(html: string, pattern: RegExp): string[] {
  const hashes: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(html)) !== null) {
    const content = match[1]?.trim();
    if (content && content.length > 10) {
      hashes.push(shortHash(content));
    }
  }
  return hashes;
}

/**
 * True for comments that carry human-readable content. Framework markers —
 * React/Next Suspense & hydration boundaries (`<!--$-->`, `<!--/$-->`,
 * `<!--$?-->`, `<!--$!-->`), Angular/Vue anchors (`<!---->`, `<!--[-->`,
 * `<!--]-->`), whitespace-only comments — are emitted on every page of the
 * framework and leak nothing, so they must not count as an OPSEC signal nor as
 * a shared-comment correlation hit. Anything without a run of ≥3 letters is
 * treated as a marker.
 */
export function isMeaningfulComment(comment: string): boolean {
  return /[A-Za-z\u00C0-\u024F\u0400-\u04FF]{3,}/.test(comment);
}

function extractComments(html: string): string[] {
  const comments: string[] = [];
  const re = /<!--([\s\S]*?)-->/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(html)) !== null) {
    const comment = match[1]?.trim();
    if (comment && isMeaningfulComment(comment)) comments.push(comment);
  }
  return comments;
}

// Third-party form/booking services whose action URLs or embed URLs are fingerprints
const FORM_ENDPOINT_PATTERNS = [
  /action=['"]([^'"]*formspree\.io[^'"]*)['"]/gi,
  /action=['"]([^'"]*formsubmit\.co[^'"]*)['"]/gi,
  /action=['"]([^'"]*getform\.io[^'"]*)['"]/gi,
  /action=['"]([^'"]*typeform\.com[^'"]*)['"]/gi,
  /action=['"]([^'"]*netlify[^'"]*)['"]/gi,
  /src=['"]([^'"]*calendly\.com\/[^'"]+)['"]/gi,
  /href=['"]([^'"]*calendly\.com\/[^'"]+)['"]/gi,
  /data-url=['"]([^'"]*calendly\.com\/[^'"]+)['"]/gi,
  /src=['"]([^'"]*tally\.so\/[^'"]+)['"]/gi,
  /action=['"]([^'"]*basin\.io[^'"]*)['"]/gi,
  /action=['"]([^'"]*fabform\.io[^'"]*)['"]/gi,
  // Detect Formspree/Calendly URLs in inline JS (fetch-based submissions)
  /['"]+(https:\/\/formspree\.io\/f\/[a-z0-9]+)['"]/gi,
  /['"]+(https:\/\/calendly\.com\/[^'"]+)['"]/gi,
];

function extractFormEndpoints(html: string): string[] {
  const endpoints = new Set<string>();
  for (const pattern of FORM_ENDPOINT_PATTERNS) {
    const re = new RegExp(pattern.source, pattern.flags);
    let match: RegExpExecArray | null;
    while ((match = re.exec(html)) !== null) {
      if (match[1]) endpoints.add(match[1]);
    }
  }
  return [...endpoints];
}

function walkJsonLd(value: unknown, depth: number, out: JsonLdData[]): void {
  if (depth > 5 || value === null || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const el of value) walkJsonLd(el, depth + 1, out);
    return;
  }
  const obj = value as Record<string, unknown>;
  if (obj['@type']) {
    const raw = Array.isArray(obj.sameAs) ? obj.sameAs : obj.sameAs ? [obj.sameAs] : [];
    const sameAs = raw.filter((s: unknown): s is string => typeof s === 'string');
    if (sameAs.length) {
      out.push({
        type: (obj['@type'] as JsonLdData['type']) ?? null,
        name: (obj.name as JsonLdData['name']) ?? null,
        url: (obj.url as JsonLdData['url']) ?? null,
        sameAs,
      });
    }
  }
  for (const v of Object.values(obj)) walkJsonLd(v, depth + 1, out);
}

function extractJsonLd(html: string): { items: JsonLdData[]; errors: number } {
  const results: JsonLdData[] = [];
  let errors = 0;
  for (const raw of jsonLdBlocks(html)) {
    try {
      const data = JSON.parse(raw);
      // Handle both single objects and @graph arrays
      const items = data['@graph'] ? data['@graph'] : [data];
      for (const item of items) {
        const sameAs = Array.isArray(item.sameAs) ? item.sameAs : item.sameAs ? [item.sameAs] : [];
        results.push({
          type: item['@type'] ?? null,
          name: item.name ?? null,
          url: item.url ?? null,
          sameAs: sameAs.filter((s: unknown) => typeof s === 'string'),
        });
        for (const [key, value] of Object.entries(item)) {
          if (key !== '@context') walkJsonLd(value, 1, results);
        }
      }
    } catch {
      // Malformed JSON-LD — counted, so the report can say a block does not parse
      errors++;
    }
  }
  return { items: results, errors };
}
