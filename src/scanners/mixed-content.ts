import type { MixedContent, MixedContentRef, PageAudit, SecurityHeader, SecurityResult } from '../types.js';
import { clip, isRunnableScript, listTags, oneLine } from './page-tags.js';

const MAX_SHOWN = 3;

/** `http://` subresources of an https page. Active: what a browser blocks or
 *  warns about (script, stylesheet, iframe, plugin, form target). Passive: images,
 *  media and CSS `url()`, which current browsers upgrade to https. Null when the page itself is
 *  not https, or its CSP has `upgrade-insecure-requests` (nothing loads over http). */
export function findMixedContent(html: string, pageUrl: string | null | undefined, csp?: string | null): MixedContent | null {
  if (!pageUrl || !/^https:/i.test(pageUrl)) return null;
  const upgrades = (policy: string): boolean => /(?:^|[;,])\s*upgrade-insecure-requests\s*(?:[;,]|$)/i.test(policy);
  if (csp && upgrades(csp)) return null;

  const tags = listTags(html);
  if (tags.some((t) => t.name === 'meta' && /^content-security-policy$/i.test(t.attrs.get('http-equiv') ?? '') && upgrades(t.attrs.get('content') ?? ''))) return null;

  let base = pageUrl;
  const baseHref = tags.find((t) => t.name === 'base' && t.attrs.has('href'))?.attrs.get('href');
  if (baseHref) try { base = new URL(baseHref, pageUrl).toString(); } catch { /* an invalid base is ignored */ }

  const active: MixedContentRef[] = [];
  const passive: MixedContentRef[] = [];
  const add = (list: MixedContentRef[], element: string, raw: string | undefined): void => {
    if (!raw) return;
    let url: URL;
    try { url = new URL(raw, base); } catch { return; }
    if (url.protocol !== 'http:' || isLoopback(url.hostname)) return;
    if (!list.some((r) => r.element === element && r.url === url.href)) list.push({ element, url: url.href });
  };

  for (const tag of tags) {
    const { name, attrs } = tag;
    switch (name) {
      case 'script':
        if (isRunnableScript(tag)) add(active, 'script', attrs.get('src'));
        break;
      case 'link':
        if ((attrs.get('rel') ?? '').toLowerCase().split(/\s+/).includes('stylesheet') && !attrs.has('disabled')) add(active, 'stylesheet', attrs.get('href'));
        else if ((attrs.get('rel') ?? '').toLowerCase().split(/\s+/).includes('modulepreload')) add(active, 'modulepreload', attrs.get('href'));
        break;
      case 'iframe':
        if (!attrs.has('srcdoc')) add(active, 'iframe', attrs.get('src'));
        break;
      case 'form':
        if (!/^dialog$/i.test(attrs.get('method') ?? '')) add(active, 'form', attrs.get('action'));
        break;
      case 'object':
        add(active, 'object', attrs.get('data'));
        break;
      case 'embed':
        add(active, 'embed', attrs.get('src'));
        break;
      case 'button':
      case 'input': {
        // Only a submit control uses its formaction; a <button> is one by default.
        const type = (attrs.get('type') ?? '').toLowerCase();
        if (name === 'button' ? type !== 'button' && type !== 'reset' : type === 'submit' || type === 'image') add(active, 'formaction', attrs.get('formaction'));
        break;
      }
      case 'style': {
        const { imports, urls } = styleUrls(tag.body ?? '');
        for (const url of imports) add(active, 'stylesheet', url);
        for (const url of urls) add(passive, 'style', url);
        break;
      }
      case 'img':
      case 'source':
      case 'audio':
      case 'video':
        add(passive, name, attrs.get('src'));
        if (name === 'img' || name === 'source') for (const url of srcsetUrls(attrs.get('srcset') ?? '')) add(passive, name, url);
        if (name === 'video') add(passive, name, attrs.get('poster'));
        break;
    }
  }
  return { active, passive };
}

/** URLs an inline stylesheet loads: `@import` brings in another stylesheet, any other
 *  `url()` an image or a font. The URL of `@namespace` is a name. */
function styleUrls(css: string): { imports: string[]; urls: string[] } {
  const out = { imports: [] as string[], urls: [] as string[] };
  const re = /\/\*[\s\S]*?(?:\*\/|$)|@namespace[^;{}]*|(@import\s+)?(?:url\(\s*(?:"([^"]*)"|'([^']*)'|([^\s"'()]*))\s*\)|"([^"\n]*)"|'([^'\n]*)')/gi;
  for (const m of css.matchAll(re)) {
    const url = m[2] ?? m[3] ?? m[4];
    if (m[1]) out.imports.push(url ?? m[5] ?? m[6] ?? '');
    else if (url) out.urls.push(url);
  }
  return out;
}

/** A loopback address is a trustworthy origin: browsers do not treat it as mixed content. */
function isLoopback(host: string): boolean {
  return host === 'localhost' || host.endsWith('.localhost') || host === '[::1]' || /^127\./.test(host);
}

/** Candidate URLs of a srcset. A URL may hold commas (`/w=80,q=75/a.jpg 1x`): only
 *  a comma that ends the URL, or follows its descriptor, separates candidates. */
function srcsetUrls(srcset: string): string[] {
  const out: string[] = [];
  const re = /[\s,]*(\S+)/y;
  for (let m = re.exec(srcset); m; m = re.exec(srcset)) {
    const url = m[1]!.replace(/,+$/, '');
    if (url) out.push(url);
    if (url !== m[1]) continue;
    const comma = srcset.indexOf(',', re.lastIndex);
    if (comma === -1) break;
    re.lastIndex = comma + 1;
  }
  return out;
}

/** The `Mixed content` row over every page looked at; null when there is nothing
 *  to say. Active content is a warning, passive content alone an info line. */
export function mixedContentRow(pages: Array<{ route: string; found: MixedContent }>): SecurityHeader | null {
  const collect = (kind: 'active' | 'passive'): Map<string, string[]> => {
    const refs = new Map<string, string[]>();
    for (const page of pages) {
      for (const ref of page.found[kind]) {
        const key = `${ref.element} ${clip(oneLine(ref.url), 80)}`;
        const routes = refs.get(key) ?? [];
        if (!routes.includes(page.route)) routes.push(page.route);
        refs.set(key, routes);
      }
    }
    return refs;
  };
  const list = (refs: Map<string, string[]>): string => {
    const shown = [...refs].slice(0, MAX_SHOWN).map(([ref, routes]) => {
      if (routes.length === 1 && routes[0] === '/') return ref;
      return `${ref} (on ${routes.slice(0, MAX_SHOWN).map(oneLine).join(', ')}${routes.length > MAX_SHOWN ? `, +${routes.length - MAX_SHOWN} more` : ''})`;
    });
    return shown.join(', ') + (refs.size > MAX_SHOWN ? `, +${refs.size - MAX_SHOWN} more` : '');
  };
  const active = collect('active');
  const passive = collect('passive');
  if (active.size === 0 && passive.size === 0) return null;
  const row = { name: 'Mixed content', present: true, value: `${active.size} active, ${passive.size} passive` };
  const images = passive.size > 0 ? `${passive.size} image/media/style URL(s) over http:// (browsers upgrade them to https): ${list(passive)}` : '';
  if (active.size === 0) return { ...row, rating: 'good', info: true, detail: images };
  return { ...row, rating: 'warning', detail: `https page uses http:// for ${list(active)}${images ? `; also ${images}` : ''}` };
}

/** Rebuild the `Mixed content` row once the `--pages` routes are audited: one row
 *  per site, naming the routes. `isRoot` marks an audit of the root itself. */
export function addPageMixedContent(security: SecurityResult | null, audits: PageAudit[], isRoot: (audit: PageAudit) => boolean): void {
  if (!security) return;
  const pages = audits.flatMap((a) => (a.mixedContent && !isRoot(a) ? [{ route: a.route, found: a.mixedContent }] : []));
  if (pages.length === 0) return;
  const row = mixedContentRow([...(security.mixedContent ? [{ route: '/', found: security.mixedContent }] : []), ...pages]);
  if (!row) return;
  const at = security.headers.findIndex((h) => h.name === row.name);
  if (at === -1) security.headers.push(row);
  else security.headers[at] = row;
}
