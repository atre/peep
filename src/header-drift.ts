import type { AssetHeaderDrift } from './types.js';

/** Response headers of one asset the assets scanner fetched. */
export interface AssetHeaders {
  /** URL the response came from. */
  url: string;
  kind: 'favicon' | 'css' | 'js';
  /** Lower-cased names. */
  headers: Record<string, string>;
}

/** CSP as a comparable value: order, case and spacing do not count, nor do the
 *  parts that change per request or per page (nonces, hashes, report targets).
 *  Several policies (comma-joined) stay several. */
function normalizeCsp(csp: string): string {
  return csp.toLowerCase().split(',').map((policy) => policy.split(';')
    .map((d) => {
      const [name, ...sources] = d.trim().split(/\s+/);
      return [name, ...[...new Set(sources)].filter((s) => !/^'(?:nonce|sha256|sha384|sha512)-/.test(s)).sort()].join(' ');
    })
    .filter((d) => d && !/^report-(?:uri|to)\b/.test(d))
    .sort()
    .join('; ')).filter(Boolean).sort().join(', ');
}

/** `default-src 'none'` or `sandbox`: a lock-down written for files on purpose, not an old copy of the page's policy. */
function isLockdownCsp(csp: string): boolean {
  return /(?:^|[;,])\s*(?:default-src\s+'none'|sandbox\b)/i.test(csp);
}

const tokens = (sep: RegExp) => (v: string) =>
  [...new Set(v.toLowerCase().split(sep).map((t) => t.replace(/\s+/g, '')).filter(Boolean))].sort().join(';');

const COMPARED: Array<{ name: string; normalize: (v: string) => string }> = [
  { name: 'Content-Security-Policy', normalize: normalizeCsp },
  { name: 'Strict-Transport-Security', normalize: tokens(/;/) },
  { name: 'X-Content-Type-Options', normalize: tokens(/,/) },
];

/** What the response says about being an old cached copy: `age: 8123, cf-cache-status: HIT`. */
function cacheHint(headers: Record<string, string>): string | undefined {
  const parts = ['age', 'cf-cache-status', 'x-cache', 'cache-control'].filter((h) => headers[h]).map((h) => `${h}: ${headers[h]}`);
  return parts.length > 0 ? parts.join(', ') : undefined;
}

/**
 * Same-origin assets whose security headers disagree with the page's (a stale
 * edge cache). A header missing on either side is not drift, most hosts send
 * some only on HTML. The exception is `Access-Control-Allow-Origin: *` on a
 * script or stylesheet of a page that does not send `*` itself.
 * Undefined when there was no same-origin asset response to compare.
 */
export function headerDrift(
  pageUrl: string,
  pageHeaders: Record<string, string>,
  assets: AssetHeaders[],
): AssetHeaderDrift[] | undefined {
  let origin: string;
  try { origin = new URL(pageUrl).origin; } catch { return undefined; }
  const seen = new Set<string>();
  const own = assets.filter((a) => {
    try { if (new URL(a.url).origin !== origin) return false; } catch { return false; }
    // An HTML answer is the site's fallback page, not the file.
    if (/^\s*text\/html/i.test(a.headers['content-type'] ?? '') || seen.has(a.url)) return false;
    seen.add(a.url);
    return true;
  });
  if (own.length === 0) return undefined;

  const out: AssetHeaderDrift[] = [];
  for (const a of own) {
    const cache = cacheHint(a.headers);
    const add = (header: string, page: string | null, asset: string) =>
      out.push({ url: a.url, header, page, asset, ...(cache ? { cache } : {}) });
    for (const { name, normalize } of COMPARED) {
      const page = pageHeaders[name.toLowerCase()];
      const asset = a.headers[name.toLowerCase()];
      if (!page || !asset || normalize(page) === normalize(asset)) continue;
      if (name === 'Content-Security-Policy' && isLockdownCsp(asset)) continue;
      add(name, page, asset);
    }
    const acao = 'access-control-allow-origin';
    if (a.kind !== 'favicon' && a.headers[acao]?.trim() === '*' && pageHeaders[acao]?.trim() !== '*') {
      add('Access-Control-Allow-Origin', pageHeaders[acao] ?? null, '*');
    }
  }
  return out;
}

/** One text line per differing header, naming the asset paths. */
export function headerDriftLines(drift: AssetHeaderDrift[] | undefined): string[] {
  const byHeader = new Map<string, AssetHeaderDrift[]>();
  for (const d of drift ?? []) byHeader.set(d.header, [...(byHeader.get(d.header) ?? []), d]);
  return [...byHeader].map(([header, list]) => {
    const paths = list.map((d) => { try { return new URL(d.url).pathname; } catch { return d.url; } });
    const shown = paths.slice(0, 3).join(', ') + (paths.length > 3 ? ` and ${paths.length - 3} more` : '');
    const what = header === 'Access-Control-Allow-Origin'
      ? `* on ${shown}, ${list[0]!.page === null ? 'not sent' : list[0]!.page} on the page`
      : `${shown} ${paths.length === 1 ? 'sends' : 'send'} another value than the page`;
    const age = list.find((d) => d.cache)?.cache;
    return `Asset headers differ: ${header} — ${what} (stale edge cache?${age ? ` ${age}` : ''})`;
  });
}
