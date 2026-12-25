import { isFetchAllowed } from '../fetch-guard.js';
import { isLocalTarget, rebaseToTarget } from '../utils.js';
import type { ScanningConfig } from '../types.js';

/** What is known about the file `og:image` names. */
export type OgImageState =
  | { state: 'ok' }
  /** Answered, and it is not an image a social card can show. */
  | { state: 'broken'; detail: string }
  /** No verdict: the fetch failed, was refused, or was not made. */
  | { state: 'unverified'; detail: string }
  /** Assets skipped (`--skip-assets`): the tag is there, the file was not asked for. */
  | { state: 'not-probed' };

export interface OgImageProbeDeps {
  domain: string;
  config: Pick<ScanningConfig, 'timeout' | 'userAgent' | 'scheme'>;
  fetchImpl?: typeof fetch;
  isAllowed?: typeof isFetchAllowed;
}

/** `probe(image, pageUrl, canonicalHost)`: the state of one og:image value. */
export type OgImageProbe = (image: string | undefined, pageUrl: string, canonicalHost?: string) => Promise<OgImageState | undefined>;

const MAX_REDIRECTS = 5;
const bare = (h: string): string => h.toLowerCase().replace(/^www\./, '');

/** A probe that asks for each distinct URL once per scan. It never throws. */
export function createOgImageProbe({ domain, config, fetchImpl = fetch, isAllowed = isFetchAllowed }: OgImageProbeDeps): OgImageProbe {
  const local = isLocalTarget(domain, config.scheme);
  const seen = new Map<string, Promise<OgImageState>>();

  /** Follow redirects by hand: the page chose the URL, so every hop passes the SSRF guard. */
  async function request(url: string, method: 'HEAD' | 'GET', signal: AbortSignal): Promise<{ status: number; type: string }> {
    let next = url;
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const verdict = await isAllowed(next, domain);
      if (!verdict.allowed) throw new Error(verdict.reason ?? 'blocked');
      const resp = await fetchImpl(next, {
        method,
        redirect: 'manual',
        signal,
        headers: { 'User-Agent': config.userAgent, ...(method === 'GET' ? { Range: 'bytes=0-0' } : {}) },
      });
      try { await resp.body?.cancel(); } catch { /* nothing to release */ }
      const location = resp.status >= 300 && resp.status < 400 ? resp.headers.get('location') : null;
      if (!location) return { status: resp.status, type: (resp.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase() };
      next = new URL(location, next).href;
    }
    throw new Error('too many redirects');
  }

  async function check(url: string): Promise<OgImageState> {
    const isImage = (r: { status: number; type: string }): boolean => r.status >= 200 && r.status < 300 && r.type.startsWith('image/');
    try {
      let answer = await request(url, 'HEAD', AbortSignal.timeout(config.timeout));
      if (isImage(answer)) return { state: 'ok' };
      // Servers refuse or mishandle HEAD in many ways; only a GET answer is a verdict.
      answer = await request(url, 'GET', AbortSignal.timeout(config.timeout));
      if (isImage(answer)) return { state: 'ok' };
      const { status, type } = answer;
      if (status === 429 || status === 416 || status < 200 || (status >= 300 && status < 400)) return { state: 'unverified', detail: `HTTP ${status}` };
      if (status >= 400) return { state: 'broken', detail: `${status} (${url})` };
      // A missing or generic type says nothing about the bytes.
      if (type === '' || type.endsWith('/octet-stream')) return { state: 'unverified', detail: type ? `served as ${type}` : 'no content type' };
      return { state: 'broken', detail: `${type}, not an image (${url})` };
    } catch (e) {
      const err = e as Error & { cause?: { code?: string } };
      return { state: 'unverified', detail: err.name === 'TimeoutError' ? 'timed out' : err.cause?.code ?? err.message };
    }
  }

  const once = (url: string): Promise<OgImageState> => {
    const known = seen.get(url) ?? check(url);
    seen.set(url, known);
    return known;
  };

  return async (image, pageUrl, canonicalHost) => {
    if (!image) return undefined;
    let url: URL;
    try { url = new URL(image, pageUrl); } catch { return { state: 'unverified', detail: 'not a valid URL' }; }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return { state: 'unverified', detail: `${url.protocol} URL` };
    url.hash = '';
    if (!local || url.host === domain || url.host === new URL(pageUrl).host) return once(url.href);

    // A local or preview build names the production host. The production site may not
    // have the new image yet, so the build itself is asked, and a miss proves nothing.
    if (!canonicalHost) return { state: 'unverified', detail: `on ${url.host}, and the page names no canonical host to compare` };
    if (bare(url.hostname) !== bare(canonicalHost)) return once(url.href);
    const here = await once(rebaseToTarget(url.href, domain, config.scheme ?? 'https'));
    return here.state === 'broken' ? { state: 'unverified', detail: `not served by this local target: ${here.detail}` } : here;
  };
}

/** What to append to the Open Graph row for a tag that is present. */
export function ogImageNote(s: OgImageState | undefined): string {
  if (s?.state === 'unverified') return `; og:image not verified (${s.detail})`;
  if (s?.state === 'not-probed') return '; og:image presence only (assets skipped, file not requested)';
  return '';
}
