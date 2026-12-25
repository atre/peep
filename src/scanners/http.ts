import * as http from 'node:http';
import * as https from 'node:https';
import { URL as NodeURL } from 'node:url';
import type { HeadersFileOverlay, HttpHop, HttpResult } from '../types.js';
import { readCapped } from '../fetch-guard.js';
import type { ScanningConfig } from '../types.js';
import { origin } from '../utils.js';
import { withResolverWarning } from '../resolver.js';
import { loadHeadersFile, overlayHeaders } from '../headers-file.js';

export interface HttpScanOutput {
  result: HttpResult;
  body: string | null;
  /** What `--headers-file` changed; absent without the flag. */
  overlay?: HeadersFileOverlay;
}

/** Request headers for a scan fetch. Accept-Language is included only when the
 *  caller explicitly set one (`--lang`) — sending none is the default and
 *  matches Googlebot, so a locale-default site isn't skewed toward EN.
 *  `Host` is included only when `--host` set a hostOverride. */
export function buildRequestHeaders(config: ScanningConfig): Record<string, string> {
  const headers: Record<string, string> = {
    'User-Agent': config.userAgent,
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  };
  if (config.acceptLanguage) headers['Accept-Language'] = config.acceptLanguage;
  if (config.hostOverride) headers['Host'] = config.hostOverride;
  return headers;
}

/**
 * Fetch equivalent for one request hop. When `config.hostOverride` (--host) is
 * set, routes through Node's raw http/https client instead of the global
 * fetch() — `Host` is a WHATWG-forbidden request-header name, and fetch()
 * (undici) silently drops it rather than sending it, so a spoofed Host header
 * can only be delivered this way. TLS SNI is spoofed the same way via
 * `servername`. The `url` connected to is always the literal one passed in —
 * only what's presented as Host/SNI changes.
 */
async function doFetch(url: string, config: ScanningConfig, timeoutMs: number): Promise<Response> {
  if (!config.hostOverride) {
    try {
      return await fetch(url, { headers: buildRequestHeaders(config), redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) {
      throw asHttpTimeout(e, url, timeoutMs) ?? e;
    }
  }
  return rawFetchWithHostOverride(url, config, timeoutMs);
}

/** Cap for the http:// fallback (and any later hop) once the https attempt timed
 *  out: a host that hung on https rarely answers on http, so the second wait is
 *  kept short — worst case ≈ timeout + 10 s instead of 2 × timeout. */
export const HTTP_FALLBACK_TIMEOUT_CAP_MS = 10_000;

/** The cap actually applied (http fallback, robots' sequential sitemap wait).
 *  Mutable only so tests can shrink it to milliseconds; nothing else writes it. */
export const httpFallbackCap = { ms: HTTP_FALLBACK_TIMEOUT_CAP_MS };

/** `25000` → `25s`, `150` → `0.15s`. */
export function formatSeconds(ms: number): string {
  return `${Number((ms / 1000).toFixed(3))}s`;
}

/** An HTTP request that got no answer in time. `url` is the request that hung. */
export class HttpTimeoutError extends Error {
  override name = 'TimeoutError';
  readonly url: string;
  constructor(message: string, url: string, options?: { cause?: unknown }) {
    super(message, options);
    this.url = url;
  }
}

/** The error as an HttpTimeoutError when it is a timeout — our own
 *  AbortSignal.timeout (`timeoutMs`), or fetch's built-in connect timeout
 *  (undici, its own duration) — else null (refused, TLS, DNS …). */
export function asHttpTimeout(e: unknown, url: string, timeoutMs: number): HttpTimeoutError | null {
  if (e instanceof HttpTimeoutError) return e;
  const err = e as { name?: string; cause?: { code?: string; message?: string } } | null;
  if (err?.name === 'TimeoutError') {
    return new HttpTimeoutError(`request timed out after ${formatSeconds(timeoutMs)}`, url, { cause: e });
  }
  if (err?.cause?.code === 'UND_ERR_CONNECT_TIMEOUT') {
    const ms = /timeout:\s*(\d+)\s*ms/i.exec(err.cause.message ?? '')?.[1];
    const msg = ms ? `connect timed out after ${formatSeconds(Number(ms))}` : 'connect timed out (fetch connect timeout)';
    return new HttpTimeoutError(msg, url, { cause: e });
  }
  return null;
}

/** One error for a scan in which several requests hung: every wait with its URL,
 *  so the message adds up to the run time. `last` is the error to report as such. */
export function joinTimeouts(timeouts: HttpTimeoutError[], last: HttpTimeoutError): HttpTimeoutError {
  if (timeouts.length < 2) return last;
  const [first, ...rest] = timeouts;
  const then = rest.map((t) => `, then ${t.message.replace(/^(?:request|connect) timed out /, '')} on ${t.url}`).join('');
  return new HttpTimeoutError(`${first!.message} on ${first!.url}${then}`, last.url, { cause: last });
}

/** Timeout for the http:// fallback after the https attempt failed with `firstError`. */
export function fallbackTimeoutMs(timeoutMs: number, firstError: unknown): number {
  return firstError instanceof HttpTimeoutError ? Math.min(httpFallbackCap.ms, timeoutMs) : timeoutMs;
}

function rawFetchWithHostOverride(url: string, config: ScanningConfig, timeoutMs: number): Promise<Response> {
  const target = new NodeURL(url);
  const isHttps = target.protocol === 'https:';
  const client = isHttps ? https : http;
  const headers = buildRequestHeaders(config);

  return new Promise((resolve, reject) => {
    const req = client.request(
      {
        hostname: target.hostname,
        port: target.port || (isHttps ? 443 : 80),
        path: `${target.pathname}${target.search}`,
        method: 'GET',
        headers,
        timeout: timeoutMs,
        ...(isHttps ? { servername: config.hostOverride, rejectUnauthorized: false } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const respHeaders = new Headers();
          for (const [key, value] of Object.entries(res.headers)) {
            if (value === undefined) continue;
            for (const v of Array.isArray(value) ? value : [value]) respHeaders.append(key, v);
          }
          resolve(
            new Response(Buffer.concat(chunks), {
              status: res.statusCode || 502,
              statusText: res.statusMessage ?? '',
              headers: respHeaders,
            }),
          );
        });
      },
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new HttpTimeoutError(`request timed out after ${formatSeconds(timeoutMs)}`, url)));
    req.end();
  });
}

/**
 * Auth-gate detection: a host fully behind Cloudflare Access 302s every path
 * to <team>.cloudflareaccess.com/cdn-cgi/access/…, so the followed redirect
 * chain lands on the IdP challenge page and every HTML-derived scanner would
 * grade THAT document, not the site. Flag it so downstream output can say
 * "requires authentication" instead of reporting artifacts of the login page.
 * `headers` must already be lowercase-keyed (as scanHttp collects them).
 */
export function detectAuthGate(
  finalUrl: string | null,
  headers: Record<string, string>,
): { provider: string; detail: string } | undefined {
  try {
    const u = finalUrl ? new URL(finalUrl) : null;
    if (
      u &&
      u.hostname.endsWith('.cloudflareaccess.com') &&
      u.pathname.startsWith('/cdn-cgi/access/')
    ) {
      return {
        provider: 'cloudflare-access',
        detail: `final URL is the Access login page (${u.hostname})`,
      };
    }
  } catch {
    /* unparseable finalUrl — header checks below still apply */
  }
  if (headers['cf-access-domain']) {
    return {
      provider: 'cloudflare-access',
      detail: `cf-access-domain: ${headers['cf-access-domain']}`,
    };
  }
  if (/^cloudflare-access\b/i.test(headers['www-authenticate'] ?? '')) {
    return { provider: 'cloudflare-access', detail: 'www-authenticate: Cloudflare-Access' };
  }
  return undefined;
}

export async function scanHttp(domain: string, config: ScanningConfig): Promise<HttpScanOutput> {
  const url = origin(domain, config.scheme);
  const start = Date.now();

  // Follow redirects manually to capture the full chain (cap at 10)
  const redirectChain: string[] = [];
  const hops: HttpHop[] = [];
  let currentUrl = url;
  let response: Response | null = null;
  let lastError: unknown = null;
  const timeouts: HttpTimeoutError[] = [];
  // Tracks the URL that actually produced `response` — needed because a raw
  // (hostOverride) Response built by rawFetchWithHostOverride has no `.url`
  // of its own (only fetch()'s real Response does), and the http-fallback hop
  // below reassigns `response` without ever updating `currentUrl`.
  let finalRequestUrl = currentUrl;

  // Lowered once the https attempt timed out (see HTTP_FALLBACK_TIMEOUT_CAP_MS),
  // so an http → https redirect back to the hung host can't wait the full timeout again.
  let hopTimeoutMs = config.timeout;
  for (let hop = 0; hop < 10; hop++) {
    try {
      const res = await doFetch(currentUrl, config, hopTimeoutMs);

      // 3xx redirect — follow manually
      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (location) {
          redirectChain.push(location);
          hops.push({ url: new URL(currentUrl).toString(), status: res.status, hsts: res.headers.has('strict-transport-security') });
          // Resolve relative URLs
          try {
            currentUrl = new URL(location, currentUrl).toString();
          } catch {
            currentUrl = location;
          }
          continue;
        }
      }

      response = res;
      finalRequestUrl = currentUrl;
      break;
    } catch (e) {
      lastError = e;
      if (e instanceof HttpTimeoutError) timeouts.push(e);
      // Try HTTP fallback on first attempt if HTTPS failed
      // (moot when the scan already started on http — currentUrl guard)
      if (hop === 0 && currentUrl.startsWith('https://')) {
        hopTimeoutMs = fallbackTimeoutMs(config.timeout, e);
        try {
          const httpUrl = `http://${domain}`;
          const res = await doFetch(httpUrl, config, hopTimeoutMs);

          if (res.status >= 300 && res.status < 400) {
            const location = res.headers.get('location');
            if (location) {
              redirectChain.push(location);
              hops.push({ url: new URL(httpUrl).toString(), status: res.status, hsts: res.headers.has('strict-transport-security') });
              try {
                currentUrl = new URL(location, httpUrl).toString();
              } catch {
                currentUrl = location;
              }
              continue;
            }
          }

          response = res;
          finalRequestUrl = httpUrl;
          break;
        } catch (fallbackError) {
          // both failed: the https error is the one reported, with the second wait when both hung
          if (e instanceof HttpTimeoutError && fallbackError instanceof HttpTimeoutError) timeouts.push(fallbackError);
        }
      }
      break;
    }
  }

  if (!response) {
    // dns.lookup() (used internally by fetch) may have attached a
    // peepResolverWarning when the OS resolver disagreed with the public one —
    // see src/resolver.ts. Surface it so `errors` explains *why*, not just ENOTFOUND.
    const err = lastError instanceof HttpTimeoutError ? joinTimeouts(timeouts, lastError)
      : lastError instanceof Error ? lastError : new Error('HTTP request failed');
    throw withResolverWarning(err);
  }

  const timing = Date.now() - start;

  // Read body for downstream scanners
  let body: string | null = null;
  try {
    if (response.ok || response.status < 400) {
      body = await readCapped(response);
    }
  } catch {
    // Body read failed, downstream scanners will cope
  }

  // Collect headers as plain object
  let headers: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });

  // Extract set-cookie headers
  const setCookies: string[] = [];
  const rawCookies = response.headers.getSetCookie?.() ?? [];
  setCookies.push(...rawCookies);

  const finalUrl = response.url || finalRequestUrl || null;
  const authGate = detectAuthGate(finalUrl, headers);

  // --headers-file: every scanner reads the headers the host will send.
  let overlay: HeadersFileOverlay | undefined;
  if (config.headersFile) {
    const { rules } = loadHeadersFile(config.headersFile);
    ({ headers, overlay } = overlayHeaders(config.headersFile, rules, headers, {
      domain, url: finalUrl ?? url, scheme: config.scheme, hostOverride: config.hostOverride,
    }));
    if (overlay.applied.some((n) => n.toLowerCase() === 'set-cookie')) setCookies.push(headers['set-cookie']!);
  }

  return {
    result: {
      statusCode: response.status,
      headers,
      serverHeader: headers['server'] ?? null,
      poweredBy: headers['x-powered-by'] ?? null,
      contentType: headers['content-type'] ?? null,
      timing,
      redirectChain,
      hops,
      setCookies,
      xRobotsTag: headers['x-robots-tag'] ?? null,
      finalUrl,
      acceptLanguage: config.acceptLanguage ?? null,
      ...(authGate ? { authGate } : {}),
      ...(overlay ? { headersFromFile: overlay.applied } : {}),
    },
    body,
    ...(overlay ? { overlay } : {}),
  };
}
