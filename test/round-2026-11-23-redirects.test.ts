// Acceptance tests for plans/2026-11-23-redirects-pages.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports and fields exist; tests then fail at runtime.
// No network: every request goes to a loopback server on an ephemeral port.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../src/config.js';
import { cmdScan } from '../src/commands/scan.js';
import * as scanMod from '../src/commands/scan.js';
import * as findingsMod from '../src/findings.js';
import { toFindings } from '../src/findings.js';
import { scanDomain } from '../src/scanners/index.js';
import { scanHttp } from '../src/scanners/http.js';
import { scanSeo } from '../src/scanners/seo.js';
import type { HtmlResult, HttpResult, PageAudit, PeepConfig, RobotsResult, ScanResult, ScanningConfig } from '../src/types.js';

// ── not-yet-existing exports and fields ──────────────────────────────

type Hop = { url: string; status: number; hsts: boolean };
type HttpWithHops = HttpResult & { hops?: Hop[] };
type AuditWithRedirect = PageAudit & { redirectStatus?: number; redirectedTo?: string };
type HopSource = { domain: string; http: HttpWithHops | null };

const httpStatusText = (scanMod as unknown as { httpStatusText?: (h: Pick<HttpWithHops, 'statusCode' | 'hops'>) => string }).httpStatusText;
const httpRedirectsText = (scanMod as unknown as { httpRedirectsText?: (h: Pick<HttpWithHops, 'redirectChain' | 'hops'>) => string | null }).httpRedirectsText;
const pageRedirectNote = (scanMod as unknown as { pageRedirectNote?: (p: Pick<AuditWithRedirect, 'url' | 'redirectStatus' | 'redirectedTo'>) => string }).pageRedirectNote;
const hstsHopNote = (findingsMod as unknown as { hstsHopNote?: (r: HopSource) => string | null }).hstsHopNote;

// ── harness ──────────────────────────────────────────────────────────

class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

/** Run a command in-process: process.exit becomes a throw, console/stdout are captured, ANSI stripped. */
async function runCommand(fn: () => Promise<unknown>): Promise<string> {
  const origExit = process.exit;
  const origLog = console.log;
  const origErr = console.error;
  const origWrite = process.stdout.write;
  let out = '';
  process.exit = ((c?: number) => { throw new ExitSignal(c ?? 0); }) as typeof process.exit;
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  console.error = () => {};
  // The test runner reports over stdout in binary frames: only capture the command's own text.
  process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
    if (typeof chunk !== 'string') return (origWrite as (...a: unknown[]) => boolean).call(process.stdout, chunk, ...rest);
    out += chunk;
    return true;
  }) as typeof process.stdout.write;
  try { await fn(); } catch (e) { if (!(e instanceof ExitSignal)) throw e; }
  finally { process.exit = origExit; console.log = origLog; console.error = origErr; process.stdout.write = origWrite; }
  return out.replace(/\x1b\[[0-9;]*m/g, '');
}

// An existing, empty config file: defaults only, and no dependence on how a missing --config path is treated.
const EMPTY_CONFIG = join(mkdtempSync(join(tmpdir(), 'peep-redirects-')), 'peeprc.json');
writeFileSync(EMPTY_CONFIG, '{}');

function cfg(over: Partial<ScanningConfig> = {}): PeepConfig {
  const config = loadConfig(EMPTY_CONFIG);
  config.scanning = { ...config.scanning, timeout: 1500, scheme: 'http', whoisEnabled: false, hashContent: true, ...over };
  return config;
}

type Route = { status?: number; headers?: Record<string, string>; body?: string };

/** Loopback server. `routes(target)` maps a path to its answer; anything else is 404. `seen` = `host + path` per request. */
async function site(routes: (target: string) => Record<string, Route>) {
  const seen: string[] = [];
  let table: Record<string, Route> = {};
  const srv = http.createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://x.test').pathname;
    seen.push(`${req.headers.host}${path}`);
    const r = table[path];
    if (!r) { res.writeHead(404, { 'content-type': 'text/plain' }).end('nf'); return; }
    res.writeHead(r.status ?? 200, { 'content-type': 'text/html', ...(r.headers ?? {}) }).end(r.body ?? '');
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  table = routes(target);
  return { target, seen, close: () => new Promise<void>((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}

const page = (head = '') =>
  `<!doctype html><html lang="en"><head><title>A fixture page for the redirects suite</title>${head}</head><body>ok</body></html>`;
const xml = { 'content-type': 'application/xml' };
const text = { 'content-type': 'text/plain' };
const urlset = (urls: string[]) =>
  `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${urls.map((u) => `<url><loc>${u}</loc></url>`).join('')}</urlset>`;

function httpResult(over: Partial<HttpWithHops> = {}): HttpWithHops {
  return {
    statusCode: 200, headers: {}, serverHeader: null, poweredBy: null, contentType: 'text/html', timing: 10,
    redirectChain: [], setCookies: [], xRobotsTag: null, finalUrl: 'https://a.example/', acceptLanguage: null,
    ...over,
  };
}

function scan(domain: string, over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}

const HSTS_VALUE = 'max-age=63072000; includeSubDomains';
const HSTS_ROW = { name: 'Strict-Transport-Security', present: true, value: HSTS_VALUE, rating: 'good' as const, detail: 'max-age=63072000, includeSubDomains' };
const wwwHop: Hop = { url: 'https://www.a.example/', status: 301, hsts: false };
const HOP_ID = /\/hsts-redirect-hop$/;

// ── 1. http.hops: every followed redirect, with its status and HSTS ──

test('scanHttp records each redirect hop: request URL, status, whether it sent HSTS', async () => {
  const s = await site((t) => ({
    '/': { status: 301, headers: { location: '/a/' } },
    '/a/': { status: 302, headers: { location: `http://${t}/b/`, 'strict-transport-security': 'max-age=31536000' } },
    '/b/': { body: page() },
  }));
  try {
    const { result } = await scanHttp(s.target, cfg().scanning);
    assert.equal(result.statusCode, 200);
    assert.deepEqual(result.redirectChain, ['/a/', `http://${s.target}/b/`], 'redirectChain keeps its shape: the raw Location values');
    assert.deepEqual((result as HttpWithHops).hops, [
      { url: `http://${s.target}/`, status: 301, hsts: false },
      { url: `http://${s.target}/a/`, status: 302, hsts: true },
    ]);
  } finally { await s.close(); }
  // no redirect: an empty array, not an absent field
  const plain = await site(() => ({ '/': { body: page() } }));
  try {
    const { result } = await scanHttp(plain.target, cfg().scanning);
    assert.deepEqual((result as HttpWithHops).hops, []);
  } finally { await plain.close(); }
});

// ── 2. the hop's missing HSTS is one warn finding; the score is untouched ──

test('an https hop on the scanned host without HSTS is one warn finding, and the security score stays the final response\'s', () => {
  const r = scan('www.a.example', {
    http: httpResult({ redirectChain: ['https://a.example/'], hops: [wwwHop], headers: { 'strict-transport-security': HSTS_ROW.value } }),
    security: { score: 100, headers: [HSTS_ROW], formProviders: [] },
  });
  const hits = toFindings(r).filter((f) => HOP_ID.test(f.id));
  assert.equal(hits.length, 1, `findings: ${toFindings(r).map((f) => f.id).join(', ') || '(none)'}`);
  assert.equal(hits[0].id, 'sec:www.a.example/hsts-redirect-hop');
  assert.equal(hits[0].severity, 'warn');
  assert.equal(hits[0].title, 'HSTS: redirect hop https://www.a.example/ (301) sends no Strict-Transport-Security');
  assert.equal(hits[0].hint, 'peep scan www.a.example --only http');
  assert.equal(r.security?.score, 100);
  assert.equal(r.security?.headers.length, 1, 'no row is added to the scored header list');
});

test('the www twin of the scanned host counts as the scanned host; two bad hops are still one finding', () => {
  const r = scan('a.example', {
    http: httpResult({
      finalUrl: 'https://www.a.example/en/',
      redirectChain: ['https://www.a.example/', '/en/'],
      hops: [{ url: 'https://a.example/', status: 301, hsts: false }, { url: 'https://www.a.example/', status: 302, hsts: false }],
    }),
  });
  const hits = toFindings(r).filter((f) => HOP_ID.test(f.id));
  assert.equal(hits.length, 1);
  assert.equal(hits[0].title, 'HSTS: redirect hops https://a.example/ (301), https://www.a.example/ (302) send no Strict-Transport-Security');
});

test('guard: no hop finding for an http hop, a hop that sent HSTS, a host that sends HSTS later in the chain, a hop on another host, an auth-gated target, or JSON without hops', () => {
  const none = (r: ScanResult) => assert.deepEqual(toFindings(r).filter((f) => HOP_ID.test(f.id)), []);
  // a locale redirect on one host: the 302 has no HSTS, the 200 on the same host does — the host is covered
  none(scan('a.example', { http: httpResult({ finalUrl: 'https://a.example/en/', headers: { 'strict-transport-security': HSTS_VALUE }, redirectChain: ['/en/'], hops: [{ url: 'https://a.example/', status: 302, hsts: false }] }) }));
  // the same host answers a later hop with HSTS
  none(scan('a.example', { http: httpResult({ finalUrl: 'https://b.example/', redirectChain: ['/go', 'https://b.example/'], hops: [{ url: 'https://a.example/', status: 302, hsts: false }, { url: 'https://a.example/go', status: 302, hsts: true }] }) }));
  none(scan('a.example', { http: httpResult({ redirectChain: ['https://a.example/'], hops: [{ url: 'http://a.example/', status: 301, hsts: false }] }) }));
  none(scan('www.a.example', { http: httpResult({ redirectChain: ['https://a.example/'], hops: [{ ...wwwHop, hsts: true }] }) }));
  none(scan('a.example', { http: httpResult({ redirectChain: ['https://b.example/', 'https://a.example/x'], hops: [{ url: 'https://a.example/', status: 302, hsts: true }, { url: 'https://b.example/', status: 302, hsts: false }] }) }));
  none(scan('www.a.example', { http: httpResult({ redirectChain: ['https://b.example/login'], hops: [wwwHop], authGate: { provider: 'cloudflare-access', detail: 'x' } }) }));
  none(scan('www.a.example', { http: httpResult({ redirectChain: ['https://a.example/'] }) }));
});

// ── 3. text helpers ──────────────────────────────────────────────────

test('httpStatusText / httpRedirectsText / hstsHopNote: hop status in front, old JSON without hops prints as before', () => {
  assert.equal(httpStatusText!({ statusCode: 200, hops: [wwwHop] }), '301 → 200');
  assert.equal(httpStatusText!({ statusCode: 200, hops: [] }), '200');
  assert.equal(httpStatusText!({ statusCode: 503 }), '503');
  assert.equal(httpRedirectsText!({ redirectChain: ['https://a.example/'], hops: [wwwHop] }), '301 → https://a.example/');
  assert.equal(
    httpRedirectsText!({ redirectChain: ['https://www.a.example/', '/en/'], hops: [{ url: 'https://a.example/', status: 301, hsts: true }, { url: 'https://www.a.example/', status: 302, hsts: true }] }),
    '301 → https://www.a.example/, 302 → /en/',
  );
  assert.equal(httpRedirectsText!({ redirectChain: ['https://www.a.example/', '/en/'] }), 'https://www.a.example/ → /en/');
  assert.equal(httpRedirectsText!({ redirectChain: [], hops: [] }), null);
  assert.equal(
    hstsHopNote!({ domain: 'www.a.example', http: httpResult({ redirectChain: ['https://a.example/'], hops: [wwwHop] }) }),
    'redirect hop https://www.a.example/ (301) sends no Strict-Transport-Security',
  );
  assert.equal(hstsHopNote!({ domain: 'www.a.example', http: httpResult({ hops: [] }) }), null);
  assert.equal(hstsHopNote!({ domain: 'www.a.example', http: null }), null);
});

test('scan text: Status and Redirects carry the hop status', async () => {
  const s = await site(() => ({ '/': { status: 301, headers: { location: '/home/' } }, '/home/': { body: page() } }));
  try {
    const out = await runCommand(() => cmdScan([s.target], cfg(), { only: 'http', 'skip-whois': true }));
    assert.match(out, /^ {4}Status: 301 → 200$/m, out);
    assert.match(out, /^ {4}Redirects: 301 → \/home\/$/m, out);
    assert.doesNotMatch(out, /HSTS: redirect hop/, 'a plain-http hop is never an HSTS line');
  } finally { await s.close(); }
});

// ── 4. a --pages route that redirects says where ─────────────────────

test('a --pages route that redirects keeps the first hop status and the final URL', async () => {
  const s = await site(() => ({
    '/': { body: page() },
    '/old.html': { status: 308, headers: { location: '/new/' } },
    '/new/': { body: page() },
  }));
  try {
    const r = await scanDomain(s.target, { config: cfg().scanning, adultScoreThreshold: 30, skipWhois: true, only: ['http', 'html'], pageRoutes: ['/old.html', '/new/'] });
    const [old, fresh] = (r.pageAudits ?? []) as AuditWithRedirect[];
    assert.equal(old.route, '/old.html');
    assert.equal(old.ok, true);
    assert.equal(old.statusCode, 200, 'the audited document is the redirect target');
    assert.equal(old.redirectStatus, 308);
    assert.equal(old.redirectedTo, `http://${s.target}/new/`);
    assert.equal(fresh.redirectStatus, undefined);
    assert.equal(fresh.redirectedTo, undefined);
  } finally { await s.close(); }
});

test('pageRedirectNote: a same-host target prints as a path, another host in full, no redirect prints nothing', () => {
  assert.equal(pageRedirectNote!({ url: 'https://a.example/404.html', redirectStatus: 308, redirectedTo: 'https://a.example/404' }), ' → /404 (308)');
  assert.equal(pageRedirectNote!({ url: 'https://a.example/go', redirectStatus: 301, redirectedTo: 'https://b.example/landing?x=1' }), ' → https://b.example/landing?x=1 (301)');
  assert.equal(pageRedirectNote!({ url: 'https://a.example/de' }), '');
});

test('scan text: the route line of a redirecting route shows target and status; Canonical keeps its scheme', async () => {
  const s = await site(() => ({
    '/': { body: page() },
    '/old.html': { status: 308, headers: { location: '/new/' } },
    '/new/': { body: page('<link rel="canonical" href="https://a.example/new/">') },
  }));
  try {
    const out = await runCommand(() => cmdScan([s.target], cfg(), { only: 'http,html', 'skip-whois': true, pages: '/old.html' }));
    assert.match(out, /^ {4}\/old\.html → \/new\/ \(308\) — SEO /m, out);
    assert.match(out, /^ {6}Canonical: https:\/\/a\.example\/new\/$/m, out);
  } finally { await s.close(); }
});

// ── 5. Meta Description is skipped on a noindex page ─────────────────

const htmlResult = (over: Record<string, unknown> = {}): HtmlResult => ({
  title: 'A page title that is long enough to be optimal', metaDescription: 'x'.repeat(140), metaRobots: null,
  canonicalUrl: 'https://a.example/', ogTags: { 'og:title': 't', 'og:description': 'd', 'og:image': 'i', 'og:type': 'website' },
  twitterCards: { 'twitter:card': 'summary', 'twitter:title': 't' }, htmlLang: 'en', metaViewport: 'width=device-width',
  jsonLd: [{ type: 'WebSite' }], scriptSources: [], stylesheetSources: [], comments: [], formEndpoints: [], metaGenerator: null,
  ...over,
} as unknown as HtmlResult);
const robotsResult = { robotsTxt: 'User-agent: *', sitemapUrls: ['https://a.example/sitemap.xml'] } as unknown as RobotsResult;

test('noindex page: a short or missing Meta Description is skipped, not scored', () => {
  for (const metaDescription of ['Page not found.', null]) {
    const r = scanSeo({ html: htmlResult({ metaDescription, canonicalUrl: null, jsonLd: [] }), robots: robotsResult, statusCode: 200, noindex: true });
    assert.equal(r.checks.find((c) => c.name === 'Meta Description'), undefined, `description ${JSON.stringify(metaDescription)}`);
    assert.deepEqual(r.skipped, ['Meta Description', 'Canonical URL', 'Hreflang', 'Structured Data']);
    assert.equal(r.score, 100);
    assert.equal(r.evaluated + (r.skipped?.length ?? 0), r.total, 'evaluated + skipped = total, so the headline is not "(partial)"');
  }
});

test('guard: an indexable page with a short Meta Description still warns', () => {
  const r = scanSeo({ html: htmlResult({ metaDescription: 'Page not found.' }), robots: robotsResult, hasHreflang: true, statusCode: 200 });
  assert.equal(r.checks.find((c) => c.name === 'Meta Description')?.rating, 'warning');
  assert.equal(r.skipped, undefined);
});

test('scan text: the noindex note names the description too', async () => {
  const s = await site(() => ({ '/': { body: page('<meta name="robots" content="noindex"><meta name="description" content="Short.">') } }));
  try {
    const out = await runCommand(() => cmdScan([s.target], cfg(), { only: 'http,html', 'skip-whois': true }));
    assert.match(out, /noindex: meta description\/canonical\/hreflang\/JSON-LD not scored/, out);
    assert.doesNotMatch(out, /Meta Description:/, 'the skipped check prints no row');
  } finally { await s.close(); }
});

// ── 6. Favicon keeps the port ────────────────────────────────────────

test('scan text: Favicon shows host and port', async () => {
  const s = await site(() => ({
    '/': { body: page('<link rel="icon" href="/favicon.svg">') },
    '/favicon.svg': { headers: { 'content-type': 'image/svg+xml' }, body: '<svg xmlns="http://www.w3.org/2000/svg"></svg>' },
  }));
  try {
    const out = await runCommand(() => cmdScan([s.target], cfg(), { only: 'http,html,assets', 'skip-whois': true }));
    const line = out.split('\n').find((l) => l.includes('Favicon:')) ?? '';
    assert.ok(line.includes(`Favicon: ${s.target}/favicon.svg (hash: `), line || out);
  } finally { await s.close(); }
});

// ── 7. --pages all on a preview whose robots.txt names the production sitemap ──

test('guard: --pages all on a preview fetches the named sitemap path from the scanned origin and audits its routes', async () => {
  const s = await site(() => ({
    '/': { body: page() },
    '/about/': { body: page() },
    '/blog/': { body: page() },
    '/robots.txt': { headers: text, body: 'User-agent: *\nAllow: /\nSitemap: https://prod.example/sitemap.xml\n' },
    '/sitemap.xml': { headers: xml, body: urlset(['https://prod.example/', 'https://prod.example/about/', 'https://prod.example/blog/']) },
  }));
  try {
    const r = await scanDomain(s.target, { config: cfg().scanning, adultScoreThreshold: 30, skipWhois: true, only: ['http', 'html', 'robots'], allPages: true });
    assert.deepEqual((r.pageAudits ?? []).map((p) => [p.route, p.statusCode]), [['/about/', 200], ['/blog/', 200]]);
    assert.deepEqual(r.errors.filter((e) => e.scanner === 'pages'), []);
    assert.ok(s.seen.length > 0 && s.seen.every((h) => h.startsWith(`${s.target}/`)), `requests: ${s.seen.join(' ')}`);
  } finally { await s.close(); }
});

test('--pages all on a preview whose sitemap lists only the root says so, and names the URL it fetched', async () => {
  const s = await site(() => ({
    '/': { body: page() },
    '/robots.txt': { headers: text, body: 'User-agent: *\nAllow: /\nSitemap: https://prod.example/sitemap-index.xml\n' },
    '/sitemap-index.xml': { headers: xml, body: '<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://prod.example/sitemap-0.xml</loc></sitemap></sitemapindex>' },
    '/sitemap-0.xml': { headers: xml, body: urlset(['https://prod.example/']) },
  }));
  try {
    const r = await scanDomain(s.target, { config: cfg().scanning, adultScoreThreshold: 30, skipWhois: true, only: ['http', 'html', 'robots'], allPages: true });
    assert.deepEqual(r.errors.filter((e) => e.scanner === 'pages').map((e) => e.error), [
      `--pages all: the sitemap at http://${s.target}/sitemap-index.xml lists no page besides / — audited / only`,
    ]);
    assert.ok(s.seen.every((h) => h.startsWith(`${s.target}/`)), `requests: ${s.seen.join(' ')}`);
  } finally { await s.close(); }
});

test('--pages all with no sitemap at the named path keeps the "not found" wording, with the URL it fetched', async () => {
  const s = await site(() => ({
    '/': { body: page() },
    '/robots.txt': { headers: text, body: 'User-agent: *\nAllow: /\nSitemap: https://prod.example/missing.xml\n' },
  }));
  try {
    const r = await scanDomain(s.target, { config: cfg().scanning, adultScoreThreshold: 30, skipWhois: true, only: ['http', 'html', 'robots'], allPages: true });
    assert.deepEqual(r.errors.filter((e) => e.scanner === 'pages').map((e) => e.error), [
      `--pages all: no sitemap pages found at http://${s.target}/missing.xml — audited / only`,
    ]);
  } finally { await s.close(); }
});
