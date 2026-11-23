// hub screenshot review 2026-11-22, Shot 6 upstream items B2 / B4 / B5.
// Network-free: fetch is mocked, DNS data is hand-built, example.com-style names only.
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { scanRobotsDetailed } from '../src/scanners/robots.js';
import { scanSeo } from '../src/scanners/seo.js';
import { toFindings } from '../src/findings.js';
import { scanDomain } from '../src/scanners/index.js';
import { attachCheckFindings } from '../src/commands/fleet.js';
import { evaluateCheck } from '../src/commands/check.js';
import { emailAuthChecks } from '../src/utils.js';
import { parseSpf, parseDmarc } from '../src/scanners/dns.js';
import type { DnsResult, ScanResult, ScanningConfig } from '../src/types.js';

const config: ScanningConfig = {
  concurrency: 1, timeout: 1000, userAgent: 'test', followRedirects: true, whoisEnabled: false, hashContent: false,
};

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

/** Mock fetch: per-path handler; returns a Response or throws. */
function mockFetch(handler: (path: string) => Response) {
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    return handler(url.pathname);
  }) as typeof fetch;
}

function scan(domain = 'example.com', over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}

async function seoFindingIds(handler: (path: string) => Response): Promise<string[]> {
  mockFetch(handler);
  const r = await scanRobotsDetailed('example.com', config);
  const seo = scanSeo({
    html: null, robots: r.result, htmlScanned: false, robotsScanned: true,
    robotsTxtUnknown: r.robotsTxt === 'unknown', sitemapUnknown: r.sitemap === 'unknown',
  });
  return toFindings(scan('example.com', { robots: r.result, seo })).map((f) => f.id);
}

// ── B2: a failed fetch is not "missing" ──

test('B2: network error / timeout on every file → no robots.txt or sitemap finding', async () => {
  mockFetch(() => { throw new TypeError('fetch failed'); });
  const r = await scanRobotsDetailed('example.com', config);
  assert.equal(r.robotsTxt, 'unknown');
  assert.equal(r.sitemap, 'unknown');
  const ids = await seoFindingIds(() => { throw new DOMException('The operation was aborted due to timeout', 'TimeoutError'); });
  assert.deepEqual(ids.filter((id) => /robots-txt|sitemap/.test(id)), []);
});

test('B2: 5xx (e.g. a 522 origin timeout) → unknown, no finding', async () => {
  const ids = await seoFindingIds(() => new Response('origin down', { status: 522 }));
  assert.deepEqual(ids.filter((id) => /robots-txt|sitemap/.test(id)), []);
});

test('B2: definitive 404 → both still reported missing', async () => {
  const ids = await seoFindingIds(() => new Response('not found', { status: 404 }));
  assert.ok(ids.includes('seo:example.com/robots-txt'), JSON.stringify(ids));
  assert.ok(ids.includes('seo:example.com/sitemap'), JSON.stringify(ids));
});

test('B2: robots.txt 404 but /sitemap.xml times out → robots missing, sitemap not judged', async () => {
  const ids = await seoFindingIds((p) => {
    if (p === '/sitemap.xml') throw new DOMException('timeout', 'TimeoutError');
    return new Response('not found', { status: 404 });
  });
  assert.ok(ids.includes('seo:example.com/robots-txt'));
  assert.ok(!ids.includes('seo:example.com/sitemap'));
});

test('B2: robots.txt fails but /sitemap.xml answers → sitemap found, robots.txt not judged', async () => {
  mockFetch((p) => p === '/sitemap.xml'
    ? new Response('<urlset><url><loc>https://example.com/</loc></url></urlset>', { status: 200 })
    : new Response('bad gateway', { status: 502 }));
  const r = await scanRobotsDetailed('example.com', config);
  assert.equal(r.robotsTxt, 'unknown');
  assert.equal(r.sitemap, 'found');
});

test('B2: scanSeo without the new flags behaves as before (robots null → missing)', () => {
  const seo = scanSeo({ html: null, robots: null, htmlScanned: false, robotsScanned: true });
  assert.deepEqual(seo.checks.map((c) => `${c.name}:${c.rating}`), ['robots.txt:missing', 'Sitemap:missing']);
});

// ── B4: null-sender domain → no DKIM warning ──

function dns(over: Partial<DnsResult> = {}): DnsResult {
  return {
    a: [], aaaa: [], mx: [], txt: [], ns: [], cname: [],
    googleVerification: null, microsoftVerification: null, facebookVerification: null,
    spf: null, dmarc: null, caa: [], dkim: [],
    ...over,
  };
}

test('B4: SPF "-all" only + DMARC p=reject → DKIM info, no email finding', () => {
  const d = dns({ spf: parseSpf('v=spf1 -all'), dmarc: parseDmarc('v=DMARC1; p=reject') });
  const dkim = emailAuthChecks(d)!.find((c) => c.name === 'DKIM')!;
  assert.equal(dkim.rating, 'info');
  const ids = toFindings(scan('example.com', { dns: d })).map((f) => f.id);
  assert.deepEqual(ids.filter((id) => id.startsWith('email:')), []);
});

test('B4: a domain that does send (include / mx / a terms, or DMARC not reject) keeps the DKIM warning', () => {
  for (const [spf, dmarc] of [
    ['v=spf1 include:_spf.example.net -all', 'v=DMARC1; p=reject'],
    ['v=spf1 mx -all', 'v=DMARC1; p=reject'],
    ['v=spf1 a -all', 'v=DMARC1; p=reject'],
    ['v=spf1 -all', 'v=DMARC1; p=quarantine'],
    ['v=spf1 -all', 'v=DMARC1; p=reject; pct=50'],
    ['v=spf1 ~all', 'v=DMARC1; p=reject'],
  ]) {
    const d = dns({ mx: [{ exchange: 'mx.example.com', priority: 10 }], spf: parseSpf(spf), dmarc: parseDmarc(dmarc) });
    const ids = toFindings(scan('example.com', { dns: d })).map((f) => f.id);
    assert.ok(ids.includes('email:example.com/dkim'), `${spf} / ${dmarc}: ${JSON.stringify(ids)}`);
  }
});

test('B2: 403 / 429 are not a definitive not-found → no finding; 410 is', async () => {
  for (const status of [401, 403, 429]) {
    const ids = await seoFindingIds(() => new Response('nope', { status }));
    assert.deepEqual(ids.filter((id) => /robots-txt|sitemap/.test(id)), [], `status ${status}`);
  }
  const ids = await seoFindingIds(() => new Response('gone', { status: 410 }));
  assert.ok(ids.includes('seo:example.com/robots-txt') && ids.includes('seo:example.com/sitemap'));
});

test('B2: scanDomain wiring — unreachable site under --only robots emits no robots/sitemap finding', async () => {
  // only: ['robots'] runs no dns/http/tls/whois — the mocked fetch is the only I/O.
  mockFetch(() => { throw new TypeError('fetch failed'); });
  const r = await scanDomain('site.example', { config, only: ['robots'] });
  assert.equal(r.seo?.score ?? null, null);
  assert.deepEqual((r.findings ?? []).filter((f) => /robots-txt|sitemap/.test(f.id)).map((f) => f.id), []);
});

// ── B5: one failed scanner is one crit — the check: twin of a scan: finding is dropped ──

test('B5: a failed http scanner in fleet yields one crit (scan: only, no check: twin)', () => {
  const r = scan('a.example', { errors: [{ scanner: 'http', error: 'timeout' }] });
  r.findings = toFindings(r);
  const { failures } = evaluateCheck(r.domain, r, {}, {} as Parameters<typeof evaluateCheck>[3]);
  attachCheckFindings([r], [{ domain: r.domain, passed: false, failures, notes: [] }]);
  const httpCrits = r.findings!.filter((f) => f.severity === 'crit' && /\/(http|critical-scanner-error-http)$/.test(f.id));
  assert.deepEqual(httpCrits.map((f) => f.id), ['scan:a.example/http']);
});
