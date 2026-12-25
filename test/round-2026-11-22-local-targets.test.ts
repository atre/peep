// Acceptance tests for plans/2026-11-22-local-targets.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports exist; tests then fail at runtime.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isFetchAllowed } from '../src/fetch-guard.js';
import { scanSecurity } from '../src/scanners/security.js';
import { sitemapUrlsToRoutes } from '../src/scanners/index.js';
import { toFindings } from '../src/findings.js';
import { loadConfig } from '../src/config.js';
import * as utilsMod from '../src/utils.js';
import * as scanMod from '../src/commands/scan.js';
import type { ScanResult, SecurityHeader } from '../src/types.js';

const u = utilsMod as unknown as {
  isLocalTarget?: (domain: string, scheme?: 'http' | 'https') => boolean;
  rebaseToTarget?: (rawUrl: string, domain: string, scheme: 'http' | 'https') => string;
  allExplicitHttp?: (raw: string[]) => boolean;
  splitHostPort?: (target: string) => { host: string; port: number };
  realErrors?: (errors: ScanResult['errors']) => ScanResult['errors'];
};
const dnsSectionNote = (scanMod as unknown as { dnsSectionNote?: (domain: string) => string | null }).dnsSectionNote;

function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain: 'example.com', url: 'https://example.com', timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}
const cspMissing: SecurityHeader = { name: 'Content-Security-Policy', present: false, value: null, rating: 'missing', detail: 'No CSP' };

// ── (1) same-host fetch guard ignores the target's port ──

test('isFetchAllowed: a subresource on the port-ful target host is allowed without a DNS lookup', async () => {
  assert.deepEqual(await isFetchAllowed('http://127.0.0.1:4393/favicon.svg', '127.0.0.1:4393'), { allowed: true });
  assert.deepEqual(await isFetchAllowed('http://127.0.0.1:4393/_astro/site.css', '127.0.0.1:4393'), { allowed: true });
  assert.equal((await isFetchAllowed('http://10.0.0.1/x.css', '127.0.0.1:4393')).allowed, false, 'another private host stays blocked');
});

// ── (2) CSP allowlist: same-origin scripts on a port-ful target ──

test('CSP allowlist: same-origin scripts on a port-ful target are covered by self; external ones still flagged', () => {
  const headers = { 'content-security-policy': "default-src 'self'; script-src 'self'" };
  const clean = scanSecurity(headers, { scriptSources: ['/local.js', 'http://127.0.0.1:4393/app.js'], domain: '127.0.0.1:4393', pageUrl: 'http://127.0.0.1:4393/' });
  assert.equal(clean.headers.find((h) => h.name === 'CSP script allowlist')?.detail, '1/1 script origins allowed');
  const mixed = scanSecurity(headers, { scriptSources: ['/local.js', 'https://cdn.example/lib.js'], domain: '127.0.0.1:4393' });
  const row = mixed.headers.find((h) => h.name === 'CSP script allowlist');
  assert.ok(row, 'external script must still be flagged');
  assert.equal(row!.value, 'cdn.example');
});

// ── (3) sitemap routes keep the path on port-ful targets ──

test('sitemapUrlsToRoutes: same host:port collapses to the path; another host stays absolute', () => {
  assert.deepEqual(
    sitemapUrlsToRoutes(['http://127.0.0.1:4394/about/', 'http://127.0.0.1:4394/blog/?p=1', 'https://other.example/x'], '127.0.0.1:4394'),
    ['/about/', '/blog/?p=1', 'https://other.example/x'],
  );
});

// ── (4) --pages all|N on a local target never leaves the target ──

test('isLocalTarget: explicit http, IP literals and localhost are local; a real https domain is not', () => {
  assert.equal(typeof u.isLocalTarget, 'function', 'isLocalTarget must be exported from src/utils.ts');
  assert.equal(u.isLocalTarget!('127.0.0.1:4394', 'http'), true);
  assert.equal(u.isLocalTarget!('192.0.2.10', 'https'), true);
  assert.equal(u.isLocalTarget!('localhost:3000', 'https'), true);
  assert.equal(u.isLocalTarget!('preview.example', 'http'), true);
  assert.equal(u.isLocalTarget!('example.com', 'https'), false);
  assert.equal(u.isLocalTarget!('example.com', undefined), false);
});

test('rebaseToTarget: keeps path + query, swaps scheme and host for the target', () => {
  assert.equal(typeof u.rebaseToTarget, 'function', 'rebaseToTarget must be exported from src/utils.ts');
  assert.equal(u.rebaseToTarget!('https://www.prod.example/sitemap-0.xml?x=1', '127.0.0.1:4394', 'http'), 'http://127.0.0.1:4394/sitemap-0.xml?x=1');
  assert.equal(u.rebaseToTarget!('https://www.prod.example/', '127.0.0.1:4394', 'http'), 'http://127.0.0.1:4394/');
});

// ── (5) .peeprc http:// entries are honoured; TLS splits host:port ──

test('allExplicitHttp: true only when every entry is http://', () => {
  assert.equal(typeof u.allExplicitHttp, 'function', 'allExplicitHttp must be exported from src/utils.ts');
  assert.equal(u.allExplicitHttp!(['http://127.0.0.1:4393', 'HTTP://127.0.0.1:4394']), true);
  assert.equal(u.allExplicitHttp!(['http://127.0.0.1:4393', 'https://example.com']), false);
  assert.equal(u.allExplicitHttp!(['example.com']), false);
  assert.equal(u.allExplicitHttp!([]), false);
});

test('loadConfig: a .peeprc whose fleet entries (domains, or clusters when domains is empty) are all http:// URLs sets fleet.explicitHttp', () => {
  const dir = mkdtempSync(join(tmpdir(), 'peep-rc-'));
  const allHttp = join(dir, 'all-http.json');
  writeFileSync(allHttp, JSON.stringify({ fleet: { domains: ['http://127.0.0.1:4393', 'http://127.0.0.1:4394'] } }));
  const mixed = join(dir, 'mixed.json');
  writeFileSync(mixed, JSON.stringify({ fleet: { domains: ['http://127.0.0.1:4393', 'example.com'] } }));
  const clusterOnly = join(dir, 'cluster-only.json');
  writeFileSync(clusterOnly, JSON.stringify({ fleet: { clusters: { 'clean-1': ['http://127.0.0.1:4393', 'http://127.0.0.1:4394'] } } }));
  const a = loadConfig(allHttp).fleet as { domains: string[]; explicitHttp?: boolean };
  assert.deepEqual(a.domains, ['127.0.0.1:4393', '127.0.0.1:4394']);
  assert.equal(a.explicitHttp, true);
  const c = loadConfig(clusterOnly).fleet as { domains: string[]; explicitHttp?: boolean };
  assert.deepEqual(c.domains, ['127.0.0.1:4393', '127.0.0.1:4394'], 'clusters auto-merge into an empty domains list');
  assert.equal(c.explicitHttp, true, 'cluster-only http:// entries count too');
  assert.notEqual((loadConfig(mixed).fleet as { explicitHttp?: boolean }).explicitHttp, true);
});

test('splitHostPort: host and port for TLS; 443 when no port; IPv6 brackets unwrapped', () => {
  assert.equal(typeof u.splitHostPort, 'function', 'splitHostPort must be exported from src/utils.ts');
  assert.deepEqual(u.splitHostPort!('127.0.0.1:8443'), { host: '127.0.0.1', port: 8443 });
  assert.deepEqual(u.splitHostPort!('example.com'), { host: 'example.com', port: 443 });
  assert.deepEqual(u.splitHostPort!('[::1]:8443'), { host: '::1', port: 8443 });
});

// ── (6) a deliberate skip is not an error in text output ──

test('realErrors drops deliberate skips and keeps real failures (pages notes included)', () => {
  assert.equal(typeof u.realErrors, 'function', 'realErrors must be exported from src/utils.ts');
  const errs = [
    { scanner: 'tls', error: 'skipped (explicit http:// target)' },
    { scanner: 'http', error: 'timeout after 15000ms' },
    { scanner: 'pages', error: '--pages all: no sitemap pages found at x — audited / only' },
  ];
  assert.deepEqual(u.realErrors!(errs).map((e) => e.scanner), ['http', 'pages']);
});

// ── (7) finding hints keep an explicit http:// scheme ──

test('findings hint: explicit http:// target keeps the scheme; https targets unchanged', () => {
  const local = toFindings(scan({ domain: '127.0.0.1:4393', url: 'http://127.0.0.1:4393', security: { score: 10, headers: [cspMissing], formProviders: [] } }));
  assert.equal(local.find((f) => f.id === 'sec:127.0.0.1:4393/content-security-policy')!.hint, 'peep scan http://127.0.0.1:4393 --only security');
  const real = toFindings(scan({ security: { score: 10, headers: [cspMissing], formProviders: [] } }));
  assert.equal(real.find((f) => f.id === 'sec:example.com/content-security-policy')!.hint, 'peep scan example.com --only security');
});

// ── (8) DNS section on an IP literal says why it is empty ──

test('dnsSectionNote: IP literal (with or without port) explains the empty DNS section; a name does not', () => {
  assert.equal(typeof dnsSectionNote, 'function', 'dnsSectionNote must be exported from src/commands/scan.ts');
  assert.equal(dnsSectionNote!('127.0.0.1:4393'), '(IP literal — no DNS records)');
  assert.equal(dnsSectionNote!('192.0.2.10'), '(IP literal — no DNS records)');
  assert.equal(dnsSectionNote!('example.com'), null);
});
