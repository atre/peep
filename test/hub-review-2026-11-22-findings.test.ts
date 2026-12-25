// hub review 2026-11-22 — B5 (no check: twin of a scan: crit) and B3 (missing robots.txt / sitemap → warn).
// Network-free; reserved names only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toFindings, checkFindings } from '../src/findings.js';
import { attachCheckFindings, fleetEnvelope } from '../src/commands/fleet.js';
import { evaluateCheck } from '../src/commands/check.js';
import type { PageAudit, ScanResult, SeoCheck } from '../src/types.js';

function scan(domain = 'example.com', over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}
const opts = {} as Parameters<typeof evaluateCheck>[3];
function failedHttp(d: string): ScanResult {
  const r = scan(d, { errors: [{ scanner: 'http', error: 'timeout' }] });
  r.findings = toFindings(r);
  return r;
}
const missing = (name: string): SeoCheck => ({ name, present: false, value: null, rating: 'missing', detail: `no ${name}` });
const seo = (checks: SeoCheck[]) => ({ score: 50, checks } as unknown as ScanResult['seo']);
const sevById = (r: ScanResult) => Object.fromEntries(toFindings(r).map((f) => [f.id, f.severity]));

// ── B5 ──

test('B5 fleet: no check: twin per domain or in the rollup; scan:fleet/http stays crit', () => {
  const rs = [failedHttp('a.example'), failedHttp('b.example')];
  const checks = rs.map((r) => ({ domain: r.domain, passed: false, failures: evaluateCheck(r.domain, r, {}, opts).failures, notes: [] }));
  attachCheckFindings(rs, checks);
  for (const r of rs) assert.ok(!r.findings!.some((f) => f.id.endsWith('/critical-scanner-error-http')), JSON.stringify(r.findings));
  const env = fleetEnvelope(rs, { results: checks, rollup: [] });
  const ids = env.findings.map((f) => f.id);
  assert.ok(ids.includes('scan:fleet/http'), JSON.stringify(ids));
  assert.equal(env.findings.find((f) => f.id === 'scan:fleet/http')!.severity, 'crit');
  assert.ok(!ids.some((id) => id.includes('critical-scanner-error-http')), JSON.stringify(ids));
});

test('B5 check -j composition: findings carry scan: only; failures[] keeps the Critical scanner error line', () => {
  const r = failedHttp('a.example');
  const { failures } = evaluateCheck(r.domain, r, {}, opts);
  assert.ok(failures.some((f) => f.startsWith('Critical scanner error [http]: timeout')), failures.join('|'));
  // same composition as commands/check.ts builds for `check -j`
  r.findings = [...(r.findings ?? []), ...checkFindings(r, failures)];
  const crits = r.findings.filter((f) => f.severity === 'crit').map((f) => f.id);
  assert.ok(crits.includes('scan:a.example/http'));
  assert.ok(!crits.includes('check:a.example/critical-scanner-error-http'), JSON.stringify(crits));
});

test('B5: without a scan: finding the Critical scanner error still maps to its check: finding', () => {
  const f = checkFindings({ domain: 'a.example', url: 'https://a.example' }, ['Critical scanner error [http]: timeout']);
  assert.deepEqual(f.map((x) => x.id), ['check:a.example/critical-scanner-error-http']);
});

test('B5: a non-scanner gate failure still yields its check: finding next to a scan: one', () => {
  const r = failedHttp('a.example');
  const f = checkFindings(r, ['Critical scanner error [http]: timeout', 'security.txt not found — required by --require-security-txt']);
  assert.deepEqual(f.map((x) => x.id), ['check:a.example/security-txt-missing']);
  assert.equal(f[0].severity, 'crit');
});

// ── B3 ──

test('B3: missing robots.txt and missing sitemap are warn site findings', () => {
  const by = sevById(scan('example.com', { seo: seo([missing('robots.txt'), missing('Sitemap')]) }));
  assert.equal(by['seo:example.com/robots-txt'], 'warn');
  assert.equal(by['seo:example.com/sitemap'], 'warn');
});

test('B3: other missing SEO checks (Title, Canonical URL) stay crit', () => {
  const by = sevById(scan('example.com', { seo: seo([missing('Title'), missing('Canonical URL')]) }));
  assert.equal(by['seo:example.com/title'], 'crit');
  assert.equal(by['seo:example.com/canonical-url'], 'crit');
});

test('B3: robots.txt / sitemap missing on a --pages route is one warn site finding; other per-page severities unchanged', () => {
  const page: PageAudit = {
    route: '/de', url: 'https://example.com/de', statusCode: 200, ok: true, title: 't', htmlLang: 'de',
    canonicalUrl: null, isNoindex: false, hreflang: [], seoScore: 50,
    seoIssues: [missing('robots.txt'), missing('Sitemap'), missing('Canonical URL')], formEndpoints: [],
  };
  const by = sevById(scan('example.com', { pageAudits: [page] }));
  assert.equal(by['seo:example.com/robots-txt'], 'warn');
  assert.equal(by['seo:example.com/sitemap'], 'warn');
  assert.ok(!Object.keys(by).some((id) => /(robots-txt|sitemap)@/.test(id)));
  assert.equal(by['seo:example.com/canonical-url@/de'], 'crit');
});

test('B3: a bad-rated robots.txt is not covered by the missing→warn rule', () => {
  const bad: SeoCheck = { name: 'robots.txt', present: true, value: 'x', rating: 'bad', detail: 'blocks all' };
  assert.equal(sevById(scan('example.com', { seo: seo([bad]) }))['seo:example.com/robots-txt'], 'crit');
});
