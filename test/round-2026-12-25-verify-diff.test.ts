// A side that did not look is not a change (`peep diff`).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildDiff, type DiffInput } from '../src/commands/diff.js';
import type { DiffReport, ScanResult } from '../src/types.js';

type Loose = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const D = 'a.example';
const row = (name: string, rating = 'warning') => ({ name, present: true, value: 'v', rating, detail: `${name} detail` });
const scan = (over: Loose = {}): ScanResult => ({ domain: D, isNoindex: false, ...over }) as unknown as ScanResult;
const diff = (a: ScanResult, b: ScanResult): DiffReport => buildDiff({ scans: [a] }, { scans: [b] }, 'a.json', 'b.json');
const details = (r: DiffReport): string[] => r.changes.map((c) => c.detail);
const notCompared = (r: DiffReport): string[] => r.compared?.notCompared ?? [];

test('verification tokens: not compared unless both snapshots scanned dns', () => {
  const analytics = { other: [{ name: 'DNS:Google Search Console', id: 'tok1' }, { name: 'DNS:Zoho', id: 'z1' }] };
  const full = scan({ dns: { googleVerification: 'tok1' }, analytics });
  const onlyAnalytics = scan({ dns: null, analytics: { other: [] } });
  for (const r of [diff(full, onlyAnalytics), diff(onlyAnalytics, full)]) {
    assert.deepEqual(details(r), []);
  }
});

const seo = (checks: Loose[], extra: Loose = {}) => ({ score: 50, checks, evaluated: checks.length, total: 3, ...extra });

test('SEO: a failing check the newer side did not evaluate is named once, not "fixed"', () => {
  const a = scan({ seo: seo([row('Title'), row('Open Graph'), row('HTTPS')], { score: 0 }) });
  const b = scan({ seo: seo([row('HTTPS', 'good')], { score: 100 }) });
  const r = diff(a, b);
  assert.deepEqual(details(r), [`${D}: SEO check fixed — HTTPS`]);
  assert.deepEqual(notCompared(r), [
    `${D}: SEO checks Title, Open Graph (not evaluated in the second file)`,
    `${D}: SEO score (fewer checks evaluated in the second file)`,
  ]);
  const back = diff(b, a);
  assert.ok(details(back).includes(`${D}: SEO check now failing — Title: Title detail`));
  assert.ok(!details(back).some((d) => d.includes('score')));
});

test('SEO score: still compared when noindex skips checks on purpose', () => {
  const a = scan({ seo: seo([row('Title'), row('Hreflang'), row('HTTPS')]) });
  const b = scan({ seo: seo([row('Title'), row('HTTPS')], { score: 90, skipped: ['Hreflang'] }) });
  const r = diff(a, b);
  assert.deepEqual(details(r), [`${D}: SEO score 50 → 90 (improved)`]);
  assert.deepEqual(notCompared(r), [`${D}: SEO checks Hreflang (not evaluated in the second file)`]);
});

test('security: conditional rows are fixed only when the newer side had their source', () => {
  const headers = [row('X-Frame-Options'), row('security.txt'), row('Access-Control-Allow-Origin'), row('HTML comments'), row('CSP script allowlist')];
  const a = scan({ html: {}, security: { score: 40, headers } });
  const after = [row('X-Frame-Options', 'good')];
  const blind = diff(a, scan({ html: null, security: { score: 100, headers: after } }));
  assert.deepEqual(details(blind), [`${D}: security check fixed — X-Frame-Options`, `${D}: security check fixed — Access-Control-Allow-Origin`]);
  assert.ok(notCompared(blind).includes(`${D}: security checks security.txt, HTML comments, CSP script allowlist (not evaluated in the second file)`));
  assert.ok(notCompared(blind).includes(`${D}: security score (fewer checks evaluated in the second file)`));
  const seen = diff(a, scan({ html: {}, security: { score: 100, headers: after } }));
  assert.ok(details(seen).includes(`${D}: security check fixed — HTML comments`));
  assert.ok(details(seen).includes(`${D}: security check fixed — CSP script allowlist`));
  const noCsp = diff(a, scan({ html: {}, security: { score: 40, headers: [...after, row('Content-Security-Policy', 'missing')] } }));
  assert.ok(!details(noCsp).includes(`${D}: security check fixed — CSP script allowlist`));
});

const page = (over: Loose) => ({ route: '/p', ok: true, statusCode: 200, title: 't', canonicalUrl: null, isNoindex: false, seoScore: 50, seoIssues: [], formEndpoints: [], ...over });

test('page audits: an issue the newer audit could not evaluate is not "fixed"', () => {
  const issues = ['Title', 'Canonical URL', 'Sitemap'].map((n) => row(n));
  const a = scan({ robots: {}, pageAudits: [page({ seoIssues: issues })] });
  const cases: Array<[Loose, Loose, string[]]> = [
    [{ robots: {} }, { seoScore: null }, ['Title', 'Canonical URL', 'Sitemap']],
    [{ robots: {} }, { isNoindex: true }, ['Canonical URL']],
    [{ robots: null }, {}, ['Sitemap']],
  ];
  for (const [over, p, unseen] of cases) {
    const r = diff(a, scan({ ...over, pageAudits: [page(p)] }));
    const fixed = details(r).filter((d) => d.includes('check fixed')).map((d) => d.split('— ')[1]);
    assert.deepEqual(fixed, ['Title', 'Canonical URL', 'Sitemap'].filter((n) => !unseen.includes(n)));
    assert.ok(notCompared(r).includes(`${D}/p: SEO checks ${unseen.join(', ')} (not evaluated in the second file)`), JSON.stringify(notCompared(r)));
  }
});

test('an input without scan results: domains are not compared, whichever side it is', () => {
  const correlateFile: DiffInput = { correlation: { timestamp: 't', domains: [D], findings: [], score: 100, matrix: {}, summary: { critical: 0, high: 0, medium: 0, low: 0 } } };
  const report: DiffInput = { scans: [scan()], correlation: correlateFile.correlation };
  const first = buildDiff(correlateFile, report, 'c.json', 'r.json');
  assert.deepEqual(details(first), []);
  assert.deepEqual(notCompared(first), ['scans (absent in the first file)']);
  assert.ok(first.compared?.groups?.includes('correlation findings'));
  const second = buildDiff({ scans: [scan()] }, correlateFile, 's.json', 'c.json');
  assert.deepEqual(details(second), []);
  assert.deepEqual(notCompared(second), ['scans (absent in the second file)', 'correlation findings (absent in the first file)']);
});
