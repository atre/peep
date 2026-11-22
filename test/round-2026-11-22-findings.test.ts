// Acceptance tests for plans/2026-11-22-findings-complete.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports exist; tests then fail at runtime.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as findingsMod from '../src/findings.js';
import * as fleetMod from '../src/commands/fleet.js';
import * as reportMod from '../src/commands/report.js';
import * as correlateMod from '../src/commands/correlate.js';
import { buildDiff } from '../src/commands/diff.js';
import { buildReport, formatReportText } from '../src/correlation/scoring.js';
import type { Finding, PageAudit, ScanResult, SecurityHeader, SeoCheck } from '../src/types.js';

const { toFindings, rollupFindings } = findingsMod;
const checkFindings = (findingsMod as unknown as { checkFindings?: (r: Pick<ScanResult, 'domain' | 'url'>, failures: string[]) => Finding[] }).checkFindings;
type FleetCheck = { domain: string; passed: boolean; failures: string[]; notes: string[] };
const attachCheckFindings = (fleetMod as unknown as { attachCheckFindings?: (r: ScanResult[], c: FleetCheck[]) => void }).attachCheckFindings;
const siteSummaryLine = (reportMod as unknown as { siteSummaryLine?: (r: ScanResult, clusters: Record<string, string[]>) => string }).siteSummaryLine;
const collapseRedirectAliases = (correlateMod as unknown as {
  collapseRedirectAliases?: (r: ScanResult[]) => { kept: ScanResult[]; aliases: Array<{ from: string; to: string }> };
}).collapseRedirectAliases;

function scan(domain = 'example.com', over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}
const page = (route: string, over: Partial<PageAudit> = {}): PageAudit => ({
  route, url: `https://example.com${route}`, statusCode: 200, ok: true, title: 't', htmlLang: 'en',
  canonicalUrl: null, isNoindex: false, hreflang: [], seoScore: 80, seoIssues: [], formEndpoints: [], ...over,
});
const warnRow = (name: string, detail: string): SecurityHeader => ({ name, present: true, value: 'x', rating: 'warning', detail });
const titleWarn: SeoCheck = { name: 'Title', present: true, value: '68 chars', rating: 'warning', detail: '68 chars — may truncate' };
const canonicalMissing: SeoCheck = { name: 'Canonical URL', present: false, value: null, rating: 'missing', detail: 'No canonical URL' };

// ── (1) deploy-gate verdicts as check:<domain>/<rule> findings ──

test('checkFindings: each gate failure is a crit check:<domain>/<rule> finding; no failures → none', () => {
  assert.equal(typeof checkFindings, 'function', 'checkFindings must be exported from src/findings.ts');
  const f = checkFindings!({ domain: 'a.example', url: 'https://a.example' }, [
    'HTTP 526 — Cloudflare: origin TLS certificate invalid',
    'Security score 27/100 is below threshold 50 — fix security headers',
    'Route /blog/toolkit/ is NOINDEX — remove noindex before deploying',
  ]);
  assert.deepEqual(f.map((x) => x.id), [
    'check:a.example/site-unreachable-http-error',
    'check:a.example/security-score-below-threshold',
    'check:a.example/route-noindex-blog-toolkit',
  ]);
  assert.ok(f.every((x) => x.severity === 'crit' && x.scope === 'site'));
  assert.equal(f[0].title, 'HTTP 526 — Cloudflare: origin TLS certificate invalid');
  assert.equal(f[0].hint, 'peep check a.example');
  assert.deepEqual(checkFindings!({ domain: 'a.example', url: 'https://a.example' }, []), []);
});

test('fleet: gate failures reach results[].findings and roll up as check:fleet/<rule>; a passing domain adds none', () => {
  assert.equal(typeof attachCheckFindings, 'function', 'attachCheckFindings must be exported from src/commands/fleet.ts');
  const results = ['a.example', 'b.example', 'c.example'].map((d) => scan(d, { findings: [] }));
  const http526 = 'HTTP 526 — Cloudflare: origin TLS certificate invalid';
  attachCheckFindings!(results, [
    { domain: 'a.example', passed: false, failures: [http526], notes: [] },
    { domain: 'b.example', passed: false, failures: [http526, 'security.txt not found — required by --require-security-txt'], notes: [] },
    { domain: 'c.example', passed: true, failures: [], notes: [] },
  ]);
  assert.deepEqual(results[2].findings, []);
  const env = fleetMod.fleetEnvelope(results, { results: [], rollup: [] });
  const ids = env.findings.map((x) => x.id);
  assert.ok(ids.includes('check:fleet/site-unreachable-http-error'), JSON.stringify(ids));
  assert.equal(env.findings.find((x) => x.id === 'check:fleet/site-unreachable-http-error')!.count, 2);
  assert.ok(ids.includes('check:b.example/security-txt-missing'));
});

// ── (2) warning-rated security rows are warn findings ──

test('toFindings: ACAO *, HTML comments and CSP allowlist warnings become warn findings', () => {
  const f = toFindings(scan('example.com', { security: { score: 90, formProviders: [], headers: [
    warnRow('Access-Control-Allow-Origin', 'CORS allows all origins (*)'),
    warnRow('HTML comments', '1 HTML comment(s) present — may leak internal structure or names'),
    warnRow('CSP script allowlist', 'Script(s) loaded from origin(s) not in CSP: cdn.example'),
  ] } }));
  for (const id of ['sec:example.com/access-control-allow-origin', 'sec:example.com/html-comments', 'sec:example.com/csp-script-allowlist']) {
    const x = f.find((y) => y.id === id);
    assert.ok(x, `missing ${id}`);
    assert.equal(x!.severity, 'warn');
  }
});

// ── (3) per-page SEO issues are findings ──

test('toFindings: each --pages audit issue is seo:<domain>/<check>@<route>; failed routes add none', () => {
  const f = toFindings(scan('example.com', { pageAudits: [
    page('/blog/a', { seoIssues: [titleWarn, canonicalMissing] }),
    page('/down/', { ok: false, statusCode: 500, seoIssues: [titleWarn] }),
  ] }));
  const title = f.find((x) => x.id === 'seo:example.com/title@/blog/a');
  assert.ok(title, JSON.stringify(f.map((x) => x.id)));
  assert.equal(title!.severity, 'warn');
  assert.equal(title!.hint, 'peep scan example.com --pages /blog/a --only seo');
  assert.equal(f.find((x) => x.id === 'seo:example.com/canonical-url@/blog/a')?.severity, 'crit');
  assert.ok(!f.some((x) => x.id.endsWith('@/down/')));
});

test('rollupFindings folds the same route issue across domains into seo:fleet/<check>@<route>', () => {
  const mk = (d: string) => { const r = scan(d, { pageAudits: [page('/contact/', { seoIssues: [titleWarn] })] }); r.findings = toFindings(r); return r; };
  const ids = rollupFindings([mk('a.example'), mk('b.example')]).map((x) => x.id);
  assert.ok(ids.includes('seo:fleet/title@/contact/'), JSON.stringify(ids));
});

// ── (4) diff compares per-page titles and route sets ──

test('buildDiff: a page title change and a route present on one side only are page changes', () => {
  const a = scan('a.example', { pageAudits: [page('/blog/', { title: 'Old title' }), page('/gone/')] });
  const b = scan('a.example', { pageAudits: [page('/blog/', { title: 'New title' }), page('/new/')] });
  const r = buildDiff({ scans: [a] }, { scans: [b] }, 'a.json', 'b.json');
  const details = r.changes.map((c) => c.detail);
  assert.ok(details.includes('a.example/blog/: title "Old title" → "New title"'), JSON.stringify(details));
  assert.ok(details.includes('a.example/new/: route added'));
  assert.ok(details.includes('a.example/gone/: route removed'));
  assert.ok(r.changes.filter((c) => c.detail.includes('route ')).every((c) => c.type === 'page_change'));
});

// ── (5) report labels the content score; one domain is "skipped", not 100/100 ──

test('siteSummaryLine labels the content score "content:", never a bare "score:"', () => {
  assert.equal(typeof siteSummaryLine, 'function', 'siteSummaryLine must be exported from src/commands/report.ts');
  const line = siteSummaryLine!(scan('a.example'), {});
  assert.match(line, /content:\s+0/);
  assert.ok(!/\bscore:/.test(line), line);
});

test('buildReport over one domain is skipped: JSON says why, text shows n/a instead of 100/100', () => {
  const report = buildReport([scan('a.example')], [], {}) as ReturnType<typeof buildReport> & { skipped?: string };
  assert.equal(report.skipped, 'single domain — correlation skipped (need ≥ 2 domains)');
  const text = formatReportText(report);
  assert.ok(text.includes('Isolation score: n/a'), text);
  assert.ok(!text.includes('100/100'));
  const two = buildReport([scan('a.example'), scan('b.example')], [], {}) as ReturnType<typeof buildReport> & { skipped?: string };
  assert.equal(two.skipped, undefined);
});

// ── (6) correlate folds a host that redirects to another scanned host ──

test('collapseRedirectAliases: www that lands on the scanned apex is folded; unrelated redirects stay', () => {
  assert.equal(typeof collapseRedirectAliases, 'function', 'collapseRedirectAliases must be exported from src/commands/correlate.ts');
  const http = (finalUrl: string) => ({ finalUrl }) as unknown as ScanResult['http'];
  const apex = scan('example.com', { http: http('https://example.com/') });
  const www = scan('www.example.com', { http: http('https://example.com/') });
  const other = scan('b.example', { http: http('https://elsewhere.example/') });
  const r = collapseRedirectAliases!([apex, www, other]);
  assert.deepEqual(r.kept.map((x) => x.domain), ['example.com', 'b.example']);
  assert.deepEqual(r.aliases, [{ from: 'www.example.com', to: 'example.com' }]);
});
