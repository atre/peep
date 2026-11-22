// Acceptance tests for plans/2026-11-22-gates-fail-closed.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports exist; tests then fail at runtime.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as seoMod from '../src/scanners/seo.js';
import * as utilsMod from '../src/utils.js';
import * as checkMod from '../src/commands/check.js';
import * as fleetMod from '../src/commands/fleet.js';
import type { CheckGateOptions } from '../src/commands/check.js';
import type { HtmlResult, PageAudit, PeepConfig, ScanResult, SecurityHeader, SeoCheck } from '../src/types.js';

const { buildCheckGateOptions, evaluateCheck } = checkMod;
const SEO_CHECK_NAMES = (seoMod as unknown as { SEO_CHECK_NAMES?: string[] }).SEO_CHECK_NAMES;
const routeMatchesGlob = (utilsMod as unknown as { routeMatchesGlob?: (route: string, glob: string) => boolean }).routeMatchesGlob;
const securityBreakdownLines = (checkMod as unknown as { securityBreakdownLines?: (r: ScanResult) => string[] }).securityBreakdownLines;
const resolveFleetDomains = (fleetMod as unknown as { resolveFleetDomains?: (c: PeepConfig, d: string[]) => string[] }).resolveFleetDomains;
type SeoInput = Parameters<typeof seoMod.scanSeo>[0];

function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain: 'example.com', url: 'https://example.com', timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: { score: 80, headers: [], formProviders: [] }, seo: null, tech: null, errors: [],
    ...over,
  };
}
const opts = (over: Record<string, unknown> = {}): CheckGateOptions =>
  ({ clusterOverride: null, securityThreshold: 50, requireSecurityTxt: false, expectNoindex: false, ...over }) as CheckGateOptions;
const page = (route: string, over: Partial<PageAudit> = {}): PageAudit => ({
  route, url: `https://example.com${route}`, statusCode: 200, ok: true, title: 't', htmlLang: 'en',
  canonicalUrl: null, isNoindex: false, hreflang: [], seoScore: 90, seoIssues: [], formEndpoints: [], ...over,
});
const hreflangWarn: SeoCheck = { name: 'Hreflang', present: false, value: null, rating: 'warning', detail: 'No hreflang' };
const html = (over: Record<string, unknown> = {}): HtmlResult => ({
  title: 'A page title that is long enough to be optimal', metaDescription: 'x'.repeat(140), metaRobots: null,
  canonicalUrl: 'https://example.com/blog/a', ogTags: {}, twitterTags: {}, htmlLang: 'en', metaViewport: 'width=device-width',
  jsonLd: [], scriptSources: [], stylesheets: [], comments: [], formEndpoints: [], generator: null,
  ...over,
} as unknown as HtmlResult);

// ── (1) unknown --require-seo names are fatal, like an unknown --stage ──

test('SEO_CHECK_NAMES lists the 12 scored SEO check names', () => {
  assert.ok(Array.isArray(SEO_CHECK_NAMES), 'SEO_CHECK_NAMES must be exported from src/scanners/seo.ts');
  assert.equal(SEO_CHECK_NAMES!.length, seoMod.SEO_TOTAL_CHECKS);
  for (const n of ['Title', 'Meta Description', 'Canonical URL', 'Open Graph', 'Twitter Card', 'Language', 'Viewport', 'Structured Data', 'Hreflang', 'robots.txt', 'Sitemap', 'HTTPS']) {
    assert.ok(SEO_CHECK_NAMES!.includes(n), `missing ${n}`);
  }
});

test('--require-seo with an unknown check name throws, naming it; known names (any case) pass', () => {
  assert.throws(() => buildCheckGateOptions({ 'require-seo': 'OpenGraph' }), /unknown --require-seo check.*OpenGraph/);
  assert.throws(() => buildCheckGateOptions({ 'require-seo': 'Open Graph,Bogus Check' }), /Bogus Check/);
  const ok = buildCheckGateOptions({ 'require-seo': 'open graph,Canonical URL' });
  assert.deepEqual(ok.requiredSeoChecks, ['open graph', 'Canonical URL']);
});

// ── (2) a malformed --expect-hreflang entry is fatal ──

test('--expect-hreflang without :none (or with another value) throws; a valid list parses', () => {
  assert.throws(() => buildCheckGateOptions({ 'expect-hreflang': '/blog/*' }), /--expect-hreflang.*\/blog\/\*/);
  assert.throws(() => buildCheckGateOptions({ 'expect-hreflang': '/blog/*:some' }), /--expect-hreflang/);
  const ok = buildCheckGateOptions({ 'expect-hreflang': '/blog/*:none, /uses/:none' });
  assert.deepEqual(ok.expectHreflang, [{ glob: '/blog/*', value: 'none' }, { glob: '/uses/', value: 'none' }]);
});

test('routeMatchesGlob: trailing * is a prefix match, anything else is exact', () => {
  assert.equal(typeof routeMatchesGlob, 'function', 'routeMatchesGlob must be exported from src/utils.ts');
  assert.equal(routeMatchesGlob!('/blog/a', '/blog/*'), true);
  assert.equal(routeMatchesGlob!('/404.html', '/404*'), true);
  assert.equal(routeMatchesGlob!('/blog/', '/blog/'), true);
  assert.equal(routeMatchesGlob!('/blog/a', '/blog/'), false);
});

// ── (3) an --expect-hreflang exemption is rescored, and the PASS says it applied ──

test('scanSeo with hreflangExpectedNone skips Hreflang (not scored, listed in skipped with a reason)', () => {
  const base: SeoInput = { html: html(), robots: null, robotsScanned: false, hasHreflang: false, siteHreflang: ['en', 'de'], statusCode: 200, finalScheme: 'https', htmlScanned: true, route: '/blog/a' };
  const plain = seoMod.scanSeo(base);
  const exempt = seoMod.scanSeo({ ...base, hreflangExpectedNone: true } as SeoInput);
  assert.ok(plain.checks.some((ch) => ch.name === 'Hreflang'), 'baseline still scores Hreflang');
  assert.ok(!exempt.checks.some((ch) => ch.name === 'Hreflang'), 'exempt page must not carry a Hreflang check');
  assert.ok(exempt.skipped?.includes('Hreflang'));
  assert.match(exempt.skipReasons?.Hreflang ?? '', /--expect-hreflang/);
  assert.ok((exempt.score ?? 0) > (plain.score ?? 0), `rescored ${exempt.score} must beat ${plain.score}`);
});

test('fleet forwards --expect-hreflang to the scan so audits are rescored there too', () => {
  const cfg = { fleet: { domains: [], clusters: {} }, thresholds: { adultScore: 30 }, scanning: { only: undefined } } as unknown as PeepConfig;
  const o = fleetMod.buildFleetScanOptions(cfg, { 'expect-hreflang': '/blog/*:none' }) as Record<string, unknown>;
  assert.deepEqual(o.expectHreflang, [{ glob: '/blog/*', value: 'none' }]);
});

test('an applied --expect-hreflang exemption is named in notes; an unmatched route gets no note', () => {
  const r = evaluateCheck('example.com', scan({
    pageAudits: [page('/blog/a', { seoIssues: [hreflangWarn] }), page('/cv/')],
  }), {}, opts({ requiredSeoChecks: ['Hreflang'], expectHreflang: [{ glob: '/blog/*', value: 'none' }] }));
  assert.deepEqual(r.failures, []);
  assert.ok(r.notes.includes('/blog/a: Hreflang exempt (--expect-hreflang)'), `notes: ${JSON.stringify(r.notes)}`);
  assert.ok(!r.notes.some((n) => n.startsWith('/cv/')));
});

// ── (4) per-route --expect-noindex <globs> ──

test('--expect-noindex parses a route list; bare --expect-noindex is fatal', () => {
  const o = buildCheckGateOptions({ 'expect-noindex': '/404*,/blog/toolkit/' }) as CheckGateOptions & { expectNoindexRoutes?: string[] };
  assert.deepEqual(o.expectNoindexRoutes, ['/404*', '/blog/toolkit/']);
  assert.equal(o.expectNoindex, false, 'per-route list must not turn on the site-wide pre-launch escape');
  assert.throws(() => buildCheckGateOptions({ 'expect-noindex': true }), /--expect-noindex needs a route list/);
});

test('a noindex route matching --expect-noindex is a note, a non-matching noindex route still fails', () => {
  const r = evaluateCheck('example.com', scan({
    pageAudits: [page('/404.html', { isNoindex: true }), page('/blog/toolkit/', { isNoindex: true }), page('/about/', { isNoindex: true })],
  }), {}, opts({ expectNoindexRoutes: ['/404*', '/blog/toolkit/'] }));
  assert.deepEqual(r.failures, ['Route /about/ is NOINDEX — remove noindex before deploying']);
  assert.ok(r.notes.includes('/404.html: noindex (expected by --expect-noindex)'));
  assert.ok(r.notes.includes('/blog/toolkit/: noindex (expected by --expect-noindex)'));
});

// ── (5) --require-email-auth on an explicit http:// target says it was not evaluated ──

test('--require-email-auth on an explicit http:// target: no failure, but a "not evaluated" note', () => {
  const dns = { a: [], aaaa: [], mx: [], txt: [], ns: [], cname: [], googleVerification: null, microsoftVerification: null, facebookVerification: null, spf: null, dmarc: null, caa: [] } as unknown as ScanResult['dns'];
  const r = evaluateCheck('127.0.0.1:4000', scan({ domain: '127.0.0.1:4000', url: 'http://127.0.0.1:4000', dns }), {}, opts({ requireEmailAuth: true }));
  assert.deepEqual(r.failures, []);
  assert.ok(r.notes.includes('email auth not evaluated (explicit http:// target — SPF/DMARC need a real domain)'), `notes: ${JSON.stringify(r.notes)}`);
});

// ── (6) check -v: what costs the security score ──

test('securityBreakdownLines lists every non-good security row, nothing for good rows', () => {
  assert.equal(typeof securityBreakdownLines, 'function', 'securityBreakdownLines must be exported from src/commands/check.ts');
  const csp: SecurityHeader = { name: 'Content-Security-Policy', present: false, value: null, rating: 'missing', detail: 'No CSP' };
  const ref: SecurityHeader = { name: 'Referrer-Policy', present: true, value: 'unsafe-url', rating: 'bad', detail: 'leaks full URL' };
  const acao: SecurityHeader = { name: 'Access-Control-Allow-Origin', present: true, value: '*', rating: 'warning', detail: 'CORS allows all origins (*)' };
  const hsts: SecurityHeader = { name: 'Strict-Transport-Security', present: true, value: 'max-age=63072000', rating: 'good', detail: 'HSTS set' };
  const lines = securityBreakdownLines!(scan({ security: { score: 90, headers: [csp, ref, acao, hsts], formProviders: [] } }));
  assert.deepEqual(lines, [
    '- Content-Security-Policy: No CSP',
    '- Referrer-Policy: leaks full URL',
    '~ Access-Control-Allow-Origin: CORS allows all origins (*)',
  ]);
  assert.deepEqual(securityBreakdownLines!(scan({ security: { score: 100, headers: [hsts], formProviders: [] } })), []);
  assert.deepEqual(securityBreakdownLines!(scan({ security: null })), []);
});

// ── (7) fleet takes positional domains like correlate/report ──

test('resolveFleetDomains: positional domains win over .peeprc, else the config list', () => {
  assert.equal(typeof resolveFleetDomains, 'function', 'resolveFleetDomains must be exported from src/commands/fleet.ts');
  const cfg = { fleet: { domains: ['a.example'], clusters: {} } } as unknown as PeepConfig;
  assert.deepEqual(resolveFleetDomains!(cfg, ['b.example', 'c.example']), ['b.example', 'c.example']);
  assert.deepEqual(resolveFleetDomains!(cfg, []), ['a.example']);
});
