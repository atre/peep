// Acceptance tests for plans/2026-12-25-gate-values.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Casts keep the build green before the wave-0 types and the new SeoInput fields exist; the tests then fail at runtime.
// Loopback servers on ephemeral ports, in-process calls and *.example names only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../src/config.js';
import { cmdCheck } from '../src/commands/check.js';
import { cmdScan } from '../src/commands/scan.js';
import { scanDomain } from '../src/scanners/index.js';
import { scanHtml } from '../src/scanners/html.js';
import { scanSeo } from '../src/scanners/seo.js';
import * as seoModule from '../src/scanners/seo.js';
import { scanSecurity } from '../src/scanners/security.js';
import * as securityModule from '../src/scanners/security.js';
import { summarizeRobotsTxt, summarizeSecurityTxt } from '../src/scanners/robots.js';
import type { HtmlResult, PageAudit, PeepConfig, RobotsResult, ScanResult, ScanningConfig, SeoCheck, SeoResult } from '../src/types.js';

// ── harness ──────────────────────────────────────────────────────────

class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

/** Run a command in-process: process.exit becomes a throw, console/stdout are captured. */
async function runCommand(fn: () => Promise<unknown>): Promise<{ code: number; out: string; err: string }> {
  const origExit = process.exit;
  const origLog = console.log;
  const origErr = console.error;
  const origWrite = process.stdout.write;
  let out = '';
  let err = '';
  let code = 0;
  process.exit = ((c?: number) => { throw new ExitSignal(c ?? 0); }) as typeof process.exit;
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  console.error = (...a: unknown[]) => { err += `${a.join(' ')}\n`; };
  process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
    if (typeof chunk !== 'string') return (origWrite as (...a: unknown[]) => boolean).call(process.stdout, chunk, ...rest);
    out += chunk;
    return true;
  }) as typeof process.stdout.write;
  try { await fn(); } catch (e) { if (e instanceof ExitSignal) code = e.code; else throw e; }
  finally { process.exit = origExit; console.log = origLog; console.error = origErr; process.stdout.write = origWrite; }
  const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '');
  return { code, out: strip(out), err: strip(err) };
}

function cfg(): PeepConfig {
  const config = loadConfig('/nonexistent/peeprc.json');
  config.scanning = { ...config.scanning, timeout: 1500, scheme: 'http', whoisEnabled: false, hashContent: false };
  return config;
}
const scanning = (): ScanningConfig => cfg().scanning;

type Route = { status?: number; type?: string; body: string; headers?: Record<string, string> };

/** Loopback server. A route is a body (served as text/html) or a full answer; `{T}` in a body is the target host:port. Anything else is 404. */
async function site(routes: Record<string, string | Route>) {
  const seen: string[] = [];
  let target = '';
  const srv = http.createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://x.test').pathname;
    seen.push(path);
    const hit = routes[path];
    if (hit === undefined) { res.writeHead(404, { 'content-type': 'text/plain' }).end('not found'); return; }
    const r: Route = typeof hit === 'string' ? { body: hit } : hit;
    res.writeHead(r.status ?? 200, { 'content-type': r.type ?? 'text/html', ...(r.headers ?? {}) }).end(r.body.replaceAll('{T}', target));
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return { target, seen, close: () => new Promise<void>((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}

/** A complete page: every root SEO check that depends on the page passes. `head` is appended inside <head>. */
function page(head = '', opts: { canonical?: string | null; robots?: string } = {}): string {
  const canonical = opts.canonical === null ? '' : `<link rel="canonical" href="${opts.canonical ?? 'https://site.example/'}">`;
  return `<!doctype html><html lang="en"><head>
<title>A fixture page with a title of a good length</title>
<meta name="description" content="A fixture description that is long enough to sit inside the optimal band of the meta description check, which is 120 to 160.">
<meta name="viewport" content="width=device-width, initial-scale=1">
${opts.robots ?? ''}
${canonical}
<meta property="og:title" content="t"><meta property="og:description" content="d"><meta property="og:image" content="https://site.example/og.png"><meta property="og:type" content="website">
<meta name="twitter:card" content="summary"><meta name="twitter:title" content="t">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"Fixture"}</script>
${head}
</head><body><main>ok</main></body></html>`;
}

const ROBOTS_OK = 'User-agent: *\nAllow: /\n';

/** scanSeo with fields that do not exist on its input type before this plan. */
const seo = (input: Record<string, unknown>): SeoResult => scanSeo(input as unknown as Parameters<typeof scanSeo>[0]);
const check = (r: SeoResult | null | undefined, name: string): SeoCheck | undefined => r?.checks.find((c) => c.name === name);
const htmlWith = (over: Record<string, unknown>): HtmlResult => ({ ...scanHtml(page()), ...over }) as HtmlResult;
const scanOpts = (over: Record<string, unknown> = {}) => ({ config: scanning(), adultScoreThreshold: 30, skipWhois: true, skipAssets: true, ...over });
const audit = (r: ScanResult, route: string): (PageAudit & { notAudited?: string }) | undefined => r.pageAudits?.find((p) => p.route === route);
const issue = (p: PageAudit | undefined, name: string): SeoCheck | undefined => p?.seoIssues.find((c) => c.name === name);

// ── 1. Canonical is judged against the final URL ─────────────────────

test('canonical: same page is good; a trailing slash and a www alias do not matter', () => {
  for (const canonical of ['https://site.example/cv/', 'https://site.example/cv', 'https://www.site.example/cv/', '/cv/']) {
    const r = seo({ html: htmlWith({ canonicalUrl: canonical }), robots: null, robotsScanned: false, pageUrl: 'https://site.example/cv/', canonicalHost: 'site.example' });
    assert.equal(check(r, 'Canonical URL')?.rating, 'good', canonical);
  }
});

test('canonical: another host is bad and scores no points', () => {
  const good = seo({ html: htmlWith({ canonicalUrl: 'https://site.example/cv/' }), robots: null, robotsScanned: false, pageUrl: 'https://site.example/cv/', canonicalHost: 'site.example' });
  const r = seo({ html: htmlWith({ canonicalUrl: 'https://evil.example/cv/' }), robots: null, robotsScanned: false, pageUrl: 'https://site.example/cv/', canonicalHost: 'site.example' });
  const ch = check(r, 'Canonical URL');
  assert.equal(ch?.rating, 'bad');
  assert.match(ch?.detail ?? '', /another host/);
  assert.match(ch?.detail ?? '', /evil\.example/);
  assert.ok((r.score ?? 0) < (good.score ?? 0), `${r.score} < ${good.score}`);
});

test('canonical: another path on the same host is a warning with half the points', () => {
  const r = seo({ html: htmlWith({ canonicalUrl: 'https://site.example/' }), robots: null, robotsScanned: false, pageUrl: 'https://site.example/cv/', canonicalHost: 'site.example' });
  const ch = check(r, 'Canonical URL');
  assert.equal(ch?.rating, 'warning');
  assert.match(ch?.detail ?? '', /another path/);
});

test('canonical: without a page URL it stays presence-only (older callers)', () => {
  const r = seo({ html: htmlWith({ canonicalUrl: 'https://evil.example/' }), robots: null, robotsScanned: false });
  assert.equal(check(r, 'Canonical URL')?.rating, 'good');
});

test('canonical: scanHtml collects every canonical; two different ones are bad', () => {
  const two = scanHtml(page('<link rel="canonical" href="https://evil.example/">')) as HtmlResult & { canonicalUrls?: string[] };
  assert.equal(two.canonicalUrl, 'https://site.example/', 'the first one stays in canonicalUrl');
  assert.deepEqual(two.canonicalUrls, ['https://site.example/', 'https://evil.example/']);
  const one = scanHtml(page('<link rel="canonical" href="https://site.example/">')) as HtmlResult & { canonicalUrls?: string[] };
  assert.equal(one.canonicalUrls, undefined, 'the same canonical twice is one canonical');
  const r = seo({ html: two, robots: null, robotsScanned: false, pageUrl: 'https://site.example/', canonicalHost: 'site.example' });
  const ch = check(r, 'Canonical URL');
  assert.equal(ch?.rating, 'bad');
  assert.match(ch?.detail ?? '', /2 different canonical URLs/);
});

test('canonical: a preview route whose canonical names another host than the root canonical fails the gate', async () => {
  const s = await site({
    '/': page(),
    '/robots.txt': { type: 'text/plain', body: ROBOTS_OK },
    '/cv/': page('', { canonical: 'https://evil.example/' }),
    '/ok/': page('', { canonical: 'https://site.example/ok/' }),
  });
  try {
    const r = await scanDomain(s.target, scanOpts({ pageRoutes: ['/cv/', '/ok/'] }));
    assert.equal(check(r.seo, 'Canonical URL')?.rating, 'good', 'the root canonical names the production host: not judged by host on a local target');
    assert.equal(issue(audit(r, '/cv/'), 'Canonical URL')?.rating, 'bad');
    assert.equal(issue(audit(r, '/ok/'), 'Canonical URL'), undefined);
    const gate = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0', pages: '/cv/', 'require-seo': 'Canonical URL' }));
    assert.equal(gate.code, 1, gate.out);
    assert.match(gate.out, /SEO check "Canonical URL" not passing on \/cv\//);
  } finally { await s.close(); }
});

// ── 2. Hreflang is validated, not counted ────────────────────────────

const ALT = (lang: string, href: string) => ({ lang, href });
const hreflangInput = (alternates: Array<{ lang: string; href: string }>, pageUrl: string, over: Record<string, unknown> = {}) =>
  ({ html: htmlWith({}), robots: null, robotsScanned: false, hasHreflang: true, hreflang: alternates, pageUrl, ...over });

test('hreflang: a complete set is good', () => {
  const r = seo(hreflangInput([ALT('en', 'https://site.example/'), ALT('de', 'https://site.example/de/'), ALT('x-default', 'https://site.example/')], 'https://site.example/de/'));
  assert.equal(check(r, 'Hreflang')?.rating, 'good');
});

test('hreflang: each defect alone costs the check — bogus code, no x-default, wrong self-reference, one-way link', () => {
  const full = [ALT('en', 'https://site.example/'), ALT('de', 'https://site.example/de/'), ALT('x-default', 'https://site.example/')];
  const cases: Array<[string, Record<string, unknown>, RegExp]> = [
    ['bogus code', hreflangInput([...full, ALT('xx-bogus', 'https://site.example/xx/')], 'https://site.example/de/'), /invalid code xx-bogus/],
    ['no x-default', hreflangInput(full.slice(0, 2), 'https://site.example/de/'), /no x-default/],
    ['wrong self-reference', hreflangInput([ALT('en', 'https://site.example/'), ALT('de', 'https://site.example/de/nope/'), ALT('x-default', 'https://site.example/')], 'https://site.example/de/'), /no self-reference/],
    ['one-way', hreflangInput(full, 'https://site.example/de/', { hreflangOneWay: ['/fr/'] }), /one-way: listed by \/fr\//],
  ];
  for (const [label, input, re] of cases) {
    const ch = check(seo(input), 'Hreflang');
    assert.equal(ch?.rating, 'warning', label);
    assert.match(ch?.detail ?? '', re, label);
  }
});

test('hreflang: valid code shapes, and a page with no hreflang at all keeps the old warning', () => {
  const isValid = (seoModule as unknown as { isValidHreflangCode?: (c: string) => boolean }).isValidHreflangCode;
  assert.equal(typeof isValid, 'function', 'isValidHreflangCode is exported from src/scanners/seo.ts');
  for (const code of ['en', 'en-GB', 'zh-Hans', 'zh-Hans-CN', 'es-419', 'x-default', 'X-Default']) assert.equal(isValid!(code), true, code);
  for (const code of ['xx-bogus', 'en_US', 'english', '', 'e']) assert.equal(isValid!(code), false, code);
  const none = seo({ html: htmlWith({}), robots: null, robotsScanned: false, hasHreflang: false, hreflang: [], pageUrl: 'https://site.example/' });
  assert.equal(check(none, 'Hreflang')?.detail, 'No hreflang — add if site has multiple language versions');
});

test('hreflang under --pages: a page the root lists, which has no link back and no x-default, is reported', async () => {
  const rootAlts = '<link rel="alternate" hreflang="en" href="https://site.example/"><link rel="alternate" hreflang="de" href="https://site.example/de/"><link rel="alternate" hreflang="x-default" href="https://site.example/">';
  const s = await site({
    '/': page(rootAlts),
    '/robots.txt': { type: 'text/plain', body: ROBOTS_OK },
    '/de/': page('<link rel="alternate" hreflang="de" href="https://site.example/de/">', { canonical: 'https://site.example/de/' }),
  });
  try {
    const r = await scanDomain(s.target, scanOpts({ pageRoutes: ['/de/'] }));
    assert.equal(check(r.seo, 'Hreflang')?.rating, 'good', 'the root set is complete and self-referencing');
    const ch = issue(audit(r, '/de/'), 'Hreflang');
    assert.equal(ch?.rating, 'warning');
    assert.match(ch?.detail ?? '', /no x-default/);
    assert.match(ch?.detail ?? '', /one-way: listed by \/ with no link back/);
    const gate = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0', pages: '/de/', 'require-seo': 'Hreflang' }));
    assert.equal(gate.code, 1, gate.out);
  } finally { await s.close(); }
});

// ── 3. Disallow: / makes the robots.txt row bad ──────────────────────

const robotsResult = (text: string): RobotsResult =>
  ({ robotsTxt: text, robotsTxtHash: 'x', sitemapUrls: [], sitemapHash: null, affiliateRedirectPaths: [], adsTxt: null, adsTxtHash: null, adsTxtPubIds: [], securityTxt: null, humansTxt: null, robotsSummary: summarizeRobotsTxt(text) }) as RobotsResult;

test('robots.txt: Disallow / for * or for Googlebot is bad; a path rule or another bot is not', () => {
  const rate = (text: string, over: Record<string, unknown> = {}) => check(seo({ html: null, htmlScanned: false, robots: robotsResult(text), ...over }), 'robots.txt');
  assert.equal(rate('User-agent: *\nDisallow: /\n')?.rating, 'bad');
  assert.match(rate('User-agent: *\nDisallow: /\n')?.detail ?? '', /blocks all crawlers/);
  assert.equal(rate('User-agent: Googlebot\nDisallow: /\n')?.rating, 'bad');
  assert.match(rate('User-agent: googlebot\nDisallow: /\n')?.detail ?? '', /blocks Googlebot/);
  // round 2026-12-25b: `*` closed, Googlebot let in by its own group — still bad, and it says who is shut out
  const googlebotIn = rate('User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\nAllow: /\n');
  assert.equal(googlebotIn?.rating, 'bad');
  assert.equal(googlebotIn?.detail, 'robots.txt blocks crawlers for * (Googlebot is allowed by its own group) — every other crawler is shut out');
  assert.equal(rate('User-agent: *\nDisallow: /admin/\n')?.rating, 'good');
  assert.equal(rate('User-agent: GPTBot\nDisallow: /\n')?.rating, 'good');
  assert.equal(rate('User-agent: *\nDisallow: /\n', { noindex: true })?.rating, 'good', 'a noindex page behind a closed robots.txt is consistent');
});

test('robots.txt: check --require-seo "robots.txt" fails on a robots.txt that blocks every crawler', async () => {
  const s = await site({ '/': page(), '/robots.txt': { type: 'text/plain', body: 'User-agent: *\nDisallow: /\n' } });
  try {
    const gate = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0', 'require-seo': 'robots.txt' }));
    assert.equal(gate.code, 1, gate.out);
    assert.match(gate.out, /✗ robots\.txt blocks all crawlers \(Disallow: \/\)/);
    assert.doesNotMatch(gate.out, /SEO check "robots\.txt"/, 'one fact, one failure');
  } finally { await s.close(); }
});

// ── 4. security.txt is valid or the row is a warning ─────────────────

test('security.txt: no Contact, a past, a missing and an unparsable Expires are each a warning row; a valid file stays good', () => {
  const problemsOf = (securityModule as unknown as { securityTxtProblems?: (s: ReturnType<typeof summarizeSecurityTxt>) => string[] }).securityTxtProblems;
  assert.equal(typeof problemsOf, 'function', 'securityTxtProblems is exported from src/scanners/security.ts');
  const row = (text: string) => {
    const opts = { hasSecurityTxt: true, securityTxt: summarizeSecurityTxt(text) } as unknown as Parameters<typeof scanSecurity>[1];
    return scanSecurity({}, opts).headers.find((h) => h.name === 'security.txt');
  };
  const cases: Array<[string, string, RegExp]> = [
    ['expired', 'Contact: mailto:sec@site.example\nExpires: 2020-01-01T00:00:00.000Z\n', /expired \d+d ago/],
    ['no Contact', 'Expires: 2099-01-01T00:00:00.000Z\n', /no Contact field/],
    ['no Expires', 'Contact: mailto:sec@site.example\n', /no Expires field/],
    ['unparsable Expires', 'Contact: mailto:sec@site.example\nExpires: next year\n', /Expires is not a valid date/],
  ];
  for (const [label, text, re] of cases) {
    const r = row(text);
    assert.equal(r?.rating, 'warning', label);
    assert.match(r?.detail ?? '', re, label);
    assert.ok(problemsOf!(summarizeSecurityTxt(text)).length >= 1, label);
  }
  const valid = 'Contact: mailto:sec@site.example\nExpires: 2099-01-01T00:00:00.000Z\n';
  assert.equal(row(valid)?.rating, 'good');
  assert.deepEqual(problemsOf!(summarizeSecurityTxt(valid)), []);
  const legacy = scanSecurity({}, { hasSecurityTxt: true }).headers.find((h) => h.name === 'security.txt');
  assert.equal(legacy?.rating, 'good', 'no summary passed: presence only, as before');
});

test('security.txt: an expired file gives a warning row and a lower score through scanDomain', async () => {
  const mk = (expires: string) => site({ '/': page(), '/.well-known/security.txt': { type: 'text/plain', body: `Contact: mailto:sec@site.example\nExpires: ${expires}\n` } });
  const expired = await mk('2020-01-01T00:00:00.000Z');
  const valid = await mk('2099-01-01T00:00:00.000Z');
  try {
    const e = await scanDomain(expired.target, scanOpts({ only: ['security', 'robots'] }));
    const v = await scanDomain(valid.target, scanOpts({ only: ['security', 'robots'] }));
    const row = e.security?.headers.find((h) => h.name === 'security.txt');
    assert.equal(row?.rating, 'warning');
    assert.equal(v.security?.headers.find((h) => h.name === 'security.txt')?.rating, 'good');
    assert.ok((e.security?.score ?? 0) < (v.security?.score ?? 0), `${e.security?.score} < ${v.security?.score}`);
    assert.ok(e.findings?.some((f) => f.id.endsWith('/security-txt') && f.severity === 'warn'), JSON.stringify(e.findings?.map((f) => f.id)));
  } finally { await expired.close(); await valid.close(); }
});

// ── 5. The most restrictive robots / googlebot meta wins ─────────────

test('robots meta: a second meta with noindex, or a googlebot noindex beside a robots meta, is seen', () => {
  const two = scanHtml(page('', { robots: '<meta name="robots" content="index, follow"><meta name="robots" content="noindex">' }));
  assert.match(two.metaRobots ?? '', /noindex/i);
  const bot = scanHtml(page('', { robots: '<meta name="robots" content="index, follow"><meta content="noindex" name="googlebot">' }));
  assert.match(bot.metaRobots ?? '', /noindex/i);
  const one = scanHtml(page('', { robots: '<meta name="robots" content="index, follow">' }));
  assert.equal(one.metaRobots, 'index, follow', 'a single meta reads as before');
  assert.equal(scanHtml(page()).metaRobots, null);
});

test('robots meta: check fails a page whose second robots meta says noindex', async () => {
  const s = await site({ '/': page('', { robots: '<meta name="robots" content="index, follow"><meta name="robots" content="noindex">' }) });
  try {
    const r = await scanDomain(s.target, scanOpts({ only: ['http', 'html'] }));
    assert.equal(r.isNoindex, true);
    const gate = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0' }));
    assert.equal(gate.code, 1, gate.out);
    assert.match(gate.out, /Site is NOINDEX/);
  } finally { await s.close(); }
});

// ── 6. A non-HTML --pages route is not SEO-audited ───────────────────

test('non-HTML route: an XML or image route is listed as not audited, with no score and no findings', async () => {
  const s = await site({
    '/': page(),
    '/sitemap.xml': { type: 'application/xml', body: '<?xml version="1.0"?><urlset><url><loc>https://site.example/</loc></url></urlset>' },
    '/og.png': { type: 'image/png', body: 'PNG' },
    '/plain/': { type: 'text/plain', body: page('', { canonical: 'https://site.example/plain/' }) },
  });
  try {
    const r = await scanDomain(s.target, scanOpts({ only: ['http', 'html'], pageRoutes: ['/sitemap.xml', '/og.png', '/plain/'] }));
    const xml = audit(r, '/sitemap.xml');
    assert.equal(xml?.ok, true);
    assert.equal(xml?.notAudited, 'application/xml');
    assert.equal(xml?.seoScore, null);
    assert.deepEqual(xml?.seoIssues, []);
    assert.equal(audit(r, '/og.png')?.notAudited, 'image/png');
    const plain = audit(r, '/plain/');
    assert.equal(plain?.notAudited, undefined, 'an HTML document served with another type is still audited');
    assert.equal(typeof plain?.seoScore, 'number');
    assert.deepEqual((r.findings ?? []).filter((f) => f.id.includes('@/sitemap.xml') || f.id.includes('@/og.png')).map((f) => f.id), []);
    const text = await runCommand(() => cmdScan([s.target], cfg(), { only: 'http,html', 'skip-whois': true, pages: '/sitemap.xml' }));
    assert.match(text.out, /\/sitemap\.xml — \(application\/xml, not audited\)/);
    const gate = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0', only: 'http,html', pages: '/sitemap.xml', 'min-seo': '80' }));
    assert.doesNotMatch(gate.out, /on \/sitemap\.xml/, gate.out);
  } finally { await s.close(); }
});

// ── 7. A JSON-LD block that does not parse is said ───────────────────

test('JSON-LD: a block that does not parse is counted and named in the Structured Data check', () => {
  const broken = '<script type="application/ld+json">{"@context": "https://schema.org", "@type": "Person", }</script>';
  const both = scanHtml(page(broken)) as HtmlResult & { jsonLdErrors?: number };
  assert.equal(both.jsonLdErrors, 1);
  assert.equal(both.jsonLd.length, 1, 'the valid block is still read');
  const withValid = check(seo({ html: both, robots: null, robotsScanned: false }), 'Structured Data');
  assert.equal(withValid?.rating, 'warning');
  assert.match(withValid?.detail ?? '', /1 JSON-LD block does not parse/);
  const only = scanHtml(page(broken).replace(/<script type="application\/ld\+json">\{"@context":"https:\/\/schema\.org","@type":"WebSite","name":"Fixture"\}<\/script>/, '')) as HtmlResult & { jsonLdErrors?: number };
  assert.equal(only.jsonLdErrors, 1);
  assert.equal(only.jsonLd.length, 0);
  const alone = check(seo({ html: only, robots: null, robotsScanned: false }), 'Structured Data');
  assert.equal(alone?.rating, 'warning');
  assert.match(alone?.detail ?? '', /does not parse/);
  assert.doesNotMatch(alone?.detail ?? '', /No JSON-LD structured data/);
  assert.equal((scanHtml(page()) as HtmlResult & { jsonLdErrors?: number }).jsonLdErrors, undefined, 'omitted when every block parses');
});

// ── 8. Description length counts characters ──────────────────────────

test('description: length is counted in code points, not UTF-16 units', () => {
  const rate = (description: string) => check(seo({ html: htmlWith({ metaDescription: description }), robots: null, robotsScanned: false }), 'Meta Description');
  const short = rate('\u{1F600}'.repeat(70));
  assert.equal(short?.rating, 'warning', '70 emoji are 70 characters: short');
  assert.equal(short?.value, '70 chars');
  const fits = rate('\u{1F600}'.repeat(130));
  assert.equal(fits?.rating, 'good', '130 emoji are 130 characters: inside 120-160');
});

// ── 9. --pages all: the Sitemap row agrees with the sitemap that was read ──

test('--pages all on a preview: the sitemap named on the production host is read from the target, and the row says present', async () => {
  const s = await site({
    '/': page(),
    '/robots.txt': { type: 'text/plain', body: 'User-agent: *\nAllow: /\nSitemap: https://site.example/sitemap-index.xml\n' },
    '/sitemap-index.xml': { type: 'application/xml', body: '<?xml version="1.0"?><urlset><url><loc>https://site.example/</loc></url><url><loc>https://site.example/about/</loc></url></urlset>' },
    '/about/': page('', { canonical: 'https://site.example/about/' }),
    '/og.png': { type: 'image/png', body: 'png' }, // without it the Open Graph row says "og:image not verified"
  });
  try {
    const before = await scanDomain(s.target, scanOpts({ only: ['http', 'html', 'robots'] }));
    assert.equal(before.robots?.sitemapState, 'unverified', 'without --pages all the sitemap on another host stays not verified');
    const r = await scanDomain(s.target, scanOpts({ only: ['http', 'html', 'robots'], allPages: true }));
    assert.deepEqual(r.pageAudits?.map((p) => p.route), ['/about/']);
    assert.equal(r.robots?.sitemapState, 'present');
    assert.equal((r.robots as RobotsResult & { sitemapReadUrl?: string }).sitemapReadUrl, `http://${s.target}/sitemap-index.xml`);
    const ch = check(r.seo, 'Sitemap');
    assert.equal(ch?.rating, 'good');
    assert.doesNotMatch(ch?.detail ?? '', /not verified/);
    const text = await runCommand(() => cmdScan([s.target], cfg(), { only: 'http,html,robots', 'skip-whois': true, pages: 'all' }));
    assert.match(text.out, /Sitemap: present — https:\/\/site\.example\/sitemap-index\.xml \(read for --pages all: http:\/\/127\.0\.0\.1:\d+\/sitemap-index\.xml\)/);
    assert.doesNotMatch(text.out, /not verified/);
  } finally { await s.close(); }
});
