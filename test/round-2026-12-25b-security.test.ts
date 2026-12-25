// Round 2026-12-25b, lane security: cookie flags, mixed content, CORS credentials,
// vendor hosts against connect-src, the script allowlist and comment content.
// No network: scanDomain runs against a stubbed fetch, names are *.example.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanSecurity } from '../src/scanners/security.js';
import { classifyComment, commentRow, cookieRow, readPageScripts } from '../src/scanners/security-rows.js';
import { findMixedContent, mixedContentRow } from '../src/scanners/mixed-content.js';
import { listTags } from '../src/scanners/page-tags.js';
import { scanDomain } from '../src/scanners/index.js';
import { printScanResult } from '../src/commands/scan.js';
import { loadConfig } from '../src/config.js';
import { toFindings } from '../src/findings.js';
import type { SecurityHeader } from '../src/types.js';

const PAGE = 'https://site.example/';
const row = (headers: SecurityHeader[], name: string): SecurityHeader | undefined => headers.find((h) => h.name === name);

// ── 1. Cookies ──

test('cookies: each missing flag is named, one row for the site, the value never shown', () => {
  const r = cookieRow([
    'sessionid=s3cr3tvalue; Path=/',
    'theme=dark; Secure',
    'embed=1; SameSite=None',
  ], true)!;
  assert.equal(r.rating, 'warning');
  assert.equal(r.detail, 'sessionid: no Secure, no HttpOnly, no SameSite; theme: no SameSite; embed: SameSite=None without Secure (browsers reject it)');
  assert.ok(!JSON.stringify(r).includes('s3cr3tvalue'));
});

test('cookies: session names are recognised, look-alikes and CSRF tokens are not', () => {
  const flagged = (name: string): boolean => /no HttpOnly/.test(cookieRow([`${name}=1; Secure; SameSite=Lax`], true)!.detail);
  for (const name of ['sid', 'connect.sid', 'PHPSESSID', 'JSESSIONID', 'laravel_session', 'ASP.NET_SessionId', 'accessToken', '__Host-auth', 'jwt']) assert.ok(flagged(name), name);
  for (const name of ['XSRF-TOKEN', 'csrf_token', 'author', 'inside', 'residence', 'theme', 'locale']) assert.ok(!flagged(name), name);
});

test('cookies: good flags are a good row, edge cookies are an info row, deletions are skipped', () => {
  const good = cookieRow(['sid=1; Secure; HttpOnly; SameSite=Lax'], true)!;
  assert.deepEqual([good.rating, good.info, good.detail], ['good', undefined, '1 cookie(s), flags OK']);
  const edge = cookieRow(['__cf_bm=x; HttpOnly', '_cfuvid=y'], true)!;
  assert.deepEqual([edge.rating, edge.info], ['good', true]);
  assert.match(edge.detail, /__cf_bm, _cfuvid/);
  assert.equal(cookieRow(['sid=; Max-Age=0', 'old=; Expires=Thu, 01 Jan 1970 00:00:00 GMT'], true), null);
  assert.equal(cookieRow([], true), null);
});

test('cookies: Secure is not evaluated on a plain-http response', () => {
  const r = cookieRow(['sid=1; HttpOnly; SameSite=None'], false)!;
  assert.equal(r.rating, 'good');
  assert.match(r.detail, /Secure not evaluated on plain http/);
  assert.match(cookieRow(['sid=1'], false)!.detail, /^sid: no HttpOnly, no SameSite \(Secure not evaluated/);
});

// ── 2. Mixed content ──

test('mixed content: active and passive subresources are told apart', () => {
  const found = findMixedContent(`
    <script src="http://cdn.example/a.js"></script>
    <link href='http://cdn.example/a.css' rel='preload stylesheet'>
    <iframe src=http://frame.example/></iframe>
    <form action="http://site.example/send" method="post"></form>
    <img src="http://img.example/a.jpg" srcset="/cdn/w=80,http://img.example/no.jpg 1x, http://img.example/b.jpg 2x">
    <video poster="http://img.example/p.jpg"><source src="http://img.example/v.mp4"></video>`, PAGE)!;
  assert.deepEqual(found.active.map((r) => r.element), ['script', 'stylesheet', 'iframe', 'form']);
  assert.deepEqual(found.passive.map((r) => r.url), ['http://img.example/a.jpg', 'http://img.example/b.jpg', 'http://img.example/p.jpg', 'http://img.example/v.mp4']);
  const r = mixedContentRow([{ route: '/', found }])!;
  assert.equal(r.rating, 'warning');
  assert.match(r.detail, /script http:\/\/cdn\.example\/a\.js/);
  assert.match(r.detail, /\+1 more/);
});

test('mixed content: links, inert markup, loopback and non-JavaScript scripts are not mixed content', () => {
  const found = findMixedContent(`
    <a href="http://other.example/">x</a><link rel="canonical" href="http://site.example/">
    <!-- <script src="http://cdn.example/a.js"></script> -->
    <template><img src="http://img.example/a.jpg"></template><noscript><img src="http://img.example/a.jpg"></noscript>
    <script>document.write('<script src="http://cdn.example/b.js">')</script>
    <script type="text/plain" src="http://cdn.example/c.js"></script>
    <script src="http://localhost:3000/dev.js"></script>
    <script src="//cdn.example/d.js"></script><img src="/a.jpg" alt="see http://x.example/">`, PAGE)!;
  assert.deepEqual(found, { active: [], passive: [] });
  assert.equal(mixedContentRow([{ route: '/', found }]), null);
});

test('mixed content: not evaluated on http pages or under upgrade-insecure-requests; a base href counts', () => {
  const html = '<script src="http://cdn.example/a.js"></script>';
  assert.equal(findMixedContent(html, 'http://site.example/'), null);
  assert.equal(findMixedContent(html, PAGE, "default-src 'self'; upgrade-insecure-requests"), null);
  assert.equal(findMixedContent(`<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">${html}`, PAGE), null);
  assert.equal(findMixedContent('<base href="http://site.example/"><script src="a.js"></script>', PAGE)!.active[0]!.url, 'http://site.example/a.js');
});

test('mixed content: passive alone is an info row and no finding', () => {
  const r = scanSecurity({}, { domain: 'site.example', mixedContent: { active: [], passive: [{ element: 'img', url: 'http://img.example/a.jpg' }] } });
  const mixed = row(r.headers, 'Mixed content')!;
  assert.deepEqual([mixed.rating, mixed.info], ['good', true]);
  assert.equal(r.score, scanSecurity({}).score);
});

test('listTags: unclosed markup ends the walk instead of looping', () => {
  assert.deepEqual(listTags('<p>a<b').map((t) => t.name), ['p']);
  assert.deepEqual(listTags('<img src="x').length, 0);
  assert.deepEqual(listTags('<i><!-- <b>').map((t) => t.name), ['i']);
  assert.equal(listTags('<script>if (a<b) {}').at(0)!.body, 'if (a<b) {}');
});

// ── 3. CORS ──

test('ACAO * with credentials is its own row; either header alone is not', () => {
  const name = 'Access-Control-Allow-Credentials';
  const both = scanSecurity({ 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' });
  assert.equal(row(both.headers, name)?.rating, 'warning');
  assert.ok(row(both.headers, 'Access-Control-Allow-Origin'));
  assert.equal(row(scanSecurity({ 'access-control-allow-origin': '*' }).headers, name), undefined);
  assert.equal(row(scanSecurity({ 'access-control-allow-origin': 'https://app.example', 'access-control-allow-credentials': 'true' }).headers, name), undefined);
});

// ── 4. Vendor hosts ──

const SENTRY = '<script>Sentry.init({ dsn: "https://0123456789abcdef0123456789abcdef@o42.ingest.sentry.io/7" })</script>';
const POSTHOG = `<script>posthog.init('phc_${'a'.repeat(30)}', { api_host: 'https://eu.posthog.example' })</script>`;
const vendorRow = (csp: string, html: string): SecurityHeader | undefined =>
  row(scanSecurity({ 'content-security-policy': csp }, { domain: 'site.example', pageScripts: readPageScripts(html) }).headers, 'CSP vendor hosts');

test('vendor hosts: an API host named in the page and blocked by connect-src or its fallback is a warning', () => {
  const r = vendorRow("script-src *; connect-src 'self'", SENTRY + POSTHOG)!;
  assert.equal(r.rating, 'warning');
  assert.match(r.detail, /Sentry → o42\.ingest\.sentry\.io, PostHog → eu\.posthog\.example \(not in connect-src\)/);
  assert.match(vendorRow("default-src 'self'", SENTRY)!.detail, /default-src, the connect-src fallback/);
});

test('vendor hosts: allowed, unrestricted, tunnelled, relative and unknown hosts stay silent', () => {
  assert.equal(vendorRow("connect-src 'self' https://*.ingest.sentry.io https://eu.posthog.example", SENTRY + POSTHOG), undefined);
  assert.equal(vendorRow("script-src 'self'", SENTRY), undefined);
  assert.equal(vendorRow("connect-src 'self'", SENTRY.replace('{ dsn', '{ tunnel: "/t", dsn')), undefined);
  assert.equal(vendorRow("connect-src 'self'", POSTHOG.replace('https://eu.posthog.example', '/ingest')), undefined);
  assert.equal(vendorRow("connect-src 'self'", '<script src="https://www.googletagmanager.com/gtag/js?id=G-ABCDEFGH"></script>'), undefined);
});

// ── 5. Script allowlist ──

const scriptRow = (csp: string, scriptSources: string[], pageUrl = PAGE, html = ''): SecurityHeader | undefined =>
  row(scanSecurity({ 'content-security-policy': csp }, { domain: 'site.example', pageUrl, scriptSources, pageScripts: readPageScripts(html) }).headers, 'CSP script allowlist');

test('script allowlist: a clean check says how many origins passed', () => {
  assert.equal(scriptRow("script-src 'self' https://cdn.example/lib/", ['/a.js', '/b.js', 'https://cdn.example/lib/x.js'])!.detail, '2/2 script origins allowed');
  assert.equal(scriptRow("script-src 'self'", []), undefined);
});

test("script allowlist: 'self' is the origin of the final URL, port and www included", () => {
  assert.equal(scriptRow("script-src 'self'", ['https://www.site.example/a.js', '/b.js'], 'https://www.site.example/')!.rating, 'good');
  assert.equal(scriptRow("script-src 'self'", ['/a.js'], 'http://127.0.0.1:4123/')!.rating, 'good');
  assert.equal(scriptRow("script-src 'self'", ['http://127.0.0.1:5000/a.js'], 'http://127.0.0.1:4123/')!.rating, 'warning');
});

test('script allowlist: no script directive restricts nothing, strict-dynamic and nonces are not guessed', () => {
  const cdn = 'https://cdn.example/x.js';
  assert.equal(scriptRow("frame-ancestors 'none'", [cdn]), undefined);
  assert.equal(scriptRow("script-src 'nonce-abc' 'strict-dynamic'", [cdn]), undefined);
  assert.equal(scriptRow("script-src 'nonce-abc'", [cdn], PAGE, `<script nonce="abc" src="${cdn}"></script>`)!.rating, 'good');
  assert.equal(scriptRow("script-src 'nonce-abc'", [cdn], PAGE, `<script src="${cdn}"></script>`)!.rating, 'warning');
  assert.equal(scriptRow("script-src https:, script-src 'self'", [cdn])!.rating, 'warning');
});

// ── 6. Comments ──

const reasons = (text: string): string[] | undefined => classifyComment(text, 'site.example')?.reasons;

test('comments: what leaks is named', () => {
  assert.deepEqual(reasons('TODO: remove before launch, staging at staging.internal.example and admin 10.0.0.5'), ['internal hostname', 'private IP', 'TODO/FIXME', 'staging']);
  assert.deepEqual(reasons('db01.corp'), ['internal hostname']);
  assert.deepEqual(reasons('see dev.site.example'), ['internal hostname']);
  assert.deepEqual(reasons('origin 203.0.113.9'), ['IP address']);
  assert.deepEqual(reasons('ask jane.doe@site.example'), ['email address']);
  assert.deepEqual(reasons('api_key: abc'), ['credential word']);
});

test('comments: versions, public hosts, plain words, banners and conditional comments are not leaks', () => {
  for (const text of ['Hero section', 'plugin v1.2.3.4 - https://plugin.example/', 'version 1.2.3.4', 'https://dev.w3.org/html5/', 'main.local.js', 'todo el contenido', 'design tokens', 'app.config']) {
    assert.deepEqual(reasons(text), [], text);
  }
  assert.equal(classifyComment('! theme.css v1 | MIT License | author@theme.example'), null);
  assert.equal(classifyComment('[if lt IE 9]><script src="https://oss.example/shiv.js"></script><![endif]'), null);
  assert.deepEqual(reasons('Copyright 2026 Acme, password: hunter2'), ['credential word']);
});

test('comments: at most three are shown, clipped around the hit, without control characters', () => {
  const long = `${'x '.repeat(200)}TODO \u001b[31mremove ${'y '.repeat(200)}`;
  const r = commentRow([long, 'FIXME two', 'FIXME three', 'FIXME four', 'nav'])!;
  assert.equal(r.rating, 'warning');
  assert.match(r.detail, /^4 of 5 HTML comment\(s\)/);
  assert.match(r.detail, /; \+1 more$/);
  assert.match(r.detail, /TODO \[31mremove/);
  assert.ok(!r.detail.includes('\u001b') && !r.detail.includes('four'));
  assert.ok(/"([^"]*)"/.exec(r.detail)![1]!.length <= 80);
});

test('comments: ordinary ones are an info row, banners alone are no row', () => {
  const r = commentRow(['Hero section', 'nav'])!;
  assert.deepEqual([r.rating, r.info], ['good', true]);
  assert.equal(commentRow(['Copyright Acme']), null);
});

test('comments: a long hostile comment is classified quickly', () => {
  const start = Date.now();
  for (const text of ['a'.repeat(200_000), ' '.repeat(200_000), 'a.'.repeat(100_000), '1.'.repeat(100_000), 'a-'.repeat(100_000)]) classifyComment(text, 'site.example');
  assert.ok(Date.now() - start < 2000, `${Date.now() - start} ms`);
});

// ── End to end: rows, findings, JSON and text ──

test('scanDomain: rows, one finding per problem, page routes in the mixed-content row, text agrees', async (t) => {
  const bodies: Record<string, string> = {
    '/': '<!doctype html><title>t</title><!-- hero --><img src="http://img.example/a.jpg"><script src="/app.js"></script>',
    '/de': '<!doctype html><title>de</title><script src="http://cdn.example/x.js"></script>',
  };
  t.mock.method(globalThis, 'fetch', async (input: string | URL | Request) => {
    const url = new URL(String(input));
    assert.equal(url.hostname, 'site.example');
    const headers = new Headers({ 'content-type': 'text/html', 'content-security-policy': "script-src 'self'" });
    headers.append('set-cookie', 'sid=1; Path=/');
    headers.append('set-cookie', 'lang=de; Secure');
    const res = new Response(bodies[url.pathname] ?? '', { status: bodies[url.pathname] ? 200 : 404, headers });
    Object.defineProperty(res, 'url', { value: url.href });
    return res;
  });
  const config = loadConfig('/nonexistent-peep-dir');
  const r = await scanDomain('site.example', { config: config.scanning, only: ['html', 'security'], pageRoutes: ['/', '/de'] });
  assert.deepEqual(r.errors, []);
  const rows = r.security!.headers;
  assert.equal(row(rows, 'Cookies')!.detail, 'sid: no Secure, no HttpOnly, no SameSite; lang: no SameSite');
  assert.equal(row(rows, 'CSP script allowlist')!.detail, '1/1 script origins allowed');
  assert.equal(row(rows, 'HTML comments')!.info, true);
  assert.equal(rows.filter((h) => h.name === 'Mixed content').length, 1);
  assert.match(row(rows, 'Mixed content')!.detail, /script http:\/\/cdn\.example\/x\.js \(on \/de\)/);
  assert.equal(r.security!.mixedContent!.passive.length, 1);
  assert.equal(r.pageAudits!.find((p) => p.route === '/de')!.mixedContent!.active.length, 1);

  const ids = toFindings(r).map((f) => f.id);
  assert.equal(ids.filter((id) => id === 'sec:site.example/cookies').length, 1);
  assert.equal(ids.filter((id) => id === 'sec:site.example/mixed-content').length, 1);
  assert.ok(!ids.some((id) => /html-comments|csp-script-allowlist/.test(id)));

  const out: string[] = [];
  t.mock.method(console, 'log', (line = '') => { out.push(String(line)); });
  printScanResult(r, config);
  const text = out.join('\n').replace(/\u001b\[[0-9;]*m/g, '');
  assert.match(text, /~ Cookies: sid: no Secure/);
  assert.match(text, /~ Mixed content: https page uses http:\/\//);
  assert.match(text, /i HTML comments: 1 HTML comment\(s\), none/);
});
