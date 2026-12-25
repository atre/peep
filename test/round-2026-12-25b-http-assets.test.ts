// Round 2026-12-25b, lane http-assets: --headers-file, asset header drift, scripts
// judged by tag, link discovery through the tag parser, timeout wording.
// Loopback servers and *.example names only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../src/config.js';
import { UsageError } from '../src/cli.js';
import { scanDomain } from '../src/scanners/index.js';
import { extractFaviconUrl, extractScriptSrcs, extractStylesheetUrls, scanAssets } from '../src/scanners/assets.js';
import { HttpTimeoutError, httpFallbackCap, joinTimeouts, scanHttp } from '../src/scanners/http.js';
import { headersFileLines, headersFileNotes, loadHeadersFile, overlayHeaders, parseHeadersFile } from '../src/headers-file.js';
import { headerDrift, headerDriftLines, type AssetHeaders } from '../src/header-drift.js';
import type { ScanningConfig } from '../src/types.js';

const dir = mkdtempSync(join(tmpdir(), 'peep-headers-'));

function cfg(extra: Partial<ScanningConfig> = {}): ScanningConfig {
  return { ...loadConfig('/nonexistent/peeprc.json').scanning, timeout: 1500, scheme: 'http', whoisEnabled: false, hashContent: true, ...extra };
}

async function site(handler: http.RequestListener): Promise<{ target: string; close: () => void }> {
  const srv = http.createServer(handler);
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  return { target: `127.0.0.1:${(srv.address() as AddressInfo).port}`, close: () => { srv.closeAllConnections(); srv.close(); } };
}

function file(name: string, text: string): string {
  const p = join(dir, name);
  writeFileSync(p, text);
  return p;
}

const over = (text: string, url: string, headers: Record<string, string> = {}, extra = {}) =>
  overlayHeaders('_headers', parseHeadersFile(text).rules, headers, { domain: new URL(url).host, url, ...extra });

// ── 1. --headers-file ──

test('_headers: paths, splats, placeholders, comments, repeated names and ! Name', () => {
  const text = [
    '# comment', '/*', '  X-Frame-Options: DENY', '  Cache-Control: public', '', '/blog/:slug', '  X-Page: :slug',
    '  Cache-Control: max-age=60', '/files/*', '  Link: </:splat>; rel=canonical', '/open/*', '  ! X-Frame-Options',
  ].join('\r\n');
  assert.deepEqual(over(text, 'https://a.example/blog/hello').headers, { 'x-frame-options': 'DENY', 'cache-control': 'public, max-age=60', 'x-page': 'hello' });
  assert.equal(over(text, 'https://a.example/blog/hello/more').headers['x-page'], undefined, 'a placeholder is one segment');
  assert.equal(over(text, 'https://a.example/files/x/y.pdf').headers['link'], '</x/y.pdf>; rel=canonical');
  assert.equal(over(text, 'https://a.example/open/x').headers['x-frame-options'], undefined);
  const csp = "default-src 'self'; img-src data: https://img.example";
  assert.equal(over(`/*\n  Content-Security-Policy: ${csp}`, 'https://a.example/').headers['content-security-policy'], csp, 'colons in a value stay');
});

test('_headers: the file replaces and removes what the server sent, and says so', () => {
  const { headers, overlay } = over('/*\n  ! Access-Control-Allow-Origin\n  X-Frame-Options: DENY\n  X-A: 1', 'https://a.example/', {
    'access-control-allow-origin': '*', 'x-frame-options': 'SAMEORIGIN', 'x-a': '1', server: 'x',
  });
  assert.deepEqual(headers, { 'x-frame-options': 'DENY', 'x-a': '1', server: 'x' });
  assert.deepEqual([overlay.applied, overlay.overridden, overlay.removed], [['X-Frame-Options', 'X-A'], ['X-Frame-Options'], ['access-control-allow-origin']]);
  assert.deepEqual(headersFileLines({ headersFile: overlay }), [
    "Headers from _headers: X-Frame-Options, X-A; replaces the server's X-Frame-Options; removes access-control-allow-origin",
  ]);
});

test('_headers: a rule for another host, and an answer from another host, are not applied', () => {
  const text = 'https://:project.pages.dev/*\n  X-Robots-Tag: noindex\nhttps://a.example/*\n  X-A: 1';
  assert.deepEqual(over(text, 'http://127.0.0.1:4321/').headers, {});
  assert.deepEqual(over(text, 'http://127.0.0.1:4321/', {}, { hostOverride: 'a.example' }).headers, { 'x-a': '1' });
  assert.deepEqual(over(text, 'https://site.pages.dev/x').headers, { 'x-robots-tag': 'noindex' });
  const login = over('/*\n  X-A: 1', 'https://login.example/', {}, { domain: 'a.example' });
  assert.deepEqual(login.headers, {});
  assert.match(headersFileLines({ headersFile: login.overlay })[0]!, /not applied, https:\/\/login\.example\/ is another host/);
});

test('_headers: missing, empty, rule-less and netlify.toml files are usage errors; bad lines are named', () => {
  assert.throws(() => loadHeadersFile(join(dir, 'nope')), (e: Error) => e instanceof UsageError && /no such file/.test(e.message));
  assert.throws(() => loadHeadersFile(dir), (e: Error) => e instanceof UsageError && /cannot read/.test(e.message));
  assert.throws(() => loadHeadersFile(''), UsageError);
  assert.throws(() => loadHeadersFile(file('empty', '# nothing\n')), /has no header rules/);
  assert.throws(() => loadHeadersFile(file('netlify.toml', '[[headers]]\n  for = "/*"\n')), /netlify\.toml is not read/);
  const notes = headersFileNotes(file('odd', 'X-Early: 1\n/*\n  X-A: 1\n  no colon here\n'));
  assert.equal(notes.length, 3);
  assert.match(notes[1]!, /line 1 ignored: X-Early stands before any path/);
  assert.match(notes[2]!, /line 4 ignored/);
});

test('--headers-file: the root and every page are graded with the overlay; without the flag nothing changes', async () => {
  const s = await site((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html', 'x-frame-options': 'SAMEORIGIN' }).end(`<html><head><title>${req.url}</title></head></html>`);
  });
  const headersFile = file('_headers', '/*\n  X-Frame-Options: DENY\n  Content-Security-Policy: default-src \'self\'\n/draft/*\n  X-Robots-Tag: noindex\n');
  const opts = { only: ['http', 'html', 'security'], pageRoutes: ['/draft/x', '/ok'] };
  try {
    const r = await scanDomain(s.target, { config: cfg({ headersFile }), ...opts });
    assert.deepEqual(r.http?.headersFromFile, ['X-Frame-Options', 'Content-Security-Policy']);
    assert.deepEqual(r.headersFile?.overridden, ['X-Frame-Options']);
    assert.equal(r.security?.headers.find((h) => h.name === 'Content-Security-Policy')?.rating === 'missing', false);
    assert.equal(r.isNoindex, false);
    assert.deepEqual(r.pageAudits?.map((p) => p.isNoindex), [true, false]);
    assert.deepEqual(r.pageAudits?.[0]?.headersFromFile, ['X-Frame-Options', 'Content-Security-Policy', 'X-Robots-Tag']);
    const lines = headersFileLines(r);
    assert.equal(lines.length, 2, lines.join('\n'));
    assert.match(lines[1]!, /\/draft\/x: .*X-Robots-Tag/);

    const only = await scanDomain(s.target, { config: cfg({ headersFile }), only: ['security'] });
    assert.equal(only.http, null);
    assert.equal(only.headersFile?.applied.length, 2, 'said even when --only leaves http out');

    const plain = await scanDomain(s.target, { config: cfg(), ...opts });
    assert.equal('headersFile' in plain, false);
    assert.equal('headersFromFile' in plain.http!, false);
    assert.equal('headersFromFile' in plain.pageAudits![0]!, false);
    assert.equal(plain.security?.headers.find((h) => h.name === 'Content-Security-Policy')?.rating, 'missing');
  } finally { s.close(); }
});

test('CLI: a missing --headers-file exits 64 before any request', async () => {
  let hits = 0;
  const s = await site((_req, res) => { hits++; res.end('x'); });
  try {
    const cli = join(dirname(fileURLToPath(import.meta.url)), '../src/index.js');
    const r = spawnSync(process.execPath, [cli, 'scan', `http://${s.target}`, '--only', 'http', '--headers-file', join(dir, 'nope')], { encoding: 'utf8', cwd: dir, env: { ...process.env, HOME: dir } });
    assert.equal(r.status, 64, r.stderr);
    assert.match(r.stderr, /--headers-file: no such file/);
    assert.equal(hits, 0);
  } finally { s.close(); }
});

// ── 2. header drift ──

const PAGE = 'https://a.example/';
const js = (headers: Record<string, string>, url = `${PAGE}app.js`): AssetHeaders => ({ url, kind: 'js', headers });

test('header drift: an old CSP and ACAO * on a same-origin script are named', () => {
  const drift = headerDrift(PAGE, { 'content-security-policy': "default-src 'self'" }, [
    js({ 'content-security-policy': "default-src 'self' https://old.example", 'access-control-allow-origin': '*', age: '8123' }),
  ]);
  assert.deepEqual(drift?.map((d) => [d.header, d.page]), [['Content-Security-Policy', "default-src 'self'"], ['Access-Control-Allow-Origin', null]]);
  const lines = headerDriftLines(drift);
  assert.match(lines[0]!, /Content-Security-Policy — \/app\.js sends another value than the page \(stale edge cache\? age: 8123\)/);
  assert.match(lines[1]!, /Access-Control-Allow-Origin — \* on \/app\.js, not sent on the page/);
});

test('header drift: absent, equivalent, per-request, off-origin and lock-down values are silent', () => {
  const page = { 'content-security-policy': "default-src 'self'; script-src 'self' 'nonce-abc'; report-uri /r?id=1", 'strict-transport-security': 'max-age=100; includeSubDomains', 'access-control-allow-origin': '*' };
  assert.deepEqual(headerDrift(PAGE, page, [
    js({}),
    js({ 'content-security-policy': "script-src 'nonce-xyz' 'self';default-src  'self'; report-uri /r?id=2", 'strict-transport-security': 'includesubdomains;max-age=100', 'access-control-allow-origin': '*' }, `${PAGE}b.js`),
    js({ 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'" }, `${PAGE}c.svg`),
    js({ 'content-type': 'text/html', 'content-security-policy': 'x' }, `${PAGE}d.js`),
  ]), []);
  assert.deepEqual(headerDrift(PAGE, {}, [{ url: `${PAGE}favicon.ico`, kind: 'favicon', headers: { 'access-control-allow-origin': '*' } }]), []);
  assert.equal(headerDrift(PAGE, page, [js({ 'content-security-policy': 'x' }, 'https://cdn.example/a.js')]), undefined, 'nothing same-origin to compare');
});

test('header drift: a scan reports it with no extra request', async () => {
  const hits: string[] = [];
  const s = await site((req, res) => {
    hits.push(req.url!);
    if (req.url === '/') res.writeHead(200, { 'content-type': 'text/html', 'content-security-policy': "default-src 'self'" }).end('<link rel=icon href=/i.svg><link rel=stylesheet href=/a.css><script src=/a.js></script>');
    else if (req.url === '/a.js') res.writeHead(200, { 'content-type': 'text/javascript', 'content-security-policy': "default-src 'self' https://old.example" }).end('1');
    else res.writeHead(200, { 'content-type': req.url === '/a.css' ? 'text/css' : 'image/svg+xml' }).end('<svg/>');
  });
  try {
    const r = await scanDomain(s.target, { config: cfg(), only: ['http', 'assets', 'security'] });
    assert.deepEqual(r.assets?.headerDrift?.map((d) => [d.url, d.header]), [[`http://${s.target}/a.js`, 'Content-Security-Policy']]);
    assert.deepEqual(hits.sort(), ['/', '/a.css', '/a.js', '/i.svg']);
  } finally { s.close(); }
});

// ── 3. scripts by tag ──

test('JS: a same-site script without a .js name is hashed, an off-site one is only counted', async () => {
  const s = await site((req, res) => {
    if (req.url === '/spa') { res.writeHead(200, { 'content-type': 'text/html' }).end('<html>fallback</html>'); return; }
    res.writeHead(200, { 'content-type': 'text/javascript' }).end(`run(${JSON.stringify(req.url)})`);
  });
  try {
    const html = '<script src="/bundle?v=1&amp;x=2"></script><script src="/app.js"></script><script src=/spa></script><script src="https://tags.vendor.example/loader"></script>'
      + '<script data-src="/lazy"></script><!-- <script src="/dead.js"></script> --><script>var s = \'<script src="/str.js">\';</script><script src="data:text/javascript,1"></script>';
    const a = await scanAssets(s.target, html, cfg());
    assert.deepEqual(a.jsHashes.map((j) => [j.url, j.hashOf]), [['/bundle?v=1&x=2', undefined], ['/app.js', undefined], ['/spa', 'url']]);
    assert.equal(a.unnamedScriptCount, 1);
    const urlOnly = await scanAssets(s.target, html, cfg({ hashContent: false }));
    assert.deepEqual(urlOnly.jsHashes.map((j) => j.hashOf), ['url', 'url', 'url']);
    assert.equal(urlOnly.unnamedScriptCount, 1);
  } finally { s.close(); }
});

// ── 4. link discovery ──

test('favicon and stylesheets: any attribute order and quoting; comments, scripts and look-alikes are not read', () => {
  for (const tag of ['<link href="/f.svg" rel="icon">', '<link rel=icon href=/f.svg>', "<LINK\n REL='Shortcut Icon'\n HREF='/f.svg' />", '<link data-a="x>y" rel="icon" href="/f.svg">']) {
    assert.equal(extractFaviconUrl(`<!-- <link rel="icon" href="/old.ico"> -->${tag}`), '/f.svg', tag);
  }
  assert.equal(extractFaviconUrl('<link rel="apple-touch-icon" href="/t.png"><script>\'<link rel="icon" href="/s.ico">\'</script>'), null);
  assert.deepEqual(extractStylesheetUrls(
    '<link href=/a.css?v=1 rel=stylesheet><link rel="preload" as="style" href="/b.css"><noscript><link rel="stylesheet" href="/b.css"></noscript>'
    + '<!--[if IE]><link rel="stylesheet" href="/ie.css"><![endif]--><link rel="prefetch" href="/next.css"><link rel="stylesheet" href="https://fonts.example/css2?family=X">',
  ), ['/a.css?v=1', '/b.css']);
  assert.deepEqual(extractScriptSrcs('<div title="<script src=/x>"></div><script async src=/a></script>'), ['/a']);
});

test('script parsing stays fast on an unclosed tag with many attributes', () => {
  const start = Date.now();
  extractScriptSrcs(`<div ${'a="b" '.repeat(5000)}`);
  extractScriptSrcs(`<script ${"a='b' ".repeat(5000)}`);
  assert.ok(Date.now() - start < 1000);
});

// ── 5. timeout wording ──

test('timeout: both waits are named when https and the http fallback hang; one wait reads as before', async () => {
  const sockets = new Set<net.Socket>();
  const srv = net.createServer((c) => { sockets.add(c); c.on('error', () => {}); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const saved = httpFallbackCap.ms;
  httpFallbackCap.ms = 100;
  try {
    await assert.rejects(scanHttp(target, cfg({ scheme: undefined, timeout: 300 })), (e: Error) => {
      assert.ok(e instanceof HttpTimeoutError);
      assert.equal(e.message, `request timed out after 0.3s on https://${target}, then after 0.1s on http://${target}`);
      return true;
    });
    await assert.rejects(scanHttp(target, cfg({ timeout: 300 })), { message: 'request timed out after 0.3s' });
  } finally {
    httpFallbackCap.ms = saved;
    for (const c of sockets) c.destroy();
    srv.close();
  }
  const last = new HttpTimeoutError('request timed out after 10s', 'https://a.example/x');
  assert.equal(joinTimeouts([last], last), last);
});
