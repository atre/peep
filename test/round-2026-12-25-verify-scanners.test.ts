// Gaps found by the verification of round 2026-12-25, scanner lane.
// Loopback servers (ports 48500-48549), in-process calls and *.example names only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { loadConfig } from '../src/config.js';
import { scanDomain, extractHreflang } from '../src/scanners/index.js';
import { scanHtml } from '../src/scanners/html.js';
import { hreflangProblems, scanSeo } from '../src/scanners/seo.js';
import { securityTxtProblems } from '../src/scanners/security.js';
import { summarizeRobotsTxt, summarizeSecurityTxt } from '../src/scanners/robots.js';
import type { ScanningConfig } from '../src/types.js';

const own = 'https://site.example/';
const evil = 'https://evil.example/';

function cfg(): ScanningConfig {
  const config = loadConfig('/nonexistent/peeprc.json');
  return { ...config.scanning, timeout: 1500, scheme: 'http', whoisEnabled: false, hashContent: false };
}

let nextPort = 48500;
async function site(handler: http.RequestListener): Promise<{ target: string; close: () => void }> {
  for (;;) {
    const port = nextPort++;
    assert.ok(port <= 48549, 'port range exhausted');
    const srv = http.createServer(handler);
    const ok = await new Promise<boolean>((r) => { srv.once('error', () => r(false)); srv.listen(port, '127.0.0.1', () => r(true)); });
    if (ok) return { target: `127.0.0.1:${port}`, close: () => { srv.closeAllConnections(); srv.close(); } };
  }
}

test('canonical: every spelling of a <link> tag is read', () => {
  for (const tag of [
    `<link rel="canonical" href="${evil}" />`,
    `<link href="${evil}" rel="canonical">`,
    `<link rel="canonical" href="${evil}" data-x="1">`,
    `<link rel=canonical href=${evil}>`,
    `<link rel="canonical" href="${evil}"\n>`,
    `<LINK\n  REL = 'Canonical'\n  HREF = '${evil}'\n/>`,
    `<link data-a="x>y" rel="nofollow canonical" href="${evil}">`,
  ]) {
    assert.equal(scanHtml(`<head>${tag}</head>`).canonicalUrl, evil, tag);
    assert.deepEqual(scanHtml(`<head><link rel="canonical" href="${own}">${tag}</head>`).canonicalUrls, [own, evil], tag);
  }
  assert.equal(scanHtml(`<link rel="canonical-x" href="${evil}"><link data-rel="canonical" href="${evil}">`).canonicalUrl, null);
});

test('hreflang: every spelling of a <link> tag is read', () => {
  const want = [{ lang: 'de', href: `${own}de/` }];
  for (const tag of [
    `<link rel="alternate" hreflang="de" href="${own}de/" />`,
    `<link href=${own}de/ hreflang=de rel=alternate>`,
    `<link hreflang='de'\nhref='${own}de/' rel='Alternate'\n>`,
  ]) assert.deepEqual(extractHreflang(tag), want, tag);
});

test('markup inside a comment or a script is not live; html.comments still reports it', () => {
  const dead = `<link rel="canonical" href="${evil}"><meta name="robots" content="noindex"><meta name="googlebot" content="none"><link rel="alternate" hreflang="de" href="${evil}">`;
  const page = `<head><!-- ${dead} --><script>var s = '${dead}';</script><link rel="canonical" href="${own}"></head>`;
  const r = scanHtml(page);
  assert.equal(r.canonicalUrl, own);
  assert.equal(r.canonicalUrls, undefined);
  assert.equal(r.metaRobots, null);
  assert.deepEqual(extractHreflang(page), []);
  assert.ok(r.comments.some((c) => c.includes('noindex')));
});

test('a "<!--" inside a script or an attribute opens no comment; an unclosed comment hides the rest', () => {
  const link = `<link rel="canonical" href="${own}">`;
  assert.equal(scanHtml(`<script>var a = "<!--";</script>${link}<!-- x -->`).canonicalUrl, own);
  assert.equal(scanHtml(`<div title="<!--">${link}<!-- x -->`).canonicalUrl, own);
  assert.equal(scanHtml(`<!-->${link}`).canonicalUrl, own);
  assert.equal(scanHtml(`<!-- ${link}`).canonicalUrl, null);
});

test('noindex: unquoted meta and content="none", in the meta and in X-Robots-Tag', async () => {
  assert.equal(scanHtml('<meta name=robots content=noindex>').metaRobots, 'noindex');
  const cases: Array<[string, string | undefined, boolean]> = [
    ['<meta name=robots content=noindex>', undefined, true],
    ['<meta content=None name=Googlebot />', undefined, true],
    ['<meta name="robots" content="none">', undefined, true],
    ['', 'none', true],
    ['', 'googlebot: none', true],
    ['', 'noarchive, none', true],
    ['<meta name="robots" content="max-image-preview:none, max-snippet:-1">', 'max-video-preview: none', false],
  ];
  for (const [meta, header, want] of cases) {
    const s = await site((req, res) => {
      if (req.url !== '/') { res.writeHead(404).end(); return; }
      res.writeHead(200, { 'content-type': 'text/html', ...(header ? { 'x-robots-tag': header } : {}) }).end(`<html><head>${meta}</head></html>`);
    });
    try {
      const r = await scanDomain(s.target, { config: cfg(), only: ['html', 'http'] });
      assert.equal(r.isNoindex, want, `${meta} ${header}`);
    } finally { s.close(); }
  }
});

test('hreflang self-reference: the host is judged like the canonical', () => {
  const page = 'https://site.example/de/';
  const set = (href: string) => [{ lang: 'de', href }, { lang: 'x-default', href }];
  const bad = hreflangProblems(set(`${evil}de/`), page, [], 'site.example');
  assert.equal(bad.length, 1);
  assert.match(bad[0]!, /no self-reference .*another host/);
  assert.equal(hreflangProblems(set('//evil.example/de/'), page, [], 'site.example').length, 1);
  for (const ok of ['https://www.site.example/de/', '/de/', page]) assert.deepEqual(hreflangProblems(set(ok), page, [], 'site.example'), [], ok);
  assert.deepEqual(hreflangProblems(set(`${evil}de/`), page, []), [], 'no expected host: not compared');

  const seo = scanSeo({ html: scanHtml(''), robots: null, pageUrl: page, canonicalHost: 'site.example', hreflang: set(`${evil}de/`) });
  assert.equal(seo.checks.find((c) => c.name === 'Hreflang')?.rating, 'warning');
});

test('hreflang on a loopback target: a page expects the host the root canonical names', async () => {
  const head = (path: string, host: string) => `<html><head><link rel="canonical" href="https://site.example${path}"><link href="https://${host}${path}" hreflang=de rel=alternate /><link href="https://${host}${path}" hreflang=x-default rel=alternate /></head></html>`;
  const s = await site((req, res) => {
    const body = req.url === '/' ? head('/', 'site.example') : req.url === '/de/' ? head('/de/', 'evil.example') : req.url === '/fr/' ? head('/fr/', 'site.example') : null;
    res.writeHead(body ? 200 : 404, { 'content-type': 'text/html' }).end(body ?? '');
  });
  try {
    const r = await scanDomain(s.target, { config: cfg(), only: ['html', 'http'], pageRoutes: ['/de/', '/fr/'] });
    const row = (route: string) => r.pageAudits?.find((a) => a.route === route)?.seoIssues.find((c) => c.name === 'Hreflang');
    assert.match(row('/de/')?.detail ?? '', /another host, expected site\.example/);
    assert.doesNotMatch(row('/fr/')?.detail ?? '', /self-reference/);
  } finally { s.close(); }
});

test('robots.txt: a wildcard-only Disallow blocks everything', () => {
  for (const path of ['/', '/*', '/**', '*', '/*$']) {
    const s = summarizeRobotsTxt(`User-agent: *\nDisallow: ${path}\n`);
    assert.equal(s.blocksAll, true, path);
    assert.deepEqual(s.disallowPaths, [], path);
    assert.deepEqual(summarizeRobotsTxt(`User-agent: Googlebot\nDisallow: ${path}\n`).blockedAgents, ['Googlebot'], path);
  }
  for (const path of ['/$', '/*.pdf', '/a/*', '/*?q=']) assert.equal(summarizeRobotsTxt(`User-agent: *\nDisallow: ${path}\n`).blocksAll, false, path);
});

test('security.txt: Expires must be an RFC 3339 date-time', () => {
  const read = (v: string) => summarizeSecurityTxt(`Contact: mailto:sec@site.example\nExpires: ${v}\n`);
  for (const v of ['2099', '2099-01-01', '2099-01-01T00:00:00', 'Thu, 01 Jan 2099 00:00:00 GMT', 'January 1, 2099', '2099-02-30T00:00:00Z', '2099-13-01T00:00:00Z']) {
    assert.equal(read(v).expiresInDays, null, v);
    assert.deepEqual(securityTxtProblems(read(v)), ['Expires is not a valid date'], v);
  }
  for (const v of ['2099-01-01T00:00:00Z', '2099-01-01t00:00:00.5z', '2099-12-31T23:59:59+02:00']) {
    assert.ok((read(v).expiresInDays ?? 0) > 0, v);
  }
});

test('assets: relative URLs resolve against the final URL after a redirect', async () => {
  const b = await site((req, res) => {
    if (req.url === '/landing/') { res.writeHead(200, { 'content-type': 'text/html' }).end('<link rel="icon" href="favicon.svg"><link rel="stylesheet" href="/a.css">'); return; }
    if (req.url === '/landing/favicon.svg') { res.writeHead(200, { 'content-type': 'image/svg+xml' }).end('<svg></svg>'); return; }
    if (req.url === '/a.css') { res.writeHead(200, { 'content-type': 'text/css' }).end('body{font-family:Inter}'); return; }
    res.writeHead(404).end();
  });
  const a = await site((req, res) => {
    if (req.url === '/') { res.writeHead(301, { location: `http://${b.target}/landing/` }).end(); return; }
    res.writeHead(404).end();
  });
  try {
    const r = await scanDomain(a.target, { config: cfg(), only: ['assets', 'http'] });
    assert.equal(r.assets?.faviconUrl, `http://${b.target}/landing/favicon.svg`);
    assert.ok(r.assets?.faviconHash);
    assert.deepEqual(r.assets?.fontFamilies, ['Inter']);
  } finally { a.close(); b.close(); }
});
