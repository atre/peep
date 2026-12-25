// Round 2026-12-25b, fixes after an independent check of the built CLI: JSON-LD
// requirements, the CSP nonce/hash comparison, script sources, language signs,
// soft 404 titles, email prose, comment classes and mixed content.
// Pure fixtures and one loopback server; names are *.example or plain strings.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { scanHtml } from '../src/scanners/html.js';
import { jsonLdProperties } from '../src/scanners/jsonld.js';
import { languageSigns, isSingleLanguage } from '../src/scanners/languages.js';
import { errorPageText, isErrorTitle } from '../src/scanners/soft-404.js';
import { scanSecurity } from '../src/scanners/security.js';
import { classifyComment, commentRow, readPageScripts } from '../src/scanners/security-rows.js';
import { findMixedContent } from '../src/scanners/mixed-content.js';
import { extractScriptSrcs, scanAssets } from '../src/scanners/assets.js';
import { scanContent } from '../src/scanners/content.js';
import { scanDomain } from '../src/scanners/index.js';
import { pageRowsNote, printScanResult } from '../src/commands/scan.js';
import { loadConfig } from '../src/config.js';
import { toFindings } from '../src/findings.js';
import type { ScanResult } from '../src/types.js';

const ld = (...items: unknown[]): string => items.map((i) => `<script type="application/ld+json">${JSON.stringify(i)}</script>`).join('');
const issues = (...items: unknown[]): string[] => jsonLdProperties(ld(...items)).issues;

// ── 1 + 2. JSON-LD ──

test('defect 1: a top-level node with an @id, a name and a url is judged; a bare pointer is not', () => {
  assert.deepEqual(issues({ '@type': 'WebSite', '@id': '/#w', url: 'https://a.example/' }), ['WebSite missing name']);
  assert.deepEqual(issues({ '@graph': [{ '@type': 'LocalBusiness', '@id': '/#b', name: 'Cafe', url: '/' }] }), ['LocalBusiness missing address']);
  assert.deepEqual(issues({ '@type': 'ProfilePage', '@id': '/#p', url: '/' }), ['ProfilePage missing mainEntity']);
  assert.deepEqual(issues({ '@type': 'FAQPage', '@id': '/#f', name: 'FAQ' }), ['FAQPage missing mainEntity']);
  assert.deepEqual(issues({ '@type': 'Product', '@id': '/#x', name: 'x' }), ['Product missing offers / review / aggregateRating']);
  assert.deepEqual(issues({ '@type': 'FAQPage', mainEntity: [{ '@type': 'Question', '@id': '#q', name: 'q' }] }), ['FAQPage question 1 missing acceptedAnswer']);
  assert.deepEqual(issues({ '@type': 'WebSite', '@id': '/#w' }, { '@type': 'Article', provider: { '@type': 'LocalBusiness', '@id': '/#b', url: '/' } }), []);
});

test('defect 2: the main entity of a ProfilePage needs name or alternateName', () => {
  const profile = (mainEntity: unknown, ...rest: unknown[]): string[] => issues({ '@type': 'ProfilePage', mainEntity }, ...rest);
  const missing = ['ProfilePage missing mainEntity.name'];
  assert.deepEqual(profile({ '@type': 'Person', givenName: 'Jane', familyName: 'Doe' }), missing);
  assert.deepEqual(profile({ '@type': 'Organization', '@id': '#o', url: '/' }), missing);
  assert.deepEqual(profile({ '@type': 'Person', name: 'Jane' }), []);
  assert.deepEqual(profile({ '@type': 'Person', alternateName: 'jane' }), []);
  assert.deepEqual(profile({ '@id': '#me' }), [], 'described on another page');
  assert.deepEqual(profile({ '@id': '#me' }, { '@type': 'Person', '@id': '#me', url: '/' }), missing);
  assert.deepEqual(profile({ '@id': '#me' }, { '@type': 'Person', '@id': '#me', name: 'Jane' }), []);
});

test('defect 2: Person, WebSite, Product and LocalBusiness as Google documents them', () => {
  const article = ld({ '@type': 'Article', author: { '@type': 'Person', url: '/jane' } });
  assert.deepEqual(jsonLdProperties(article).issues, []);
  assert.ok(jsonLdProperties(article).hints.includes('Person missing name'));
  assert.deepEqual(issues({ '@type': 'WebSite' }), ['WebSite missing name', 'WebSite missing url']);
  assert.deepEqual(issues({ '@type': 'Product' }), ['Product missing name', 'Product missing offers / review / aggregateRating']);
  assert.deepEqual(issues({ '@type': 'Review', itemReviewed: { '@type': 'Product' } }, { '@type': 'WebPage', mainEntity: { '@type': 'Product' } }), []);
  assert.deepEqual(issues({ '@type': 'Restaurant', name: 'x' }), ['Restaurant missing address']);
  assert.deepEqual(issues({ '@type': ['Dentist', 'LocalBusiness'], name: 'x' }), ['LocalBusiness missing address']);
  assert.deepEqual(issues({ '@type': 'Hotel', name: 'x', address: 'Main St 1' }), []);
});

test('defect 2: JSON-LD in an HTML comment is not judged, listed or counted as broken', () => {
  const r = scanHtml(`<!-- ${ld({ '@type': 'WebSite' })}<script type="application/ld+json">{</script> --><script type=application/ld+json>{"@type":"Organization","name":"A"}</script>`);
  assert.equal(r.jsonLdIssues, undefined);
  assert.equal(r.jsonLdErrors, undefined);
  assert.deepEqual(r.jsonLd.map((j) => j.type), ['Organization']);
});

// ── 3 + 4. Scripts ──

const allowlist = (csp: string, html: string): string | undefined =>
  scanSecurity({ 'content-security-policy': csp }, { domain: 'site.example', pageUrl: 'https://site.example/', scriptSources: scanHtml(html).scriptSources, pageScripts: readPageScripts(html) })
    .headers.find((h) => h.name === 'CSP script allowlist')?.rating;

test('defect 3: a nonce or an integrity hash allows a script only when the policy holds that value', () => {
  const src = 'src="https://cdn.example/b.js"';
  const cases: Array<[string, string, string]> = [
    ["'nonce-abc'", `<script integrity="sha384-AAAA" ${src}></script>`, 'warning'],
    ["'nonce-aBc'", `<script nonce="aBc" ${src}></script>`, 'good'],
    ["'nonce-aBc'", `<script nonce="abc" ${src}></script>`, 'warning'],
    ["'nonce-abc'", `<script nonce ${src}></script>`, 'warning'],
    ["'sha384-AaAa'", `<script integrity="sha384-AaAa" ${src}></script>`, 'good'],
    ["'sha384-AaAa'", `<script integrity="sha384-aaaa" ${src}></script>`, 'warning'],
    ["'sha384-AAAA'", `<script nonce="abc" ${src}></script>`, 'warning'],
    ["'sha384-AAAA'", `<script integrity="sha384-AAAA sha512-BBBB" ${src}></script>`, 'warning'],
    ["'nonce-abc'", `<script nonce="abc" ${src}></script><script ${src}></script>`, 'warning'],
    ["'nonce-abc' 'STRICT-DYNAMIC'", `<script ${src}></script>`, 'none'],
  ];
  for (const [source, html, want] of cases) assert.equal(allowlist(`script-src 'self' ${source}`, html) ?? 'none', want, `${source} ${html}`);
  assert.equal(allowlist("script-src 'nonce-abc', script-src 'nonce-xyz'", `<script nonce="abc" ${src}></script>`), 'warning', 'every policy is enforced');
});

test('defect 4: scriptSources lists what a browser loads, decoded', () => {
  const html = `<!-- <script src="/dead.js"></script> -->
    <script data-src="/lazy.js"></script><script type="text/plain" src="/consent.js"></script>
    <script type="application/ld+json" src="/data.json"></script>
    <script src=https://cdn.example/x.js></script><script type="module" src='/m.js'></script>
    <script nonce="abc" src="https://cdn.example/y.js?a=1&amp;b=2"></script>`;
  assert.deepEqual(scanHtml(html).scriptSources, ['https://cdn.example/x.js', '/m.js', 'https://cdn.example/y.js?a=1&b=2']);
  assert.equal(allowlist("script-src 'nonce-abc'", '<script nonce="abc" src="https://cdn.example/y.js?a=1&amp;b=2"></script>'), 'good');
});

test('defect 4: the asset scan fetches the scripts the HTML block lists, each once', async () => {
  const hits: string[] = [];
  const server = createServer((req, res) => { hits.push(req.url!); res.writeHead(200, { 'content-type': 'text/javascript' }).end('1'); });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  try {
    const html = `<!-- <script src="/dead.js"></script> --><script type="text/plain" src="/consent.js"></script>
      <script type="application/ld+json" src="/data.js"></script><script data-src="/lazy.js"></script>
      <script src=/app.js?a=1&amp;b=2></script><script type="module" src="/m.js"></script>`;
    assert.deepEqual(extractScriptSrcs(html), scanHtml(html).scriptSources);
    assert.deepEqual(extractScriptSrcs(html + html), ['/app.js?a=1&b=2', '/m.js']);
    const r = await scanAssets(`127.0.0.1:${(server.address() as AddressInfo).port}`, html, { ...loadConfig('/nonexistent-peep-dir').scanning, scheme: 'http', hashContent: true });
    assert.deepEqual(r.jsHashes.map((j) => j.url), ['/app.js?a=1&b=2', '/m.js']);
    assert.deepEqual(hits.filter((u) => u.includes('.js')).sort(), ['/app.js?a=1&b=2', '/m.js']);
  } finally { server.closeAllConnections(); await new Promise((done) => server.close(done)); }
});

test('defect 4: ad networks are read from live script tags, consent-blocked ones included', () => {
  const found = (html: string): string[] => scanContent(html, 'site.example').adNetworks.map((n) => n.scriptSrc);
  const url = 'https://a.exoclick.com/tag.js';
  assert.deepEqual(found(`<!-- <script src="${url}"></script> --><script type="application/json" src="${url}"></script>`), []);
  assert.deepEqual(found(`<script src=${url}?a=1&amp;b=2></script>`), [`${url}?a=1&b=2`]);
  assert.deepEqual(found(`<script type="text/plain" src="${url}"></script>`), [url]);
  assert.deepEqual(found(`<script type="text/plain" data-src="${url}"></script>`), [url]);
});

// ── 5. Languages ──

test('defect 5: signs of a second language keep the hreflang warning', () => {
  const single = (body: string, page = 'https://site.com/', lang = 'en'): boolean => isSingleLanguage(languageSigns(body, lang, page, [new URL(page).hostname]));
  for (const body of ['<a href="/deutsch/" lang="de">Deutsch</a>', '<a href="/index.de.html">DE</a>', '<a href="/index-de.html">DE</a>', '<a href="/about_pt_BR.html">PT</a>', '<a href="/about/de">DE</a>',
    '<a href="/x" hreflang="de">DE</a>', '<link rel="alternate" lang="de" href="/x">', '<select><option value="/de/">Deutsch</option></select>',
    '<a href="https://site.de/">DE</a>', '<a href="https://www.site.co.uk/">UK</a>']) {
    assert.equal(single(body), false, body);
  }
  for (const body of ['<a href="/about/" lang="en">About</a>', '<a href="/log-in.html">Log in</a>', '<a href="/sign_in.php">Sign in</a>', '<a href="https://other.de/">x</a>', '<option value="de">Germany</option>', '<!-- <a href="/de/">DE</a> -->']) {
    assert.equal(single(body), true, body);
  }
  assert.equal(single('<a href="https://github.com/jane">x</a>', 'https://jane.github.io/'), true, 'the platform is not a sister site');
});

test('defect 5: an unquoted <html lang> is read', () => {
  assert.equal(scanHtml('<!doctype html><html lang=en><head></head></html>').htmlLang, 'en');
  assert.equal(scanHtml('<!-- <html lang="de"> --><html class="a" lang="en-GB">').htmlLang, 'en-GB');
  assert.equal(scanHtml('<html data-lang="de">').htmlLang, null);
});

// ── 6. Soft 404 ──

test('defect 6: a title counts whole or without one site name', () => {
  for (const t of ['Error 404 (Not Found)', 'Error 404 (Not Found)!!1', 'Fehler 404', 'Nicht gefunden', 'Seite nicht gefunden', 'Page introuvable', 'Page non trouvée', 'Página no encontrada', 'Страница не найдена', 'Сторінку не знайдено',
    "Oops! That page can't be found.", 'Oops! That page can’t be found.', 'Page not found · Acme', 'Not Found - Acme', '404 - Page not found - Acme', 'Fehler 404 | Acme']) {
    assert.equal(isErrorTitle(t), true, t);
  }
  for (const t of ['Page not found: a short story', 'Not Found - The Album', 'Not found: Finding Nemo', '404 Media', 'Error handling in Go', '404 | Streetwear', 'Not Found | Stories | Acme']) {
    assert.equal(isErrorTitle(t), false, t);
  }
  assert.equal(errorPageText('<h1>A tale</h1>', 'Page not found: a short story'), undefined);
  assert.equal(errorPageText('<h1>Oops! That page can&rsquo;t be found.</h1>', 'Acme')?.in, 'h1');
});

// ── 7. Emails ──

test('defect 7: prose is not an address, a contact word or a hidden dot makes one', () => {
  const emails = (body: string): string[] => scanHtml(`<p>${body}</p>`).emails;
  for (const body of ['Email marketing at Acme dot io', 'write code at scale dot dev', 'Lunch (at) cafe.berlin', 'Open daily (at) 9.am', 'write to jane at example dot org', 'jane [at] example.org', 'Email: jane at example dot 4']) {
    assert.deepEqual(emails(body), [], body);
  }
  for (const body of ['Email: jane at example dot org', 'Contact us: jane (at) example.org', 'jane [at] example [dot] org', 'ask jane(at)example.org']) {
    assert.deepEqual(emails(body), ['jane@example.org'], body);
  }
  assert.deepEqual(emails('ask jane.doe [at] example.org'), ['jane.doe@example.org']);
});

// ── 8. Comments ──

test('defect 8: a label, a version and a code name are not leaks', () => {
  const reasons = (text: string): string[] | undefined => classifyComment(text, 'site.example')?.reasons;
  for (const text of ['reset password form', 'password field', 'csrf token', 'The secret garden', 'if (token == null)', 'jQuery 1.12.4.1', 'section 1.2.3.4', 'v 1.2.3.4', 'Header.local', 'this.local', 'config/app.local', 'x.local()']) {
    assert.deepEqual(reasons(text), [], text);
  }
  for (const text of ['password: hunter2', 'api_key=abc', '{"token": "abc"}', "db_password = 'x'"]) assert.deepEqual(reasons(text), ['credential word'], text);
  for (const text of ['http://203.0.113.9/x', 'root@203.0.113.9', '203.0.113.9:8080', 'server 203.0.113.9', 'IP: 203.0.113.9', '203.0.113.9 (origin)']) assert.deepEqual(reasons(text), ['IP address'], text);
  for (const text of ['was 192.168.1.4', '127.0.0.1', '169.254.1.1']) assert.deepEqual(reasons(text), ['private IP'], text);
  for (const text of ['db.internal', 'http://nas.lan/x', 'build01.intra']) assert.deepEqual(reasons(text), ['internal hostname'], text);
});

// ── 9. Nits ──

test('defect 9a: the comment row counts what the HTML block counts and names what it left out', () => {
  const { comments } = scanHtml('<!-- TODO: remove --><!-- Copyright Acme, MIT License -->');
  assert.equal(comments.length, 2);
  const r = commentRow(comments)!;
  assert.equal(r.value, '2 comment(s)');
  assert.match(r.detail, /^1 of 2 HTML comment\(s\) may leak internals: .*; 1 licence banner\(s\) or conditional comment\(s\) not judged$/);
});

test('defect 9b: --only security says that the page rows were not evaluated', async (t) => {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html', 'content-security-policy': "script-src 'self'" });
    res.end('<!doctype html><title>t</title><!-- TODO: x -->');
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const config = loadConfig('/nonexistent-peep-dir');
  try {
    const text = async (only: string[]): Promise<string> => {
      const r = await scanDomain(target.slice('http://'.length), { config: { ...config.scanning, scheme: 'http' }, only });
      const out: string[] = [];
      const log = t.mock.method(console, 'log', (line = '') => { out.push(String(line)); });
      try { printScanResult(r, config, false, only); } finally { log.mock.restore(); }
      return out.join('\n');
    };
    assert.match(await text(['security']), /HTML comments and CSP script allowlist not evaluated \(html excluded by --only\)/);
    assert.doesNotMatch(await text(['html', 'security']), /HTML comments.*not evaluated/);
  } finally { server.closeAllConnections(); await new Promise((done) => server.close(done)); }
  assert.equal(pageRowsNote({ html: null, security: null } as Pick<ScanResult, 'html' | 'security'>), null);
});

test('defect 9c: plugins, module preloads, form targets and inline styles count as mixed content', () => {
  const found = findMixedContent(`
    <object data="http://x.example/o"></object><embed src="http://x.example/e"><link rel=modulepreload href="http://x.example/m.js">
    <button formaction="http://x.example/f">Go</button><button type="button" formaction="http://x.example/no">Go</button>
    <style>/* url(http://x.example/no.png) */ @import "http://x.example/a.css"; @import url(http://x.example/b.css);
      a { background: url( 'http://x.example/i.png' ) } b { background: url(/ok.png) }</style>`, 'https://site.example/')!;
  assert.deepEqual(found.active.map((r) => `${r.element} ${r.url.slice(16)}`), ['object /o', 'embed /e', 'modulepreload /m.js', 'formaction /f', 'stylesheet /a.css', 'stylesheet /b.css']);
  assert.deepEqual(found.passive, [{ element: 'style', url: 'http://x.example/i.png' }]);
});

// ── Recheck of the first fixes ──

test('recheck N1: comments that leak are warned about, labels and versions are not', () => {
  const reasons = (text: string): string[] | undefined => classifyComment(text, 'site.example')?.reasons;
  const leaks: Array<[string, string]> = [
    ['built on DB01.CORP.LOCAL', 'internal hostname'], ['AWS_SECRET_ACCESS_KEY=abc', 'credential word'], ['deployed to 203.0.113.7', 'IP address'],
    ['db 203.0.113.7', 'IP address'], ['203.0.113.7', 'IP address'], ['Production: 203.0.113.7', 'IP address'], ['password hunter2', 'credential word'], ['token := x', 'credential word'],
    ['password: hunter2 for the admin', 'credential word'], ['api_key=abc remove before launch', 'credential word'], ['user: root password: S3cr3t! host: x', 'credential word'], ['password: 123456', 'credential word'],
  ];
  for (const [text, want] of leaks) assert.deepEqual(reasons(text), [want], text);
  for (const text of ['Tokens: colors and spacing', 'password: required', 'reset the password: click here', 'reset password form', 'csrf token', 'jQuery 1.12.4.1', 'Server 2.4.1.0', 'Chrome 120.0.6099.109', 'Chrome 120.0.60.109',
    'Header.local', 'this.local', 'nginx 1.2.3.4', 'Apache/2.4.1.0', 'upgraded jQuery to 1.12.4.1', 'max_tokens=4096', 'token = null', 'Tokens: https://design.example/', 'password field2']) {
    assert.deepEqual(reasons(text), [], text);
  }
  assert.match(commentRow(['reset password form', 'Server 2.4.1.0'])!.detail, /none with an internal hostname, IP address, email, credential value or TODO$/);
});

test('recheck N2: a region, a tag name, a foreign site and a generic TLD are no second language', () => {
  const single = (body: string, lang = 'en-US'): boolean => isSingleLanguage(languageSigns(body, lang, 'https://site.com/', ['site.com']));
  for (const body of ['<a href="/x" lang="en">x</a>', '<a href="/x" hreflang="en-GB">x</a>', '<a href="/tags/ts">ts</a>', '<a href="/tags/ml">ml</a>', '<a href="/category/it/">IT</a>', '<a href="/user/id/42">me</a>', '<a href="/tags/de.html">de</a>',
    '<a lang="fr" href="https://fr.wikipedia.org/x">x</a>', '<a hreflang="fr" href="https://fr.wikipedia.org/x">x</a>', '<a href="https://site.io/">x</a>', '<a href="https://site.org/">x</a>', '<option value="US/CA">CA</option>', '<option value="01/no/2024">x</option>']) {
    assert.equal(single(body), true, body);
  }
  for (const body of ['<a href="/deutsch/" lang="de">DE</a>', '<a href="/index.de.html">DE</a>', '<a href="/about/de">DE</a>', '<a href="/de/tags/ts">DE</a>', '<a href="https://site.de/">DE</a>', '<a lang="de" href="https://shop.site.com/x">DE</a>',
    '<option value="/de/">DE</option>', '<option value="?lang=de">DE</option>', '<option value="https://site.com/de/">DE</option>']) {
    assert.equal(single(body), false, body);
  }
});

test('recheck N3: a full phrase may stand next to two site-name segments', () => {
  for (const t of ['Page not found | Docs | Acme', '404 | Page not found | Docs | Acme', 'Page Not Found - Acme - Shoes and Boots', '404 | Not Found | Docs | Acme', 'Not Found | Acme']) assert.equal(isErrorTitle(t), true, t);
  for (const t of ['Not Found | Docs | Acme', 'Page not found | A | B | C', '404 | Streetwear | Acme', 'Not Found - The Album', 'Page not found - How to fix it - Acme']) assert.equal(isErrorTitle(t), false, t);
});

test('recheck N4: a contact word without a colon is enough for the bracketed form', () => {
  const emails = (body: string): string[] => scanHtml(`<p>${body}</p>`).emails;
  assert.deepEqual(emails('E-Mail info (at) firma.de'), ['info@firma.de']);
  assert.deepEqual(emails('Email jane [at] example.org'), ['jane@example.org']);
  for (const body of ['Lunch (at) cafe.berlin', 'Reach customers (at) scale.dev', 'Email us (at) example.org']) assert.deepEqual(emails(body), [], body);
});

test('recheck N5: days, capitalised words and code are not mailboxes', () => {
  const emails = (body: string): string[] => scanHtml(`<p>${body}</p>`).emails;
  for (const body of ['Contact us: Monday at Acme dot io', 'Contact us: monday at acme dot io', 'Contact: Support at Acme dot io', 'cls(@)foo.bar']) assert.deepEqual(emails(body), [], body);
  assert.deepEqual(emails('Email: cls(@)foo.bar'), ['cls@foo.bar']);
  assert.deepEqual(emails('Email: jane at example dot org'), ['jane@example.org']);
});

test('recheck N5: a CSS namespace is no request; a base64url hash equals its base64 form', () => {
  const css = '<style>@namespace svg url(http://www.w3.org/2000/svg); a { background: url(http://x.example/i.png) }</style>';
  assert.deepEqual(findMixedContent(css, 'https://site.example/')!.passive.map((r) => r.url), ['http://x.example/i.png']);
  assert.deepEqual(findMixedContent('<style>@namespace svg url(http://www.w3.org/2000/svg)</style>', 'https://site.example/'), { active: [], passive: [] });
  const tag = (attr: string): string => `<script ${attr} src="https://cdn.example/b.js"></script>`;
  assert.equal(allowlist("script-src 'sha384-a-b_c='", tag('integrity="sha384-a+b/c="')), 'good');
  assert.equal(allowlist("script-src 'sha384-a+b/c='", tag('integrity="sha384-a-b_c="')), 'good');
  assert.equal(allowlist("script-src 'nonce-a-b'", tag('nonce="a+b"')), 'warning');
});

test('recheck N6: a Partytown script is listed, hashed and checked, a text/plain one is not', () => {
  const html = '<script type="text/partytown" src="https://cdn.example/p.js"></script><script type="text/plain" src="https://cdn.example/c.js"></script>';
  assert.deepEqual(scanHtml(html).scriptSources, ['https://cdn.example/p.js']);
  assert.deepEqual(extractScriptSrcs(html), ['https://cdn.example/p.js']);
  assert.equal(allowlist("script-src 'self'", html), 'warning');
});

// ── Owner call 3: HSTS on a plain-http response ──

const HSTS = 'Strict-Transport-Security';
const HSTS_IGNORED = 'sent over plain http — browsers ignore it (RFC 6797 §8.1)';

test('owner call 3: HSTS over plain http is an info row with the score of sending none; https is unchanged', () => {
  const graded = (value: string | null, pageUrl: string) => {
    const r = scanSecurity(value === null ? {} : { 'strict-transport-security': value }, { domain: 'site.example', pageUrl });
    return { score: r.score, row: r.headers.find((h) => h.name === HSTS)! };
  };
  const [http, https] = ['http://site.example/', 'https://site.example/'];
  for (const value of ['max-age=63072000; includeSubDomains; preload', 'max-age=60']) {
    const sent = graded(value, http);
    assert.deepEqual(sent.row, { name: HSTS, present: true, value, rating: 'good', info: true, detail: HSTS_IGNORED });
    assert.equal(sent.score, graded(null, http).score, 'sending it neither helps nor costs');
  }
  assert.equal(graded(null, http).row.rating, 'missing');
  const secure = graded('max-age=63072000; includeSubDomains', https);
  assert.deepEqual([secure.row.rating, secure.row.info, secure.row.detail], ['good', undefined, 'max-age=63072000, includeSubDomains']);
  assert.ok(secure.score > graded(null, https).score);
  assert.equal(graded('max-age=60', https).row.rating, 'warning');
});

test('owner call 3: a scan of an http target prints the row as i, and the finding reads it as a missing header', async (t) => {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html', 'strict-transport-security': 'max-age=63072000; includeSubDomains' });
    res.end('<!doctype html><title>t</title>');
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const config = loadConfig('/nonexistent-peep-dir');
  try {
    const only = ['http', 'html', 'security'];
    const r = await scanDomain(`127.0.0.1:${(server.address() as AddressInfo).port}`, { config: { ...config.scanning, scheme: 'http' }, only });
    assert.equal(r.security!.headers.find((h) => h.name === HSTS)!.info, true);
    assert.deepEqual(toFindings(r).filter((f) => /strict-transport-security|hsts/.test(f.id)).map((f) => f.severity), ['crit']);
    const out: string[] = [];
    const log = t.mock.method(console, 'log', (line = '') => { out.push(String(line)); });
    try { printScanResult(r, config, false, only); } finally { log.mock.restore(); }
    assert.ok(out.join('\n').replace(/\u001b\[[0-9;]*m/g, '').includes(`    i ${HSTS}: ${HSTS_IGNORED}`));
  } finally { server.closeAllConnections(); await new Promise((done) => server.close(done)); }
});
