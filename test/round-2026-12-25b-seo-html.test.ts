// Lane seo-html of round 2026-12-25b. Loopback servers, fetch seams and *.example names only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../src/config.js';
import { cmdScan } from '../src/commands/scan.js';
import { scanDomain } from '../src/scanners/index.js';
import { scanHtml } from '../src/scanners/html.js';
import { scanSeo, type SeoInput } from '../src/scanners/seo.js';
import { jsonLdIdMap, jsonLdProperties, pageIds } from '../src/scanners/jsonld.js';
import { isErrorTitle, errorPageText } from '../src/scanners/soft-404.js';
import { isSingleLanguage, languageSigns } from '../src/scanners/languages.js';
import { createOgImageProbe, type OgImageState } from '../src/scanners/og-image.js';
import { formatExposedIdentifiers } from '../src/utils.js';
import type { PeepConfig, ScanResult, SeoResult } from '../src/types.js';

type Route = { status?: number; type?: string; body?: string; head?: number };

/** Loopback server; `{T}` in a body is its own host:port, an unknown path is 404. */
async function site(routes: Record<string, string | Route>) {
  const seen: string[] = [];
  let target = '';
  const srv = http.createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://x.test').pathname;
    seen.push(`${req.method} ${path}`);
    const hit = routes[path];
    if (hit === undefined) { res.writeHead(404, { 'content-type': 'text/plain' }).end('no'); return; }
    const r: Route = typeof hit === 'string' ? { body: hit } : hit;
    const status = req.method === 'HEAD' && r.head ? r.head : r.status ?? 200;
    res.writeHead(status, { 'content-type': r.type ?? 'text/html' }).end((r.body ?? '').replaceAll('{T}', target));
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return { target, seen, close: () => new Promise<void>((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}

function cfg(): PeepConfig {
  const config = loadConfig('/nonexistent/peeprc.json');
  config.scanning = { ...config.scanning, timeout: 1500, scheme: 'http', whoisEnabled: false, hashContent: false };
  return config;
}

const scan = (target: string, over: Record<string, unknown> = {}): Promise<ScanResult> =>
  scanDomain(target, { config: cfg().scanning, skipWhois: true, only: ['html', 'http'], ...over });

class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

async function run(fn: () => Promise<unknown>): Promise<{ code: number; out: string }> {
  const saved = { exit: process.exit, log: console.log, err: console.error, write: process.stdout.write };
  let out = '';
  let code = 0;
  process.exit = ((c?: number) => { throw new ExitSignal(c ?? 0); }) as typeof process.exit;
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  console.error = () => {};
  process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
    if (typeof chunk !== 'string') return (saved.write as (...a: unknown[]) => boolean).call(process.stdout, chunk, ...rest);
    out += chunk;
    return true;
  }) as typeof process.stdout.write;
  try { await fn(); } catch (e) { if (e instanceof ExitSignal) code = e.code; else throw e; }
  finally { process.exit = saved.exit; console.log = saved.log; console.error = saved.err; process.stdout.write = saved.write; }
  return { code, out: out.replace(/\x1b\[[0-9;]*m/g, '') };
}

const page = (over: { title?: string; lang?: string; head?: string; body?: string; image?: string; ld?: unknown } = {}): string => `<!doctype html><html lang="${over.lang ?? 'en'}"><head>
<title>${over.title ?? 'A fixture page with a title of a good length'}</title>
<meta property="og:title" content="t"><meta property="og:description" content="d"><meta property="og:type" content="website">
${over.image === undefined ? '' : `<meta property="og:image" content="${over.image}">`}
${over.ld === undefined ? '' : `<script type="application/ld+json">${JSON.stringify(over.ld)}</script>`}
${over.head ?? ''}</head><body><main>${over.body ?? '<h1>Hello</h1>'}</main></body></html>`;

const ld = (...items: unknown[]): string => items.map((i) => `<script type="application/ld+json">${JSON.stringify(i)}</script>`).join('');
const seoOf = (html: string, over: Partial<SeoInput> = {}): SeoResult => scanSeo({ html: scanHtml(html), robots: null, robotsScanned: false, ...over });
const row = (r: SeoResult | null | undefined, name: string) => r?.checks.find((c) => c.name === name);

// ── 1. Structured Data ───────────────────────────────────────────────

test('JSON-LD: a missing required property is a warning that names it and costs half the check', () => {
  const bad = seoOf(page({ ld: { '@context': 'https://schema.org', '@type': 'WebSite', url: 'https://a.example/' } }));
  const good = seoOf(page({ ld: { '@context': 'https://schema.org', '@type': 'WebSite', name: 'Jane', url: 'https://a.example/' } }));
  assert.equal(row(bad, 'Structured Data')?.rating, 'warning');
  assert.match(row(bad, 'Structured Data')!.detail, /WebSite missing name/);
  assert.equal(row(good, 'Structured Data')?.rating, 'good');
  assert.ok(bad.score! < good.score!);
});

test('JSON-LD: a missing recommended property is said and costs nothing', () => {
  const full = seoOf(page({ ld: { '@type': 'Person', name: 'Jane', url: 'https://a.example/', image: 'x' } }));
  const noImage = seoOf(page({ ld: { '@type': 'Person', name: 'Jane', url: 'https://a.example/' } }));
  assert.equal(row(noImage, 'Structured Data')?.rating, 'good');
  assert.match(row(noImage, 'Structured Data')!.detail, /recommended: Person missing image/);
  assert.equal(noImage.score, full.score);
});

test('JSON-LD: the property table per type', () => {
  const issues = (o: unknown) => jsonLdProperties(ld(o)).issues;
  assert.deepEqual(issues({ '@type': 'Product', name: 'x' }), ['Product missing offers / review / aggregateRating']);
  assert.deepEqual(issues({ '@type': 'LocalBusiness', name: 'x' }), ['LocalBusiness missing address']);
  assert.deepEqual(issues({ '@type': 'ProfilePage' }), ['ProfilePage missing mainEntity']);
  assert.deepEqual(issues({ '@type': 'WebSite', url: 'https://a.example/' }), ['WebSite missing name']);
  assert.deepEqual(issues({ '@type': 'BreadcrumbList' }), ['BreadcrumbList missing itemListElement']);
  assert.deepEqual(issues({ '@type': 'BreadcrumbList', itemListElement: [{ '@type': 'ListItem', position: 1, name: 'Home' }, { '@type': 'ListItem', position: 2, name: 'Here' }] }), ['BreadcrumbList entry 1 missing item']);
  assert.deepEqual(issues({ '@type': 'FAQPage', mainEntity: [{ '@type': 'Question', name: 'q', acceptedAnswer: { '@type': 'Answer', text: 'a' } }, { '@type': 'Question', name: 'q' }] }), ['FAQPage question 2 missing acceptedAnswer']);
  for (const type of ['Article', 'BlogPosting', 'NewsArticle', 'Organization']) {
    assert.deepEqual(issues({ '@type': type }), [], type);
    assert.ok(jsonLdProperties(ld({ '@type': type })).hints.length > 0, type);
  }
});

test('JSON-LD: references, split entities, unknown types and other vocabularies are not judged', () => {
  const issues = (...o: unknown[]) => jsonLdProperties(ld(...o)).issues;
  assert.deepEqual(issues({ '@type': 'BlogPosting', headline: 'h', author: { '@type': 'Person', '@id': '#me' }, publisher: { '@id': '#org' } }), []);
  assert.deepEqual(issues({ '@type': 'Person', '@id': '#me', sameAs: ['https://s.example/me'] }, { '@type': 'Person', '@id': '#me', name: 'Jane' }), []);
  assert.deepEqual(issues({ '@type': 'Library' }, { '@type': 'constructor' }), []);
  assert.deepEqual(issues({ '@context': 'https://other.example/vocab', '@type': 'Person' }), []);
  assert.deepEqual(issues({ '@type': 'Review', itemReviewed: { '@type': 'Product', name: 'x' } }), [], 'a product inside a review needs no offer of its own');
  assert.deepEqual(issues({ '@type': 'https://schema.org/WebSite', url: '/' }), ['WebSite missing name'], 'a prefixed type is the same type');
});

test('JSON-LD @id map: dangling references and type conflicts across pages', () => {
  const a = pageIds(ld({ '@type': 'Article', author: { '@id': '/#me' }, publisher: { '@id': '/#gone' }, mainEntityOfPage: { '@id': 'https://a.example/other' }, about: { '@id': 'https://wiki.example/x' } }), '/a', 'https://a.example/a');
  const b = pageIds(ld({ '@type': 'Person', '@id': '/#me', name: 'J' }, { '@type': 'Organization', '@id': '/#org', name: 'O' }), '/b', 'https://a.example/b');
  const c = pageIds(ld({ '@type': 'Organization', '@id': '/#me', name: 'J' }, { '@type': 'LocalBusiness', '@id': '/#org', name: 'O' }), '/c', 'https://a.example/c');
  assert.deepEqual(jsonLdIdMap([a, b, c], []), {
    undefined: [{ id: 'https://a.example/#gone', routes: ['/a'] }],
    conflicts: [{ id: 'https://a.example/#me', seen: [{ route: '/b', types: ['Person'] }, { route: '/c', types: ['Organization'] }] }],
  });
  assert.equal(jsonLdIdMap([b], []), undefined);
});

test('JSON-LD @id map: reported in JSON, text and findings under --pages only', async () => {
  const s = await site({
    '/': page({ ld: { '@type': 'Person', '@id': '#me', name: 'J' } }),
    '/b/': page({ ld: [{ '@type': 'Organization', '@id': '/#me', name: 'J' }, { '@type': 'Article', author: { '@id': '/#ghost' } }] }),
  });
  try {
    const alone = await scan(s.target);
    assert.equal(alone.jsonLdIds, undefined);
    const r = await scan(s.target, { pageRoutes: ['/b/'] });
    assert.equal(r.jsonLdIds?.conflicts.length, 1);
    assert.equal(r.jsonLdIds?.undefined.length, 1);
    assert.deepEqual(r.findings?.filter((f) => f.id.includes('jsonld')).map((f) => [f.id, f.severity]), [[`seo:${s.target}/jsonld-id-conflict`, 'warn']]);
    const { out } = await run(() => cmdScan([s.target], cfg(), { only: 'html,http', pages: '/b/' }));
    assert.match(out, /~ JSON-LD @id: http:\S+#me is Person on \/, Organization on \/b\//);
    assert.match(out, /i JSON-LD @id: http:\S+#ghost is referenced on \/b\/ and defined on no audited page/);
  } finally { await s.close(); }
});

// ── 2. Soft 404 ──────────────────────────────────────────────────────

test('soft 404: error-page titles and headings, not titles that mention one', () => {
  for (const t of ['404', 'Page Not Found', 'Not Found', '404 Not Found', 'Error 404', '404: This page could not be found.', 'Page not found | Acme', 'Acme – 404 Page Not Found', 'Seite nicht gefunden – Acme']) {
    assert.equal(isErrorTitle(t), true, t);
  }
  for (const t of ['404 Media', '404 Media | News', '404 | Streetwear', 'Room 404', 'Page Not Found: How to Design a 404 Page', 'Love Not Found in Paris', 'How to fix "Page Not Found" errors', 'Lost and Found', 'Not Foundry']) {
    assert.equal(isErrorTitle(t), false, t);
  }
  assert.deepEqual(errorPageText('<!-- <h1>x</h1> --><h1 class="a"><span>Page</span> not found</h1>', 'Acme'), { in: 'h1', text: 'Page not found' });
  assert.equal(errorPageText('<h1>404 Media</h1><h1>404</h1>', 'Acme'), undefined, 'only the first h1 counts');
});

test('soft 404: a warn finding per route and on the root; noindex is info; a real 404 is neither', async () => {
  const s = await site({
    '/': page({ title: 'Page Not Found' }),
    '/gone/': page({ body: '<h1>404</h1>' }),
    '/404': page({ title: 'Page Not Found', head: '<meta name="robots" content="noindex">' }),
    '/ok/': page({ title: '404 Media' }),
    '/real/': { status: 404, body: page({ title: 'Page Not Found' }) },
  });
  try {
    const r = await scan(s.target, { pageRoutes: ['/', '/gone/', '/404', '/ok/', '/real/'] });
    assert.deepEqual(r.findings?.filter((f) => f.id.includes('soft-404')).map((f) => [f.id, f.severity]), [
      [`seo:${s.target}/soft-404`, 'warn'], [`seo:${s.target}/soft-404@/gone/`, 'warn'],
    ]);
    assert.equal(r.pageAudits?.find((p) => p.route === '/404')?.soft404?.intended, true);
    assert.equal(r.pageAudits?.find((p) => p.route === '/ok/')?.soft404, undefined);
    const { out } = await run(() => cmdScan([s.target], cfg(), { only: 'html,http', pages: '/gone/,/404' }));
    assert.match(out, /~ Soft 404: answers 200 but its h1 reads as an error page \("404"\)/);
    assert.match(out, /i Soft 404: .*noindex/);
  } finally { await s.close(); }
});

// ── 3. Hreflang on a single-language site ────────────────────────────

test('language signs: anything that hints at a second language keeps the site out of "single-language"', () => {
  const signs = (body: string, lang: string | null = 'en', url = 'https://a.example/') => languageSigns(body, lang, url, ['a.example']);
  assert.equal(isSingleLanguage(signs('<a href="/about/">a</a><a href="/deals/">d</a><a href="https://other.example/de/">x</a><a href="mailto:x@a.example">m</a>')), true);
  for (const body of ['<a href="/de/">DE</a>', '<a href="/en-us/shop">US</a>', '<a href="https://www.a.example/fr">FR</a>', '<a href="https://de.a.example/">DE</a>', '<a href="/?lang=de">DE</a>',
    '<a hreflang="de" href="/x">DE</a>', '<link rel="alternate" hreflang="de" href="/x">', '<meta property="og:locale:alternate" content="de_DE">']) {
    assert.equal(isSingleLanguage(signs(body)), false, body);
  }
  assert.equal(isSingleLanguage(signs('', null)), false, 'no <html lang> proves nothing');
  assert.equal(isSingleLanguage(signs(''), [signs('', 'de', 'https://a.example/x')]), false);
  assert.equal(isSingleLanguage(null), false);
});

test('Hreflang: not applicable on a single-language site, scored again when a route is in another language', async () => {
  const s = await site({ '/': page(), '/about/': page(), '/ueber/': page({ lang: 'de' }) });
  try {
    const one = await scan(s.target, { pageRoutes: ['/about/'] });
    assert.equal(row(one.seo, 'Hreflang'), undefined);
    assert.equal(one.seo?.skipReasons?.Hreflang, 'not applicable (single-language site)');
    assert.equal(one.pageAudits?.[0]?.seoIssues.some((c) => c.name === 'Hreflang'), false);
    assert.ok(!one.findings?.some((f) => f.id.includes('hreflang')));

    const two = await scan(s.target, { pageRoutes: ['/about/', '/ueber/'] });
    assert.equal(row(two.seo, 'Hreflang')?.rating, 'warning');
    assert.ok(two.pageAudits?.every((p) => p.seoIssues.some((c) => c.name === 'Hreflang')));
    assert.ok(two.seo!.score! < one.seo!.score!);

    const { out } = await run(() => cmdScan([s.target], cfg(), { only: 'html,http' }));
    assert.match(out, /i Hreflang: not applicable \(single-language site\)/);
    assert.doesNotMatch(out, /noindex/);
  } finally { await s.close(); }
});

// ── 4 + 6. Emails ────────────────────────────────────────────────────

test('emails: obfuscated forms are found and labelled', () => {
  const cases = ['jane [at] example [dot] org', 'jane(at)example(dot)org', 'jane(at)example.org', 'Email: jane [at] example.org', 'Jane <b>(at)</b> example <i>(dot)</i> org', '&#106;ane&#64;example&#46;org', 'jane&commat;example.org',
    'Email: jane at example dot org', 'write to: jane at example dot org today', '<a href="&#109;ailto:&#106;ane&#64;example.org">mail</a>', '<a href="mailto:&#106;ane&#64;example.org">mail</a>'];
  for (const body of cases) {
    const r = scanHtml(`<p>${body}</p>`);
    assert.deepEqual(r.emails, ['jane@example.org'], body);
    assert.deepEqual(r.emailSources, { 'jane@example.org': ['obfuscated'] }, body);
  }
  assert.deepEqual(scanHtml('<p>jane [dot] doe [at] mail [dot] example [dot] org</p>').emails, ['jane.doe@mail.example.org']);
});

test('emails: prose, code and escaped entities are not addresses', () => {
  for (const body of ['We met at example dot org last year', 'Email me at example dot org', 'Look (at) example.com for more', 'load(at)main.js', 'items [at] index [dot] 3', 'Tom &amp; Jerry', 'type &amp;#106;ane&amp;#64;example.org',
    '<script>x = "jane [at] example [dot] org"</script>', 'contact the team at example dot org']) {
    assert.deepEqual(scanHtml(`<p>${body}</p>`).emails, [], body);
  }
});

test('emails: mailto and text are separate sources of one address', () => {
  const r = scanHtml('<a href="mailto:hi@a.example">hi@a.example</a> or jane@a.example.');
  assert.deepEqual(r.emailSources, { 'hi@a.example': ['mailto', 'text'], 'jane@a.example': ['text'] });
  assert.equal(formatExposedIdentifiers([
    { kind: 'email', value: 'hi@a.example', source: 'HTML mailto' }, { kind: 'email', value: 'hi@a.example', source: 'HTML text' },
  ]), 'email hi@a.example (HTML mailto, text)');
});

// ── 5. og:image liveness ─────────────────────────────────────────────

function probeWith(answers: Record<string, { status: number; type?: string; location?: string } | Error>, allowed = true) {
  const calls: string[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    calls.push(`${init.method} ${url}`);
    const a = answers[`${init.method} ${url}`] ?? answers[url] ?? new Error('unexpected');
    if (a instanceof Error) throw a;
    return new Response(null, { status: a.status, headers: { ...(a.type ? { 'content-type': a.type } : {}), ...(a.location ? { location: a.location } : {}) } });
  }) as unknown as typeof fetch;
  const probe = createOgImageProbe({ domain: 'a.example', config: cfgHttps, fetchImpl, isAllowed: async (u) => (allowed && !u.includes('private') ? { allowed: true } : { allowed: false, reason: 'private address' }) });
  return { probe, calls };
}
const cfgHttps = { timeout: 500, userAgent: 'test', scheme: 'https' as const };
const PAGE = 'https://a.example/x/';

test('og:image probe: verdicts', async () => {
  const img = 'https://a.example/og.png';
  const verdict = async (a: Parameters<typeof probeWith>[0], image = img): Promise<OgImageState | undefined> => probeWith(a).probe(image, PAGE);
  assert.deepEqual(await verdict({ [img]: { status: 200, type: 'image/png' } }), { state: 'ok' });
  assert.deepEqual(await verdict({ [`HEAD ${img}`]: { status: 405 }, [`GET ${img}`]: { status: 206, type: 'image/png' } }), { state: 'ok' }, 'HEAD refused');
  assert.deepEqual(await verdict({ [img]: { status: 404 } }), { state: 'broken', detail: `404 (${img})` });
  assert.deepEqual(await verdict({ [img]: { status: 503 } }), { state: 'broken', detail: `503 (${img})` });
  assert.deepEqual(await verdict({ [img]: { status: 200, type: 'text/html; charset=utf-8' } }), { state: 'broken', detail: `text/html, not an image (${img})` });
  for (const quiet of [new Error('ECONNREFUSED'), { status: 429 }, { status: 200 }, { status: 200, type: 'application/octet-stream' }]) {
    assert.equal((await verdict({ [img]: quiet }))?.state, 'unverified');
  }
  assert.equal((await verdict({ [img]: { status: 302, location: 'https://private.example/x' } }))?.state, 'unverified', 'a redirect is guarded too');
  assert.equal((await verdict({}, 'data:image/png;base64,AA'))?.state, 'unverified');
  assert.equal(await verdict({}, ''), undefined);
});

test('og:image probe: one request per distinct URL, relative values resolve against the page', async () => {
  const { probe, calls } = probeWith({ 'https://a.example/x/og.png': { status: 200, type: 'image/png' } });
  await Promise.all([probe('og.png', PAGE), probe('/x/og.png', PAGE), probe('https://a.example/x/og.png#v', PAGE)]);
  assert.deepEqual(calls, ['HEAD https://a.example/x/og.png']);
  const blocked = probeWith({}, false);
  assert.equal((await blocked.probe('https://b.example/og.png', PAGE))?.state, 'unverified');
  assert.deepEqual(blocked.calls, []);
});

test('og:image: a 404 fails Open Graph on the root and on a route', async () => {
  const s = await site({ '/': page({ image: 'http://{T}/ok.png' }), '/cv/': page({ image: '/missing.png' }), '/ok.png': { type: 'image/png', body: 'x', head: 405 } });
  try {
    const r = await scan(s.target, { pageRoutes: ['/cv/'] });
    assert.equal(row(r.seo, 'Open Graph')?.rating, 'good');
    assert.equal(row(r.seo, 'Open Graph')?.detail, 'All required OG tags present (title, description, image, type)');
    const og = r.pageAudits?.[0]?.seoIssues.find((c) => c.name === 'Open Graph');
    assert.equal(og?.rating, 'bad');
    assert.match(og!.detail, /^og:image → 404 \(http:\/\/127\.0\.0\.1:\d+\/missing\.png\)$/);
    const gate = await scan(s.target, { pageRoutes: ['/cv/'], skipAssets: true, probeOgImage: true });
    assert.equal(gate.pageAudits?.[0]?.seoIssues.find((c) => c.name === 'Open Graph')?.rating, 'bad', 'probeOgImage outranks skipAssets');
  } finally { await s.close(); }
});

test('og:image: --skip-assets asks for nothing; a production URL on a local target is asked locally and a miss is no verdict', async () => {
  const s = await site({ '/': page({ image: 'https://a.example/og.png', head: '<link rel="canonical" href="https://a.example/">' }) });
  try {
    const skipped = await scan(s.target, { skipAssets: true });
    assert.match(row(skipped.seo, 'Open Graph')!.detail, /presence only \(assets skipped/);
    assert.ok(!s.seen.some((x) => x.endsWith('/og.png')));
    const r = await scan(s.target);
    assert.equal(row(r.seo, 'Open Graph')?.rating, 'good');
    assert.match(row(r.seo, 'Open Graph')!.detail, /og:image not verified \(not served by this local target: 404/);
    assert.ok(s.seen.includes('HEAD /og.png'));
  } finally { await s.close(); }
});

// ── 7. Meta tags through the tag parser ──────────────────────────────

test('description, Open Graph and Twitter tags: any order and quoting; comments and scripts are ignored', () => {
  const r = scanHtml(`<head>
    <!-- <meta name="description" content="old"><meta property="og:title" content="old"> -->
    <script>const t = '<meta name="twitter:card" content="old">';</script>
    <meta content="It's > fine" data-x name=description>
    <meta content='T &amp; "q"' property=og:title><meta property='og:image' data-rh="true" content="https://a.example/i.png?a=1&amp;b=2">
    <meta property="og:image" content="https://a.example/second.png"><meta property="og:type" content="">
    <meta content=summary name=twitter:card>
  </head>`);
  assert.equal(r.metaDescription, "It's > fine");
  assert.deepEqual(r.ogTags, { 'og:title': 'T & "q"', 'og:image': 'https://a.example/i.png?a=1&b=2' });
  assert.deepEqual(r.twitterCards, { 'twitter:card': 'summary' });
  assert.equal(scanHtml('<!-- <meta name="description" content="x"> -->').metaDescription, null);
});
