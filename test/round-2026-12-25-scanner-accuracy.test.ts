// Acceptance tests for plans/2026-12-25-scanner-accuracy.md (lane L7) — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports and fields exist; tests then fail at runtime.
// A test whose name ends in "(guard)" passes at HEAD and must keep passing.
// No network: DNS goes through a fake client, HTTP through a loopback server, names are *.example.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import * as dnsMod from '../src/scanners/dns.js';
import * as scanMod from '../src/commands/scan.js';
import { scanAnalytics } from '../src/scanners/analytics.js';
import { scanAssets } from '../src/scanners/assets.js';
import { scanContent } from '../src/scanners/content.js';
import { scanTech } from '../src/scanners/tech.js';
import { collectExposedIdentifiers, dmarcFixSuggestion, emailAuthChecks } from '../src/utils.js';
import type { DnsResult, PeepConfig, ScanResult, ScanningConfig, SeoResult } from '../src/types.js';

const { scanDns } = dnsMod;
type DnsClient = dnsMod.DnsClient;

// ── forward-compat handles (undefined at HEAD) ──────────────────────────

const caaLookupNames = (dnsMod as unknown as { caaLookupNames?: (host: string) => string[] }).caaLookupNames;
type ScanExports = {
  dnsCaaLine: (caa: string[], inheritedFrom?: string) => string;
  adNetworkGroups?: (ads: Array<{ name: string; isAdult: boolean }>) => Array<{ name: string; isAdult: boolean; count: number }>;
  imagesLine?: (assets: { imageCount: number; ogImages: string[]; inlineSvgCount?: number }) => string;
  jsFilesLine?: (assets: { jsHashes: Array<{ url: string; hash: string }> }, html: { scriptSources: string[] } | null) => string;
  dnsIdsNote?: (result: { dns: DnsResult | null }, only?: string[]) => string | null;
  identifiersNote?: (result: { html: unknown; dns: unknown; robots: unknown }, only?: string[]) => string | null;
  seoNotEvaluated?: (seo: Pick<SeoResult, 'checks' | 'skipped'>) => string[];
  finalUrlNote?: (result: { url: string; http: { finalUrl: string | null } | null }) => string | null;
  overrideLines?: (scanning: { hostOverride?: string; dnsServer?: string }, domain: string) => string[];
  printScanResult?: (result: ScanResult, config: PeepConfig, verbose?: boolean, only?: string[], skipWhois?: boolean, brief?: boolean) => void;
};
const scanX = scanMod as unknown as ScanExports;
function need<T>(fn: T | undefined, name: string): T {
  assert.equal(typeof fn, 'function', `${name} is exported`);
  return fn as T;
}

// ── fixtures ────────────────────────────────────────────────────────────

function dns(over: Partial<DnsResult> = {}): DnsResult {
  return {
    a: [], aaaa: [], mx: [], txt: [], ns: [], cname: [],
    googleVerification: null, microsoftVerification: null, facebookVerification: null,
    spf: null, dmarc: null, caa: [], dkim: [],
    ...over,
  };
}

function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain: 'a.example', url: 'https://a.example', timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}

type Caa = { critical: number; issue?: string };
interface FakeOpts {
  /** Hosts that answer an A query. */
  a?: Record<string, string[]>;
  /** CAA record sets by exact name. */
  caa?: Record<string, Caa[]>;
  /** Error code of every query that has no answer. Default ENOTFOUND (NXDOMAIN). */
  code?: string;
  /** OS-resolver lookup; absent = the client has none (a pinned resolver, a fake). */
  lookup?: (host: string) => Promise<unknown>;
}
/** Fake resolver: answers only what `opts` lists, rejects the rest with `opts.code`. Records CAA names queried. */
function fake(opts: FakeOpts = {}): DnsClient & { caaQueried: string[] } {
  const fail = () => Promise.reject(Object.assign(new Error(`query ${opts.code ?? 'ENOTFOUND'}`), { code: opts.code ?? 'ENOTFOUND' }));
  const caaQueried: string[] = [];
  const client = {
    caaQueried,
    resolve4: (host: string) => (opts.a?.[host] ? Promise.resolve(opts.a[host]) : fail()),
    resolve6: fail, resolveMx: fail, resolveTxt: fail, resolveNs: fail, resolveCname: fail,
    resolveCaa: (host: string) => {
      caaQueried.push(host);
      return opts.caa?.[host] ? Promise.resolve(opts.caa[host]) : fail();
    },
    ...(opts.lookup ? { lookup: opts.lookup } : {}),
  };
  return client as unknown as DnsClient & { caaQueried: string[] };
}

async function serve404(): Promise<{ host: string; close: () => Promise<void> }> {
  const server = createServer((_req, res) => { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not found'); });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    host: `127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }),
  };
}
const cfg = (over: Partial<ScanningConfig> = {}): ScanningConfig => ({
  concurrency: 1, timeout: 2000, userAgent: 'test', followRedirects: true, whoisEnabled: false, hashContent: false, scheme: 'http', ...over,
});

/** Run `fn` with console.log captured; returns the lines, ANSI codes removed. */
function captureLog(fn: () => void): string[] {
  const orig = console.log;
  let out = '';
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  try { fn(); } finally { console.log = orig; }
  return out.replace(/\x1b\[[0-9;]*m/g, '').split('\n');
}

// ── patterns: ad networks, GA4, affiliates ──────────────────────────────

test('content: a GTM or gtag loader is not the Google Ad Manager ad network', () => {
  const html = `<html><head>
    <script async src="https://www.googletagmanager.com/gtm.js?id=GTM-ABCD123"></script>
    <script async src="https://www.googletagmanager.com/gtag/js?id=G-ZZZZ999999"></script>
    <script>window.dataLayer = window.dataLayer || []; (function(w,d,s){var f=d.getElementsByTagName(s)[0];f.src='https://www.googletagmanager.com/gtm.js'})(window,document,'script');</script>
    </head><body>Hello</body></html>`;
  const r = scanContent(html, 'a.example');
  assert.deepEqual(r.adNetworks.map((a) => a.name), [], 'tag loaders are analytics plumbing, not an ad network');
});

test('content: real Google Publisher Tag code is still Google Ad Manager (guard)', () => {
  const viaHost = scanContent('<script src="https://securepubads.g.doubleclick.net/tag/js/gpt.js"></script>', 'a.example');
  assert.deepEqual(viaHost.adNetworks.map((a) => a.name), ['Google Ad Manager']);
  const viaOldHost = scanContent('<script src="https://www.googletagservices.com/tag/js/gpt.js"></script>', 'a.example');
  assert.deepEqual(viaOldHost.adNetworks.map((a) => a.name), ['Google Ad Manager']);
  const inline = scanContent('<script>var googletag = googletag || {}; googletag.cmd = googletag.cmd || []; googletag.cmd.push(function(){ googletag.pubads().enableSingleRequest(); });</script>', 'a.example');
  assert.deepEqual(inline.adNetworks.map((a) => a.name), ['Google Ad Manager']);
});

test('analytics: a GA4 id that appears only in a gtag/js?id= URL is extracted', () => {
  const html = '<script async src="https://www.googletagmanager.com/gtag/js?id=G-ZZZZ999999"></script>';
  assert.deepEqual(scanAnalytics(html).ga4, ['G-ZZZZ999999']);
  const withParams = '<script async src="https://www.googletagmanager.com/gtag/js?l=dataLayer&amp;id=G-ABCDEF1234&amp;cx=c"></script>';
  assert.deepEqual(scanAnalytics(withParams).ga4, ['G-ABCDEF1234']);
});

test('analytics: a quoted GA4 id and a GTM loader URL read as before (guard)', () => {
  assert.deepEqual(scanAnalytics(`<script>gtag('config', 'G-QUOTED1234');</script>`).ga4, ['G-QUOTED1234']);
  const gtm = scanAnalytics('<script src="https://www.googletagmanager.com/gtm.js?id=GTM-ABCD123"></script>');
  assert.deepEqual(gtm.gtm, ['GTM-ABCD123']);
  assert.deepEqual(gtm.ga4, [], 'a GTM loader carries no GA4 id');
});

test('content: a Skimlinks redirect link is an affiliate link of the Skimlinks network', () => {
  const html = '<a href="https://go.skimresources.com/?id=12345X6789&amp;xs=1&amp;url=https%3A%2F%2Fshop.example%2Fitem">Buy</a>';
  const r = scanContent(html, 'a.example');
  assert.equal(r.affiliateLinks.length, 1);
  assert.equal(r.affiliateLinks[0].network, 'Skimlinks');
  assert.equal(r.affiliateLinks[0].isAdult, false);
});

// ── dns: CAA tree climb ─────────────────────────────────────────────────

test('caaLookupNames: the host first, then each parent up to the organisational domain', () => {
  const names = need(caaLookupNames, 'caaLookupNames');
  assert.deepEqual(names('www.shop.example'), ['www.shop.example', 'shop.example']);
  assert.deepEqual(names('a.b.example.co.uk'), ['a.b.example.co.uk', 'b.example.co.uk', 'example.co.uk']);
  assert.deepEqual(names('shop.example'), ['shop.example'], 'the organisational domain is not climbed past');
  assert.deepEqual(names('127.0.0.1:4471'), ['127.0.0.1:4471'], 'not a DNS name: no parents');
  assert.deepEqual(names('localhost'), ['localhost']);
});

test('scanDns: a subdomain with no CAA of its own takes the parent CAA and says where it came from', async () => {
  const client = fake({ a: { 'www.shop.example': ['192.0.2.10'] }, caa: { 'shop.example': [{ critical: 0, issue: 'ca.example' }] } });
  const r = await scanDns('www.shop.example', undefined, client) as DnsResult & { caaInheritedFrom?: string };
  assert.deepEqual(r.caa, ['issue ca.example']);
  assert.equal(r.caaInheritedFrom, 'shop.example');
  assert.deepEqual(client.caaQueried, ['www.shop.example', 'shop.example']);
});

test('scanDns: a host with its own CAA keeps it and records no inherited source (guard)', async () => {
  const client = fake({
    a: { 'www.shop.example': ['192.0.2.10'] },
    caa: { 'www.shop.example': [{ critical: 0, issue: 'own.example' }], 'shop.example': [{ critical: 0, issue: 'ca.example' }] },
  });
  const r = await scanDns('www.shop.example', undefined, client);
  assert.deepEqual(r.caa, ['issue own.example']);
  assert.equal('caaInheritedFrom' in r, false);
  assert.deepEqual(client.caaQueried, ['www.shop.example'], 'the climb stops at the first name that has CAA');
});

test('scanDns: no CAA anywhere → empty, after asking every name up to the organisational domain and no further', async () => {
  const client = fake({ a: { 'a.b.example.co.uk': ['192.0.2.10'] } });
  const r = await scanDns('a.b.example.co.uk', undefined, client);
  assert.deepEqual(r.caa, []);
  assert.equal('caaInheritedFrom' in r, false);
  assert.deepEqual(client.caaQueried, ['a.b.example.co.uk', 'b.example.co.uk', 'example.co.uk']);
});

test('scanDns: an organisational domain asks for its own CAA only (guard)', async () => {
  const client = fake({ a: { 'shop.example': ['192.0.2.10'] } });
  await scanDns('shop.example', undefined, client);
  assert.deepEqual(client.caaQueried, ['shop.example']);
});

// ── dns: a name that does not resolve ───────────────────────────────────

test('scanDns: a name every record query answers NXDOMAIN for is an error, not an empty result', async () => {
  await assert.rejects(
    scanDns('typo.shop.example', undefined, fake()),
    /does not resolve \(NXDOMAIN\)/,
  );
});

test('scanDns: NXDOMAIN stands when the OS resolver does not know the name either', async () => {
  const looked: string[] = [];
  const client = fake({ lookup: (host) => { looked.push(host); return Promise.reject(Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' })); } });
  await assert.rejects(scanDns('typo.shop.example', undefined, client), /does not resolve \(NXDOMAIN\)/);
  assert.deepEqual(looked, ['typo.shop.example']);
});

test('scanDns: a name only the OS resolver knows (hosts file, mDNS) keeps today\'s empty result', async () => {
  const looked: string[] = [];
  const client = fake({ lookup: (host) => { looked.push(host); return Promise.resolve({ address: '192.0.2.44', family: 4 }); } });
  const r = await scanDns('nas.shop.example', undefined, client);
  assert.deepEqual(r.a, []);
  assert.deepEqual(looked, ['nas.shop.example'], 'the OS resolver is asked once, only after every record query said NXDOMAIN');
});

test('scanDns: a name that exists without records, an IP literal and a single label are not errors (guard)', async () => {
  const noData = await scanDns('empty.shop.example', undefined, fake({ code: 'ENODATA' }));
  assert.deepEqual(noData.a, []);
  const oneAnswer = await scanDns('www.shop.example', undefined, fake({ a: { 'www.shop.example': ['192.0.2.10'] } }));
  assert.deepEqual(oneAnswer.a, ['192.0.2.10']);
  const ip = await scanDns('192.0.2.7', undefined, fake());
  assert.deepEqual(ip.a, []);
  const port = await scanDns('127.0.0.1:4471', undefined, fake());
  assert.deepEqual(port.a, []);
  const single = await scanDns('localhost', undefined, fake());
  assert.deepEqual(single.a, []);
});

// ── utils: labels and advice ────────────────────────────────────────────

test('exposed identifiers: an address found on the page is labelled by how it is written; JSON without emailSources says "HTML page"', () => {
  const r = scan({ html: { emails: ['hi@a.example', 'jane.doe@a.example'], jsonLd: [], twitterCards: {} } as unknown as ScanResult['html'] });
  assert.deepEqual(collectExposedIdentifiers(r), [
    { kind: 'email', value: 'hi@a.example', source: 'HTML page' },
    { kind: 'email', value: 'jane.doe@a.example', source: 'HTML page' },
  ]);
  r.html!.emailSources = { 'hi@a.example': ['mailto', 'text'], 'jane.doe@a.example': ['obfuscated'] };
  assert.deepEqual(collectExposedIdentifiers(r), [
    { kind: 'email', value: 'hi@a.example', source: 'HTML mailto' },
    { kind: 'email', value: 'hi@a.example', source: 'HTML text' },
    { kind: 'email', value: 'jane.doe@a.example', source: 'HTML obfuscated' },
  ]);
});

test('dmarcFixSuggestion: an address found on the page is still offered as the rua mailbox (guard)', () => {
  const r = scan({
    dns: dns({ mx: [{ exchange: 'mx.a.example', priority: 10 }] }),
    html: { emails: ['hi@a.example'], jsonLd: [], twitterCards: {} } as unknown as ScanResult['html'],
  });
  assert.equal(dmarcFixSuggestion('a.example', r), '→ fix: set _dmarc TXT "v=DMARC1; p=quarantine; rua=mailto:hi@a.example"');
});

test('emailAuthChecks: a good DMARC row does not repeat the policy its value already shows', () => {
  const parse = dnsMod.parseDmarc;
  const reject = emailAuthChecks(dns({ dmarc: parse('v=DMARC1; p=reject; sp=reject') }))!.find((ch) => ch.name === 'DMARC')!;
  assert.equal(reject.rating, 'good');
  assert.equal(reject.value, 'p=reject sp=reject');
  assert.equal(reject.detail, 'spoofed mail is rejected');
  const quarantine = emailAuthChecks(dns({ dmarc: parse('v=DMARC1; p=quarantine') }))!.find((ch) => ch.name === 'DMARC')!;
  assert.equal(quarantine.detail, 'spoofed mail is quarantined');
});

const NULL_SENDER_FULL = '→ fix: no MX and no SPF sender — publish the null-sender set: _dmarc TXT "v=DMARC1; p=reject;" · TXT "v=spf1 -all" · MX "0 ."';

test('dmarcFixSuggestion: nothing published → the whole null-sender set, worded as before (guard)', () => {
  assert.equal(dmarcFixSuggestion('a.example', scan({ dns: dns() })), NULL_SENDER_FULL);
});

test('dmarcFixSuggestion: a host that already has a null MX or SPF -all is told only what is missing', () => {
  const nullMx = [{ exchange: '', priority: 0 }];
  assert.equal(
    dmarcFixSuggestion('a.example', scan({ dns: dns({ mx: nullMx }) })),
    '→ fix: no mail exchange and no SPF sender — publish the rest of the null-sender set: _dmarc TXT "v=DMARC1; p=reject;" · TXT "v=spf1 -all"',
  );
  assert.equal(
    dmarcFixSuggestion('a.example', scan({ dns: dns({ mx: nullMx, spf: dnsMod.parseSpf('v=spf1 -all') }) })),
    '→ fix: no mail exchange and no SPF sender — publish the rest of the null-sender set: _dmarc TXT "v=DMARC1; p=reject;"',
  );
  assert.equal(
    dmarcFixSuggestion('a.example', scan({ dns: dns({ spf: dnsMod.parseSpf('v=spf1 -all') }) })),
    '→ fix: no MX and no SPF sender — publish the rest of the null-sender set: _dmarc TXT "v=DMARC1; p=reject;" · MX "0 ."',
  );
});

// ── assets and tech ─────────────────────────────────────────────────────

test('scanAssets: inline <svg> elements are counted apart from the image total', async () => {
  const site = await serve404();
  try {
    const page = '<img src="/a.png"><img src="/b.png"><svg viewBox="0 0 1 1"></svg><svg viewBox="0 0 2 2"></svg><div style="background-image: url(/c.png)"></div>';
    const r = await scanAssets(site.host, page, cfg()) as Awaited<ReturnType<typeof scanAssets>> & { inlineSvgCount?: number };
    assert.equal(r.imageCount, 5, 'imageCount keeps its meaning: <img> + inline <svg> + CSS backgrounds');
    assert.equal(r.inlineSvgCount, 2);
  } finally { await site.close(); }
});

test('tech: the Tailwind evidence counts pattern matches and does not call them classes', () => {
  const row = '<div class="flex bg-red-500 text-sm px-4 py-2 mt-1 mb-1 rounded-md shadow-md hover:bg-red-600 md:flex"></div>';
  const tw = scanTech(row.repeat(4), {}, null, null).technologies.find((t) => t.name === 'Tailwind CSS');
  assert.ok(tw, 'Tailwind is detected');
  assert.equal(tw.confidence, 90);
  assert.match(tw.evidence, /^\d+ Tailwind utility-pattern matches$/);
});

// ── scan text helpers ───────────────────────────────────────────────────

test('dnsCaaLine: inherited records name the parent they came from', () => {
  assert.equal(scanX.dnsCaaLine(['issue ca.example', 'issuewild ;'], 'shop.example'), 'CAA: inherited from shop.example — issue ca.example, issuewild ;');
});

test('dnsCaaLine: own records and no records read as before (guard)', () => {
  assert.equal(scanX.dnsCaaLine(['issue ca.example']), 'CAA: issue ca.example');
  assert.equal(scanX.dnsCaaLine([]), 'CAA: none — any CA may issue certificates for this domain');
  assert.equal(scanX.dnsCaaLine([], 'shop.example'), 'CAA: none — any CA may issue certificates for this domain');
});

test('adNetworkGroups: one entry per network, with the number of scripts that matched', () => {
  const groups = need(scanX.adNetworkGroups, 'adNetworkGroups');
  assert.deepEqual(
    groups([{ name: 'Google Ad Manager', isAdult: false }, { name: 'ExoClick', isAdult: true }, { name: 'Google Ad Manager', isAdult: false }]),
    [{ name: 'Google Ad Manager', isAdult: false, count: 2 }, { name: 'ExoClick', isAdult: true, count: 1 }],
  );
  assert.deepEqual(groups([]), []);
});

test('imagesLine: inline SVG is named apart from images', () => {
  const line = need(scanX.imagesLine, 'imagesLine');
  assert.equal(line({ imageCount: 10, inlineSvgCount: 4, ogImages: ['https://a.example/og.png'] }), 'Images: 6 in page + 4 inline SVG + 1 OG/meta');
  assert.equal(line({ imageCount: 2, inlineSvgCount: 2, ogImages: [] }), 'Images: 0 in page + 2 inline SVG');
  assert.equal(line({ imageCount: 3, inlineSvgCount: 0, ogImages: [] }), 'Images: 3 in page');
  assert.equal(line({ imageCount: 10, ogImages: ['x'] }), 'Images: 10 in page + 1 OG/meta', 'JSON written before the field existed prints as before');
});

test('jsFilesLine: scripts with no .js name are counted as not hashed', () => {
  const line = need(scanX.jsFilesLine, 'jsFilesLine');
  const assets = { jsHashes: [{ url: '/js/app.js', hash: 'aaaaaaaaaaaa' }, { url: 'https://cdn.vendor.example/lib.js', hash: 'bbbbbbbbbbbb' }] };
  assert.equal(
    line(assets, { scriptSources: ['/js/app.js', 'https://cdn.vendor.example/lib.js', 'https://tags.vendor.example/tag/abc', 'https://tags.vendor.example/loader?id=1'] }),
    'JS files: 2 — /js/app.js, cdn.vendor.example/lib.js; 2 more off-site script(s) without a .js name are not hashed',
  );
  assert.equal(line(assets, { scriptSources: ['/js/app.js', 'https://cdn.vendor.example/lib.js'] }), 'JS files: 2 — /js/app.js, cdn.vendor.example/lib.js');
  assert.equal(line(assets, null), 'JS files: 2 — /js/app.js, cdn.vendor.example/lib.js', 'html not scanned: no claim about other scripts');
  assert.equal(line({ jsHashes: [] }, { scriptSources: [] }), 'JS files: 0');
});

test('dnsIdsNote: says so when --only left the dns scanner out', () => {
  const note = need(scanX.dnsIdsNote, 'dnsIdsNote');
  assert.equal(note({ dns: null }, ['analytics']), 'DNS verification IDs not evaluated (dns excluded by --only)');
  assert.equal(note({ dns: null }, ['seo', 'analytics']), 'DNS verification IDs not evaluated (dns excluded by --only)');
  assert.equal(note({ dns: null }, undefined), null, 'no --only: a missing dns result is a scanner error, reported elsewhere');
  assert.equal(note({ dns: null }, ['analytics', 'dns']), null, 'dns was selected');
  assert.equal(note({ dns: dns() }, ['analytics']), null);
});

test('identifiersNote: names the identifier sources --only left out', () => {
  const note = need(scanX.identifiersNote, 'identifiersNote');
  assert.equal(note({ html: null, dns: null, robots: {} }, ['security', 'robots']), 'identifiers from html, dns not evaluated (excluded by --only)');
  assert.equal(note({ html: null, dns: null, robots: null }, ['security']), 'identifiers from html, dns, robots not evaluated (excluded by --only)');
  assert.equal(note({ html: {}, dns: null, robots: {} }, ['seo', 'security']), 'identifiers from dns not evaluated (excluded by --only)', 'seo runs html and robots');
  assert.equal(note({ html: null, dns: null, robots: null }, undefined), null);
  assert.equal(note({ html: null, dns: {}, robots: {} }, ['html', 'dns', 'robots', 'security']), null, 'selected but failed is a scanner error, not an exclusion');
});

test('seoNotEvaluated: the check names a partial run neither scored nor skipped', () => {
  const names = need(scanX.seoNotEvaluated, 'seoNotEvaluated');
  const check = (name: string) => ({ name, present: true, value: null, rating: 'good' as const, detail: '' });
  const nineOfTwelve = ['Title', 'Meta Description', 'Canonical URL', 'Open Graph', 'Twitter Card', 'Language', 'Viewport', 'Structured Data', 'Hreflang'].map(check);
  assert.deepEqual(names({ checks: nineOfTwelve }), ['robots.txt', 'Sitemap', 'HTTPS']);
  const noindex = ['Title', 'Open Graph', 'Twitter Card', 'Language', 'Viewport'].map(check);
  assert.deepEqual(
    names({ checks: noindex, skipped: ['Meta Description', 'Canonical URL', 'Hreflang', 'Structured Data'] }),
    ['robots.txt', 'Sitemap', 'HTTPS'],
    'a check skipped on purpose is not "not evaluated"',
  );
});

test('finalUrlNote: set when the graded response came from another host than the one scanned', () => {
  const note = need(scanX.finalUrlNote, 'finalUrlNote');
  assert.equal(note({ url: 'https://www.a.example', http: { finalUrl: 'https://a.example/' } }), 'headers/SEO from final URL https://a.example/');
  assert.equal(note({ url: 'https://a.example', http: { finalUrl: 'https://a.example/' } }), null);
  assert.equal(note({ url: 'https://A.example', http: { finalUrl: 'https://a.example/en/' } }), null, 'same host, another path or case');
  assert.equal(note({ url: 'https://www.a.example', http: { finalUrl: null } }), null);
  assert.equal(note({ url: 'https://www.a.example', http: null }), null, 'http not retained: nothing to compare');
});

test('overrideLines: --host and --dns are echoed', () => {
  const lines = need(scanX.overrideLines, 'overrideLines');
  assert.deepEqual(lines({ hostOverride: 'prod.example', dnsServer: '192.0.2.53' }, 'preview.example'), [
    'Host: prod.example (--host) — sent as TLS SNI and HTTP Host; DNS records are those of preview.example',
    'Resolver: 192.0.2.53 (--dns)',
  ]);
  assert.deepEqual(lines({ dnsServer: '192.0.2.53' }, 'a.example'), ['Resolver: 192.0.2.53 (--dns)']);
  assert.deepEqual(lines({}, 'a.example'), []);
});

// ── scan text: the helpers are wired into the report ────────────────────

const htmlFixture = {
  title: 'A', metaGenerator: null, metaViewport: 'width=device-width', metaRating: null, metaDescription: null, metaRobots: null,
  ogTags: {}, twitterCards: {}, canonicalUrl: 'https://a.example/', htmlLang: 'en',
  scriptSources: ['/js/app.js', 'https://tags.vendor.example/tag/abc', 'https://tags.vendor.example/loader?id=1'],
  stylesheetSources: [], headStructureHash: '', bodyStructureHash: '', inlineScriptHashes: [], inlineStyleHashes: [],
  comments: [], jsonLd: [], formEndpoints: [], emails: [],
} as unknown as ScanResult['html'];
const analyticsEmpty = { ga4: [], gtm: [], adsense: [], umami: [], facebook: [], clarity: [], plausible: [], cloudflare: [], other: [] } as ScanResult['analytics'];
const goodCheck = (name: string) => ({ name, present: true, value: null, rating: 'good' as const, detail: 'ok' });

test('scan text: overrides, inherited CAA, asset counts, final-URL notes, partial SEO names and grouped ad networks are printed', () => {
  const print = need(scanX.printScanResult, 'printScanResult');
  const result = scan({
    domain: 'www.a.example', url: 'https://www.a.example',
    dns: { ...dns({ a: ['192.0.2.10'], caa: ['issue ca.example'] }), caaInheritedFrom: 'a.example' } as DnsResult,
    http: {
      statusCode: 200, headers: {}, serverHeader: null, poweredBy: null, contentType: 'text/html', timing: 1,
      redirectChain: [], setCookies: [], xRobotsTag: null, finalUrl: 'https://a.example/', acceptLanguage: null,
    },
    html: htmlFixture,
    analytics: analyticsEmpty,
    assets: {
      faviconHash: null, faviconUrl: null, cssHashes: [], jsHashes: [{ url: '/js/app.js', hash: 'aaaaaaaaaaaa' }],
      fontFamilies: [], fontSources: [], imageCount: 10, inlineSvgCount: 4, ogImages: ['https://a.example/og.png'],
    } as ScanResult['assets'],
    security: { score: 100, headers: [], formProviders: [] },
    seo: {
      score: 100, evaluated: 9, total: 12,
      checks: ['Title', 'Meta Description', 'Canonical URL', 'Open Graph', 'Twitter Card', 'Language', 'Viewport', 'Structured Data', 'Hreflang'].map(goodCheck),
    },
    content: {
      isAdult: false, adultScore: 0, signals: [], affiliateLinks: [], contentRating: null,
      adNetworks: [
        { name: 'Google Ad Manager', scriptSrc: 'https://securepubads.g.doubleclick.net/tag/js/gpt.js', isAdult: false },
        { name: 'Google Ad Manager', scriptSrc: '(inline)', isAdult: false },
      ],
    },
  });
  const config = { scanning: { hostOverride: 'prod.example', dnsServer: '192.0.2.53' } } as unknown as PeepConfig;
  const lines = captureLog(() => print(result, config));
  const has = (line: string) => assert.ok(lines.includes(line), `expected the line ${JSON.stringify(line)} in:\n${lines.join('\n')}`);
  has('  Host: prod.example (--host) — sent as TLS SNI and HTTP Host; DNS records are those of www.a.example');
  has('  Resolver: 192.0.2.53 (--dns)');
  has('    CAA: inherited from a.example — issue ca.example');
  has('    JS files: 1 — /js/app.js; 2 more off-site script(s) without a .js name are not hashed');
  has('    Images: 6 in page + 4 inline SVG + 1 OG/meta');
  assert.equal(lines.filter((l) => l === '    headers/SEO from final URL https://a.example/').length, 2, 'once under Security Headers, once under SEO');
  has('    not evaluated: robots.txt, Sitemap, HTTPS');
  has('    Ad networks (1):');
  has('      Google Ad Manager ×2');
});

test('scan text: a partial --only says which ids and identifier sources it did not evaluate', () => {
  const print = need(scanX.printScanResult, 'printScanResult');
  const config = { scanning: {} } as unknown as PeepConfig;
  const analyticsOnly = captureLog(() => print(scan({ analytics: analyticsEmpty }), config, false, ['analytics']));
  assert.ok(analyticsOnly.includes('    DNS verification IDs not evaluated (dns excluded by --only)'), analyticsOnly.join('\n'));
  const securityRobots = captureLog(() => print(scan({ security: { score: 100, headers: [], formProviders: [] } }), config, false, ['security', 'robots']));
  assert.ok(securityRobots.includes('    identifiers from html, dns not evaluated (excluded by --only)'), securityRobots.join('\n'));
  const fullScan = captureLog(() => print(scan({ analytics: analyticsEmpty, security: { score: 100, headers: [], formProviders: [] } }), config));
  assert.equal(fullScan.filter((l) => /not evaluated/.test(l)).length, 0, 'no --only: no such note');
  assert.equal(fullScan.filter((l) => /^ {2}(Host|Resolver):/.test(l)).length, 0, 'no override: no echo');
});
