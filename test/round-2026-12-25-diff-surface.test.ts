// Acceptance tests for plans/2026-12-25-diff-surface.md (lane L1) — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Casts keep the build green until `DiffReport.compared.groups` / `.notCompared` exist (wave 0); the tests then fail at runtime.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDiff, cmdDiff, VOLATILE_FIELDS } from '../src/commands/diff.js';
import { UsageError } from '../src/cli.js';
import type { CorrelationFinding, CorrelationReport, DiffReport, ScanResult } from '../src/types.js';

// ── fixtures ─────────────────────────────────────────────────────────

const D = 'a.example';
type Loose = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const check = (name: string, rating = 'good') => ({ name, present: true, value: 'v', rating, detail: `${name} detail` });
const CSP = "default-src 'none'; script-src 'self' https://cdn.example; img-src 'self'";

/** One scan with every section filled in, as a plain object so a test can change any leaf. */
function full(): Loose {
  return {
    domain: D, url: `https://${D}`, timestamp: '2026-01-01T00:00:00.000Z', duration: 1, isNoindex: false,
    dns: {
      a: ['192.0.2.10'], aaaa: [], mx: [{ exchange: 'mx.mail.example', priority: 10 }],
      txt: ['v=spf1 include:_spf.mail.example -all', 'google-site-verification=tok1'], ns: ['ns1.dns.example', 'ns2.dns.example'], cname: [],
      googleVerification: 'tok1', microsoftVerification: null, facebookVerification: null,
      spf: { raw: 'v=spf1 include:_spf.mail.example -all', includes: ['_spf.mail.example'], ip4: [], ip6: [], redirect: null, all: '-all' },
      dmarc: { raw: 'v=DMARC1; p=reject', policy: 'reject', subdomainPolicy: null, rua: [], ruf: [], pct: null },
      caa: ['issue ca.example'], dkim: [],
    },
    http: {
      statusCode: 200,
      headers: {
        'strict-transport-security': 'max-age=63072000; includeSubDomains', 'content-security-policy': CSP,
        'permissions-policy': 'camera=(), microphone=()', 'cross-origin-opener-policy': 'same-origin', 'referrer-policy': 'no-referrer',
      },
      serverHeader: 'edge', poweredBy: null, contentType: 'text/html', timing: 12,
      redirectChain: ['https://a.example/'], hops: [{ url: 'https://www.a.example/', status: 301, hsts: true }],
      setCookies: ['sid=abc123; Path=/'], xRobotsTag: null, finalUrl: 'https://a.example/', acceptLanguage: null,
    },
    tls: { issuer: 'CN=CA One', subject: `CN=${D}`, validFrom: '', validTo: '', serialNumber: '01', san: [D], protocol: 'TLSv1.3', cipher: 'x', fingerprint: 'f', daysUntilExpiry: 80 },
    whois: { registrar: 'Registrar One', createdDate: '2020-01-01', updatedDate: null, expiryDate: null, nameservers: ['NS1.DNS.EXAMPLE'], registrantOrg: null, registrantCountry: null, dnssec: 'signed', raw: '' },
    html: {
      title: 'Home', metaGenerator: 'SiteGen 1', metaViewport: null, metaRating: null, metaDescription: null, metaRobots: 'index, follow',
      ogTags: {}, twitterCards: { 'twitter:site': '@site' }, canonicalUrl: `https://${D}/`,
      scriptSources: ['/js/app.js', 'https://cdn.example/lib.js'], stylesheetSources: [], htmlLang: 'en',
      headStructureHash: 'h1', bodyStructureHash: 'b1', inlineScriptHashes: ['i1'], inlineStyleHashes: [], comments: ['build 1041 ok'],
      jsonLd: [{ type: 'Person', name: null, url: null, sameAs: ['https://social.example/u1'] }], jsonLdShapes: [{ type: 'Person', keyPaths: ['@type', 'address', 'sameAs'], idFragments: [], addresses: ['1 Old St, Town, XX'] }], formEndpoints: ['https://forms.example/f/1'], emails: [],
    },
    analytics: { ga4: ['G-AAAA000001'], gtm: [], adsense: [], umami: [{ websiteId: 'u-1', src: 'https://stats.example/s.js' }], facebook: [], clarity: [], plausible: ['a.example'], cloudflare: ['cf-token-1'], other: [{ name: 'Stripe', id: 'pk_live_1' }, { name: 'DNS:Google Search Console', id: 'tok1' }] },
    assets: { faviconHash: 'aaaaaaaaaaaa', faviconUrl: `https://${D}/favicon.svg`, cssHashes: [{ url: '/c.css', hash: 'c1' }], jsHashes: [{ url: '/js/app.js', hash: 'j1' }], fontFamilies: ['Inter'], fontSources: ['/fonts/inter.woff2'], imageCount: 1, ogImages: [`https://${D}/og/home.png`] },
    robots: {
      robotsTxt: 'User-agent: *\nAllow: /', robotsTxtHash: 'r1', sitemapUrls: [`https://${D}/sitemap-index.xml`], sitemapHash: 's1',
      affiliateRedirectPaths: ['/go/'], adsTxt: 'x', adsTxtHash: 'ad1', adsTxtPubIds: ['pub-1'], securityTxt: 'Contact: mailto:sec@a.example', humansTxt: null,
      robotsSummary: { blockedAgents: [], blocksAll: false, disallowPaths: [], agentCount: 1 },
      securityTxtSummary: { contacts: ['mailto:sec@a.example'], expires: '2027-01-01T00:00:00.000Z', expiresInDays: 300, policy: null, hasSignature: false },
    },
    content: { isAdult: false, adultScore: 0, signals: [], affiliateLinks: [{ url: 'https://shop.example/x', network: 'Shop Network', isAdult: false, anchorText: null }], adNetworks: [{ name: 'Ad One', scriptSrc: 'https://ads.example/a.js', isAdult: false }], contentRating: null },
    security: { score: 100, headers: [check('Strict-Transport-Security'), check('Content-Security-Policy')], formProviders: ['forms.example'], reportEndpoints: ['r.example/report'] },
    seo: { score: 100, checks: [check('Title'), check('Open Graph')], evaluated: 2, total: 12 },
    tech: { technologies: [{ name: 'SiteGen', category: 'framework', confidence: 90, evidence: 'meta generator' }] },
    errors: [],
    pageAudits: [{ route: '/contact/', url: `https://${D}/contact/`, statusCode: 200, ok: true, title: 'Contact', htmlLang: 'en', canonicalUrl: null, isNoindex: false, hreflang: [], seoScore: 90, seoIssues: [], formEndpoints: ['https://forms.example/f/1'] }],
    exposedIdentifiers: [{ kind: 'email', value: 'sec@a.example', source: 'security.txt Contact' }, { kind: 'profile', value: 'https://social.example/u1', source: 'JSON-LD sameAs' }, { kind: 'handle', value: '@site', source: 'twitter:site' }],
  };
}

/** `full()` with one change applied. */
function mutated(change: (s: Loose) => void): Loose {
  const s = full();
  change(s);
  return s;
}

type Compared = { fields: number; ignored: string[]; skipped?: string[]; groups?: string[]; notCompared?: string[] };
const diff = (a: unknown, b: unknown): DiffReport => buildDiff({ scans: [a as ScanResult] }, { scans: [b as ScanResult] }, 'a.json', 'b.json');
const details = (r: DiffReport): string[] => r.changes.map((ch) => ch.detail);
const cmp = (r: DiffReport): Compared => r.compared as Compared;
/** Details of `full()` against `full()` with one change. */
const after = (change: (s: Loose) => void): string[] => details(diff(full(), mutated(change)));

const finding = (detail: string): CorrelationFinding => ({ type: 'shared-ga4', severity: 'critical', domains: ['a.example', 'b.example'], detail, evidence: 'e' });
const correlation = (findings: unknown, over: Loose = {}): CorrelationReport => ({
  timestamp: 't', domains: ['a.example', 'b.example'], findings, score: 50, matrix: {}, summary: { critical: 0, high: 0, medium: 0, low: 0 }, ...over,
} as unknown as CorrelationReport);

// ── harness for `peep diff` itself ───────────────────────────────────

class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

/** Write two inputs to a temp dir (a string is written as it is, anything else as JSON), run cmdDiff in-process.
 *  Returns stdout and stderr without colour codes, the exit code when process.exit was called, and a thrown error. */
async function runDiff(a: unknown, b: unknown, flags: Record<string, string | boolean> = {}): Promise<{ out: string; err: string; code: number | null; thrown: unknown }> {
  const dir = mkdtempSync(join(tmpdir(), 'peep-diff-'));
  const fileA = join(dir, 'a.json');
  const fileB = join(dir, 'b.json');
  writeFileSync(fileA, typeof a === 'string' ? a : JSON.stringify(a));
  writeFileSync(fileB, typeof b === 'string' ? b : JSON.stringify(b));
  const origExit = process.exit;
  const origLog = console.log;
  const origErr = console.error;
  let out = '';
  let err = '';
  let code: number | null = null;
  let thrown: unknown;
  process.exit = ((c?: number) => { throw new ExitSignal(c ?? 0); }) as typeof process.exit;
  console.log = (...args: unknown[]) => { out += `${args.join(' ')}\n`; };
  console.error = (...args: unknown[]) => { err += `${args.join(' ')}\n`; };
  try { await cmdDiff(fileA, fileB, flags); }
  catch (e) { if (e instanceof ExitSignal) code = e.code; else thrown = e; }
  finally { process.exit = origExit; console.log = origLog; console.error = origErr; rmSync(dir, { recursive: true, force: true }); }
  const plain = (s: string): string => s.replace(/\x1b\[[0-9;]*m/g, '');
  return { out: plain(out), err: plain(err), code, thrown };
}

// ── (1) DNS verification tokens ──────────────────────────────────────

test('verification tokens: a new DNS:* entry in analytics.other is reported, and is not a third-party ID', () => {
  const d = after((s) => { s.analytics.other.push({ name: 'DNS:Zoho', id: 'zb1' }); });
  assert.deepEqual(d, ['a.example: new verification token: Zoho: zb1']);
});

test('verification tokens: a changed dns.googleVerification is reported once, also when the same token sits in analytics.other', () => {
  // dns only (no analytics section in either file)
  const a = mutated((s) => { s.analytics = null; });
  const b = mutated((s) => { s.analytics = null; s.dns.googleVerification = 'tok2'; });
  assert.deepEqual([...details(diff(a, b))].sort(), [
    'a.example: new verification token: Google Search Console: tok2',
    'a.example: removed verification token: Google Search Console: tok1',
  ]);
  // both places carry the new token → still one "new" line
  const both = after((s) => { s.dns.googleVerification = 'tok2'; s.analytics.other[1].id = 'tok2'; });
  assert.equal(both.filter((x) => x.includes('new verification token')).length, 1, JSON.stringify(both));
  // Microsoft and Facebook tokens are read too
  assert.deepEqual(after((s) => { s.dns.microsoftVerification = 'ms1'; }), ['a.example: new verification token: Microsoft 365: ms1']);
  assert.deepEqual(after((s) => { s.dns.facebookVerification = 'fb1'; }), ['a.example: new verification token: Facebook Domain: fb1']);
});

// ── (2) the rest of the deploy and OPSEC surface ─────────────────────

test('deploy surface: status, final URL, redirect hop, noindex sources', () => {
  assert.deepEqual(after((s) => { s.http.statusCode = 500; }), ['a.example: HTTP status 200 → 500']);
  assert.deepEqual(after((s) => { s.http.finalUrl = 'https://b.example/'; }), ['a.example: final URL https://a.example/ → https://b.example/']);
  assert.deepEqual(after((s) => { s.http.hops[0].hsts = false; }), ['a.example: redirects 301 https://a.example/ → 301 https://a.example/ (no HSTS)']);
  assert.deepEqual(after((s) => { s.http.hops[0].status = 302; }), ['a.example: redirects 301 https://a.example/ → 302 https://a.example/']);
  assert.deepEqual(after((s) => { s.http.redirectChain = []; s.http.hops = []; }), ['a.example: redirects 301 https://a.example/ → (none)']);
  assert.deepEqual(after((s) => { s.http.xRobotsTag = 'noindex'; }), ['a.example: X-Robots-Tag (none) → noindex']);
  assert.deepEqual(after((s) => { s.html.metaRobots = 'noindex'; }), ['a.example: meta robots index, follow → noindex']);
  // A baseline written before `hops` existed: the chain is still compared, without hop detail.
  const old = mutated((s) => { delete s.http.hops; });
  assert.deepEqual(details(diff(old, full())), []);
  assert.deepEqual(details(diff(old, mutated((s) => { s.http.redirectChain = ['https://b.example/']; }))), ['a.example: redirects https://a.example/ → https://b.example/']);
});

test('robots.txt and security.txt: Disallow /, a changed file, a lost contact, a removed file', () => {
  assert.deepEqual([...after((s) => { s.robots.robotsTxtHash = 'r2'; s.robots.robotsSummary.blocksAll = true; })].sort(), [
    'a.example: robots.txt blocks all crawlers no → yes',
    'a.example: robots.txt hash r1 → r2',
  ]);
  assert.deepEqual(after((s) => { s.robots.securityTxtSummary.contacts = []; }), ['a.example: removed security.txt contact: mailto:sec@a.example']);
  assert.deepEqual(after((s) => { s.robots.securityTxt = null; delete s.robots.securityTxtSummary; }), ['a.example: security.txt present → (none)']);
  assert.deepEqual(after((s) => { s.robots.sitemapUrls.push('https://a.example/news.xml'); }), ['a.example: new sitemap URL: https://a.example/news.xml']);
});

test('robots: a failed well-known fetch in either file means unknown — nothing of robots is compared, and it is named', () => {
  const failed = mutated((s) => { s.robots.fetchFailed = ['/robots.txt']; s.robots.robotsTxt = null; s.robots.robotsTxtHash = null; });
  const r = diff(full(), failed);
  assert.deepEqual(details(r), []);
  assert.deepEqual(cmp(r).notCompared, ['a.example: robots (a well-known file could not be fetched in the second file)']);
});

test('response headers: a removed header is one line, a CSP change is listed per directive, a nonce is not drift', () => {
  assert.deepEqual(after((s) => { delete s.http.headers['strict-transport-security']; }), ['a.example: header strict-transport-security max-age=63072000; includeSubDomains → (none)']);
  assert.deepEqual([...after((s) => { s.http.headers['content-security-policy'] = "default-src *; script-src 'self' https://cdn.example; img-src 'self'"; })].sort(), [
    "a.example: new CSP directive: default-src *",
    "a.example: removed CSP directive: default-src 'none'",
  ]);
  assert.deepEqual(after((s) => { s.http.headers['permissions-policy'] = 'camera=(), microphone=(), geolocation=()'; }), ['a.example: new Permissions-Policy directive: geolocation=()']);
  assert.deepEqual(after((s) => { s.http.headers['cross-origin-opener-policy'] = 'unsafe-none'; }), ['a.example: header cross-origin-opener-policy same-origin → unsafe-none']);
  const nonce = (n: string) => mutated((s) => { s.http.headers['content-security-policy'] = `default-src 'none'; script-src 'nonce-${n}'`; });
  assert.deepEqual(details(diff(nonce('aaa111'), nonce('bbb222'))), []);
  // A header peep does not judge (date, etag, cf-ray …) is never compared.
  assert.deepEqual(after((s) => { s.http.headers.date = 'Fri, 25 Dec 2026 10:00:00 GMT'; s.http.headers.etag = 'W/"1"'; }), []);
  // The verdict rows of the security scanner are compared like SEO checks.
  assert.deepEqual(after((s) => { s.security.headers[0].rating = 'missing'; }), ['a.example: security check now failing — Strict-Transport-Security: Strict-Transport-Security detail']);
});

test('DNS and registration: NS, MX, A, TXT, registrar, WHOIS nameservers (case-insensitive)', () => {
  assert.deepEqual([...after((s) => { s.dns.ns = ['ns1.other.example', 'ns2.dns.example']; })].sort(), ['a.example: new NS record: ns1.other.example', 'a.example: removed NS record: ns1.dns.example']);
  assert.deepEqual(after((s) => { s.dns.mx.push({ exchange: 'MX2.mail.example', priority: 20 }); }), ['a.example: new MX record: 20 mx2.mail.example']);
  assert.deepEqual(after((s) => { s.dns.a = ['192.0.2.10', '192.0.2.11']; }), ['a.example: new A record: 192.0.2.11']);
  assert.deepEqual(after((s) => { s.dns.txt.push('some-service-key=abc'); }), ['a.example: new TXT record: some-service-key=abc']);
  assert.deepEqual(after((s) => { s.whois.registrar = 'Registrar Two'; }), ['a.example: WHOIS registrar Registrar One → Registrar Two']);
  assert.deepEqual(after((s) => { s.whois.nameservers = ['ns1.dns.example']; }), [], 'only the case differs');
});

test('page and identity: third-party script origin, twitter handle, generator, comments, analytics vendors, content, tech', () => {
  assert.deepEqual(after((s) => { s.html.scriptSources.push('https://tags.example/t.js', '/js/other.js', 'https://www.a.example/own.js'); }), ['a.example: new third-party script origin: tags.example']);
  assert.deepEqual(after((s) => { s.html.twitterCards['twitter:site'] = '@other'; }), ['a.example: twitter:site @site → @other']);
  assert.deepEqual(after((s) => { s.html.metaGenerator = 'SiteGen 2'; }), ['a.example: meta generator SiteGen 1 → SiteGen 2']);
  assert.deepEqual(after((s) => { s.html.comments.push('TODO staging at staging.internal.example'); }), ['a.example: new HTML comment: TODO staging at staging.internal.example']);
  assert.deepEqual(after((s) => { s.html.comments = ['build 1042 ok']; }), [], 'a comment that differs only in a number is not drift');
  assert.deepEqual([...after((s) => { s.analytics.plausible = ['b.example']; s.analytics.cloudflare.push('cf-token-2'); s.analytics.umami.push({ websiteId: 'u-2', src: 'x' }); })].sort(), [
    'a.example: new Cloudflare Web Analytics ID: cf-token-2',
    'a.example: new Plausible ID: b.example',
    'a.example: new Umami ID: u-2',
    'a.example: removed Plausible ID: a.example',
  ]);
  assert.deepEqual(after((s) => { s.content.isAdult = true; }), ['a.example: content rating CLEAN → ADULT']);
  assert.deepEqual(after((s) => { s.tech.technologies = []; }), ['a.example: removed technology: SiteGen']);
  assert.deepEqual(after((s) => { s.http.setCookies = ['sid=zzz999; Path=/', 'track=1']; }), ['a.example: new cookie: track'], 'cookie values are not compared, names are');
});

test('per-page form endpoints are compared, as a page change of that route', () => {
  const r = diff(full(), mutated((s) => { s.pageAudits[0].formEndpoints = ['https://forms.example/f/2']; }));
  assert.deepEqual([...details(r)].sort(), ['a.example/contact/: new form endpoint: https://forms.example/f/2', 'a.example/contact/: removed form endpoint: https://forms.example/f/1']);
  assert.ok(r.changes.every((ch) => ch.type === 'page_change' && ch.domain === D));
});

test('every scanner field src/correlation/matrix.ts reads is diffed, or is listed in VOLATILE_FIELDS', () => {
  const source = readFileSync(fileURLToPath(new URL('../../src/correlation/matrix.ts', import.meta.url)), 'utf-8');
  const read = new Set<string>();
  for (const m of source.matchAll(/\b[a-zA-Z]+\??\.(dns|http|tls|whois|html|analytics|assets|robots|content|security|seo|tech)\??\.([a-zA-Z0-9]+)/g)) read.add(`${m[1]}.${m[2]}`);
  assert.ok(read.size >= 40, `the field scan of matrix.ts found only ${read.size} fields — the pattern no longer fits the source`);
  // One change per field; the diff must report at least one entry for it.
  const CHANGE: Record<string, (s: Loose) => void> = {
    'analytics.adsense': (s) => { s.analytics.adsense = ['ca-pub-1']; },
    'analytics.clarity': (s) => { s.analytics.clarity = ['cl1']; },
    'analytics.cloudflare': (s) => { s.analytics.cloudflare = []; },
    'analytics.facebook': (s) => { s.analytics.facebook = ['123']; },
    'analytics.ga4': (s) => { s.analytics.ga4 = ['G-BBBB000002']; },
    'analytics.gtm': (s) => { s.analytics.gtm = ['GTM-X1']; },
    'analytics.other': (s) => { s.analytics.other.push({ name: 'Hotjar', id: '77' }); },
    'analytics.plausible': (s) => { s.analytics.plausible = []; },
    'analytics.umami': (s) => { s.analytics.umami = []; },
    'assets.faviconHash': (s) => { s.assets.faviconHash = 'bbbbbbbbbbbb'; },
    'assets.fontSources': (s) => { s.assets.fontSources = ['/fonts/other.woff2']; },
    'content.adNetworks': (s) => { s.content.adNetworks = []; },
    'content.adultScore': (s) => { s.content.adultScore = 60; },
    'content.affiliateLinks': (s) => { s.content.affiliateLinks = []; },
    'content.isAdult': (s) => { s.content.isAdult = true; },
    'dns.a': (s) => { s.dns.a = ['192.0.2.99']; },
    'dns.caa': (s) => { s.dns.caa = []; },
    'dns.dmarc': (s) => { s.dns.dmarc = null; },
    'dns.facebookVerification': (s) => { s.dns.facebookVerification = 'fb1'; },
    'dns.googleVerification': (s) => { s.dns.googleVerification = 'tok2'; },
    'dns.microsoftVerification': (s) => { s.dns.microsoftVerification = 'ms1'; },
    'dns.mx': (s) => { s.dns.mx = []; },
    'dns.ns': (s) => { s.dns.ns = ['ns1.other.example']; },
    'dns.spf': (s) => { s.dns.spf = null; },
    'dns.txt': (s) => { s.dns.txt = []; },
    'html.comments': (s) => { s.html.comments = ['other note']; },
    'html.formEndpoints': (s) => { s.html.formEndpoints = []; },
    'html.jsonLd': (s) => { s.html.jsonLd = []; },
    'html.jsonLdShapes': (s) => { s.html.jsonLdShapes[0].addresses = ['2 New St, Town, XX']; },
    'html.metaGenerator': (s) => { s.html.metaGenerator = null; },
    'html.twitterCards': (s) => { s.html.twitterCards = {}; },
    'http.headers': (s) => { s.http.headers['permissions-policy'] = 'camera=()'; },
    'http.serverHeader': (s) => { s.http.serverHeader = 'other'; },
    'http.setCookies': (s) => { s.http.setCookies = []; },
    'robots.adsTxtHash': (s) => { s.robots.adsTxtHash = 'ad2'; },
    'robots.adsTxtPubIds': (s) => { s.robots.adsTxtPubIds = []; },
    'robots.affiliateRedirectPaths': (s) => { s.robots.affiliateRedirectPaths = []; },
    'robots.robotsTxtHash': (s) => { s.robots.robotsTxtHash = 'r2'; },
    'robots.securityTxt': (s) => { s.robots.securityTxt = s.robots.securityTxt ? null : 'Contact: mailto:x@a.example'; },
    'robots.sitemapUrls': (s) => { s.robots.sitemapUrls = []; },
    'security.formProviders': (s) => { s.security.formProviders = []; },
    'security.reportEndpoints': (s) => { s.security.reportEndpoints = []; },
    'tls.issuer': (s) => { s.tls.issuer = 'CN=CA Two'; },
    'tls.san': (s) => { s.tls.san = [D, 'www.a.example']; },
    'whois.createdDate': (s) => { s.whois.createdDate = '2021-01-01'; },
    'whois.registrantOrg': (s) => { s.whois.registrantOrg = 'Example Org'; },
    'whois.registrar': (s) => { s.whois.registrar = 'Registrar Two'; },
  };
  const silent: string[] = [];
  for (const field of [...read].sort()) {
    if (VOLATILE_FIELDS.includes(field)) continue;
    const change = CHANGE[field];
    assert.ok(change, `matrix.ts reads ${field}: add it to buildDiff (and a change for it to this table) or to VOLATILE_FIELDS`);
    if (after(change).length === 0) silent.push(field);
  }
  assert.deepEqual(silent, [], 'fields correlation reads whose change the diff does not report');
});

test('VOLATILE_FIELDS: page-structure hashes and the sitemap hash join the per-build hashes; none of them is drift', () => {
  for (const f of ['html.headStructureHash', 'html.bodyStructureHash', 'robots.sitemapHash', 'assets.cssHashes', 'assets.jsHashes', 'html.inlineScriptHashes']) {
    assert.ok(VOLATILE_FIELDS.includes(f), `${f} must be in VOLATILE_FIELDS`);
  }
  assert.deepEqual(after((s) => {
    s.html.headStructureHash = 'h2'; s.html.bodyStructureHash = 'b2'; s.robots.sitemapHash = 's2';
    s.assets.cssHashes[0].hash = 'c2'; s.assets.jsHashes[0].hash = 'j2'; s.html.inlineScriptHashes = ['i2'];
    s.tls.fingerprint = 'g'; s.tls.daysUntilExpiry = 10; s.timestamp = '2026-02-01T00:00:00.000Z'; s.duration = 999; s.http.timing = 800;
  }), []);
});

// ── (3) old fields get the shape guard too ───────────────────────────

test('seo.checks, pageAudits and an id set of the wrong shape are skipped with a note — no Fatal, no one-character ids', () => {
  const cases: Array<[string, (s: Loose) => void, string]> = [
    ['seo.checks as an object', (s) => { s.seo.checks = { Title: 'good' }; }, 'a.example: seo.checks'],
    ['seo.checks holding null', (s) => { s.seo.checks = [null]; }, 'a.example: seo.checks'],
    ['pageAudits as a string', (s) => { s.pageAudits = 'x'; }, 'a.example: pageAudits'],
    ['pageAudits as an object', (s) => { s.pageAudits = {}; }, 'a.example: pageAudits'],
    ['pageAudits holding null', (s) => { s.pageAudits = [null]; }, 'a.example: pageAudits'],
    ['analytics.ga4 as a string', (s) => { s.analytics.ga4 = 'G-XYZ'; }, 'a.example: analytics.ga4'],
    ['security.score as a string', (s) => { s.security.score = 'high'; }, 'a.example: security.score'],
  ];
  for (const [name, change, note] of cases) {
    let r: DiffReport | undefined;
    assert.doesNotThrow(() => { r = diff(full(), mutated(change)); }, name);
    assert.deepEqual(cmp(r!).skipped, [note], name);
    assert.deepEqual(details(r!), [], `${name}: nothing else changed, so nothing is reported`);
  }
});

test('a route with one malformed field is skipped whole: what was already found on it is taken back', () => {
  const r = diff(full(), mutated((s) => { s.pageAudits[0].title = 'Changed'; s.pageAudits[0].seoIssues = 'x'; }));
  assert.deepEqual(cmp(r).skipped, ['a.example: pageAudits /contact/']);
  assert.deepEqual(details(r), []);
});

// ── (4) a side that did not scan a section is not a removal ──────────

/** What `scan --only dns -j` writes: the dns section, nothing else, an empty identifier list. */
const dnsOnly = (): Loose => mutated((s) => {
  for (const k of ['http', 'tls', 'whois', 'html', 'analytics', 'assets', 'robots', 'content', 'security', 'seo', 'tech']) s[k] = null;
  delete s.pageAudits;
  s.exposedIdentifiers = [];
});

test('a full scan against a dns-only scan: no removals, the sections that were not scanned are named', () => {
  const a = mutated((s) => { s.isNoindex = true; s.content.adultScore = 50; });
  const r = diff(a, dnsOnly());
  assert.deepEqual(details(r), [], 'no removed id, no removed identifier, no route removed, no noindex or adult-score change');
  assert.deepEqual(cmp(r).notCompared, ['a.example: http, tls, whois, html, analytics, assets, robots, content, security, seo, tech, pageAudits (absent in the second file)']);
  assert.deepEqual(r.summary, { added: 0, removed: 0, changed: 0 });
  // The other way round, and the dns section itself is still compared.
  const back = diff(dnsOnly(), mutated((s) => { s.dns.a = ['192.0.2.77']; }));
  assert.deepEqual([...details(back)].sort(), ['a.example: new A record: 192.0.2.77', 'a.example: removed A record: 192.0.2.10']);
  assert.deepEqual(cmp(back).notCompared, ['a.example: http, tls, whois, html, analytics, assets, robots, content, security, seo, tech, pageAudits (absent in the first file)']);
});

test('peep diff text: sections that were not compared are printed, and the result is not "No differences found."', async () => {
  const { out } = await runDiff(full(), dnsOnly());
  assert.ok(out.includes('not compared: a.example: http, tls, whois, html, analytics, assets, robots, content, security, seo, tech, pageAudits (absent in the second file)'), out);
  assert.ok(out.includes('No differences in the compared fields — 1 not compared.'), out);
  assert.doesNotMatch(out, /No differences found\./);
  // Guard: two files with the same sections keep the old line.
  assert.match((await runDiff(full(), full())).out, /No differences found\./);
});

// ── (5) unknown input is refused; correlation needs both sides ───────

test('peep diff refuses a JSON file that is no peep output with a usage error naming the file', async () => {
  for (const bad of [{}, { hello: 'world' }, [1, 2], 'null', '42', { results: [{}] }, { scans: [{ nodomain: true }] }]) {
    const r = await runDiff(full(), bad);
    assert.ok(r.thrown instanceof UsageError, `${JSON.stringify(bad)} must be a UsageError, got exit ${r.code} / ${String(r.thrown)}`);
    assert.match((r.thrown as Error).message, /b\.json: not a peep JSON file/);
    assert.doesNotMatch(r.out, /New domain: undefined/);
  }
  // Broken JSON is a usage error too (owner call of 2026-12-25; exit 1 before 0.9.0).
  const broken = await runDiff(full(), '{"domain": "a.exam');
  assert.ok(broken.thrown instanceof UsageError);
  assert.match((broken.thrown as Error).message, /b\.json is not a JSON file: /);
});

test('peep diff reads every shape peep writes, check -j included', async () => {
  const changed = mutated((s) => { s.html.title = 'Changed'; });
  const shapes: unknown[] = [
    changed,                                                                  // scan -j, one domain
    [changed],                                                                // bare array
    { results: [changed], findings: [] },                                     // scan -j, several domains
    { results: [changed], check: { results: [], rollup: [] }, findings: [] }, // fleet -j
    { scans: [changed], correlation: correlation([]) },                       // report --out x.json
    { domain: D, passed: false, failures: ['x'], notes: [], scanResult: changed }, // check -j
  ];
  for (const shape of shapes) {
    const r = await runDiff(full(), shape);
    assert.equal(r.thrown, undefined, JSON.stringify(shape).slice(0, 60));
    assert.ok(r.out.includes('a.example: title "Home" → "Changed"'), `${JSON.stringify(shape).slice(0, 60)}\n${r.out}`);
  }
});

test('correlation findings are compared only when both inputs carry an evaluated correlation', () => {
  const scanFile = { scans: [full() as unknown as ScanResult] };
  const reportFile = { scans: [full() as unknown as ScanResult], correlation: correlation([finding('SHARED GA4 ID: G-1'), finding('SHARED GA4 ID: G-2')]) };
  // scan vs report: the report's findings are not "new"
  const r = buildDiff(scanFile, reportFile, 'a.json', 'b.json');
  assert.deepEqual(details(r), []);
  assert.deepEqual(cmp(r).notCompared, ['correlation findings (absent in the first file)']);
  assert.deepEqual(cmp(buildDiff(reportFile, scanFile, 'a.json', 'b.json')).notCompared, ['correlation findings (absent in the second file)']);
  // a skipped correlation (single site; 0.8.0 writes score null and no matrix) compared nothing
  const skippedReport = { scans: [full() as unknown as ScanResult], correlation: correlation([], { skipped: 'single domain — correlation skipped (need ≥ 2 domains)', score: null, matrix: undefined }) };
  const s = buildDiff(skippedReport, reportFile, 'a.json', 'b.json');
  assert.deepEqual(details(s), []);
  assert.deepEqual(cmp(s).notCompared, ['correlation findings (correlation skipped in the first file)']);
  // both evaluated: compared as before, and counted as added / removed
  const both = buildDiff(reportFile, { scans: reportFile.scans, correlation: correlation([finding('SHARED GA4 ID: G-2'), finding('SHARED GA4 ID: G-3')]) }, 'a.json', 'b.json');
  assert.deepEqual([...details(both)].sort(), ['NEW: [CRITICAL] SHARED GA4 ID: G-3 (a.example, b.example)', 'RESOLVED: [CRITICAL] SHARED GA4 ID: G-1 (a.example, b.example)']);
  assert.deepEqual(cmp(both).notCompared, []);
  // findings of the wrong shape are skipped with a note
  const bad = buildDiff(reportFile, { scans: reportFile.scans, correlation: correlation('x') }, 'a.json', 'b.json');
  assert.deepEqual(details(bad), []);
  assert.deepEqual(cmp(bad).skipped, ['correlation: findings']);
});

// ── (6) summary wording ──────────────────────────────────────────────

test('summary: a new or removed id, token or list entry counts as added / removed, not as changed', async () => {
  const b = mutated((s) => { s.analytics.gtm = ['GTM-X1']; s.analytics.clarity = ['cl1']; s.analytics.other.push({ name: 'Hotjar', id: '77' }); s.analytics.ga4 = []; s.http.statusCode = 404; });
  const r = diff(full(), b);
  assert.deepEqual([...details(r)].sort(), [
    'a.example: HTTP status 200 → 404',
    'a.example: new Clarity ID: cl1',
    'a.example: new GTM ID: GTM-X1',
    'a.example: new third-party ID: Hotjar: 77',
    'a.example: removed GA4 ID: G-AAAA000001',
  ]);
  assert.deepEqual(r.summary, { added: 3, removed: 1, changed: 1 });
  assert.match((await runDiff(full(), b)).out, /5 change\(s\): \+3 added, -1 removed, ~1 changed/);
});

test('footer: names the compared groups, the same for one site or three; -j carries compared.groups', async () => {
  const one = await runDiff(full(), full());
  assert.doesNotMatch(one.out, /compared \d+ field\(s\)/);
  const footer = one.out.split('\n').find((l) => l.includes('compared:'));
  assert.equal(footer?.trim(), `compared: index state, content, analytics ids, verification tokens, email auth, scores, SEO checks, security checks, page, identity, http, headers, dns, whois, tls, robots, assets, tech, routes — ignored ${VOLATILE_FIELDS.length} volatile (${VOLATILE_FIELDS.join(', ')})`);
  const three = () => ['a', 'b', 'c'].map((n) => ({ ...full(), domain: `${n}.example` }));
  const many = await runDiff(three(), three());
  assert.equal(many.out.split('\n').find((l) => l.includes('compared:')), footer, 'the footer does not grow with the number of sites');
  const json = JSON.parse((await runDiff(full(), full(), { format: 'json' })).out) as DiffReport;
  assert.deepEqual(cmp(json).groups?.slice(0, 3), ['index state', 'content', 'analytics ids']);
  assert.equal(typeof cmp(json).fields, 'number', 'compared.fields stays for old consumers');
  assert.deepEqual(cmp(json).notCompared, []);
  // Two files with no domain in common compared nothing, and say so.
  const disjoint = await runDiff(full(), { ...full(), domain: 'z.example' });
  assert.match(disjoint.out, /compared: nothing — ignored/);
});

// ── control ──────────────────────────────────────────────────────────

test('control: two identical full snapshots diff clean, nothing skipped, nothing left out', () => {
  const r = diff(full(), full());
  assert.deepEqual(details(r), []);
  assert.deepEqual(cmp(r).skipped, []);
  assert.deepEqual(cmp(r).notCompared, []);
  assert.deepEqual(r.summary, { added: 0, removed: 0, changed: 0 });
});
