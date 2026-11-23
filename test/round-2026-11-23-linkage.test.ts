// Acceptance tests for plans/2026-11-23-linkage-signals.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports and fields exist; tests then fail at runtime.
// A test whose name ends in "(guard)" passes at HEAD and must keep passing.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { computeCorrelation } from '../src/correlation/matrix.js';
import * as scoringMod from '../src/correlation/scoring.js';
import * as utilsMod from '../src/utils.js';
import { scanAssets } from '../src/scanners/assets.js';
import type { CorrelationFinding, CorrelationReport, HttpResult, ScanResult, ScanningConfig } from '../src/types.js';

const { collectExposedIdentifiers, dmarcFixSuggestion, shortHash } = utilsMod;
type Identifier = { kind: string; value: string; source: string };
const formatExposedIdentifiers = (utilsMod as unknown as { formatExposedIdentifiers?: (ids: Identifier[]) => string }).formatExposedIdentifiers;
const buildReport = scoringMod.buildReport as unknown as (
  results: ScanResult[],
  findings: CorrelationFinding[],
  matrix: Record<string, Record<string, number>>,
  opts?: { assetsSkipped?: boolean },
) => CorrelationReport & { assetsSkipped?: boolean };
const { formatReportText } = scoringMod;

function scan(domain: string, over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}
type Entry = { url: string; hash: string; hashOf?: 'url' };
const assets = (js: Entry[], css: Entry[] = []): ScanResult['assets'] =>
  ({ faviconHash: null, faviconUrl: null, cssHashes: css, jsHashes: js, fontFamilies: [], fontSources: [], imageCount: 0, ogImages: [] }) as ScanResult['assets'];
const http = (headers: Record<string, string>): HttpResult => ({
  statusCode: 200, headers, serverHeader: null, poweredBy: null, contentType: null, timing: 0,
  redirectChain: [], setCookies: [], xRobotsTag: null, finalUrl: null, acceptLanguage: null,
}) as HttpResult;
const byType = (findings: CorrelationFinding[], type: string) => findings.find((f) => f.type === type);
const securityTxt = (contacts: string[]): ScanResult['robots'] =>
  ({ securityTxtSummary: { contacts, expires: null, expiresInDays: null, policy: null, hasSignature: false } }) as unknown as ScanResult['robots'];

async function serve(files: Record<string, string>): Promise<{ host: string; close: () => Promise<void> }> {
  const server = createServer((req, res) => {
    const body = files[req.url ?? ''];
    if (body === undefined) { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not found'); return; }
    res.writeHead(200, { 'content-type': (req.url ?? '').endsWith('.css') ? 'text/css' : 'application/javascript' });
    res.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    host: `127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }),
  };
}
const cfg = (over: Partial<ScanningConfig> = {}): ScanningConfig => ({
  concurrency: 1, timeout: 2000, userAgent: 'test', followRedirects: true, whoisEnabled: false, hashContent: true, scheme: 'http', ...over,
});

// ── (1) a shared asset path is a path finding, never a shared hash ──

test('matrix: a same-site URL hash is never a shared JS/CSS hash — the shared path is reported instead', () => {
  const js: Entry[] = [{ url: '/js/menu.js', hash: 'aaaaaaaaaaaa', hashOf: 'url' }];
  const css: Entry[] = [{ url: '/css/site.css', hash: 'bbbbbbbbbbbb', hashOf: 'url' }];
  const { findings, matrix } = computeCorrelation(
    [scan('a.example', { assets: assets(js, css) }), scan('b.example', { assets: assets(js, css) })], {});
  assert.equal(byType(findings, 'shared-js-hash'), undefined, 'a hash of the URL is not a content hash');
  assert.equal(byType(findings, 'shared-css-hash'), undefined, 'a hash of the URL is not a content hash');
  const jsPath = byType(findings, 'shared-js-path');
  assert.ok(jsPath, 'expected shared-js-path');
  assert.equal(jsPath.severity, 'medium');
  assert.equal(jsPath.detail, '1 shared first-party JS path(s): /js/menu.js');
  const cssPath = byType(findings, 'shared-css-path');
  assert.ok(cssPath, 'expected shared-css-path');
  assert.equal(cssPath.severity, 'medium');
  assert.equal(cssPath.detail, '1 shared first-party CSS path(s): /css/site.css');
  assert.equal(matrix['a.example']['b.example'], 5, 'JS path +3, CSS path +2');
});

test('matrix: same path, different content → shared-js-path, low in the same cluster, query string and own host ignored', () => {
  const a = scan('a.example', { assets: assets([{ url: '/js/menu.js?v=1', hash: '111111111111' }]) });
  const b = scan('b.example', { assets: assets([{ url: 'https://b.example/js/menu.js?v=2', hash: '222222222222' }]) });
  const { findings } = computeCorrelation([a, b], { c1: ['a.example', 'b.example'] });
  assert.equal(byType(findings, 'shared-js-hash'), undefined);
  const p = byType(findings, 'shared-js-path');
  assert.ok(p, 'expected shared-js-path');
  assert.equal(p.severity, 'low');
  assert.equal(p.detail, '1 shared first-party JS path(s): /js/menu.js');
});

test('matrix: same path and same content hash → shared-js-hash only, the path is not scored twice (guard)', () => {
  const js: Entry[] = [{ url: '/js/app.js', hash: 'cccccccccccc' }];
  const { findings } = computeCorrelation(
    [scan('a.example', { assets: assets(js) }), scan('b.example', { assets: assets(js) })], {});
  assert.equal(byType(findings, 'shared-js-hash')?.severity, 'high');
  assert.equal(byType(findings, 'shared-js-path'), undefined, 'one fact, one finding');
});

test('matrix: an off-site script hashed by URL still counts as a shared hash (guard)', () => {
  const js: Entry[] = [
    { url: 'https://cdn.jsdelivr.net/npm/lib@1.0.0/dist/lib.min.js', hash: 'dddddddddddd', hashOf: 'url' },
    { url: 'https://widgets.vendor.example/embed.js', hash: 'eeeeeeeeeeee', hashOf: 'url' },
  ];
  const { findings } = computeCorrelation(
    [scan('a.example', { assets: assets(js) }), scan('b.example', { assets: assets(js) })], {});
  assert.ok(byType(findings, 'shared-js-hash-cdn'), 'the same CDN URL is the same file');
  assert.ok(byType(findings, 'shared-js-hash'), 'the same off-site URL is the same file');
  assert.equal(byType(findings, 'shared-js-path'), undefined, 'off-site URLs are not same-site paths');
});

test('scanAssets: a fetched file keeps a plain content hash, a file that cannot be fetched is marked hashOf "url"', async () => {
  const site = await serve({ '/css/site.css': 'body{color:red}', '/js/menu.js': 'console.log(1)' });
  try {
    const page = '<link rel="stylesheet" href="/css/site.css"><script src="/js/menu.js"></script><script src="/js/missing.js"></script>';
    const r = await scanAssets(site.host, page, cfg());
    const js = r.jsHashes as Entry[];
    assert.deepEqual(js.find((j) => j.url === '/js/menu.js'), { url: '/js/menu.js', hash: shortHash('console.log(1)') });
    assert.deepEqual(js.find((j) => j.url === '/js/missing.js'), { url: '/js/missing.js', hash: shortHash('/js/missing.js'), hashOf: 'url' });
    assert.deepEqual(r.cssHashes, [{ url: '/css/site.css', hash: shortHash('body{color:red}') }]);
  } finally {
    await site.close();
  }
});

test('loopback: two sites, same paths, different bytes, content hashing off → no shared hash, two shared paths', async () => {
  const a = await serve({ '/css/site.css': 'body{color:red}', '/js/menu.js': 'console.log("a")' });
  const b = await serve({ '/css/site.css': 'body{color:blue}', '/js/menu.js': 'console.log("b")' });
  try {
    const page = '<link rel="stylesheet" href="/css/site.css"><script src="/js/menu.js"></script>';
    const ra = await scanAssets(a.host, page, cfg({ hashContent: false }));
    const rb = await scanAssets(b.host, page, cfg({ hashContent: false }));
    for (const e of [...ra.jsHashes, ...ra.cssHashes, ...rb.jsHashes, ...rb.cssHashes] as Entry[]) {
      assert.equal(e.hashOf, 'url', `${e.url} is hashed by URL when content hashing is off`);
    }
    const { findings } = computeCorrelation([scan(a.host, { assets: ra }), scan(b.host, { assets: rb })], {});
    assert.deepEqual(findings.map((f) => f.type).sort(), ['shared-css-path', 'shared-js-path']);
  } finally {
    await a.close();
    await b.close();
  }
});

// ── (2) --skip-assets is said under the score ──

test('report: skipped assets are named under the isolation score and carried in JSON', () => {
  const results = [scan('a.example'), scan('b.example')];
  const { findings, matrix } = computeCorrelation(results, {});
  const skipped = buildReport(results, findings, matrix, { assetsSkipped: true });
  assert.equal(skipped.assetsSkipped, true);
  const lines = formatReportText(skipped).split('\n');
  const i = lines.findIndex((l) => l.startsWith('Isolation score:'));
  assert.equal(lines[i + 1], '  assets skipped (--skip-assets) — favicon, CSS/JS and font signals not compared');
  const plain = buildReport(results, findings, matrix);
  assert.equal('assetsSkipped' in plain, false, 'omitted when assets were scanned');
  assert.doesNotMatch(formatReportText(plain), /assets skipped/);
});

// ── (3) shared security-header policy ──

const PP_A = 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()';
const PP_B = 'Camera=(),microphone=(),  geolocation=(), usb=(), payment=(), browsing-topics=()'; // case, spacing, order
const csp = (host: string, nonce: string) =>
  `default-src 'none'; script-src 'self' 'nonce-${nonce}' https://static.vendor.example; connect-src 'self' https://${host}; img-src 'self' data:; worker-src 'none'; upgrade-insecure-requests`;
const OTHER_CSP = "default-src 'self'; img-src *; script-src 'self' 'unsafe-inline'; style-src 'self'";
const TRIO = {
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-embedder-policy': 'credentialless',
  'cross-origin-resource-policy': 'same-origin',
};
const site = (domain: string, headers: Record<string, string>) => scan(domain, { http: http(headers) });

test('header policy: same Permissions-Policy, CSP skeleton and COOP/COEP/CORP on two sites → shared-header-policy (medium)', () => {
  const a = site('a.example', { 'permissions-policy': PP_A, 'content-security-policy': csp('a.example', 'r4nd0mA'), ...TRIO });
  const b = site('b.example', { 'permissions-policy': PP_B, 'content-security-policy': csp('b.example', 'r4nd0mB'), ...TRIO });
  const { findings, matrix } = computeCorrelation([a, b], {});
  const f = byType(findings, 'shared-header-policy');
  assert.ok(f, 'expected shared-header-policy');
  assert.equal(f.severity, 'medium');
  assert.equal(f.detail, 'Same security-header policy: Permissions-Policy (6 directives), CSP skeleton (6 directives), COOP/COEP/CORP (same-origin / credentialless / same-origin)');
  assert.equal(matrix['a.example']['b.example'], 12, '+4 per matching part');
});

test('header policy: the same policy inside one cluster is low', () => {
  const a = site('a.example', { 'permissions-policy': PP_A, 'content-security-policy': csp('a.example', 'r4nd0mA'), ...TRIO });
  const b = site('b.example', { 'permissions-policy': PP_A, 'content-security-policy': csp('b.example', 'r4nd0mB'), ...TRIO });
  const { findings } = computeCorrelation([a, b], { c1: ['a.example', 'b.example'] });
  assert.equal(byType(findings, 'shared-header-policy')?.severity, 'low');
});

test('header policy: two matching parts are enough, and a CSP that differs is not named', () => {
  const a = site('a.example', { 'permissions-policy': PP_A, 'content-security-policy': csp('a.example', 'r4nd0mA'), ...TRIO });
  const b = site('b.example', { 'permissions-policy': PP_A, 'content-security-policy': OTHER_CSP, ...TRIO });
  const { findings, matrix } = computeCorrelation([a, b], {});
  assert.equal(
    byType(findings, 'shared-header-policy')?.detail,
    'Same security-header policy: Permissions-Policy (6 directives), COOP/COEP/CORP (same-origin / credentialless / same-origin)',
  );
  assert.equal(matrix['a.example']['b.example'], 8);
});

test('header policy: one matching part, or parts below their minimum, do not fire (guard)', () => {
  // only the Permissions-Policy matches
  const onlyPp = computeCorrelation([
    site('a.example', { 'permissions-policy': PP_A, 'content-security-policy': csp('a.example', 'r4nd0mA') }),
    site('b.example', { 'permissions-policy': PP_A, 'content-security-policy': OTHER_CSP }),
  ], {});
  assert.equal(byType(onlyPp.findings, 'shared-header-policy'), undefined);
  // a short common preset: 3-directive Permissions-Policy, 1-directive CSP — only the trio counts
  const preset = { 'permissions-policy': 'camera=(), microphone=(), geolocation=()', 'content-security-policy': "default-src 'self'", ...TRIO };
  const short = computeCorrelation([site('a.example', preset), site('b.example', preset)], {});
  assert.equal(byType(short.findings, 'shared-header-policy'), undefined);
  // COEP missing: the trio is incomplete, the identical CSP alone is one part
  const noCoep = (host: string) => ({
    'content-security-policy': csp(host, 'r4nd0m'),
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
  });
  const partial = computeCorrelation([site('a.example', noCoep('a.example')), site('b.example', noCoep('b.example'))], {});
  assert.equal(byType(partial.findings, 'shared-header-policy'), undefined);
});

// ── (4) profile URLs and social handles are exposed identifiers ──

test('collectExposedIdentifiers: sameAs URLs, a security.txt Contact URL and twitter handles are identifiers', () => {
  const r = scan('example.com', {
    html: {
      jsonLd: [
        { type: 'ProfilePage', name: null, url: null, sameAs: [] },
        { type: 'Person', name: 'Jane Doe', url: null, sameAs: ['https://social.example/in/Jane-Doe', 'https://code.example/janedoe'] },
        { type: 'Organization', name: null, url: null, sameAs: ['https://code.example/janedoe'] },
      ],
      twitterCards: { 'twitter:card': 'summary', 'twitter:site': '@SiteHandle', 'twitter:creator': 'creatorhandle' },
      emails: [],
    } as unknown as ScanResult['html'],
    robots: securityTxt(['https://social.example/in/Jane-Doe', 'mailto:sec@example.com']),
  });
  assert.deepEqual(collectExposedIdentifiers(r), [
    { kind: 'email', value: 'sec@example.com', source: 'security.txt Contact' },
    { kind: 'profile', value: 'https://social.example/in/Jane-Doe', source: 'JSON-LD sameAs' },
    { kind: 'profile', value: 'https://code.example/janedoe', source: 'JSON-LD sameAs' },
    { kind: 'profile', value: 'https://social.example/in/Jane-Doe', source: 'security.txt Contact' },
    { kind: 'handle', value: '@sitehandle', source: 'twitter:site' },
    { kind: 'handle', value: '@creatorhandle', source: 'twitter:creator' },
  ]);
});

test('matrix: a profile or handle identifier shared by two sites adds no finding of its own (guard)', () => {
  const ids = [
    { kind: 'profile', value: 'https://social.example/in/jane-doe', source: 'JSON-LD sameAs' },
    { kind: 'handle', value: '@janedoe', source: 'twitter:site' },
  ] as unknown as ScanResult['exposedIdentifiers'];
  const { findings } = computeCorrelation(
    [scan('a.example', { exposedIdentifiers: ids }), scan('b.example', { exposedIdentifiers: ids })], {});
  assert.deepEqual(findings, [], 'sameAs and twitter:site are correlated from the html result, not from this list');
});

test('dmarcFixSuggestion never offers a Contact URL as the rua mailbox (guard)', () => {
  const r = scan('example.com', {
    dns: {
      a: [], aaaa: [], mx: [{ exchange: 'mx.example.com', priority: 10 }], txt: [], ns: [], cname: [],
      googleVerification: null, microsoftVerification: null, facebookVerification: null, spf: null, dmarc: null, caa: [],
    } as unknown as ScanResult['dns'],
    robots: securityTxt(['https://social.example/in/jane-doe']),
  });
  const fix = dmarcFixSuggestion('example.com', r);
  assert.ok(fix, 'a missing DMARC record has a fix line');
  assert.doesNotMatch(fix, /mailto:https?:/);
});

// ── (5) one identifier, its sources grouped ──

test('formatExposedIdentifiers: one value with its sources grouped, kinds in a fixed order', () => {
  assert.equal(typeof formatExposedIdentifiers, 'function', 'formatExposedIdentifiers is exported from src/utils.ts');
  assert.equal(
    formatExposedIdentifiers!([
      { kind: 'handle', value: '@janedoe', source: 'twitter:site' },
      { kind: 'email', value: 'reports@a.example', source: 'DNS DMARC rua' },
      { kind: 'email', value: 'reports@a.example', source: 'DNS DMARC ruf' },
      { kind: 'email', value: 'hello@a.example', source: 'HTML mailto' },
      { kind: 'profile', value: 'https://social.example/in/jane-doe', source: 'JSON-LD sameAs' },
      { kind: 'profile', value: 'https://social.example/in/jane-doe', source: 'security.txt Contact' },
      { kind: 'handle', value: '@janedoe', source: 'twitter:creator' },
    ]),
    'email reports@a.example (DNS DMARC rua, ruf), hello@a.example (HTML mailto); '
      + 'profile https://social.example/in/jane-doe (JSON-LD sameAs, security.txt Contact); '
      + 'handle @janedoe (twitter:site, twitter:creator)',
  );
  assert.equal(
    formatExposedIdentifiers!([{ kind: 'email', value: 'a@b.example', source: 'DNS DMARC rua' }]),
    'email a@b.example (DNS DMARC rua)',
  );
  assert.equal(
    formatExposedIdentifiers!([
      { kind: 'email', value: 'a@b.example', source: 'DNS DMARC rua' },
      { kind: 'email', value: 'a@b.example', source: 'security.txt Contact' },
    ]),
    'email a@b.example (DNS DMARC rua, security.txt Contact)',
    'sources with different prefixes are listed in full',
  );
});
