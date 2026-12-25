// Round 2026-12-25b, integration pass: fixes that cross two lanes. Pure fixtures on *.example, no network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cookieRow } from '../src/scanners/security-rows.js';
import { extractJsonLdShapes } from '../src/correlation/shapes.js';
import { computeCorrelation } from '../src/correlation/matrix.js';
import { evaluateCheck } from '../src/commands/check.js';
import { scanHtml } from '../src/scanners/html.js';
import { scanDns, type DnsClient } from '../src/scanners/dns.js';
import { parseHeadersFile } from '../src/headers-file.js';
import type { CorrelationFinding, ScanResult } from '../src/types.js';

function scan(domain: string, over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}
let seq = 0;
const html = (over: Record<string, unknown> = {}): ScanResult['html'] => {
  seq++;
  return {
    title: null, metaGenerator: null, twitterCards: {}, ogTags: {}, canonicalUrl: null,
    headStructureHash: `head-${seq}`, bodyStructureHash: `body-${seq}`, inlineScriptHashes: [], inlineStyleHashes: [],
    comments: [], jsonLd: [], formEndpoints: [], emails: [], ...over,
  } as unknown as ScanResult['html'];
};
const assets = (js: Array<{ url: string; hash: string }>): ScanResult['assets'] =>
  ({ faviconHash: null, cssHashes: [], jsHashes: js, fontFamilies: [], fontSources: [], imageCount: 0, ogImages: [] }) as unknown as ScanResult['assets'];
const ofType = (findings: CorrelationFinding[], type: string) => findings.filter((f) => f.type === type);
const TWO_CLUSTERS = { 'clean-1': ['a.example'], 'clean-2': ['b.example'] };

test('cookies: a missing SameSite alone is an info row, with any other problem it is a warning', () => {
  const only = cookieRow(['theme=dark; Secure', 'lang=en; Secure'], true)!;
  assert.deepEqual([only.rating, only.info], ['good', true]);
  assert.equal(only.detail, 'theme: no SameSite; lang: no SameSite — browsers default to Lax');
  const mixed = cookieRow(['theme=dark; Secure', 'sid=1; Secure; SameSite=Lax'], true)!;
  assert.deepEqual([mixed.rating, mixed.info], ['warning', undefined]);
  assert.equal(mixed.detail, 'sid: no HttpOnly; theme: no SameSite'.split('; ').reverse().join('; '));
});

const ld = (address: Record<string, string>) =>
  `<script type="application/ld+json">${JSON.stringify({ '@type': 'Person', name: 'N', address: { '@type': 'PostalAddress', ...address } })}</script>`;

test('postal address: a city and country alone is a low finding, a street is a medium one', () => {
  const city = extractJsonLdShapes(ld({ addressLocality: 'Berlin', addressCountry: 'DE' }));
  assert.deepEqual([city[0].addresses, city[0].coarseAddresses], [undefined, ['Berlin, DE']]);
  const street = extractJsonLdShapes(ld({ streetAddress: 'Musterweg 1', addressLocality: 'Berlin', addressCountry: 'DE' }));
  assert.deepEqual([street[0].addresses, street[0].coarseAddresses], [['Musterweg 1, Berlin, DE'], undefined]);

  const pair = (shapes: typeof city) => computeCorrelation(
    [scan('a.example', { html: html({ jsonLdShapes: shapes }) }), scan('b.example', { html: html({ jsonLdShapes: shapes }) })],
    TWO_CLUSTERS,
  );
  const coarse = ofType(pair(city).findings, 'shared-postal-address');
  assert.deepEqual(coarse.map((f) => f.severity), ['low']);
  assert.match(coarse[0].detail, /^Shared city and country in JSON-LD: Berlin, DE$/);
  const precise = ofType(pair(street).findings, 'shared-postal-address');
  assert.deepEqual(precise.map((f) => f.severity), ['medium']);
  assert.match(precise[0].detail, /^Shared postal address in JSON-LD: Musterweg 1, Berlin, DE$/);
  // a city on one site and the same city with a street on the other is no match at all
  const mixed = computeCorrelation(
    [scan('a.example', { html: html({ jsonLdShapes: city }) }), scan('b.example', { html: html({ jsonLdShapes: street }) })],
    TWO_CLUSTERS,
  );
  assert.deepEqual(ofType(mixed.findings, 'shared-postal-address'), []);
});

test('host-injected scripts (/cdn-cgi/, /_vercel/insights/) are commodity, a shared build script is not', () => {
  const edge = (domain: string) => assets([
    { url: `https://${domain}/cdn-cgi/scripts/5c5dd728/cloudflare-static/email-decode.min.js`, hash: 'edge-1' },
    { url: `https://${domain}/cdn-cgi/challenge-platform/scripts/jsd/main.js`, hash: 'edge-2' },
    { url: `https://${domain}/_vercel/insights/script.js`, hash: 'edge-3' },
  ]);
  const { findings } = computeCorrelation([scan('a.example', { assets: edge('a.example') }), scan('b.example', { assets: edge('b.example') })], TWO_CLUSTERS);
  assert.deepEqual(ofType(findings, 'shared-js-hash'), [], 'the host serves these on every site it fronts');
  assert.deepEqual(ofType(findings, 'shared-js-path'), []);
  assert.equal(ofType(findings, 'shared-js-hash-cdn').length, 1);

  const build = (domain: string) => assets([{ url: `https://${domain}/_astro/app.js`, hash: 'build-1' }]);
  const own = computeCorrelation([scan('a.example', { assets: build('a.example') }), scan('b.example', { assets: build('b.example') })], TWO_CLUSTERS);
  assert.equal(ofType(own.findings, 'shared-js-hash').length, 1);
});

test('--require-email-auth fails on a platform host and names the platform, with no fix the owner cannot apply', async () => {
  const fail = (code: string) => Promise.reject(Object.assign(new Error(code), { code }));
  const client = {
    resolve4: () => Promise.resolve(['192.0.2.10']), resolve6: () => fail('ENOTFOUND'), resolveNs: () => fail('ENOTFOUND'),
    resolveCname: () => fail('ENOTFOUND'), resolveCaa: () => fail('ENOTFOUND'), resolveMx: () => fail('ENODATA'),
    resolveTxt: () => fail('ENOTFOUND'),
  } as unknown as DnsClient;
  const dns = await scanDns('shop.pages.dev', undefined, client);
  const result = evaluateCheck('shop.pages.dev', scan('shop.pages.dev', { dns }), {}, { clusterOverride: null, securityThreshold: 0, requireSecurityTxt: false, expectNoindex: false, requireEmailAuth: true });
  const email = result.failures.filter((f) => /^(SPF|DMARC) /.test(f));
  assert.equal(email.length, 2, result.failures.join(' | '));
  for (const line of email) {
    assert.match(line, /^(SPF|DMARC) missing — .*pages\.dev/);
    assert.doesNotMatch(line, /publish `|v=DMARC1/);
  }
});

test('_headers: what Cloudflare Pages would not honour is named, and "!Name" without a space removes nothing', () => {
  const parsed = parseHeadersFile([
    '/*', '  X-Frame-Options: DENY', '  !X-Powered-By', '  ! Server',
    'http://a.example/*', '  X-A: 1',
    'https://a.example:8443/*', '  X-B: 1',
    '/a/*/b/*', '  X-C: 1',
  ].join('\n'));
  assert.deepEqual(parsed.rules[0].unset, ['server']);
  assert.deepEqual(parsed.problems.map((p) => p.replace(/^line \d+:? /, '')), [
    'ignored: not a path, "Name: value" or "! Name"',
    'ignored with the headers under it: Cloudflare Pages needs an absolute rule to begin with https://',
    'ignored with the headers under it: Cloudflare Pages does not support a port in a rule',
    'ignored with the headers under it: more than one splat (*), Cloudflare Pages allows one per rule',
  ]);
  assert.equal(parsed.rules.length, 1, 'the three unsupported rules are dropped');
  const many = parseHeadersFile(Array.from({ length: 101 }, (_, i) => `/p${i}\n  X-N: ${i}`).join('\n'));
  assert.deepEqual(many.problems, ['1 rule(s) ignored, from /p100 on: Cloudflare Pages reads at most 100 rules']);
  assert.deepEqual(parseHeadersFile('/*\n  X-Frame-Options: DENY').problems, []);
  // an absolute rule in upper case is the same rule: a host name has no case, the path and a placeholder keep theirs
  const upper = parseHeadersFile('HTTPS://:Sub.A.Example/Docs/*\n  X-A: 1');
  assert.deepEqual([upper.problems, upper.rules[0]?.pattern], [[], 'https://:Sub.a.example/Docs/*']);
  assert.equal(upper.rules[0]?.regex.exec('https://x.a.example/Docs/a')?.groups?.Sub, 'x');
  assert.equal(upper.rules[0]?.regex.test('https://x.a.example/docs/a'), false);
});

test('two pages with no structure to hash (empty or placeholder pages) share no head or body structure', () => {
  const empty = () => scanHtml('<html><body>coming soon</body></html>');
  assert.equal(empty().bodyStructureHash, empty().bodyStructureHash);
  const { findings } = computeCorrelation([scan('a.example', { html: empty() }), scan('b.example', { html: empty() })], TWO_CLUSTERS);
  assert.deepEqual(findings.filter((f) => /structure/.test(f.type)).map((f) => f.type), []);
  const page = () => scanHtml('<html><head><title>t</title><meta charset="utf-8"></head><body><main class="m"><section id="s"></section></main></body></html>');
  const real = computeCorrelation([scan('a.example', { html: page() }), scan('b.example', { html: page() })], TWO_CLUSTERS);
  assert.deepEqual(real.findings.filter((f) => /structure/.test(f.type)).map((f) => f.type).sort(), ['shared-body-structure', 'shared-head-structure']);
});
