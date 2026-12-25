// Round 2026-12-25b, lane correlation. Pure fixtures use *.example; command tests use loopback servers only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../src/config.js';
import { FLAG_COMMANDS } from '../src/cli.js';
import { computeCorrelation } from '../src/correlation/matrix.js';
import { buildReport, formatReportText } from '../src/correlation/scoring.js';
import { extractJsonLdShapes, securityTxtShape } from '../src/correlation/shapes.js';
import { aliasLabel, cmdCorrelate, collapseRedirectAliases } from '../src/commands/correlate.js';
import { adultZeroWarning, cmdClassify } from '../src/commands/classify.js';
import { cmdReport } from '../src/commands/report.js';
import type { CorrelationFinding, CorrelationReport, PeepConfig, ScanResult } from '../src/types.js';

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
const httpRes = (over: Record<string, unknown> = {}): ScanResult['http'] =>
  ({ statusCode: 200, headers: {}, serverHeader: null, setCookies: [], redirectChain: [], finalUrl: null, ...over }) as unknown as ScanResult['http'];
const dns = (over: Record<string, unknown>): ScanResult['dns'] =>
  ({ a: [], aaaa: [], mx: [], txt: [], ns: [], cname: [], ...over }) as unknown as ScanResult['dns'];
const tls = (issuer: string): ScanResult['tls'] => ({ issuer, san: [] }) as unknown as ScanResult['tls'];
const adult = (isAdult: boolean, adultScore = isAdult ? 80 : 0): ScanResult['content'] =>
  ({ isAdult, adultScore, signals: [], affiliateLinks: [], adNetworks: [], contentRating: null });
const byType = (findings: CorrelationFinding[], type: string) => findings.find((f) => f.type === type);
const reportOf = (results: ScanResult[], clusters: Record<string, string[]> = {}, verbose = false): CorrelationReport => {
  const { findings, matrix, alsoCounted } = computeCorrelation(results, clusters, { verbose });
  return buildReport(results, findings, matrix, { alsoCounted });
};
const ONE = { 'clean-1': ['a.example', 'b.example'] };

// ── (1) similarity without a finding ─────────────────────────────────

test('alsoCounted: every increment without a finding is named, and adds up with the findings to the matrix value', () => {
  const mk = (d: string) => scan(d, {
    dns: dns({ ns: ['ns1.dns.example'] }), tls: tls('Fixture CA'), http: httpRes({ serverHeader: 'nginx' }),
    whois: { registrar: 'Fixture Registrar', createdDate: null, registrantOrg: null } as unknown as ScanResult['whois'],
    html: html({ headStructureHash: 'feedfacecafe' }),
  });
  const r = reportOf([mk('a.example'), mk('b.example')], ONE);
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.alsoCounted, [{
    domains: ['a.example', 'b.example'],
    signals: [
      { signal: 'nameservers ns1.dns.example', points: 2 },
      { signal: 'TLS issuer Fixture CA', points: 1 },
      { signal: 'registrar Fixture Registrar', points: 3 },
      { signal: '<head> structure feedfacecafe', points: 1 },
      { signal: 'server header nginx', points: 2 },
    ],
  }]);
  assert.equal(r.matrix['a.example']['b.example'], 9);
  const verbose = formatReportText(r, { verbose: true });
  assert.ok(verbose.includes('  a.example ↔ b.example\n    also counted: nameservers ns1.dns.example (+2)\n'), verbose);
  assert.ok(!formatReportText(r).includes('also counted'), 'the plain text is unchanged');
});

test('alsoCounted: an increment that has a finding is not listed twice; a pair with nothing extra has no entry', () => {
  const mk = (d: string) => scan(d, { dns: dns({ ns: ['ns1.dns.example'] }) });
  const r = reportOf([mk('a.example'), mk('b.example')]);
  assert.ok(byType(r.findings, 'shared-nameservers'));
  assert.equal('alsoCounted' in r, false);
});

// ── (2) hashes on path findings under -v ─────────────────────────────

type Entry = { url: string; hash: string; hashOf?: 'url' };
const assets = (js: Entry[], css: Entry[] = []): ScanResult['assets'] =>
  ({ faviconHash: null, faviconUrl: null, cssHashes: css, jsHashes: js, fontFamilies: [], fontSources: [], imageCount: 0, ogImages: [] });

test('-v path findings: both hashes when bytes were hashed, "bytes not compared" when they were not, never a shared hash', () => {
  const a = scan('a.example', { assets: assets([{ url: '/js/m.js', hash: '111111111111' }], [{ url: '/s.css', hash: 'aaaaaaaaaaaa', hashOf: 'url' }]) });
  const b = scan('b.example', { assets: assets([{ url: '/js/m.js', hash: '222222222222' }], [{ url: '/s.css', hash: 'aaaaaaaaaaaa', hashOf: 'url' }]) });
  const { findings } = computeCorrelation([a, b], {}, { verbose: true });
  assert.equal(byType(findings, 'shared-js-path')?.detail, '1 shared first-party JS path(s): /js/m.js (111111111111 ≠ 222222222222)');
  assert.equal(byType(findings, 'shared-css-path')?.detail, '1 shared first-party CSS path(s): /s.css (bytes not compared)');
  assert.equal(byType(findings, 'shared-css-hash'), undefined);
  assert.equal(byType(computeCorrelation([a, b], {}).findings, 'shared-js-path')?.detail, '1 shared first-party JS path(s): /js/m.js');
});

test('-v path findings with a different hash per site still roll up to one line', () => {
  const three = ['a', 'b', 'c'].map((n, i) => scan(`${n}.example`, { assets: assets([{ url: '/js/m.js', hash: String(i).repeat(12) }]) }));
  const text = formatReportText(reportOf(three, {}, true), { verbose: true });
  assert.equal(text.split('[shared-js-path]').length - 1, 1, text);
  assert.ok(text.includes('collapsed from 3 pairs'), text);
});

// ── (3) security.txt shape ───────────────────────────────────────────

const secTxt = (over: Partial<{ contact: string; lang: string }> = {}) =>
  `# comment: skipped\nContact: ${over.contact ?? 'https://www.linkedin.com/in/one'}\nExpires: 2027-01-01T00:00:00Z\nPreferred-Languages: ${over.lang ?? 'en, de'}\n`;
const withTxt = (d: string, text: string, over: Partial<ScanResult> = {}) =>
  scan(d, { robots: { securityTxt: text, sitemapUrls: [], adsTxtPubIds: [], affiliateRedirectPaths: [] } as unknown as ScanResult['robots'], ...over });

test('shared-securitytxt-shape: same fields, same contact host and prefix, same languages → LOW', () => {
  const { findings, matrix } = computeCorrelation([
    withTxt('a.example', secTxt()), withTxt('b.example', secTxt({ contact: 'https://linkedin.com/in/two', lang: 'en,de' })),
  ], {});
  const f = byType(findings, 'shared-securitytxt-shape');
  assert.equal(f?.severity, 'low');
  assert.equal(f?.detail, 'Same security.txt shape: fields contact, expires, preferred-languages; Contact linkedin.com/in; Preferred-Languages en,de');
  assert.equal(matrix['a.example']['b.example'], 2);
});

test('shared-securitytxt-shape: silent on another host, prefix, language or order, and on a commodity file', () => {
  const none = (x: string, y: string) =>
    assert.equal(byType(computeCorrelation([withTxt('a.example', x), withTxt('b.example', y)], {}).findings, 'shared-securitytxt-shape'), undefined, `${x}\n--\n${y}`);
  none(secTxt(), secTxt({ contact: 'https://github.com/in/two' }));
  none(secTxt(), secTxt({ contact: 'https://linkedin.com/company/two' }));
  none(secTxt(), secTxt({ lang: 'en' }));
  none(secTxt(), secTxt({ contact: 'https://linkedin.com/in/two' }).split('\n').reverse().join('\n'));
  none('Contact: https://linkedin.com/in/one', 'Contact: https://linkedin.com/in/two');
  none('Contact: mailto:x@a.example\nExpires: 2027-01-01T00:00:00Z', 'Contact: mailto:y@b.example\nExpires: 2027-02-01T00:00:00Z');
  assert.equal(securityTxtShape(null, 'a.example'), null);
});

test('shared-securitytxt-shape: not beside shared-profile or shared-contact-email for the same pair', () => {
  const same = 'https://linkedin.com/in/one';
  for (const id of [
    { kind: 'profile' as const, value: same, source: 'security.txt Contact' },
    { kind: 'email' as const, value: 'x@mail.example', source: 'HTML page' },
  ]) {
    const { findings } = computeCorrelation([
      withTxt('a.example', secTxt(), { exposedIdentifiers: [id] }),
      withTxt('b.example', secTxt({ contact: 'https://linkedin.com/in/two' }), { exposedIdentifiers: [id] }),
    ], {});
    assert.deepEqual(findings.map((f) => f.type), [id.kind === 'profile' ? 'shared-profile' : 'shared-contact-email']);
  }
});

// ── (4) JSON-LD shape and postal address ─────────────────────────────

const ld = (data: unknown, attrs = '') => `<script type="application/ld+json"${attrs}>${JSON.stringify(data)}</script>`;
const personLd = (n: string, address?: unknown) => ld({
  '@context': 'https://schema.org', '@type': 'Person', '@id': `https://${n}.example/#person`, name: n, url: `https://${n}.example/`,
  jobTitle: n, image: `/${n}.jpg`, knowsAbout: [n], ...(address ? { address } : {}),
});
const withLd = (d: string, markup: string) => scan(d, { html: html({ jsonLdShapes: extractJsonLdShapes(markup) }) });
const ADDRESS = { '@type': 'PostalAddress', streetAddress: 'Musterweg 1', postalCode: '10115', addressLocality: 'Berlin', addressCountry: 'DE' };

test('shared-jsonld-shape: the same key paths and @id fragments with different values → LOW', () => {
  const { findings } = computeCorrelation([withLd('a.example', personLd('a')), withLd('b.example', personLd('b'))], {});
  assert.deepEqual(findings.map((f) => [f.type, f.severity]), [['shared-jsonld-shape', 'low']]);
  assert.equal(findings[0].detail, 'Same JSON-LD shape: Person (#person, 7 key paths)');
});

test('shared-jsonld-shape: silent on a commodity item, a plugin block, other keys or another fragment', () => {
  const none = (x: string, y: string) =>
    assert.deepEqual(computeCorrelation([withLd('a.example', x), withLd('b.example', y)], {}).findings, [], x);
  const plain = ld({ '@type': 'Organization', name: 'x', url: 'https://x.example/' });
  none(plain, plain);
  const search = ld({ '@type': 'WebSite', url: '/', potentialAction: { '@type': 'SearchAction', target: 'x', 'query-input': 'y' }, inLanguage: 'en' });
  none(search, search);
  const yoast = ld({ '@graph': [{ '@type': 'WebPage', datePublished: 'x', dateModified: 'y', inLanguage: 'en' }] }, ' class="yoast-schema-graph"');
  none(yoast, yoast);
  none(personLd('a'), personLd('b').replace('#person', '#me'));
  none(personLd('a'), personLd('b').replace('"jobTitle"', '"email"'));
  assert.deepEqual(extractJsonLdShapes('<script type="application/ld+json">{broken</script>'), []);
});

test('shared-postal-address: an exact match is MEDIUM on its own; a venue or another street is not one; no country is needed', () => {
  const pair = (x: unknown, y: unknown) => computeCorrelation([withLd('a.example', personLd('a', x)), withLd('b.example', personLd('b', y))], {}).findings;
  const f = byType(pair(ADDRESS, { ...ADDRESS, addressLocality: ' berlin ', addressCountry: { '@type': 'Country', name: 'DE' } }), 'shared-postal-address');
  assert.equal(f?.severity, 'medium');
  assert.equal(f?.detail, 'Shared postal address in JSON-LD: Musterweg 1, 10115, Berlin, DE');
  assert.equal(byType(pair(ADDRESS, { ...ADDRESS, streetAddress: 'Musterweg 2' }), 'shared-postal-address'), undefined);
  const { addressCountry: _, ...noCountry } = ADDRESS;
  assert.equal(byType(pair(noCountry, noCountry), 'shared-postal-address')?.severity, 'medium');
  const event = ld({ '@type': 'Event', name: 'x', location: { '@type': 'Place', address: ADDRESS } });
  assert.equal(byType(computeCorrelation([withLd('a.example', event), withLd('b.example', event)], {}).findings, 'shared-postal-address'), undefined);
});

// ── (5) canonical alias ──────────────────────────────────────────────

const canon = (d: string, canonicalUrl: string | null, over: Partial<ScanResult> = {}, path = '/') =>
  scan(d, { http: httpRes({ finalUrl: `https://${d}${path}` }), html: html({ canonicalUrl }), ...over });
const PREVIEW = 'shop.pages.example';

test('collapseRedirectAliases: a preview host folds into the scanned host its canonical names, via "canonical"', () => {
  const prod = canon('shop.example', 'https://shop.example/');
  const { kept, aliases } = collapseRedirectAliases([canon(PREVIEW, 'https://shop.example/'), prod], { 'clean-1': ['shop.example'] });
  assert.deepEqual(kept.map((r) => r.domain), ['shop.example']);
  assert.deepEqual(aliases, [{ from: PREVIEW, to: 'shop.example', via: 'canonical' }]);
  assert.equal(aliasLabel(aliases[0]), 'alias (canonical)');
  assert.equal(aliasLabel({}), 'same site');
  // canonical → www → (redirect) apex: the alias names the host that is kept
  const www = scan('www.shop.example', { http: httpRes({ finalUrl: 'https://shop.example/' }) });
  const chain = collapseRedirectAliases([canon(PREVIEW, 'https://www.shop.example/'), www, prod]);
  assert.deepEqual(chain.aliases, [{ from: PREVIEW, to: 'shop.example', via: 'canonical' }, { from: 'www.shop.example', to: 'shop.example' }]);
});

test('collapseRedirectAliases: a canonical that proves nothing, or would hide a link, does not fold', () => {
  const prod = canon('shop.example', 'https://shop.example/');
  const stays = (r: ScanResult, target = prod, clusters: Record<string, string[]> = {}) =>
    assert.equal(collapseRedirectAliases([r, target], clusters).kept.length, 2, JSON.stringify(r.html?.canonicalUrl));
  stays(canon(PREVIEW, 'https://other.example/'));
  stays(canon(PREVIEW, '/'));
  stays(canon(PREVIEW, 'https://shop.example/some/article'));
  stays(canon(PREVIEW, 'https://shop.example/', { html: html({ canonicalUrl: 'https://shop.example/', canonicalUrls: ['https://shop.example/', 'https://x.example/'] }) }));
  stays(canon(PREVIEW, 'https://shop.example/', { http: httpRes({ statusCode: 503 }) }));
  stays(canon(PREVIEW, 'https://shop.example/'), canon('shop.example', `https://${PREVIEW}/`));
  stays(canon(PREVIEW, 'https://shop.example/'), prod, { 'clean-1': [PREVIEW], 'adult-1': ['shop.example'] });
  stays(canon(PREVIEW, 'https://shop.example/', { content: adult(true) }), canon('shop.example', null, { content: adult(false) }));
});

// ── (7) clean↔adult ──────────────────────────────────────────────────

test('clean↔adult: every finding of the pair goes one step up, is marked, and costs the raised penalty', () => {
  const two = ['a.example', 'b.example'].map((d) => scan(d, { dns: dns({ a: ['192.0.2.1'], mx: [{ exchange: 'mx.mail.example', priority: 1 }] }) }));
  const raised = reportOf(two, { 'clean-1': ['a.example'], 'adult-1': ['b.example'] });
  assert.deepEqual(raised.findings.map((f) => [f.type, f.severity, f.raisedFrom, f.cleanAdult]),
    [['shared-ip', 'critical', 'high', true], ['shared-mx', 'high', 'medium', true]]);
  assert.equal(raised.score, 71, '25 (critical) + 4 (commodity high)');
  assert.ok(formatReportText(raised).includes('[shared-ip] Shared IP address across clusters: 192.0.2.1 (clean↔adult: b.example is in adult-1; a.example is in clean-1) — raised from high'));
  // a site in no cluster counts as clean
  assert.equal(byType(reportOf(two, { 'adult-1': ['b.example'] }).findings, 'shared-ip')?.severity, 'critical');
});

test('clean↔adult: two clean clusters, two adult sites and a fleet without clusters are not raised', () => {
  const two = ['a.example', 'b.example'].map((d) => scan(d, { dns: dns({ a: ['192.0.2.1'], mx: [{ exchange: 'mx.mail.example', priority: 1 }] }) }));
  for (const clusters of [{}, { 'clean-1': ['a.example'], 'clean-2': ['b.example'] }, { 'adult-1': ['a.example'], 'adult-2': ['b.example'] }] as Array<Record<string, string[]>>) {
    const r = reportOf(two, clusters);
    assert.equal(byType(r.findings, 'shared-ip')?.severity, 'high');
    assert.ok(r.findings.every((f) => !('cleanAdult' in f) && !('raisedFrom' in f)));
    assert.equal(r.score, 88);
    assert.ok(!formatReportText(r).includes('clean↔adult'));
  }
});

test('clean↔adult: raised pairs keep their own line when commodity pairs roll up; a critical finding is only marked', () => {
  const four = ['a', 'b', 'c', 'd'].map((n) => scan(`${n}.example`, { dns: dns({ ns: ['ns1.dns.example'] }) }));
  const text = formatReportText(reportOf(four, { 'clean-1': ['a.example'], 'clean-2': ['b.example'], 'clean-3': ['c.example'], 'adult-1': ['d.example'] }));
  assert.equal(text.split('[shared-nameservers]').length - 1, 2, text);
  assert.equal(text.split('(clean↔adult: d.example is in adult-1; ').length - 1, 1, text);
  const ga = ['a.example', 'b.example'].map((d) => scan(d, {
    analytics: { ga4: ['G-FIXTURE1'], gtm: [], adsense: [], umami: [], facebook: [], clarity: [], plausible: [], cloudflare: [], other: [] },
  }));
  const f = byType(reportOf(ga, { 'adult-1': ['a.example'] }).findings, 'shared-ga4');
  assert.deepEqual([f?.severity, f?.cleanAdult, f?.raisedFrom], ['critical', true, undefined]);
});

// ── command harness (loopback only) ──────────────────────────────────

class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

async function runCommand(fn: () => Promise<unknown>): Promise<{ code: number; out: string; err: string }> {
  const { exit } = process;
  const { log, error } = console;
  const errWrite = process.stderr.write;
  let out = '';
  let err = '';
  let code = 0;
  process.exit = ((c?: number) => { throw new ExitSignal(c ?? 0); }) as typeof process.exit;
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  console.error = (...a: unknown[]) => { err += `${a.join(' ')}\n`; };
  process.stderr.write = ((chunk: unknown) => { err += String(chunk); return true; }) as typeof process.stderr.write;
  try { await fn(); } catch (e) { if (e instanceof ExitSignal) code = e.code; else throw e; }
  finally { process.exit = exit; console.log = log; console.error = error; process.stderr.write = errWrite; }
  const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '');
  return { code, out: strip(out), err: strip(err) };
}

const TMP = mkdtempSync(join(tmpdir(), 'peep-25b-corr-'));
writeFileSync(join(TMP, 'peeprc.json'), '{}');
function cfg(clusters: Record<string, string[]> = {}): PeepConfig {
  const config = loadConfig(join(TMP, 'peeprc.json'));
  config.scanning = { ...config.scanning, timeout: 1500, scheme: 'http', hashContent: true };
  config.fleet = { ...config.fleet, clusters };
  return config;
}

/** Loopback sites; `page` receives the hosts of all of them. `/app.js` is one script on each. */
async function sites(pages: Array<(hosts: string[]) => string>) {
  const hosts: string[] = [];
  const paths: string[] = [];
  const servers = pages.map((page) => http.createServer((req, res) => {
    paths.push(req.url ?? '');
    if (req.url === '/') res.writeHead(200, { 'content-type': 'text/html' }).end(page(hosts));
    else if (req.url === '/app.js') res.writeHead(200, { 'content-type': 'application/javascript' }).end('console.log(1)');
    else res.writeHead(404, { 'content-type': 'text/plain' }).end('nf');
  }));
  for (const s of servers) {
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
    hosts.push(`127.0.0.1:${(s.address() as AddressInfo).port}`);
  }
  const close = async () => { for (const s of servers) { s.closeAllConnections(); await new Promise<void>((r) => s.close(() => r())); } };
  return { hosts, paths, close };
}
const page = (title: string, head = '') => `<!doctype html><html lang="en"><head><title>${title}</title>${head}</head><body>${title}</body></html>`;
const FLAGS = { 'skip-whois': true, only: 'http,html,content' };

test('correlate, report, classify: a loopback preview host is folded and says alias (canonical)', async () => {
  const s = await sites([
    (h) => page('A fixture page about tea', `<link rel="canonical" href="http://${h[1]}/">`),
    (h) => page('A fixture page about tea', `<link rel="canonical" href="http://${h[1]}/">`),
  ]);
  try {
    const [preview, prod] = s.hosts;
    const corr = await runCommand(() => cmdCorrelate(s.hosts, cfg(), { ...FLAGS }));
    assert.equal(corr.code, 0, corr.out);
    assert.ok(corr.out.includes(`${preview} → ${prod} — alias (canonical), not compared`), corr.out);
    const json = JSON.parse((await runCommand(() => cmdCorrelate(s.hosts, cfg(), { ...FLAGS, format: 'json' }))).out) as CorrelationReport;
    assert.deepEqual(json.aliases, [{ from: preview, to: prod, via: 'canonical' }]);
    const rep = await runCommand(() => cmdReport(s.hosts, cfg(), { ...FLAGS }));
    assert.ok(rep.out.includes(`→ ${prod} (alias (canonical))`), rep.out);
    const cls = await runCommand(() => cmdClassify(s.hosts, cfg(), {}));
    assert.ok(cls.out.includes(`→ ${prod} (alias (canonical))`), cls.out);
    const rows = JSON.parse((await runCommand(() => cmdClassify(s.hosts, cfg(), { format: 'json' }))).out) as Array<Record<string, unknown>>;
    assert.deepEqual([rows[0].aliasOf, rows[0].aliasVia, 'aliasOf' in rows[1]], [prod, 'canonical', false]);
  } finally { await s.close(); }
});

// ── (6) classify: adult cluster, score 0 ─────────────────────────────

test('classify: an adult* cluster site that scores 0 is warned about in text and JSON, exit code 0', async () => {
  const WARNING = 'adult cluster site scores 0 — scan blocked, age gate, or wrong cluster?';
  const s = await sites([() => page('A fixture page about tea'), () => page('A fixture page about maps')]);
  try {
    const config = cfg({ 'adult-1': [s.hosts[0]], 'clean-1': [s.hosts[1]] });
    const text = await runCommand(() => cmdClassify(s.hosts, config, {}));
    assert.equal(text.code, 0);
    assert.equal(text.out.split(WARNING).length - 1, 1, 'the adult site only, not the clean one');
    const rows = JSON.parse((await runCommand(() => cmdClassify(s.hosts, config, { format: 'json' }))).out) as Array<{ warning?: string }>;
    assert.deepEqual(rows.map((r) => r.warning), [WARNING, undefined]);
  } finally { await s.close(); }
  assert.equal(adultZeroWarning('adult-1', 10), null);
  assert.equal(adultZeroWarning('clean-1', 0), null);
  assert.equal(adultZeroWarning(null, 0), null);
});

// ── (8) report honours the content-hash flags ────────────────────────

test('report: --skip-content-hash fetches no asset and says so; --hash-content turns hashing on over the config', async () => {
  const script = '<script src="/app.js"></script>';
  const s = await sites([() => page('A fixture page about tea', script), () => page('A fixture page about maps', script)]);
  const flags = { 'skip-whois': true, only: 'http,html,assets' };
  try {
    const off = await runCommand(() => cmdReport(s.hosts, cfg(), { ...flags, 'skip-content-hash': true, verbose: true }));
    assert.ok(!s.paths.includes('/app.js'), 'the script was not fetched');
    assert.ok(off.out.includes('content hashes skipped (--skip-content-hash)'), off.out);
    assert.ok(off.out.includes('/app.js (bytes not compared)'), off.out);
    const noHash = cfg();
    noHash.scanning.hashContent = false;
    const out = join(TMP, 'report.json');
    const on = await runCommand(() => cmdReport(s.hosts, noHash, { ...flags, 'hash-content': true, out }));
    assert.ok(on.out.includes('[shared-js-hash]'), on.out);
    const file = JSON.parse(readFileSync(out, 'utf8')) as { correlation: CorrelationReport };
    assert.equal('contentHashSkipped' in file.correlation, false);
  } finally { await s.close(); }
  for (const flag of ['--hash-content', '--skip-content-hash']) assert.ok(FLAG_COMMANDS[flag].includes('report'), flag);
});
