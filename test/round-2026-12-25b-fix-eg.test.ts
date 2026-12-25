// Round 2026-12-25b, fixes E (correlation) and G (diff). Pure fixtures use *.example; scans hit loopback servers only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AddressInfo } from 'node:net';
import { buildDiff, isRegression } from '../src/commands/diff.js';
import { collapseRedirectAliases } from '../src/commands/correlate.js';
import { cmdReport } from '../src/commands/report.js';
import { computeCorrelation } from '../src/correlation/matrix.js';
import { buildReport, correlationVerdict, formatReportText } from '../src/correlation/scoring.js';
import { extractJsonLdShapes } from '../src/correlation/shapes.js';
import { scanDomain } from '../src/scanners/index.js';
import { scanSecurity } from '../src/scanners/security.js';
import { loadConfig } from '../src/config.js';
import type { CorrelationFinding, CorrelationReport, DiffReport, ScanResult } from '../src/types.js';

type Loose = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
type Clusters = Record<string, string[]>;
const [A, B, C] = ['a.example', 'b.example', 'c.example'];
const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'index.js');

let seq = 0;
function scan(domain: string, over: Loose = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [], ...over,
  } as ScanResult;
}
const html = (over: Loose = {}): Loose => {
  seq++;
  return {
    title: null, metaGenerator: null, twitterCards: {}, ogTags: {}, canonicalUrl: null, headStructureHash: `h${seq}`, bodyStructureHash: `b${seq}`,
    inlineScriptHashes: [], inlineStyleHashes: [], comments: [], jsonLd: [], formEndpoints: [], emails: [], ...over,
  };
};
const answer = (domain: string, statusCode = 200): Loose => ({ statusCode, headers: {}, serverHeader: null, setCookies: [], redirectChain: [], finalUrl: `https://${domain}/` });
const content = (isAdult: boolean): Loose => ({ isAdult, adultScore: isAdult ? 80 : 0, signals: [], affiliateLinks: [], adNetworks: [], contentRating: null });
/** A live page; `to` = the host its canonical names. */
const page = (domain: string, to: string | null = null, over: Loose = {}): ScanResult =>
  scan(domain, { http: answer(domain), html: html({ canonicalUrl: to && `https://${to}/` }), ...over });
const redirect = (from: string, to: string, over: Loose = {}): ScanResult => scan(from, { http: answer(to), html: html(), ...over });
const folds = (results: ScanResult[], clusters: Clusters = {}): string[] => collapseRedirectAliases(results, clusters).aliases.map((a) => `${a.from}→${a.to}`);
const report = (results: ScanResult[], clusters: Clusters = {}, verbose = false): CorrelationReport => {
  const { findings, matrix } = computeCorrelation(results, clusters, { verbose });
  return buildReport(results, findings, matrix);
};
const ofType = (r: CorrelationReport, type: string): CorrelationFinding | undefined => r.findings.find((f) => f.type === type);

const diff = (a: Loose, b: Loose): DiffReport => buildDiff({ scans: [a as ScanResult] }, { scans: [b as ScanResult] }, 'a.json', 'b.json');
const details = (r: DiffReport): string[] => r.changes.map((ch) => ch.detail);
const regressed = (r: DiffReport): string[] => r.changes.filter(isRegression).map((ch) => ch.detail);
const bare = (over: Loose = {}): Loose => ({ domain: A, isNoindex: false, ...over });
const now = (over: Loose = {}): Loose => bare({ peepVersion: '0.9.0', ...over });

function run(a: unknown, b: unknown, ...flags: string[]): { status: number | null; out: string; err: string } {
  const dir = mkdtempSync(join(tmpdir(), 'peep-fix-eg-'));
  try {
    writeFileSync(join(dir, 'a.json'), JSON.stringify(a));
    writeFileSync(join(dir, 'b.json'), JSON.stringify(b));
    const r = spawnSync(process.execPath, [CLI, 'diff', 'a.json', 'b.json', ...flags], { cwd: dir, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1', HOME: dir } });
    const plain = (s: string): string => s.replace(/\x1b\[[0-9;]*m/g, '');
    return { status: r.status, out: plain(r.stdout), err: plain(r.stderr) };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// ── D1 ──

test('D1: the two ends of a canonical chain must not be in two clusters', () => {
  const chain = (over: Loose = {}): ScanResult[] => [page(A, B), page(B, C, over), page(C)];
  assert.deepEqual(folds(chain()), [`${A}→${C}`, `${B}→${C}`], 'no clusters: the whole chain folds');
  assert.deepEqual(folds(chain(), { clean: [A], adult: [C] }), [], 'neither A nor B is folded into the adult site');
  assert.deepEqual(folds(chain(), { clean: [A], other: [C] }), [`${B}→${C}`]);
  const adult = [page(A, B, { content: content(true) }), page(B, C, { content: content(true) }), page(C, null, { content: content(true) })];
  assert.deepEqual(folds(adult, { clean: [A], adult: [C] }), [`${B}→${C}`], 'only the chain that crosses is refused');
});

test('D1: a site in no cluster folds into an adult site only when its own content is adult', () => {
  const pair = (from?: boolean, to?: boolean): ScanResult[] =>
    [page(A, B, from === undefined ? {} : { content: content(from) }), page(B, null, to === undefined ? {} : { content: content(to) })];
  const adult = { adult: [B] };
  assert.deepEqual(folds(pair(true, true), adult), [`${A}→${B}`]);
  assert.deepEqual(folds(pair(), adult), [], 'content not scanned');
  assert.deepEqual(folds(pair(false, false), adult), []);
  assert.deepEqual(folds(pair(true, false)), [], 'two verdicts');
  assert.deepEqual(folds(pair(), { clean: [B] }), [`${A}→${B}`]);
  assert.deepEqual(folds(pair(), { adult: [A] }), [], 'the same rule the other way round');
});

test('D1: the rule holds for a redirect; www of the same host still folds', () => {
  assert.deepEqual(folds([redirect(A, B), page(B)], { clean: [A], adult: [B] }), []);
  assert.deepEqual(folds([redirect(A, B), page(B)], { adult: [B] }), []);
  assert.deepEqual(folds([redirect(`www.${B}`, B), page(B)], { adult: [B] }), [`www.${B}→${B}`]);
  assert.deepEqual(folds([redirect(A, B, { http: answer(B, 503) }), page(B, null, { http: answer(B, 503) })]), [`${A}→${B}`], 'a redirect to a site that is down is still that site');
});

test('D1: www keeps folding into its apex when the canonical of the apex is refused', () => {
  const site = [redirect(`www.${B}`, B, { html: html({ canonicalUrl: `https://${C}/` }) }), page(B, C)];
  assert.deepEqual(folds([...site, page(C)]), [`www.${B}→${C}`, `${B}→${C}`]);
  assert.deepEqual(folds([...site, page(C, null, { http: answer(C, 500) })]), [`www.${B}→${B}`]);
  assert.deepEqual(folds([...site, page(C)], { adult: [C] }), [`www.${B}→${B}`]);
});

test('D1: a refused fold leaves the pair, and the pair is raised', () => {
  const shared = { robots: { robotsTxtHash: 'x', sitemapUrls: [], adsTxtPubIds: [], affiliateRedirectPaths: [] } };
  const clusters = { clean: [A], adult: [C] };
  const { kept } = collapseRedirectAliases([page(A, B, shared), page(B, C), page(C, null, shared)], clusters);
  const f = ofType(report(kept, clusters), 'shared-robots');
  assert.deepEqual([f?.domains, f?.severity, f?.raisedFrom], [[A, C], 'medium', 'low']);
});

// ── D2 ──

test('D2: a canonical folds only a live page into a live page', () => {
  assert.deepEqual(folds([page(A, B), page(B)]), [`${A}→${B}`]);
  const error = { in: 'h1', text: 'Page not found' };
  const targets: Loose[] = [{ http: answer(B, 500) }, { http: answer(B, 404) }, { http: null }, { html: html({ errorPage: error }) }, { seo: { score: 1, checks: [], soft404: { ...error, statusCode: 200, intended: false } } }];
  for (const over of targets) assert.deepEqual(folds([page(A, B), page(B, null, over)]), [], JSON.stringify(over));
  assert.deepEqual(folds([page(A, B, { html: html({ canonicalUrl: `https://${B}/`, errorPage: error }) }), page(B)]), []);
  assert.deepEqual(folds([page(A, B, { seo: { score: 1, checks: [], soft404: error } }), page(B)]), []);
});

// ── D15 ──

test('D15: a host-injected script that was not hashed gives no finding', () => {
  const at = (domain: string, url: string, hash: string, hashOf?: 'url'): ScanResult =>
    scan(domain, { assets: { faviconHash: null, cssHashes: [], jsHashes: [{ url, hash, ...(hashOf ? { hashOf } : {}) }], fontSources: [], fontFamilies: [], ogImages: [] } });
  for (const url of ['/cdn-cgi/a.js', '/.netlify/scripts/rum']) {
    assert.deepEqual(report([at(A, url, 'u1', 'url'), at(B, url, 'u1', 'url')]).findings, [], url);
    assert.ok(ofType(report([at(A, url, 'c1'), at(B, url, 'c1')]), 'shared-js-hash-cdn'), 'equal bytes still count');
  }
  const cdn = 'https://unpkg.com/x.js';
  assert.ok(ofType(report([at(A, cdn, 'u2', 'url'), at(B, cdn, 'u2', 'url')]), 'shared-js-hash-cdn'), 'one off-site URL is one file');
});

// ── D9 ──

const withTxt = (domain: string, contact: string, over: Loose = {}): ScanResult =>
  scan(domain, { robots: { securityTxt: `Contact: ${contact}\nExpires: 2027-06-01T00:00:00Z\nPolicy: https://${domain}/p\n`, sitemapUrls: [], adsTxtPubIds: [], affiliateRedirectPaths: [] }, ...over });

test('D9: the same tel: or plain-text contact is a finding of its own, and covers the shape', () => {
  for (const [x, y] of [['tel:+1-201-555-0123', 'tel:+1-201-555-0123'], ['tel:+1-201-555-0123', 'tel:+12015550123'], ['Jane Roe, room 5', 'jane roe,  room 5']]) {
    const sites = [withTxt(A, x), withTxt(B, y)];
    const r = report(sites);
    assert.deepEqual(r.findings.map((f) => [f.type, f.severity]), [['shared-securitytxt-contact', 'medium']], x);
    assert.equal(r.findings[0].detail, `Same security.txt contact: ${x}`);
    assert.equal(report(sites, { one: [A, B] }).findings[0].severity, 'low');
  }
  assert.equal(ofType(report([withTxt(A, 'N/A'), withTxt(B, 'N/A')]), 'shared-securitytxt-contact'), undefined);
});

test('D9: a contact that has a stronger finding is not stated twice; a mailbox without one is not lost', () => {
  const id = { exposedIdentifiers: [{ kind: 'email', value: 'x@mail.example', source: 'security.txt Contact' }] };
  const mail = 'mailto:x@mail.example';
  assert.deepEqual(report([withTxt(A, mail, id), withTxt(B, mail, id)]).findings.map((f) => f.type), ['shared-contact-email']);
  assert.deepEqual(report([withTxt(A, mail), withTxt(B, mail)]).findings.map((f) => f.type), ['shared-securitytxt-contact']);
});

// ── D13 ──

test('D13: the finding and the closing line name the adult site and the uncounted one', () => {
  const sites = [A, B].map((d) => scan(d, { dns: { a: ['192.0.2.1'], aaaa: [], mx: [], txt: [], ns: [], cname: [] } }));
  const why = `(clean↔adult: ${B} is in adult-1; ${A} is in no cluster, counted as clean)`;
  const r = report(sites, { 'adult-1': [B] });
  assert.deepEqual(r.findings[0].adultDomains, [B]);
  assert.ok(formatReportText(r).includes(`192.0.2.1 ${why} — raised from high`), formatReportText(r));
  assert.equal(correlationVerdict(r, 40).line, `Exit code 2: 1 critical findings need immediate attention ${why}`);
  assert.ok(correlationVerdict({ ...r, summary: { ...r.summary, critical: 0 } }, 100).line.endsWith(why));
  const plain = report(sites, { one: [A], two: [B] });
  assert.equal('adultDomains' in plain.findings[0], false);
  assert.ok(!formatReportText(plain).includes('clean↔adult'));
});

test('D13: a rolled-up line names every site of its pairs', () => {
  const sites = ['a', 'b', 'c', 'd'].map((n) => scan(`${n}.example`, { dns: { a: [], aaaa: [], mx: [], txt: [], ns: ['ns1.dns.example'], cname: [] } }));
  const text = formatReportText(report(sites, { 'adult-1': ['d.example'] }));
  assert.ok(text.includes('(clean↔adult: d.example is in adult-1; a.example, b.example, c.example are in no cluster, counted as clean)'), text);
});

// ── D16 ──

test('D16: a precise address needs no country, plain text matches too, a city still needs its country', () => {
  const shared = (x: unknown, y: unknown): CorrelationFinding | undefined => ofType(report([[A, x], [B, y]].map(([d, address]) =>
    scan(d as string, { html: html({ jsonLdShapes: extractJsonLdShapes(`<script type="application/ld+json">${JSON.stringify({ '@type': 'Organization', name: d, address })}</script>`) }) }))), 'shared-postal-address');
  const same = (x: unknown): CorrelationFinding | undefined => shared(x, x);
  assert.equal(same({ streetAddress: 'Main St 1', postalCode: '10115' })?.severity, 'medium');
  assert.equal(same({ streetAddress: 'Main St 1', addressLocality: 'Berlin' })?.severity, 'medium');
  assert.equal(shared('Main St 1, 10115 Berlin', ' main st 1,  10115 BERLIN ')?.severity, 'medium');
  assert.equal(same({ addressLocality: 'Berlin', addressCountry: 'DE' })?.severity, 'low');
  for (const none of [{ addressLocality: 'Berlin' }, { postalCode: '10115' }, 'Berlin, Germany, Europe', 'Main St 1']) assert.equal(same(none), undefined, JSON.stringify(none));
});

test('JSON-LD in an HTML comment gives no shape and no address; the live block beside it does', () => {
  const block = (name: string): string => `<script type="application/ld+json">${JSON.stringify({ '@type': 'Person', name, jobTitle: 'x', image: 'y', knowsAbout: ['z'], address: 'Main St 1, 10115 Berlin' })}</script>`;
  const at = (domain: string, markup: string): ScanResult => scan(domain, { html: html({ jsonLdShapes: extractJsonLdShapes(markup) }) });
  const hidden = `<!-- ${block('old')} -->`;
  assert.deepEqual(extractJsonLdShapes(hidden), []);
  assert.deepEqual(report([at(A, hidden), at(B, block('b'))]).findings, []);
  assert.equal(extractJsonLdShapes(`${hidden}${block('live')}`).length, 1);
  assert.deepEqual(report([at(A, block('a')), at(B, block('b'))]).findings.map((f) => f.type).sort(), ['shared-jsonld-shape', 'shared-postal-address']);
});

// ── D3 ──

test('D3: scanDomain writes the version of the package, whatever --only selected', async () => {
  const server = http.createServer((_, res) => { res.writeHead(200, { 'content-type': 'text/html' }).end('<title>x</title>'); });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const dir = mkdtempSync(join(tmpdir(), 'peep-fix-eg-'));
  try {
    writeFileSync(join(dir, 'rc.json'), '{}');
    const config = { ...loadConfig(join(dir, 'rc.json')).scanning, scheme: 'http' as const, timeout: 1500 };
    const r = await scanDomain(`127.0.0.1:${(server.address() as AddressInfo).port}`, { config, only: ['http'] });
    const root = [1, 2, 3].map((n) => join(dirname(fileURLToPath(import.meta.url)), ...Array<string>(n).fill('..'), 'package.json'));
    const version = root.flatMap((p) => { try { return [(JSON.parse(readFileSync(p, 'utf8')) as { version: string }).version]; } catch { return []; } })[0];
    assert.equal(r.peepVersion, version);
  } finally { server.closeAllConnections(); server.close(); rmSync(dir, { recursive: true, force: true }); }
});

const cookie = { name: 'Cookies', present: true, value: 'v', rating: 'warning', detail: 'session cookie without Secure' };
const route = (over: Loose = {}): Loose => ({ route: '/x', url: `https://${A}/x`, ok: true, isNoindex: false, title: null, canonicalUrl: null, seoScore: 50, seoIssues: [], formEndpoints: [], ...over });

test('D3: two 0.9.0 files without dns: a new soft 404 and a new cookie warning are regressions', () => {
  const soft = diff(now({ pageAudits: [route()] }), now({ pageAudits: [route({ soft404: { in: 'h1', text: 'Not found', statusCode: 200, intended: false } })] }));
  assert.deepEqual(regressed(soft), [`${A}/x: now a soft 404 (h1 "Not found")`]);
  const sec = (...headers: Loose[]): Loose => now({ security: { score: 90, headers } });
  const r = run(sec(), sec(cookie), '--fail-on-regression');
  assert.equal(r.status, 1);
  assert.doesNotMatch(r.out, /not counted|did not evaluate/);
});

test('D3: a row 0.9.0 added is "not compared" against an older file, never "did not evaluate"', () => {
  const r = run(bare({ security: { score: 90, headers: [] } }), now({ security: { score: 90, headers: [cookie] } }), '--fail-on-regression');
  assert.equal(r.status, 0);
  assert.match(r.out, /not compared: 1 check\(s\) new in 0\.9\.0 \(older file predates them\): Cookies/);
  assert.doesNotMatch(r.out, /did not evaluate|now failing/);
});

test('D3: a check that did not apply in the older file says so', () => {
  const seo = (checks: Loose[], skipped: string[]): Loose => now({ seo: { score: 90, checks, skipped } });
  const r = run(seo([], ['Hreflang']), seo([{ ...cookie, name: 'Hreflang' }], []), '--fail-on-regression');
  assert.equal(r.status, 0);
  assert.match(r.out, /not counted: 1 check\(s\) that did not apply in the older file/);
  assert.doesNotMatch(r.out, /did not evaluate/);
});

// ── D6 ──

const corr = (findings: Array<Partial<CorrelationFinding>>): CorrelationReport =>
  ({ timestamp: 't', domains: [A, B], findings: findings.map((f) => ({ type: 't', severity: 'low', domains: [A, B], evidence: '', detail: 'd', ...f })), score: 1, matrix: {}, summary: {} }) as unknown as CorrelationReport;
const corrDiff = (a: Array<Partial<CorrelationFinding>>, b: Array<Partial<CorrelationFinding>>): DiffReport => buildDiff({ correlation: corr(a) }, { correlation: corr(b) }, 'a', 'b');

test('D6: what -v adds to a finding is not a change', () => {
  const cases: Array<[string, string, string]> = [
    ['2 shared first-party JS path(s): /js/m.js, /n.js', ' (a35a ≠ f8bc)', ' (1111 ≠ 2222)'],
    ['1 shared first-party CSS path(s): /s.css', ' (bytes not compared)', ' (1111 ≠ 2222)'],
    ['Identical favicon', ' (hash: aaaa)', ' (hash: bbbb)'],
    ['1 shared CSS file hash(es)', ': aaaa', ': bbbb, cccc'],
  ];
  for (const [detail, x, y] of cases) {
    for (const [a, b] of [[detail + x, detail + y], [detail, detail + y], [detail + x, detail]]) assert.deepEqual(details(corrDiff([{ detail: a }], [{ detail: b }])), [], a);
  }
  assert.equal(corrDiff([{ detail: 'JS path(s): /a.js (11 ≠ 22)' }], [{ detail: 'JS path(s): /b.js (11 ≠ 22)' }]).regressions, 1);
});

test('D6: end to end, two -v reports whose bytes changed', () => {
  const at = (domain: string, hash: string): ScanResult => scan(domain, { assets: { faviconHash: null, cssHashes: [], jsHashes: [{ url: '/js/m.js', hash }], fontSources: [], fontFamilies: [], ogImages: [] } });
  const [v1, v2, n2] = [report([at(A, '11aa'), at(B, '22bb')], {}, true), report([at(A, '33cc'), at(B, '44dd')], {}, true), report([at(A, '33cc'), at(B, '44dd')])];
  assert.match(v1.findings[0].detail, /≠/);
  for (const [x, y] of [[v1, v2], [n2, v2], [v2, n2]]) assert.equal(run(x, y, '--fail-on-regression').status, 0);
});

test('D6: a higher severity of the same finding is a regression, a lower one is not', () => {
  const up = corrDiff([{ severity: 'low' }], [{ severity: 'medium' }]);
  assert.deepEqual(regressed(up), [`SEVERITY: [LOW → MEDIUM] d (${A}, ${B})`]);
  const down = corrDiff([{ severity: 'critical' }], [{ severity: 'high' }]);
  assert.equal(down.changes.length, 1);
  assert.equal(down.regressions, 0);
});

// ── D17 ──

test('D17: CLEAN → ADULT is a regression, ADULT → CLEAN is not', () => {
  const at = (isAdult: boolean): Loose => now({ content: { isAdult, adultScore: 0, affiliateLinks: [], adNetworks: [] } });
  assert.deepEqual(regressed(diff(at(false), at(true))), [`${A}: content rating CLEAN → ADULT`]);
  assert.equal(diff(at(true), at(false)).regressions, 0);
});

test('D17: Disallow lines are named; only one that closes the site is a regression', () => {
  const at = (robotsTxt: string | null): Loose => now({ robots: { robotsTxt } });
  const base = 'User-agent: *\nAllow: /\nDisallow: /old\n';
  const r = diff(at(base), at('User-agent: *\nAllow: /\nDisallow: /new # why\n'));
  assert.deepEqual(details(r), [`${A}: new robots.txt rule: Disallow: /new`, `${A}: removed robots.txt rule: Disallow: /old`]);
  assert.equal(r.regressions, 0);
  // `base` holds `Allow: /`, which wins the tie against a new `Disallow: /` (RFC 9309): the site stays open
  assert.deepEqual(regressed(diff(at(base), at(`${base}Disallow: /\n`))), []);
  const open = 'User-agent: *\nDisallow: /old\n';
  assert.deepEqual(regressed(diff(at(open), at(`${open}Disallow: /\n`))), [`${A}: new robots.txt rule: Disallow: /`]);
  assert.equal(diff(at(null), at('User-agent: Googlebot\nDisallow: /\n')).regressions, 1);
  assert.equal(diff(at(null), at('User-agent: Bingbot\nDisallow: /\n')).regressions, 0);
  const bot = diff(at(base), at(`${base}\nUser-agent: GPTBot\nDisallow: /\n`));
  assert.deepEqual(details(bot), [`${A}: new robots.txt rule: Disallow: / (gptbot)`]);
  assert.equal(bot.regressions, 0, 'closing the site to one named bot is a choice');
});

test('D17: --fail-on-regression fails closed when nothing was compared', () => {
  for (const [a, b] of [[bare(), { ...bare(), domain: B }], [bare(), { results: [], findings: [] }]]) {
    const gate = run(a, b, '--fail-on-regression');
    assert.equal(gate.status, 1);
    assert.match(gate.err, /^Exit code 1: nothing was compared$/m);
    assert.equal(run(a, b).status, 0);
  }
});

// ── D18 ──

test('D18: a failing check that got worse is named and counted, one that got better is not counted', () => {
  const at = (rating: string): Loose => ({ name: 'Open Graph', present: true, value: 'v', rating, detail: 'd' });
  for (const wrap of [(c: Loose) => now({ seo: { score: 50, checks: [c] } }), (c: Loose) => now({ pageAudits: [route({ seoIssues: [c] })] })]) {
    const worse = regressed(diff(wrap(at('warning')), wrap(at('bad'))));
    assert.equal(worse.length, 1);
    assert.match(worse[0], /SEO check worse — Open Graph: warning → bad$/);
    const better = diff(wrap(at('bad')), wrap(at('warning')));
    assert.equal(better.changes.length, 1);
    assert.equal(better.regressions, 0);
  }
});

// ── failed DNS lookups ──

const dns = (over: Loose = {}): Loose => ({ a: [], ns: [], mx: [], txt: [], caa: [], spf: null, dmarc: null, googleVerification: null, ...over });

test('txtError: verification tokens are named as not compared, never as removed', () => {
  const known = now({ dns: dns({ googleVerification: 'tok' }) });
  const failed = now({ dns: dns({ txtError: 'ESERVFAIL' }) });
  for (const [a, b, which] of [[known, failed, 'second'], [failed, known, 'first']] as const) {
    const r = diff(a, b);
    assert.deepEqual(details(r).filter((d) => d.includes('token')), []);
    assert.ok(r.compared?.notCompared?.includes(`${A}: verification tokens (lookup failed in the ${which} file)`));
  }
  assert.ok(details(diff(known, now({ dns: dns() }))).some((d) => d.includes('removed verification token')));
});

test('dmarcError: a rua / ruf mailbox is neither removed nor new; an identifier seen elsewhere is compared', () => {
  const id = (value: string, source: string): Loose => ({ kind: 'email', value, source });
  const known = now({ dns: dns(), exposedIdentifiers: [id('rua@x.example', 'DNS DMARC rua'), id('page@x.example', 'HTML mailto')] });
  const failed = now({ dns: dns({ dmarcError: 'ESERVFAIL' }), exposedIdentifiers: [] });
  const gone = diff(known, failed);
  assert.deepEqual(details(gone), [`${A}: removed exposed identifier: email page@x.example`]);
  assert.ok(gone.compared?.notCompared?.includes(`${A}: 1 identifier(s) from the DMARC record (lookup failed in the second file)`));
  assert.deepEqual(regressed(diff(failed, known)), [`${A}: new exposed identifier: email page@x.example`]);
});

// ── recheck round ──

test('recheck N1: www and apex that both name the apex as canonical are one site, whatever cluster only one is in', () => {
  const site = (over: Loose = {}): ScanResult[] => [page(`www.${A}`, A, { content: content(false) }), page(A, A, { content: content(false), ...over })];
  assert.deepEqual(folds(site(), { adult: [A] }), [`www.${A}→${A}`]);
  assert.deepEqual(folds(site(), { adult: [`www.${A}`] }), [`www.${A}→${A}`]);
  assert.deepEqual(folds(site(), { adult: [A], clean: [`www.${A}`] }), [], 'two clusters are still two sites');
  assert.deepEqual(folds(site({ http: answer(A, 500) }), { adult: [A] }), [], 'D2 still applies');
  assert.deepEqual(folds([page(B, A, { content: content(false) }), page(A, A, { content: content(false) })], { adult: [A] }), [], 'another host is no twin');
});

test('recheck N3: a canonical chain that ends on a dead page folds up to its last live host', () => {
  const error = { in: 'h1', text: 'Page not found' };
  for (const over of [{ http: answer(C, 500) }, { html: html({ errorPage: error }) }]) {
    assert.deepEqual(folds([page(A, B), page(B, C), page(C, null, over)]), [`${A}→${B}`]);
  }
  assert.deepEqual(folds([page(A, B), page(B, C, { http: answer(B, 500) }), page(C)]), [], 'a dead middle host carries nothing on');
  assert.deepEqual(folds([page(A, B), page(B, C), page(C)], { clean: [A], adult: [C] }), [], 'a chain refused for its clusters does not fall back');
});

test('recheck N4: --fail-on-regression names the sections it did not see, once, on stderr; the exit code is unchanged', () => {
  const full = now({ http: answer(A), html: { title: 'x' }, robots: { robotsTxt: null }, content: { isAdult: false }, security: { score: 90, headers: [] }, seo: { score: 90, checks: [] } });
  const partial = now({ http: answer(A) });
  const note = 'Note: --fail-on-regression did not see html, robots, content, security, seo (not compared)';
  for (const flags of [[], ['-j']]) {
    const r = run(full, partial, '--fail-on-regression', ...flags);
    assert.equal(r.status, 0);
    assert.deepEqual(r.err.split('\n').filter((l) => l.startsWith('Note:')), [note]);
    if (flags.length > 0) assert.deepEqual((JSON.parse(r.out) as DiffReport).compared?.notCompared, [`${A}: html, robots, content, security, seo (absent in the second file)`]);
  }
  assert.doesNotMatch(run(full, partial).err, /did not see/);
  assert.doesNotMatch(run(full, full, '--fail-on-regression').err, /did not see/);
});

test('recheck N5: only * and Googlebot close the site; another bot is printed, not counted', () => {
  const at = (robotsTxt: string): Loose => now({ robots: { robotsTxt } });
  for (const [agent, n] of [['*', 1], ['Googlebot', 1], ['Bingbot', 0], ['GPTBot', 0]] as const) {
    const r = diff(at(''), at(`User-agent: ${agent}\nDisallow: /\n`));
    assert.equal(r.changes.length, 1, agent);
    assert.equal(r.regressions, n, agent);
  }
  // the line alone does not close a site: an Allow of the same group wins a tie, and `check` passes such a file
  const tie = diff(at(''), at('User-agent: *\nDisallow: /\nAllow: /\n'));
  assert.deepEqual([tie.changes.length, tie.regressions], [1, 0]);
});

// ── owner call 5 ──

test('owner call 5: an input diff cannot read is a usage error: exit 64, file and reason on stderr, nothing on stdout', () => {
  const dir = mkdtempSync(join(tmpdir(), 'peep-fix-eg-'));
  try {
    writeFileSync(join(dir, 'good.json'), JSON.stringify(now({ http: answer(A) })));
    writeFileSync(join(dir, 'text.json'), 'PEEP Fleet\nreport');
    writeFileSync(join(dir, 'empty.json'), '');
    mkdirSync(join(dir, 'folder'));
    const cases: Array<[string, RegExp]> = [
      ['gone.json', /^Fatal: cannot read gone\.json: ENOENT: no such file or directory\n$/],
      ['folder', /^Fatal: cannot read folder: EISDIR: illegal operation on a directory\n$/],
      ['text.json', /^Fatal: text\.json is not a JSON file: .+\n$/],
      ['empty.json', /^Fatal: empty\.json is not a JSON file: .+\n$/],
    ];
    if (process.getuid?.() !== 0) { // root can read anything
      writeFileSync(join(dir, 'locked.json'), '{}');
      chmodSync(join(dir, 'locked.json'), 0);
      cases.push(['locked.json', /^Fatal: cannot read locked\.json: EACCES: permission denied\n$/]);
    }
    for (const [bad, message] of cases) {
      for (const files of [[bad, 'good.json'], ['good.json', bad]]) {
        for (const flags of [[], ['-j'], ['--fail-on-regression']]) {
          const r = spawnSync(process.execPath, [CLI, 'diff', ...files, ...flags], { cwd: dir, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1', HOME: dir } });
          assert.deepEqual([r.status, r.stdout], [64, ''], `${files.join(' ')} ${flags.join(' ')}`);
          assert.match(r.stderr, message);
        }
      }
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ── follow-ups ──

test('follow-up 1: a down, noindex or adult site is one regression; the finding of the same fact is not a second one', () => {
  const f = (id: string, severity: string, only: string): Loose => ({ id, scope: 'site', severity, title: id, hint: `peep scan ${A} --only ${only}` });
  const down = f(`scan:${A}/http-status`, 'crit', 'http');
  const noindex = f(`seo:${A}/noindex`, 'warn', 'seo');
  const adult = f(`content:${A}/adult`, 'warn', 'content');
  const at = (status: number, isNoindex: boolean, isAdult: boolean, findings: Loose[]): Loose =>
    now({ isNoindex, http: { statusCode: status }, html: {}, seo: { score: 9, checks: [] }, content: { isAdult, adultScore: 0 }, findings });
  const ok = at(200, false, false, []);
  assert.deepEqual(details(diff(ok, at(500, false, false, [down]))), [`${A}: HTTP status 200 → 500`]);
  assert.deepEqual(details(diff(ok, at(200, true, false, [noindex]))), [`${A}: LIVE → NOINDEX (now blocked)`]);
  assert.deepEqual(details(diff(ok, at(200, false, true, [adult]))), [`${A}: content rating CLEAN → ADULT`]);
  for (const bad of [at(500, false, false, [down]), at(200, true, false, [noindex]), at(200, false, true, [adult])]) assert.equal(diff(ok, bad).regressions, 1);
  const unchanged = diff(at(500, true, true, []), at(500, true, true, [down, noindex, adult]));
  assert.deepEqual([details(unchanged), unchanged.regressions], [[], 0], 'the older file was written before the ids existed');
});

test('follow-up 2: report JSON lists adult content for a clean site, not for a site of an adult cluster', async () => {
  const body = `<title>x</title><h1>porn xxx hardcore sex videos</h1>${'<a href="https://chaturbate.example/x">porn cams nude</a>'.repeat(5)}`;
  const server = http.createServer((_, res) => { res.writeHead(200, { 'content-type': 'text/html' }).end(body); });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const host = `127.0.0.1:${(server.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), 'peep-fix-eg-'));
  const { log, error } = console;
  const { exit } = process;
  const write = process.stderr.write;
  const adultIds = async (cluster: string): Promise<string[]> => {
    const config = loadConfig(join(dir, 'rc.json'));
    config.scanning = { ...config.scanning, scheme: 'http', timeout: 1500 };
    config.fleet = { ...config.fleet, clusters: { [cluster]: [host] } };
    const out = join(dir, `${cluster}.json`);
    console.log = console.error = () => {};
    process.stderr.write = (() => true) as typeof process.stderr.write;
    process.exit = (() => { throw new Error('exit'); }) as typeof process.exit; // a clean-cluster leak is critical: exit 2, after the file is written
    try { await cmdReport([host], config, { out, only: 'http,html,content', 'skip-whois': true }); } catch (e) { if ((e as Error).message !== 'exit') throw e; }
    finally { console.log = log; console.error = error; process.stderr.write = write; process.exit = exit; }
    const { scans } = JSON.parse(readFileSync(out, 'utf8')) as { scans: ScanResult[] };
    assert.equal(scans[0].content?.isAdult, true);
    return (scans[0].findings ?? []).map((f) => f.id).filter((id) => id.startsWith('content:'));
  };
  try {
    writeFileSync(join(dir, 'rc.json'), '{}');
    assert.deepEqual(await adultIds('clean-1'), [`content:${host}/adult`]);
    assert.deepEqual(await adultIds('adult-1'), []);
  } finally { server.closeAllConnections(); server.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('follow-up 3: HSTS sent over plain http is the same state as HSTS not sent', () => {
  const NAME = 'Strict-Transport-Security';
  const ignored = { name: NAME, present: true, value: 'max-age=1', rating: 'good', info: true, detail: 'sent over plain http — browsers ignore it (RFC 6797 §8.1)' };
  const missing = { name: NAME, present: false, value: null, rating: 'missing', detail: 'No HSTS' };
  const at = (row: Loose, scheme = 'http', score = 7): Loose => now({ url: `${scheme}://${A}`, security: { score, headers: [row] } });
  for (const [a, b] of [[ignored, missing], [missing, ignored]]) assert.deepEqual(details(diff(at(a), at(b))), []);
  // A file written before the info row existed rated the same header `good`: only its score differs.
  const { info: _, ...before } = ignored;
  assert.deepEqual(details(diff(at(before, 'http', 17), at(ignored))), [`${A}: security score 17 → 7 (regressed)`]);
  assert.equal(diff(at(before, 'https'), at(missing, 'https')).regressions, 1, 'over https a lost header still counts');
});

// ── owner calls, verifier's pass ──

test('oc verify 1: the HSTS points an older file gave over plain http are not a regression; a larger drop is', () => {
  const HSTS = 'max-age=63072000; includeSubDomains; preload';
  for (const [value, was] of [[HSTS, 17], ['max-age=60', 11]] as const) {
    // As 0.8.0 graded it: the header counted whatever the scheme.
    const graded = (headers: Record<string, string>, url: string): Loose => ({ url, http: { statusCode: 200, finalUrl: url }, security: scanSecurity(headers, { pageUrl: url, hasSecurityTxt: false }) });
    const http = `http://${A}/`;
    const old = (headers: Record<string, string> = {}): Loose => bare({ ...graded({ 'strict-transport-security': value, ...headers }, `https://${A}/`), url: http, http: { statusCode: 200, finalUrl: http } });
    const same = diff(old(), now(graded({ 'strict-transport-security': value }, http)));
    assert.deepEqual(details(same), [`${A}: security score ${was} → 7 — not counted: HSTS over plain http is no longer scored (older file predates 0.9.0)`]);
    assert.equal(same.regressions, 0);
    const lost = diff(old({ 'x-frame-options': 'DENY' }), now(graded({ 'strict-transport-security': value }, http)));
    assert.deepEqual(regressed(lost).map((d) => d.replace(/ — X-F.*/, '')), [`${A}: security score ${was + 10} → 7 (regressed)`, `${A}: security check now failing`]);
    const https = diff({ ...old(), url: `https://${A}/`, http: { statusCode: 200, finalUrl: `https://${A}/` } }, now(graded({}, `https://${A}/`)));
    assert.ok(regressed(https).includes(`${A}: security score ${was} → 7 (regressed)`), 'over https the points were real');
  }
});

test('oc verify 2: "/" in --pages does not say or count a fact of the site a second time', () => {
  const at = (status: number, isNoindex = false, over: Loose = {}, url = `https://${A}/`): Loose => now({
    url: `https://${A}`, isNoindex, http: { statusCode: status }, html: { title: 'x', ...over.html }, seo: { score: 50, checks: [{ ...cookie, name: 'Title', rating: 'good' }], ...over.seo },
    pageAudits: ['/', '/x'].map((r) => route({ route: r === '/' ? url.replace(`https://${A}`, '') || '/' : r, url: r === '/' ? url : `https://${A}${r}`, title: 'x', ok: r !== '/' || status < 400, statusCode: r === '/' ? status : 200, isNoindex: r === '/' && isNoindex, ...(r === '/' ? over.page : {}) })),
  });
  for (const [bad, line] of [[at(500), 'HTTP status 200 → 500'], [at(200, true), 'LIVE → NOINDEX (now blocked)']] as const) {
    const r = diff(at(200), bad);
    assert.deepEqual([details(r), r.regressions], [[`${A}: ${line}`], 1]);
    assert.equal(diff(bad, at(200)).changes.length, 1, 'the way back is said once too');
  }
  const check = { ...cookie, name: 'Title' };
  const worse = diff(at(200), at(200, false, { html: { title: 'y' }, seo: { score: 40, checks: [check] }, page: { title: 'y', seoScore: 41, seoIssues: [check] } }));
  assert.deepEqual(details(worse).filter((d) => d.startsWith(`${A}/`) || d.includes('/ SEO')), [`${A}: / SEO score 50 → 41 (regressed)`], 'a score of its own is printed');
  assert.ok(!regressed(worse).some((d) => d.includes('/ SEO')), 'and not counted');
  assert.equal(worse.summary.changed, worse.changes.length);
});

test('oc verify 2: a fact only the route saw is still counted', () => {
  const at = (over: Loose = {}, r = '/'): Loose => now({ url: `https://${A}`, pageAudits: [route({ route: r, url: `https://${A}${r}`, ...over })] });
  assert.equal(diff(at(), at({ ok: false, statusCode: 500 })).regressions, 1, 'no http section');
  assert.equal(diff(at({}, '/x'), { ...at({ isNoindex: true }, '/x'), isNoindex: true }).regressions, 2, 'another route is another page');
});
