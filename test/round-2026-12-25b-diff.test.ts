// `peep diff --pair a=b` and `peep diff --fail-on-regression`. Hand-built
// snapshots only; the spawned runs read two local files and touch no network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDiff, isRegression, parsePairs } from '../src/commands/diff.js';
import type { CorrelationReport, DiffReport, ScanResult } from '../src/types.js';

type Loose = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'index.js');
const PREV = 'preview.example';
const PROD = 'shop.example';

const row = (name: string, rating = 'warning'): Loose => ({ name, present: true, value: 'v', rating, detail: `${name} detail` });
const bare = (over: Loose = {}, domain = PROD): Loose => ({ domain, isNoindex: false, ...over });
const diff = (a: Loose, b: Loose, pairs: Array<[string, string]> = []): DiffReport =>
  buildDiff({ scans: [a as ScanResult] }, { scans: [b as ScanResult] }, 'a.json', 'b.json', pairs);
const details = (r: DiffReport): string[] => r.changes.map((ch) => ch.detail);
const regressed = (r: DiffReport): string[] => r.changes.filter(isRegression).map((ch) => ch.detail);

/** One site as served on `host`: every URL that names the site names that host. */
function site(host: string, change: (s: Loose) => void = () => {}): Loose {
  const s = bare({
    url: `https://${host}/`,
    http: { statusCode: 200, headers: {}, finalUrl: `https://${host}/`, redirectChain: [], hops: [] },
    html: { title: 'Shop', canonicalUrl: `https://${host}/`, emails: [], comments: [], scriptSources: [`https://${host}/app.js`, 'https://cdn.example/x.js'], jsonLd: [] },
    robots: { robotsTxt: `Sitemap: https://${host}/sitemap.xml`, robotsTxtHash: `hash-${host}`, sitemapUrls: [`https://${host}/sitemap.xml`] },
    pageAudits: [{ route: '/de', ok: true, statusCode: 200, title: 'DE', canonicalUrl: `https://${host}/de`, isNoindex: false, seoScore: 90, seoIssues: [], formEndpoints: [`https://${host}/send`] }],
    exposedIdentifiers: [],
    findings: [{ id: `sec:${host}/hsts-redirect-hop`, scope: 'site', severity: 'warn', title: `HSTS: redirect hop https://${host}/ (301)`, hint: `peep scan ${host} --only http` }],
  }, host);
  change(s);
  return s;
}

interface Run { status: number | null; out: string; err: string }
function run(a: unknown, b: unknown, ...flags: string[]): Run {
  const dir = mkdtempSync(join(tmpdir(), 'peep-diff-'));
  try {
    writeFileSync(join(dir, 'a.json'), JSON.stringify(a));
    writeFileSync(join(dir, 'b.json'), JSON.stringify(b));
    const r = spawnSync(process.execPath, [CLI, 'diff', 'a.json', 'b.json', ...flags], { cwd: dir, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1', HOME: dir } });
    const plain = (s: string): string => s.replace(/\x1b\[[0-9;]*m/g, '');
    return { status: r.status, out: plain(r.stdout), err: plain(r.stderr) };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// ── --pair ───────────────────────────────────────────────────────────

test('--pair: the same build on two hosts has no change, and fields were compared', () => {
  const r = diff(site(PREV), site(PROD), [[PREV, PROD]]);
  assert.deepEqual(details(r), []);
  assert.ok((r.compared?.fields ?? 0) > 20);
  assert.deepEqual(r.pairs, [{ a: PREV, b: PROD }]);
});

test('--pair: a target with a port, and capitals in a URL, are normalised', () => {
  const host = '127.0.0.1:4393';
  assert.deepEqual(details(diff(site(host), site(PROD, (s) => { s.http.finalUrl = 'https://SHOP.example/'; }), [[host, PROD]])), []);
});

test('--pair: real differences are reported with their own values', () => {
  const r = diff(site(PREV), site(PROD, (s) => {
    s.html.title = 'Other';
    s.html.canonicalUrl = `https://${PROD}/home`;
    s.robots.robotsTxt += '\nDisallow: /x';
    s.robots.sitemapUrls.push(`https://${PROD}/b.xml`);
  }), [[PREV, PROD]]);
  assert.deepEqual(details(r).sort(), [
    `${PROD}: canonical https://${PREV}/ → https://${PROD}/home`,
    `${PROD}: new robots.txt rule: Disallow: /x`,
    `${PROD}: new sitemap URL: https://${PROD}/b.xml`,
    `${PROD}: robots.txt hash hash-${PREV} → hash-${PROD}`,
    `${PROD}: title "Shop" → "Other"`,
  ]);
});

test('--pair: an identical value on both sides is no change; an extra URL on the other host is one', () => {
  const sameValue = diff(site(PREV), site(PROD, (s) => { s.html.canonicalUrl = `https://${PREV}/`; }), [[PREV, PROD]]);
  assert.deepEqual(details(sameValue), []);
  const leakSitemap = diff(site(PREV), site(PROD, (s) => { s.robots.sitemapUrls.push(`https://${PREV}/sitemap.xml`); }), [[PREV, PROD]]);
  assert.deepEqual(details(leakSitemap), [`${PROD}: new sitemap URL: https://${PREV}/sitemap.xml`]);
  const canon = diff(site(PREV, (s) => { s.html.canonicalUrl = `https://${PROD}/`; }), site(PROD), [[PREV, PROD]]);
  assert.deepEqual(details(canon), []);
});

test('--pair: a mailbox, a subdomain and a longer name are not the host', () => {
  const over = (h: string) => (s: Loose): void => { s.html.emails = [`info@${h}`]; s.html.canonicalUrl = `https://m.${h}/`; s.html.title = `x${h}`; };
  assert.equal(details(diff(site(PREV, over(PREV)), site(PROD, over(PROD)), [[PREV, PROD]])).length, 4);
});

test('--pair: a full-URL route is matched; other domains are compared by name', () => {
  const route = (h: string) => (s: Loose): void => { s.pageAudits[0].route = `https://${h}/de`; };
  assert.deepEqual(details(diff(site(PREV, route(PREV)), site(PROD, route(PROD)), [[PREV, PROD]])), []);
  const two = (...s: Loose[]) => ({ scans: s as ScanResult[] });
  const r = buildDiff(two(site(PREV), site('z.example')), two(site(PROD), site('z.example', (s) => { s.html.title = 'Z'; })), 'a', 'b', [[PREV, PROD]]);
  assert.deepEqual(details(r), ['z.example: title "Shop" → "Z"']);
  // One file that holds both: the leftovers are named, never "new" or "removed".
  const self = buildDiff(two(site(PREV), site(PROD)), two(site(PREV), site(PROD)), 'a', 'b', [[PREV, PROD]]);
  assert.deepEqual(details(self), []);
  assert.equal(self.compared?.notCompared?.length, 2);
});

test('--pair: a correlation finding of the paired site is the same finding', () => {
  const corr = (h: string): CorrelationReport => ({ timestamp: 't', domains: [h, 'z.example'], findings: [{ type: 't', severity: 'high', domains: [h, 'z.example'], detail: `${h} shares an IP`, evidence: '' }], score: 1, matrix: {}, summary: {} }) as unknown as CorrelationReport;
  const r = buildDiff({ scans: [site(PREV) as ScanResult], correlation: corr(PREV) }, { scans: [site(PROD) as ScanResult], correlation: corr(PROD) }, 'a', 'b', [[PREV, PROD]]);
  assert.deepEqual(details(r), []);
});

test('parsePairs: a list is read, a malformed value is a usage error', () => {
  assert.deepEqual(parsePairs('a=b, c=d'), [['a', 'b'], ['c', 'd']]);
  assert.deepEqual(parsePairs(undefined), []);
  for (const bad of ['a', 'a=', '=b', '', 'a=b,', 'a=b=c']) assert.throws(() => parsePairs(bad), { name: 'UsageError' }, bad);
});

test('peep diff --pair: header, unknown name, malformed value, hint without the flag', () => {
  const ok = run(site(PREV), site(PROD), '--pair', `${PREV}=${PROD}`);
  assert.equal(ok.status, 0);
  assert.match(ok.out, new RegExp(`${PREV} ↔ ${PROD}`));
  assert.match(ok.out, /No differences found/);
  assert.doesNotMatch(ok.out, /hint:/);
  const unknown = run(site(PREV), site(PROD), '--pair', `${PREV}=nope.example`);
  assert.equal(unknown.status, 64);
  assert.match(unknown.err, /nope\.example is not in b\.json — it has: shop\.example/);
  for (const bad of ['a', 'a=']) assert.equal(run(site(PREV), site(PROD), '--pair', bad).status, 64);
  assert.equal(run(site(PREV), site(PROD), '--pair', `${PREV}=${PROD},${PREV}=${PROD}`).status, 64);
  const plain = run(site(PREV), site(PROD));
  assert.match(plain.out.trimEnd().split('\n').at(-1) ?? '', new RegExp(`--pair ${PREV}=${PROD}$`));
  assert.doesNotMatch(run(site(PROD), site(PROD)).out, /hint:/);
  assert.doesNotThrow(() => JSON.parse(run(site(PREV), site(PROD), '-j').out));
});

// ── regressions ──────────────────────────────────────────────────────

const sec = (score: number, ...headers: Loose[]): Loose => ({ security: { score, headers } });
const seo = (score: number, ...checks: Loose[]): Loose => ({ seo: { score, checks } });

test('regression: each listed kind counts, and its reverse does not', () => {
  const page = (over: Loose): Loose => ({ pageAudits: [{ route: '/p', ok: true, isNoindex: false, title: null, canonicalUrl: null, seoScore: 90, seoIssues: [], formEndpoints: [], ...over }] });
  const http = (statusCode: number): Loose => ({ http: { statusCode } });
  const hop = { id: `sec:${PROD}/tls-expiry`, scope: 'site', severity: 'warn', title: 'certificate expires in 20 days', hint: `peep scan ${PROD} --only tls` };
  const dns = (all: string): Loose => ({ dns: { mx: [{ priority: 1, exchange: 'mx.example' }], spf: { raw: `v=spf1 a ${all}`, all, includes: [], ip4: [], ip6: [], redirect: null }, dmarc: null } });
  const cases: Array<[string, Loose, Loose, number]> = [
    ['score', sec(100), sec(50), 1],
    ['security check', sec(90, row('CSP', 'good')), sec(90, row('CSP', 'missing')), 1],
    ['SEO check', seo(90, row('Title', 'good')), seo(90, row('Title')), 1],
    ['conditional row', { html: {}, ...sec(90) }, { html: {}, ...sec(90, row('HTML comments')) }, 1],
    ['email auth', dns('-all'), dns('+all'), 1],
    ['site finding', { tls: {}, findings: [] }, { tls: {}, findings: [hop] }, 1],
    ['identifier', { exposedIdentifiers: [] }, { exposedIdentifiers: [{ kind: 'email', value: 'x@y.example' }] }, 1],
    ['root status', http(200), http(503), 1],
    ['noindex', bare(), bare({ isNoindex: true }), 1],
    ['route noindex', page({}), page({ isNoindex: true }), 1],
    ['route down', page({}), page({ ok: false, statusCode: 500 }), 1],
    ['route score', page({}), page({ seoScore: 80 }), 1],
  ];
  for (const [name, a, b, n] of cases) {
    const forward = diff(bare(a), bare(b));
    assert.equal(forward.regressions, n, `${name}: ${JSON.stringify(details(forward))}`);
    const back = diff(bare(b), bare(a));
    assert.ok(back.changes.length > 0, `${name}: the reverse is still reported`);
    assert.equal(back.regressions, 0, `${name} reversed: ${JSON.stringify(regressed(back))}`);
  }
});

test('regression: a new correlation finding counts, a resolved one does not', () => {
  const corr = (findings: Loose[]) => ({ correlation: { timestamp: 't', domains: [], findings, score: 1 } as unknown as CorrelationReport });
  const f = { type: 't', severity: 'low', domains: ['x.example'], detail: 'd' };
  assert.equal(buildDiff(corr([]), corr([f]), 'a', 'b').regressions, 1);
  assert.equal(buildDiff(corr([f]), corr([]), 'a', 'b').regressions, 0);
});

test('regression: neutral changes do not count', () => {
  const r = diff(bare({ html: { title: 'a' }, dns: { a: ['1.1.1.1'] }, analytics: { ga4: [] } }), bare({ html: { title: 'b' }, dns: { a: ['1.1.1.2'] }, analytics: { ga4: ['G-1'] } }));
  assert.equal(r.changes.length, 4);
  assert.equal(r.regressions, 0);
});

test('site findings: the twin of a check row and a gate finding are not reported again', () => {
  const f = (id: string, only: string): Loose => ({ id, scope: 'site', severity: 'crit', title: id, hint: `--only ${only}` });
  const b = bare({ security: { score: 9, headers: [row('X-Frame-Options', 'missing')] }, findings: [f(`sec:${PROD}/x-frame-options`, 'security'), f(`check:${PROD}/min-score`, 'x'), f(`scan:${PROD}/whois`, 'whois')] });
  const r = diff(bare({ security: { score: 9, headers: [row('X-Frame-Options', 'good')] }, findings: [] }), b);
  // whois: the older file never ran it.
  assert.deepEqual(details(r), [`${PROD}: security check now failing — X-Frame-Options: X-Frame-Options detail`]);
  const down = diff(bare({ http: { statusCode: 200 }, findings: [] }), bare({ http: null, findings: [f(`scan:${PROD}/http`, 'http')] }));
  assert.equal(down.regressions, 1);
});

test('unknown → failing: still printed as now failing, not a regression, and neither is the score it lowered', () => {
  const a = bare(seo(100, row('HTTPS', 'good')));
  const b = bare(seo(50, row('HTTPS', 'good'), row('Hreflang')));
  const r = diff(a, b);
  assert.deepEqual(details(r), [`${PROD}: SEO score 100 → 50 (regressed)`, `${PROD}: SEO check now failing — Hreflang: Hreflang detail`]);
  assert.equal(r.regressions, 0);
  // With a proven failure beside it, that check and the score count.
  const worse = diff(a, bare(seo(20, row('HTTPS', 'missing'), row('Hreflang'))));
  assert.deepEqual(regressed(worse), [`${PROD}: SEO score 100 → 20 (regressed)`, `${PROD}: SEO check now failing — HTTPS: HTTPS detail`]);
});

test('route checks the older audit skipped on a noindex page are not regressions', () => {
  const page = (over: Loose): Loose => bare({ pageAudits: [{ route: '/p', ok: true, title: null, canonicalUrl: null, formEndpoints: [], ...over }] });
  const r = diff(page({ isNoindex: true, seoScore: 100, seoIssues: [] }), page({ isNoindex: false, seoScore: 70, seoIssues: [row('Canonical URL')] }));
  assert.equal(r.regressions, 0, JSON.stringify(regressed(r)));
  const real = diff(page({ isNoindex: true, seoScore: 100, seoIssues: [] }), page({ isNoindex: false, seoScore: 70, seoIssues: [row('Title')] }));
  assert.equal(real.regressions, 2);
});

test('peep diff --fail-on-regression: exit codes, stderr line, JSON count', () => {
  const good = bare(sec(100, row('CSP', 'good')));
  const bad = bare(sec(50, row('CSP', 'missing')));
  const text = run(good, bad, '--fail-on-regression');
  assert.equal(text.status, 1);
  assert.match(text.err, /^Exit code 1: 2 regression\(s\)$/m);
  const json = run(good, bad, '--fail-on-regression', '-j');
  assert.equal(json.status, 1);
  assert.equal(JSON.parse(json.out).regressions, 2);
  assert.equal(run(good, bad).status, 0);
  assert.equal(run(bad, good, '--fail-on-regression').status, 0);
  const unknown = run(bare(sec(100)), bare(sec(100, row('CSP', 'missing'))), '--fail-on-regression');
  assert.equal(unknown.status, 0);
  assert.match(unknown.out, /not counted: 1 check\(s\) the older file did not evaluate/);
  const blind = run(site(PREV), site(PROD), '--fail-on-regression');
  assert.equal(blind.status, 1);
  assert.match(blind.err, /^Exit code 1: nothing was compared$/m);
});

// ── fields and rows added in this round, and JSON of an older peep ───

/** A snapshot 0.9.0 wrote (`emailAuth` is the marker), over https. */
const now = (over: Loose = {}): Loose => bare({ url: `https://${PROD}/`, http: { statusCode: 200, finalUrl: `https://${PROD}/` }, html: {}, emailAuth: [], ...over });
/** The same site as 0.8.0 wrote it: a dns section and no `emailAuth`. */
const before = (over: Loose = {}): Loose => bare({ url: `https://${PROD}/`, http: { statusCode: 200, finalUrl: `https://${PROD}/` }, html: {}, dns: { mx: [], spf: null, dmarc: null }, ...over });

test('JSON-LD address: a changed address is reported, a changed key-path shape is not', () => {
  const at = (address: string, ...keyPaths: string[]): Loose => now({ html: { jsonLdShapes: [{ type: 'Person', keyPaths, idFragments: [], addresses: [address] }] } });
  assert.deepEqual(details(diff(at('1 Old St'), at('2 New St'))), [`${PROD}: new JSON-LD address: 2 New St`, `${PROD}: removed JSON-LD address: 1 Old St`]);
  assert.deepEqual(details(diff(at('1 Old St', 'a'), at('1 Old St', 'a', 'b'))), []);
  assert.deepEqual(details(diff(before(), at('1 Old St'))).filter((d) => d.includes('address')), []);
});

test('conditional security rows: gone = fixed, new = regression; against an older file neither is claimed', () => {
  for (const name of ['Access-Control-Allow-Credentials', 'Cookies', 'CSP vendor hosts', 'Mixed content']) {
    const bad = now(sec(90, row(name)));
    const good = now(sec(90));
    assert.deepEqual(details(diff(bad, good)), [`${PROD}: security check fixed — ${name}`]);
    assert.equal(diff(good, bad).regressions, 1, name);
    assert.equal(diff(before(sec(90)), bad).regressions, 0, name);
  }
});

test('Mixed content: fewer routes or plain http in the newer scan is not a fix', () => {
  const page = (route: string): Loose => ({ route, url: `https://${PROD}${route}`, ok: true, isNoindex: false, title: null, canonicalUrl: null, seoScore: null, seoIssues: [], formEndpoints: [] });
  const bad = now({ ...sec(90, row('Mixed content')), pageAudits: [page('/a'), page('/b')] });
  const fewer = now({ ...sec(90, { ...row('Mixed content', 'good'), info: true }), pageAudits: [page('/a')] });
  const plain = now({ ...sec(90), http: { statusCode: 200, finalUrl: `http://${PROD}/` }, pageAudits: [page('/a'), page('/b')] });
  for (const b of [fewer, plain]) {
    const r = diff(bad, b);
    assert.ok(!details(r).some((d) => d.includes('Mixed content')), JSON.stringify(details(r)));
    assert.ok(r.compared?.notCompared?.some((n) => n.includes('Mixed content')));
  }
});

test('mixedContent: a new active URL on the root and on a route is a regression, a passive one is not', () => {
  const mc = (active: string[], passive: string[]): Loose => ({ active: active.map((url) => ({ element: 'script', url })), passive: passive.map((url) => ({ element: 'img', url })) });
  const at = (m?: Loose): Loose => now({ security: { score: 9, headers: [], ...(m ? { mixedContent: m } : {}) }, pageAudits: [{ route: '/a', url: `https://${PROD}/a`, ok: true, isNoindex: false, title: null, canonicalUrl: null, seoScore: null, seoIssues: [], formEndpoints: [], ...(m ? { mixedContent: m } : {}) }] });
  const r = diff(at(), at(mc(['http://x.example/a.js'], ['http://x.example/i.png'])));
  assert.equal(r.changes.length, 4, JSON.stringify(details(r)));
  assert.deepEqual(regressed(r), [`${PROD}: new mixed content (active): script http://x.example/a.js`, `${PROD}/a: new mixed content (active): script http://x.example/a.js`]);
  assert.deepEqual(details(diff(at(mc([], ['http://x.example/i.png'])), at(mc([], ['http://x.example/i.png'])))), []);
});

test('headerDrift: a new entry is one regression; a new build hash of a drifting asset, and an older file, are none', () => {
  const at = (...urls: string[]): Loose => now({ assets: { headerDrift: urls.map((url) => ({ url, header: 'Content-Security-Policy', page: 'a', asset: 'b' })) }, findings: urls.length ? [{ id: `sec:${PROD}/header-drift`, severity: 'warn', title: 't', hint: '--only assets,security' }] : [] });
  const u = (h: string): string => `https://${PROD}/_astro/app.${h}.js`;
  assert.deepEqual(regressed(diff(at(), at(u('Ab3dEf9h')))), [`${PROD}: new asset header drift: Content-Security-Policy on https://${PROD}/_astro/app.*.js`]);
  assert.deepEqual(details(diff(at(u('Ab3dEf9h')), at(u('Zz1yXw8v')))), []);
  assert.equal(diff(before({ assets: {}, findings: [] }), at(u('Ab3dEf9h'))).regressions, 0);
});

test('--headers-file on one side only: headers are named as not compared, never a regression; on both sides they are compared', () => {
  const strict = { 'x-frame-options': 'DENY' };
  const over = (headers: Loose, rating: string, score: number, noindex = false): Loose => now({
    isNoindex: noindex, http: { statusCode: 200, finalUrl: `https://${PROD}/`, headers, headersFromFile: ['x-frame-options', 'x-robots-tag'] },
    headersFile: { file: '_headers', url: '', applied: ['x-frame-options', 'x-robots-tag'], overridden: [], removed: [] }, ...sec(score, row('X-Frame-Options', rating)),
  });
  const without = now({ http: { statusCode: 200, finalUrl: `https://${PROD}/`, headers: strict }, ...sec(100, row('X-Frame-Options', 'good')) });
  const r = diff(without, over({}, 'missing', 50, true));
  assert.deepEqual(details(r), []);
  assert.match((r.compared?.notCompared ?? []).join('; '), /headers overlay differs: --headers-file in the second file only/);
  assert.equal(diff(over(strict, 'good', 100), over({}, 'missing', 50)).regressions, 2);
});

test('a 0.8.0 file against a 0.9.0 file: &amp; in asset URLs, script counts, the comment row and obfuscated emails are no site change', () => {
  const comments = { name: 'HTML comments', present: true, value: '2 comment(s)', rating: 'warning', detail: '2 HTML comment(s) present — may leak internal structure or names' };
  const old = before({
    assets: { ogImages: ['https://i.example/x?a=1&amp;b=2'], faviconUrl: '/f?a=1&amp;b=2', unnamedScriptCount: 3, jsHashes: [] },
    html: { emails: [], comments: ['x'] }, exposedIdentifiers: [], ...sec(90, comments),
  });
  const next = now({
    dns: { mx: [], spf: null, dmarc: null },
    assets: { ogImages: ['https://i.example/x?a=1&b=2'], faviconUrl: '/f?a=1&b=2', unnamedScriptCount: 0, jsHashes: [{ url: '/s', hash: 'h' }], headerDrift: [] },
    html: { emails: ['jane@x.example'], emailSources: { 'jane@x.example': ['obfuscated'] }, comments: ['x'] },
    exposedIdentifiers: [{ kind: 'email', value: 'jane@x.example', source: 'HTML obfuscated' }],
    ...sec(90, { ...row('HTML comments', 'good'), info: true }),
  });
  const r = diff(old, next);
  assert.deepEqual(details(r), []);
  assert.ok(r.compared?.notCompared?.some((n) => n.includes('1 obfuscated email(s)')));
  next.assets.ogImages = ['https://i.example/y?a=1&b=2'];
  assert.equal(details(diff(old, next)).length, 2);
});

test('a pages.dev host: an older file without `platform` is no change of SPF or DMARC', () => {
  const dns = { mx: [], spf: null, dmarc: null };
  assert.deepEqual(details(diff(before({ dns }), now({ emailAuth: undefined, dns: { ...dns, platform: 'pages.dev' } }))), []);
});

test('MX: a failed lookup is named and never read as removed records; a real removal is reported', () => {
  const dns = (over: Loose): Loose => now({ emailAuth: undefined, dns: { mx: [{ priority: 1, exchange: 'mx.example' }], spf: null, dmarc: null, mtaSts: null, ...over } });
  const failed = diff(dns({}), dns({ mx: [], mxError: 'ESERVFAIL' }));
  assert.deepEqual(details(failed), []);
  assert.deepEqual(failed.compared?.notCompared, [`${PROD}: MX (lookup failed in the second file)`]);
  assert.ok(details(diff(dns({}), dns({ mx: [] }))).includes(`${PROD}: removed MX record: 1 mx.example`));
});

test('dns and whois fields of this round: compared when both files carry them, silent against an older file', () => {
  const https = [{ priority: 1, target: '.', alpn: ['h2'], ipv4hint: ['192.0.2.1'], ipv6hint: [], ech: false }];
  const a = now({ dns: { mx: [], mtaSts: 'v=STSv1; id=1', tlsRpt: null, bimi: null, https }, whois: { registrantCountry: 'DE', registrantState: 'Hamburg' } });
  const b = now({ dns: { mx: [], mtaSts: null, tlsRpt: 'v=TLSRPTv1; rua=x', bimi: 'v=BIMI1; l=x', https: [{ ...https[0], alpn: ['h3', 'h2'], ipv4hint: ['192.0.2.2'] }] }, whois: { registrantCountry: 'AT', registrantState: 'Wien' } });
  const r = diff(a, b);
  assert.deepEqual(details(r).sort(), [
    `${PROD}: BIMI record (none) → v=BIMI1; l=x`, `${PROD}: MTA-STS record v=STSv1; id=1 → (none)`, `${PROD}: TLS-RPT record (none) → v=TLSRPTv1; rua=x`,
    `${PROD}: WHOIS registrant country DE → AT`, `${PROD}: WHOIS registrant state Hamburg → Wien`,
    `${PROD}: new HTTPS record: 1 . alpn=h3,h2`, `${PROD}: removed HTTPS record: 1 . alpn=h2`,
  ]);
  assert.equal(r.regressions, 0);
  assert.deepEqual(details(diff(now({ dns: { mx: [] }, whois: { registrantCountry: 'AT' } }), b)), []);
});

test('DKIM: a smaller key is one regression, a larger one none', () => {
  const key = (keyBits: number): Loose => now({ emailAuth: undefined, dns: { mx: [{ priority: 1, exchange: 'mx.example' }], spf: null, dmarc: null, mtaSts: null, dkim: [{ selector: 'google', raw: 'v=DKIM1; p=', keyBits }] } });
  assert.deepEqual(regressed(diff(key(4096), key(2048))), [`${PROD}: DKIM key google 4096-bit → 2048-bit`]);
  const up = diff(key(2048), key(4096));
  assert.equal(up.changes.length, 1);
  assert.equal(up.regressions, 0);
});

test('soft 404: a page or route that became one is a regression; its own noindex error page and an older file are not', () => {
  const s404 = (intended = false): Loose => ({ in: 'title', text: 'Page Not Found', statusCode: 200, intended });
  const at = (base: (o: Loose) => Loose, soft?: Loose): Loose => base({
    seo: { score: 50, checks: [], ...(soft ? { soft404: soft } : {}) },
    pageAudits: [{ route: '/a', url: `https://${PROD}/a`, ok: true, isNoindex: false, title: null, canonicalUrl: null, seoScore: 50, seoIssues: [], formEndpoints: [], ...(soft ? { soft404: soft } : {}) }],
    findings: soft ? [{ id: `seo:${PROD}/soft-404`, severity: 'warn', title: 't', hint: '--only seo' }] : [],
  });
  assert.deepEqual(regressed(diff(at(now), at(now, s404()))), [`${PROD}: now a soft 404 (title "Page Not Found")`, `${PROD}/a: now a soft 404 (title "Page Not Found")`]);
  assert.equal(diff(at(now), at(now, s404(true))).regressions, 0);
  assert.equal(diff(at(now, s404()), at(now)).regressions, 0);
  assert.deepEqual(details(diff(at(before), at(now, s404()))), []);
});

test('noindexSource: a moved noindex is named, and is neutral', () => {
  const at = (noindexSource?: string): Loose => now({ pageAudits: [{ route: '/a', ok: true, isNoindex: true, title: null, canonicalUrl: null, seoScore: null, seoIssues: [], formEndpoints: [], ...(noindexSource ? { noindexSource } : {}) }] });
  const r = diff(at('robots meta "noindex"'), at('X-Robots-Tag "noindex"'));
  assert.deepEqual(details(r), [`${PROD}/a: noindex source robots meta "noindex" → X-Robots-Tag "noindex"`]);
  assert.equal(r.regressions, 0);
  assert.deepEqual(details(diff(at(), at('X-Robots-Tag "noindex"'))), []);
});
