// Acceptance tests for plans/2026-12-25-check-gate.md (lane L6) — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Casts keep the build green until the new exports exist; those tests then fail at runtime.
// Loopback servers on ephemeral ports and `*.example` names only: the repo is public.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../src/config.js';
import * as checkMod from '../src/commands/check.js';
import * as fleetMod from '../src/commands/fleet.js';
import * as findingsMod from '../src/findings.js';
import { scanDomain } from '../src/scanners/index.js';
import { classifyCheckFailure } from '../src/utils.js';
import type { CheckGateOptions } from '../src/commands/check.js';
import type { FleetCheckResult } from '../src/commands/fleet.js';
import type { Finding, PageAudit, PeepConfig, RobotsResult, ScanResult, ScanningConfig, SecurityTxtSummary } from '../src/types.js';

const { cmdCheck, evaluateCheck } = checkMod;
const { cmdFleet, rollupCheckFailures, formatRollupLine } = fleetMod;
const { toFindings, hopsWithoutHsts } = findingsMod;

type Flags = Record<string, string | boolean>;
type Alias = { from: string; to: string };
const gateHintFlags = (checkMod as unknown as { gateHintFlags?: (flags: Flags) => string }).gateHintFlags;
const robotsBlockedAgent = (checkMod as unknown as { robotsBlockedAgent?: (r: Pick<ScanResult, 'robots'>) => string | null }).robotsBlockedAgent;
const securityTxtInvalidReason = (checkMod as unknown as { securityTxtInvalidReason?: (s: SecurityTxtSummary | undefined) => string | null }).securityTxtInvalidReason;
const gateFailureKey = (findingsMod as unknown as { gateFailureKey?: (f: string) => { route: string | null; name: string } }).gateFailureKey;
const checkFindings = findingsMod.checkFindings as unknown as (r: Pick<ScanResult, 'domain' | 'url' | 'findings'>, failures: string[], gateFlags?: string) => Finding[];
const attachCheckFindings = fleetMod.attachCheckFindings as unknown as (r: ScanResult[], c: FleetCheckResult[], gateFlags?: string) => void;
const foldCheckDetail = (fleetMod as unknown as {
  foldCheckDetail?: (r: FleetCheckResult[], a?: Alias[]) => Array<{ domain: string; site: string | null; failures: string[] }>;
}).foldCheckDetail;

// ── harness (same shape as test/round-2026-11-22-recheck.test.ts) ────

class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

/** Run a command in-process: process.exit becomes a throw, console/stdout are captured. */
async function runCommand(fn: () => Promise<unknown>): Promise<{ code: number; out: string; err: string }> {
  const origExit = process.exit;
  const origLog = console.log;
  const origErr = console.error;
  const origWrite = process.stdout.write;
  let out = '';
  let err = '';
  let code = 0;
  process.exit = ((c?: number) => { throw new ExitSignal(c ?? 0); }) as typeof process.exit;
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  console.error = (...a: unknown[]) => { err += `${a.join(' ')}\n`; };
  process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
    if (typeof chunk !== 'string') return (origWrite as (...a: unknown[]) => boolean).call(process.stdout, chunk, ...rest);
    out += chunk;
    return true;
  }) as typeof process.stdout.write;
  try { await fn(); } catch (e) { if (e instanceof ExitSignal) code = e.code; else throw e; }
  finally { process.exit = origExit; console.log = origLog; console.error = origErr; process.stdout.write = origWrite; }
  const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '');
  return { code, out: strip(out), err: strip(err) };
}

function cfg(over: Partial<ScanningConfig> = {}): PeepConfig {
  const config = loadConfig('/nonexistent/peeprc.json');
  config.scanning = { ...config.scanning, timeout: 5000, scheme: 'http', whoisEnabled: true, hashContent: false, ...over };
  return config;
}

const PAGE = '<!doctype html><html lang="en"><head><title>A fixture page for the check-gate suite</title></head><body>ok</body></html>';
const NOINDEX_PAGE = PAGE.replace('<title>', '<meta name="robots" content="noindex"><title>');
type Answer = [number, string, Record<string, string>?];

/** Loopback server: `answers` maps a path to [status, body, headers?]; anything else is 404. `/` defaults to PAGE. */
async function site(answers: Record<string, Answer> = {}) {
  const table = answers;
  if (!('/' in table)) table['/'] = [200, PAGE];
  const seen: string[] = [];
  const srv = http.createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://x.test').pathname;
    seen.push(path);
    const a = table[path] ?? [404, 'nf'];
    res.writeHead(a[0], { 'content-type': /\.(txt|xml)$/.test(path) ? 'text/plain' : 'text/html', ...(a[2] ?? {}) }).end(a[1]);
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return { target, seen, close: () => new Promise<void>((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}

async function closedPort(): Promise<string> {
  const srv = net.createServer();
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const port = (srv.address() as AddressInfo).port;
  await new Promise<void>((r) => srv.close(() => r()));
  return `127.0.0.1:${port}`;
}

/** Two loopback hosts: `alias` answers every request with a 301 to the same path on `site`, which serves `html` at `/`. */
async function aliasPair(html = PAGE) {
  const siteSrv = http.createServer((req, res) => {
    if (new URL(req.url ?? '/', 'http://x.test').pathname === '/') res.writeHead(200, { 'content-type': 'text/html' }).end(html);
    else res.writeHead(404, { 'content-type': 'text/plain' }).end('nf');
  });
  await new Promise<void>((r) => siteSrv.listen(0, '127.0.0.1', r));
  const siteTarget = `127.0.0.1:${(siteSrv.address() as AddressInfo).port}`;
  const aliasSrv = http.createServer((req, res) => { res.writeHead(301, { location: `http://${siteTarget}${req.url ?? '/'}` }).end(); });
  await new Promise<void>((r) => aliasSrv.listen(0, '127.0.0.1', r));
  const alias = `127.0.0.1:${(aliasSrv.address() as AddressInfo).port}`;
  const close = async () => {
    for (const s of [siteSrv, aliasSrv]) { s.closeAllConnections(); await new Promise<void>((r) => s.close(() => r())); }
  };
  return { site: siteTarget, alias, close };
}

// ── fixtures for the pure gate ───────────────────────────────────────

function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain: 'a.example', url: 'https://a.example', timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: { score: 80, headers: [], formProviders: [] }, seo: null, tech: null, errors: [],
    ...over,
  };
}
const opts = (over: Record<string, unknown> = {}): CheckGateOptions =>
  ({ clusterOverride: null, securityThreshold: 50, requireSecurityTxt: false, expectNoindex: false, ...over }) as CheckGateOptions;
const page = (route: string, over: Partial<PageAudit> = {}): PageAudit => ({
  route, url: `https://a.example${route}`, statusCode: 200, ok: true, title: 't', htmlLang: 'en',
  canonicalUrl: null, isNoindex: false, hreflang: [], seoScore: 90, seoIssues: [], formEndpoints: [], ...over,
});
const robots = (over: Partial<RobotsResult> = {}): RobotsResult => ({
  robotsTxt: null, robotsTxtHash: null, sitemapUrls: [], sitemapHash: null, affiliateRedirectPaths: [],
  adsTxt: null, adsTxtHash: null, adsTxtPubIds: [], securityTxt: null, humansTxt: null, ...over,
});
const robotsTxtBlocking = (...agents: string[]) => robots({
  robotsTxt: 'x', robotsSummary: { blockedAgents: agents, blocksAll: agents.includes('*'), disallowPaths: [], agentCount: agents.length },
});
const secTxt = (over: Partial<SecurityTxtSummary> = {}): RobotsResult => robots({
  securityTxt: 'x',
  securityTxtSummary: { contacts: ['mailto:security@a.example'], expires: '2099-01-01T00:00:00.000Z', expiresInDays: 26000, policy: null, hasSignature: false, ...over },
});
const httpOk = (statusCode = 200): ScanResult['http'] => ({
  statusCode, headers: {}, serverHeader: null, poweredBy: null, contentType: 'text/html', timing: 1, redirectChain: [],
  setCookies: [], xRobotsTag: null, finalUrl: 'https://a.example/', acceptLanguage: null,
});
const seoResult = (score: number): ScanResult['seo'] => ({
  score, evaluated: 12, total: 12,
  checks: [{ name: 'Hreflang', present: false, value: null, rating: 'warning', detail: 'No hreflang' }],
});
const NOINDEX_ROUTE = 'Route /404.html is NOINDEX (redirects to /404, 308) — remove noindex before deploying';

// ── 1. the index verdict under --only (plan step 2) ──────────────────

test('S2 · check --only dns: a noindex sent only as an X-Robots-Tag header fails the gate', async () => {
  const s = await site({ '/': [200, PAGE, { 'x-robots-tag': 'noindex' }] });
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { only: 'dns', 'min-score': '0' }));
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /Site is NOINDEX/);
    assert.match(r.out, /Index: NOINDEX/);
  } finally { await s.close(); }
});

test('S2 · check --only dns: a noindex set only in a robots meta fails the gate, and no html result is reported', async () => {
  const s = await site({ '/': [200, NOINDEX_PAGE] });
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { only: 'dns', 'min-score': '0', format: 'json' }));
    assert.equal(r.code, 1, r.out);
    const j = JSON.parse(r.out);
    assert.ok(j.failures.some((f: string) => f.startsWith('Site is NOINDEX')), JSON.stringify(j.failures));
    assert.equal(j.scanResult.isNoindex, true);
    assert.equal(j.scanResult.html, null, 'html was not selected: no html result');
    assert.equal(j.scanResult.security, null);
    assert.equal(j.scanResult.content, null);
    assert.equal(j.scanResult.seo, null, 'no SEO score appears from the gate fetch');
  } finally { await s.close(); }
});

test('S2 · check --only dns: a root answering 503 fails the gate and the strip says DOWN', async () => {
  const s = await site({ '/': [503, 'down'] });
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { only: 'dns', 'min-score': '0' }));
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /✗ HTTP 503 —/);
    assert.match(r.out, /Index: DOWN \(HTTP 503\)/);
  } finally { await s.close(); }
});

test('S3 · check --only dns: a root whose fetch fails is a gate failure, and the strip does not say LIVE', async () => {
  const target = await closedPort();
  const r = await runCommand(() => cmdCheck(target, cfg(), { only: 'dns', 'min-score': '0' }));
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /Critical scanner error \[http\]/);
  assert.match(r.out, /Index: UNKNOWN \(root not fetched\)/);
  assert.doesNotMatch(r.out, /Index: LIVE/);
});

test('S2 · check --only tls and --only whois reach the same verdict as --only dns', async () => {
  const s = await site({ '/': [200, PAGE, { 'x-robots-tag': 'noindex' }] });
  try {
    for (const only of ['tls', 'whois']) {
      const r = await runCommand(() => cmdCheck(s.target, cfg(), { only, 'min-score': '0' }));
      assert.equal(r.code, 1, `${only}: ${r.out}`);
      assert.match(r.out, /Site is NOINDEX/, only);
    }
  } finally { await s.close(); }
});

test('S2 · check --only dns on an indexable root still passes, with Index: LIVE from a real fetch', async () => {
  const s = await site({});
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { only: 'dns', 'min-score': '0' }));
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Index: LIVE/);
    assert.ok(s.seen.includes('/'), `the root was fetched: ${JSON.stringify(s.seen)}`);
  } finally { await s.close(); }
});

test('S2 · scanDomain: retainHttp sets isNoindex under --only robots without changing the partial SEO result; without it the root is not fetched', async () => {
  const s = await site({ '/': [200, NOINDEX_PAGE] });
  try {
    const plain = await scanDomain(s.target, { config: cfg().scanning, only: ['robots'], skipWhois: true });
    assert.equal(plain.isNoindex, false);
    assert.ok(!s.seen.includes('/'), 'no gate, no root fetch (fleet is unchanged)');
    const gated = await scanDomain(s.target, { config: cfg().scanning, only: ['robots'], skipWhois: true, retainHttp: true });
    assert.equal(gated.isNoindex, true);
    assert.equal(gated.html, null);
    assert.equal(gated.http?.statusCode, 200);
    assert.deepEqual(gated.seo, plain.seo, 'the score --min-seo judges is the same');
  } finally { await s.close(); }
});

// ── 2. robots.txt that closes the site (plan step 3) ─────────────────

test('S3 · robotsBlockedAgent: `*` and Googlebot count, another agent or no summary does not', () => {
  assert.equal(typeof robotsBlockedAgent, 'function', 'robotsBlockedAgent must be exported from src/commands/check.ts');
  assert.equal(robotsBlockedAgent!({ robots: robotsTxtBlocking('*') }), 'all crawlers');
  assert.equal(robotsBlockedAgent!({ robots: robotsTxtBlocking('GoogleBot') }), 'Googlebot');
  assert.equal(robotsBlockedAgent!({ robots: robotsTxtBlocking('GPTBot') }), null);
  assert.equal(robotsBlockedAgent!({ robots: robots({ robotsTxt: 'x' }) }), null);
  assert.equal(robotsBlockedAgent!({ robots: null }), null);
});

test('S3 · evaluateCheck: Disallow: / for all crawlers fails; a pre-launch declaration turns it into a note', () => {
  const fail = evaluateCheck('a.example', scan({ robots: robotsTxtBlocking('*') }), {}, opts());
  assert.deepEqual(fail.failures, ['robots.txt blocks all crawlers (Disallow: /) — remove the rule before deploying']);
  const google = evaluateCheck('a.example', scan({ robots: robotsTxtBlocking('Googlebot') }), {}, opts());
  assert.deepEqual(google.failures, ['robots.txt blocks Googlebot (Disallow: /) — remove the rule before deploying']);
  const pre = evaluateCheck('a.example', scan({ robots: robotsTxtBlocking('*') }), {}, opts({ expectNoindex: true }));
  assert.deepEqual(pre.failures, []);
  assert.ok(pre.notes.includes('robots.txt blocks all crawlers (declared pre-launch)'), JSON.stringify(pre.notes));
  assert.deepEqual(evaluateCheck('a.example', scan({ robots: robotsTxtBlocking('GPTBot') }), {}, opts()).failures, []);
});

test('S3 · check: a robots.txt with Disallow: / fails, the strip says BLOCKED, the finding id is stable', async () => {
  const s = await site({ '/robots.txt': [200, 'User-agent: *\nDisallow: /\n'] });
  try {
    const text = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0' }));
    assert.equal(text.code, 1, text.out);
    assert.match(text.out, /✗ robots\.txt blocks all crawlers/);
    assert.match(text.out, /Index: BLOCKED \(robots\.txt\)/);
    const json = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0', format: 'json' }));
    const ids = (JSON.parse(json.out).scanResult.findings as Finding[]).map((f) => f.id);
    assert.ok(ids.includes(`check:${s.target}/robots-txt-blocks-crawlers`), JSON.stringify(ids.filter((i) => i.startsWith('check:'))));
    const pre = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0', expect: 'noindex' }));
    assert.equal(pre.code, 0, pre.out);
    assert.match(pre.out, /Index: BLOCKED \(robots\.txt, pre-launch, expected\)/);
  } finally { await s.close(); }
});

// ── 3. security.txt validity behind --require-security-txt (plan step 4) ──

test('S4 · securityTxtInvalidReason: no Contact, a past, missing or unparsable Expires; a valid or unsummarised file has none', () => {
  assert.equal(typeof securityTxtInvalidReason, 'function', 'securityTxtInvalidReason must be exported from src/commands/check.ts');
  const sum = (over: Partial<SecurityTxtSummary>) => secTxt(over).securityTxtSummary;
  assert.equal(securityTxtInvalidReason!(sum({})), null);
  assert.equal(securityTxtInvalidReason!(undefined), null, 'older JSON without the summary: presence is all that can be judged');
  assert.equal(securityTxtInvalidReason!(sum({ contacts: [] })), 'no Contact field');
  assert.equal(securityTxtInvalidReason!(sum({ expires: null, expiresInDays: null })), 'no Expires field');
  assert.equal(securityTxtInvalidReason!(sum({ expires: 'next spring', expiresInDays: null })), 'Expires "next spring" is not a date');
  assert.equal(securityTxtInvalidReason!(sum({ expires: '2020-01-01T00:00:00.000Z', expiresInDays: -2520 })), 'expired 2520 days ago');
  assert.equal(securityTxtInvalidReason!(sum({ expires: 'x', expiresInDays: -1 })), 'expired 1 day ago');
  assert.equal(securityTxtInvalidReason!(sum({ contacts: [], expires: 'x', expiresInDays: -3 })), 'no Contact field, expired 3 days ago');
  assert.equal(securityTxtInvalidReason!(sum({ expiresInDays: 0 })), null, 'expires within the day: still valid');
});

test('S4 · evaluateCheck: --require-security-txt fails an invalid file; without the flag it is not judged', () => {
  const bad = scan({ robots: secTxt({ contacts: [] }) });
  assert.deepEqual(evaluateCheck('a.example', bad, {}, opts({ requireSecurityTxt: true })).failures,
    ['security.txt invalid — no Contact field; required by --require-security-txt (RFC 9116)']);
  assert.deepEqual(evaluateCheck('a.example', bad, {}, opts()).failures, []);
  assert.deepEqual(evaluateCheck('a.example', scan({ robots: secTxt() }), {}, opts({ requireSecurityTxt: true })).failures, []);
  assert.deepEqual(evaluateCheck('a.example', scan({ robots: robots({ securityTxt: 'x' }) }), {}, opts({ requireSecurityTxt: true })).failures, []);
});

test('S4 · check --require-security-txt: an expired security.txt fails the gate', async () => {
  const s = await site({ '/.well-known/security.txt': [200, 'Contact: mailto:security@a.example\nExpires: 2020-01-01T00:00:00.000Z\n'] });
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0', 'require-security-txt': true, format: 'json' }));
    assert.equal(r.code, 1, r.out);
    const j = JSON.parse(r.out);
    assert.ok(j.failures.some((f: string) => /^security\.txt invalid — expired \d+ days ago; required by --require-security-txt/.test(f)), JSON.stringify(j.failures));
    assert.ok((j.scanResult.findings as Finding[]).some((f) => f.id === `check:${s.target}/security-txt-invalid`));
  } finally { await s.close(); }
});

// ── 4. the root is judged once; finding ids are unique (plan step 5) ──

test('S5 · evaluateCheck: a "/" page audit is not a second SEO target next to the root', () => {
  const r = evaluateCheck('a.example', scan({ http: httpOk(), seo: seoResult(95), pageAudits: [page('/', { seoScore: 95 }), page('/a', { seoScore: 100 })] }), {}, opts({ minSeoScore: 99 }));
  assert.deepEqual(r.failures, ['SEO score 95/100 on / is below --min-seo 99 — failing: Hreflang']);
});

test('S5 · evaluateCheck: the "/" route is not judged again when the root was fetched; it is when the root was not', () => {
  const down = evaluateCheck('a.example', scan({ http: httpOk(404), pageAudits: [page('/', { ok: false, statusCode: 404 })] }), {}, opts());
  assert.equal(down.failures.length, 1, JSON.stringify(down.failures));
  assert.match(down.failures[0], /^HTTP 404 —/);
  const noindex = evaluateCheck('a.example', scan({ http: httpOk(), isNoindex: true, pageAudits: [page('/', { isNoindex: true })] }), {}, opts());
  assert.equal(noindex.failures.length, 1, JSON.stringify(noindex.failures));
  assert.match(noindex.failures[0], /^Site is NOINDEX/);
  const noRoot = evaluateCheck('a.example', scan({ http: null, pageAudits: [page('/', { ok: false, statusCode: 404 })] }), {}, opts());
  assert.deepEqual(noRoot.failures, ['Route / returned HTTP 404'], 'fleet under --only dns keeps its "/" route verdict');
});

test('S5 · toFindings: a "/" page audit adds no @/ twin of the root SEO findings', () => {
  const issue = { name: 'Hreflang', present: false, value: null, rating: 'warning' as const, detail: 'No hreflang' };
  const ids = toFindings(scan({ seo: seoResult(95), pageAudits: [page('/', { seoIssues: [issue] }), page('/a', { seoIssues: [issue] })] })).map((f) => f.id);
  assert.deepEqual(ids.filter((i) => i.startsWith('seo:')), ['seo:a.example/hreflang', 'seo:a.example/hreflang@/a']);
});

test('S5 · checkFindings: the same failure twice is one finding; a second failure with the same id gets a numbered id', () => {
  const twice = checkFindings({ domain: 'a.example', url: 'https://a.example' }, ['Site is NOINDEX — x', 'Site is NOINDEX — x']);
  assert.deepEqual(twice.map((f) => f.id), ['check:a.example/site-noindex']);
  const two = checkFindings({ domain: 'a.example', url: 'https://a.example' }, ['Route /a is NOINDEX — x', 'Route /a is NOINDEX (redirects to /b, 301) — x']);
  assert.deepEqual(two.map((f) => f.id), ['check:a.example/route-noindex-a', 'check:a.example/route-noindex-a-2']);
});

test('S5 · check --pages "/,/a" --min-seo: one line for the root, every finding id unique, a repeated route audited once', async () => {
  const s = await site({ '/a': [200, PAGE] });
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0', 'min-seo': '99', pages: '/,/a,/a', format: 'json' }));
    assert.equal(r.code, 1, r.out);
    const j = JSON.parse(r.out);
    assert.equal(j.failures.filter((f: string) => /^SEO score \d+\/100 on \/ is below/.test(f)).length, 1, JSON.stringify(j.failures));
    const ids = (j.scanResult.findings as Finding[]).map((f) => f.id);
    assert.equal(new Set(ids).size, ids.length, `duplicate ids: ${JSON.stringify(ids.filter((id, i) => ids.indexOf(id) !== i))}`);
    assert.ok(!ids.some((id) => id.endsWith('@/')), 'no @/ twin');
    assert.deepEqual((j.scanResult.pageAudits as PageAudit[]).map((p) => p.route), ['/', '/a']);
  } finally { await s.close(); }
});

// ── 5. a check: finding's hint reproduces it (plan step 6) ───────────

test('S6 · gateHintFlags: the gate flags of the run, in a fixed order, shell-quoted where needed', () => {
  assert.equal(typeof gateHintFlags, 'function', 'gateHintFlags must be exported from src/commands/check.ts');
  assert.equal(gateHintFlags!({}), '');
  assert.equal(gateHintFlags!({ format: 'json', 'skip-whois': true, config: '/Users/u/.peeprc', quiet: true }), '', 'not gate flags: left out');
  assert.equal(
    gateHintFlags!({ pages: '/,/404', 'min-seo': '99', 'require-seo': 'Open Graph,Hreflang', cluster: 'clean', 'expect-noindex': '/404*', 'require-email-auth': true, prelaunch: true }),
    '--cluster clean --prelaunch --expect-noindex "/404*" --min-seo 99 --require-seo "Open Graph,Hreflang" --require-email-auth --pages /,/404',
  );
});

test('S6 · checkFindings / attachCheckFindings: the hint carries the gate flags; without them it is the bare command', () => {
  const r = { domain: 'a.example', url: 'https://a.example' };
  assert.equal(checkFindings(r, ['Site is NOINDEX — x'], '--min-seo 99')[0].hint, 'peep check a.example --min-seo 99');
  assert.equal(checkFindings(r, ['Site is NOINDEX — x'])[0].hint, 'peep check a.example');
  const s = scan();
  attachCheckFindings([s], [{ domain: 'a.example', passed: false, failures: ['Site is NOINDEX — x'], notes: [] }], '--only dns');
  assert.equal(s.findings?.[0].hint, 'peep check a.example --only dns');
});

test('S6 · check -j: the hint of a --min-seo failure names --min-seo and --pages', async () => {
  const s = await site({ '/a': [200, PAGE] });
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { 'min-score': '0', 'min-seo': '99', pages: '/,/a', format: 'json' }));
    const f = (JSON.parse(r.out).scanResult.findings as Finding[]).find((x) => x.id === `check:${s.target}/seo-score-below-min-seo`);
    assert.equal(f?.hint, `peep check http://${s.target} --min-score 0 --min-seo 99 --pages /,/a`);
  } finally { await s.close(); }
});

// ── 6. notes (plan step 7) ───────────────────────────────────────────

test('S7 · evaluateCheck: required SEO checks that a noindex route skips are named in a note', () => {
  const r = evaluateCheck('a.example', scan({ http: httpOk(), seo: seoResult(100), pageAudits: [page('/404', { isNoindex: true, seoScore: 100 })] }), {},
    opts({ requiredSeoChecks: ['Meta Description', 'Canonical URL', 'Structured Data', 'Open Graph'], expectNoindexRoutes: ['/404*'] }));
  assert.deepEqual(r.failures, []);
  assert.ok(r.notes.includes('/404: Meta Description, Canonical URL, Structured Data not evaluated (noindex)'), JSON.stringify(r.notes));
  assert.ok(!r.notes.some((n) => n.startsWith('/: ')), 'an indexable root gets no such note');
});

test('S7 · evaluateCheck: the --expect-hreflang exemption note prints without any SEO gate', () => {
  const r = evaluateCheck('a.example', scan({ pageAudits: [page('/blog/a'), page('/cv/')] }), {}, opts({ expectHreflang: [{ glob: '/blog/*', value: 'none' }] }));
  assert.deepEqual(r.failures, []);
  assert.deepEqual(r.notes, ['/blog/a: Hreflang exempt (--expect-hreflang)']);
});

// ── 7. a route that redirects shows the hop (plan step 8) ────────────

test('S8 · evaluateCheck: a noindex route that redirected says where, and the failure still classifies as Route NOINDEX', () => {
  const r = evaluateCheck('a.example', scan({
    pageAudits: [page('/404.html', { isNoindex: true, redirectStatus: 308, redirectedTo: 'https://a.example/404' }), page('/x', { isNoindex: true, redirectStatus: 302, redirectedTo: 'https://b.example/y' })],
  }), {}, opts());
  assert.deepEqual(r.failures, [NOINDEX_ROUTE, 'Route /x is NOINDEX (redirects to https://b.example/y, 302) — remove noindex before deploying']);
  assert.deepEqual(classifyCheckFailure(NOINDEX_ROUTE), { route: '/404.html', name: 'Route NOINDEX' });
});

test('S8 · fleet rollup: the hop wording still rolls up by route across domains', () => {
  const rows = rollupCheckFailures([
    { domain: 'a.example', passed: false, failures: [NOINDEX_ROUTE], notes: [] },
    { domain: 'b.example', passed: false, failures: ['Route /404.html is NOINDEX — remove noindex before deploying'], notes: [] },
  ]);
  assert.equal(rows.length, 1);
  assert.equal(formatRollupLine(rows[0]), '/404.html: Route NOINDEX on 2/2 domains');
});

test('S8 · fleet -v: a redirecting noindex route rolls up by its route and the detail shows the hop', async () => {
  const s = await site({ '/a': [200, NOINDEX_PAGE], '/old': [301, '', { location: '/a' }] });
  try {
    const r = await runCommand(() => cmdFleet(cfg(), { 'skip-whois': true, only: 'http,html', 'min-score': '0', pages: '/old', verbose: true }, [s.target]));
    assert.match(r.err, /\/old: Route NOINDEX/);
    assert.match(r.err, /✗ Route \/old is NOINDEX \(redirects to \/a, 301\)/);
  } finally { await s.close(); }
});

// ── 8. fleet: a verdict on a clean run, aliases folded in the -v detail (plan step 9) ──

test('S3 · gateFailureKey: the two new gate failures get short stable names; every other failure classifies as before', () => {
  assert.equal(typeof gateFailureKey, 'function', 'gateFailureKey must be exported from src/findings.ts');
  assert.deepEqual(gateFailureKey!('robots.txt blocks Googlebot (Disallow: /) — remove the rule before deploying'), { route: null, name: 'robots.txt blocks crawlers' });
  assert.deepEqual(gateFailureKey!('security.txt invalid — no Contact field; required by --require-security-txt (RFC 9116)'), { route: null, name: 'security.txt invalid' });
  assert.deepEqual(gateFailureKey!(NOINDEX_ROUTE), classifyCheckFailure(NOINDEX_ROUTE));
  const rows = rollupCheckFailures([
    { domain: 'a.example', passed: false, failures: ['robots.txt blocks all crawlers (Disallow: /) — remove the rule before deploying'], notes: [] },
    { domain: 'b.example', passed: false, failures: ['robots.txt blocks Googlebot (Disallow: /) — remove the rule before deploying'], notes: [] },
  ]);
  assert.equal(formatRollupLine(rows[0]), 'same check fails on 2/2 domains: robots.txt blocks crawlers');
});

test('S9 · fleet: a run where every gate passes says so, also under --brief; a failing run does not; an --only run does not claim "all pass"', async () => {
  const ok = await site({});
  const bad = await site({ '/': [200, NOINDEX_PAGE] });
  try {
    const flags = { 'skip-whois': true, 'min-score': '0' };
    const clean = await runCommand(() => cmdFleet(cfg(), flags, [ok.target]));
    assert.match(clean.err, /deploy gates: 1 site\(s\), all pass/);
    const brief = await runCommand(() => cmdFleet(cfg(), { ...flags, brief: true }, [ok.target]));
    assert.equal(brief.err.trim(), 'deploy gates: 1 site(s), all pass');
    const failing = await runCommand(() => cmdFleet(cfg(), flags, [ok.target, bad.target]));
    assert.doesNotMatch(failing.err, /deploy gates:/);
    const partial = await runCommand(() => cmdFleet(cfg(), { ...flags, only: 'dns,tls' }, [ok.target]));
    assert.match(partial.err, /deploy gates: 1 site\(s\), no failure — only dns,tls scanned, other gates not evaluated/);
    assert.doesNotMatch(partial.err, /all pass/);
  } finally { await ok.close(); await bad.close(); }
});

test('S9 · foldCheckDetail: an alias lists only what its site does not, and drops out when nothing is left', () => {
  assert.equal(typeof foldCheckDetail, 'function', 'foldCheckDetail must be exported from src/commands/fleet.ts');
  const seo = 'SEO score 95/100 on / is below --min-seo 100 — failing: Hreflang';
  const rows: FleetCheckResult[] = [
    { domain: 'www.a.example', passed: false, failures: [seo, 'Site is NOINDEX — x'], notes: [] },
    { domain: 'a.example', passed: false, failures: ['SEO score 94/100 on / is below --min-seo 100 — failing: Hreflang'], notes: [] },
    { domain: 'www.b.example', passed: false, failures: [seo], notes: [] },
    { domain: 'b.example', passed: false, failures: [seo], notes: [] },
    { domain: 'c.example', passed: true, failures: [], notes: [] },
  ];
  const aliases = [{ from: 'www.a.example', to: 'a.example' }, { from: 'www.b.example', to: 'b.example' }, { from: 'www.z.example', to: 'z.example' }];
  assert.deepEqual(foldCheckDetail!(rows, aliases), [
    { domain: 'www.a.example', site: 'a.example', failures: ['Site is NOINDEX — x'] },
    { domain: 'a.example', site: null, failures: ['SEO score 94/100 on / is below --min-seo 100 — failing: Hreflang'] },
    { domain: 'b.example', site: null, failures: [seo] },
  ]);
  assert.deepEqual(foldCheckDetail!(rows.slice(0, 1)), [{ domain: 'www.a.example', site: null, failures: [seo, 'Site is NOINDEX — x'] }]);
});

test('S9 · fleet -v: apex + redirect alias list a shared failure once in the per-domain detail', async () => {
  const p = await aliasPair(NOINDEX_PAGE);
  try {
    const r = await runCommand(() => cmdFleet(cfg(), { 'skip-whois': true, only: 'http,html', 'min-score': '0', verbose: true }, [p.alias, p.site]));
    assert.match(r.err, /Per-domain deploy-gate detail \(-v\):/);
    assert.equal((r.err.match(/✗ Site is NOINDEX/g) ?? []).length, 1, r.err);
  } finally { await p.close(); }
});

// ── 9. the preloaded-TLD lookup survives a trailing dot (plan step 10) ──

test('S10 · hopsWithoutHsts: a trailing dot does not defeat the preloaded-TLD exemption, and does not hide a real hop', () => {
  const hop = (domain: string, host: string): Pick<ScanResult, 'domain' | 'http'> => ({
    domain,
    http: { ...httpOk()!, hops: [{ url: `https://${host}/`, status: 301, hsts: false }], redirectChain: [`https://${host}/`], finalUrl: 'https://elsewhere.example/' },
  });
  assert.deepEqual(hopsWithoutHsts(hop('www.a.dev.', 'www.a.dev.')), [], '.dev is preloaded as a whole');
  assert.equal(hopsWithoutHsts(hop('www.a.dev', 'www.a.dev')).length, 0);
  assert.equal(hopsWithoutHsts(hop('www.a.example.', 'www.a.example.')).length, 1, 'still flagged outside a preloaded TLD');
  assert.equal(hopsWithoutHsts(hop('www.a.example', 'www.a.example')).length, 1);
});
