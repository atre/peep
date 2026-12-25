// Release 0.6.1: pre-push re-check findings. Every behaviour here is exercised
// through the command (cmdCheck / cmdFleet / cmdScan) or the scanner entry point
// against loopback servers on ephemeral ports, with short configured timeouts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import * as net from 'node:net';
import * as tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../src/config.js';
import { cmdCheck, evaluateCheck } from '../src/commands/check.js';
import { cmdFleet, rollupCheckFailures, formatRollupLine } from '../src/commands/fleet.js';
import { cmdScan, whoisStatusLine, sitemapStateText } from '../src/commands/scan.js';
import { buildDiff } from '../src/commands/diff.js';
import { scanDomain } from '../src/scanners/index.js';
import { scanRobotsDetailed } from '../src/scanners/robots.js';
import { scanHttp, httpFallbackCap } from '../src/scanners/http.js';
import { scanTls } from '../src/scanners/tls.js';
import { scanAssets, isImageBody } from '../src/scanners/assets.js';
import { queryRdap, RDAP_USER_AGENT } from '../src/scanners/whois.js';
import { toFindings, rollupFindings } from '../src/findings.js';
import { IP_LITERAL_SKIP_REASON, isFetchFailedFailure, isIpLiteralDomain } from '../src/utils.js';
import type { PeepConfig, ScanResult, ScanningConfig } from '../src/types.js';

// ── harness ──────────────────────────────────────────────────────────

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
  // The test runner reports over stdout in binary frames: only capture the command's own text.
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
  config.scanning = { ...config.scanning, timeout: 1500, scheme: 'http', whoisEnabled: true, hashContent: false, ...over };
  return config;
}
const scanning = (over: Partial<ScanningConfig> = {}): ScanningConfig => cfg(over).scanning;

const PAGE = '<!doctype html><html lang="en"><head><title>A fixture page for the recheck suite</title></head><body>ok</body></html>';
type Answer = [number, string] | 'hang';

/** Loopback server: `answers` maps a path to [status, body]; anything else is 404. `/` defaults to PAGE. */
async function site(answers: Record<string, Answer> = {}) {
  const table = answers; // live: callers may add routes once the port is known
  if (!('/' in table)) table['/'] = [200, PAGE];
  const seen: string[] = [];
  const srv = http.createServer((req, res) => {
    seen.push(req.url ?? '/');
    const a = table[new URL(req.url ?? '/', 'http://x.test').pathname] ?? [404, 'nf'];
    if (a === 'hang') return;
    res.writeHead(a[0], { 'content-type': req.url === '/' ? 'text/html' : 'text/plain' }).end(a[1]);
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return { target, seen, close: () => new Promise<void>((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}

async function silentServer() {
  const sockets = new Set<net.Socket>();
  const srv = net.createServer((s) => { sockets.add(s); s.on('data', () => {}); s.on('error', () => {}); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return { target, close: () => new Promise<void>((r) => { for (const s of sockets) s.destroy(); srv.close(() => r()); }) };
}

async function closedPort(): Promise<string> {
  const srv = net.createServer();
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const port = (srv.address() as AddressInfo).port;
  await new Promise<void>((r) => srv.close(() => r()));
  return `127.0.0.1:${port}`;
}

const SITEMAP = '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>';
const sitemapRobots = (target: string, ...paths: string[]) =>
  `User-agent: *\nAllow: /\n${paths.map((p) => `Sitemap: http://${target}${p}\n`).join('')}`;

/** A site whose robots.txt names the given sitemap paths, each answering as listed. */
async function siteNamingSitemaps(sitemaps: Record<string, Answer>) {
  const table: Record<string, Answer> = {};
  const real = await site(table);
  table['/robots.txt'] = [200, sitemapRobots(real.target, ...Object.keys(sitemaps))];
  Object.assign(table, sitemaps);
  return real;
}

// ── 1. RDAP User-Agent is generic ────────────────────────────────────

test('queryRdap sends a generic User-Agent: no tool, repo, URL or account name', async () => {
  let seen: string | null = null;
  const impl = (async (_u: unknown, init?: RequestInit) => {
    seen = new Headers(init?.headers).get('user-agent');
    return new Response(JSON.stringify({ events: [] }), { status: 200 });
  }) as typeof fetch;
  await queryRdap('https://rdap.invalid/domain/', 'example.com', impl);
  assert.ok(seen && (seen as string).length > 0, 'a User-Agent is still sent (the bootstrap refuses a bare node)');
  assert.equal(seen, RDAP_USER_AGENT);
  // exactly `<generic-name>/<version>`: no parenthesised comment, URL or account name can ride along
  assert.match(seen as unknown as string, /^[a-z]+-client\/\d+\.\d+$/);
  assert.doesNotMatch(seen as unknown as string, /peep/i);
});

// ── 2. IP-literal target: WHOIS and SPF/DMARC skipped, TLS is not ────

test('IP literal without http://: WHOIS is a deliberate skip shown as such, not "Invalid domain"', async () => {
  const r = await scanDomain('127.0.0.1:9', { config: { ...scanning(), scheme: undefined }, adultScoreThreshold: 30, skipWhois: false, only: ['whois'] });
  assert.deepEqual(r.errors, [{ scanner: 'whois', error: IP_LITERAL_SKIP_REASON }]);
  assert.equal(whoisStatusLine(r, ['whois']), `WHOIS: ${IP_LITERAL_SKIP_REASON}`);
  assert.deepEqual(toFindings(r).filter((f) => f.id.endsWith('/whois')), [], 'a deliberate skip is not a scanner failure');
});

test('IP literal without http://: SPF/DMARC are not judged (no email findings, gate notes it)', () => {
  const dns = { spf: null, dmarc: null, mx: [], dkim: [], a: [], aaaa: [], ns: [], txt: [], caa: [], cname: [] } as unknown as ScanResult['dns'];
  const r = { domain: '127.0.0.1:8080', url: 'https://127.0.0.1:8080', timestamp: '', duration: 0, isNoindex: false, dns, http: null, tls: null, whois: null, html: null, analytics: null, assets: null, robots: null, content: null, security: null, seo: null, tech: null, errors: [] } as ScanResult;
  assert.deepEqual(toFindings(r).filter((f) => f.id.startsWith('email:')), []);
  const g = evaluateCheck(r.domain, r, {}, { clusterOverride: null, securityThreshold: 0, requireSecurityTxt: false, expectNoindex: false, requireEmailAuth: true });
  assert.deepEqual(g.failures, []);
  assert.ok(g.notes.some((n) => n.startsWith('email auth not evaluated (IP literal target')), g.notes.join('|'));
  // a real name is still judged
  const named = { ...r, domain: 'example.com', url: 'https://example.com' } as ScanResult;
  assert.ok(toFindings(named).some((f) => f.id === 'email:example.com/spf'));
});

test('an https IP literal still gets a TLS attempt (only an explicit http:// target skips TLS)', async () => {
  const closed = await closedPort();
  const r = await scanDomain(closed, { config: { ...scanning(), scheme: undefined }, adultScoreThreshold: 30, skipWhois: true, only: ['tls'] });
  const e = r.errors.find((x) => x.scanner === 'tls');
  assert.ok(e && !e.error.startsWith('skipped'), `tls error: ${e?.error}`);
});

// ── 3. root error status gates `check --only html` ───────────────────

test('check --only html on a root that answers 503 fails (exit 1, names the status)', async () => {
  const s = await site({ '/': [503, 'unavailable'] });
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { only: 'html', 'min-score': '0' }));
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /HTTP 503/);
  } finally { await s.close(); }
});

test('check --only html keeps the root status for the gate without changing the SEO score or its checks', async () => {
  const s = await site({});
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { only: 'html', 'min-score': '0', format: 'json' }));
    const j = JSON.parse(r.out);
    assert.equal(j.scanResult.http.statusCode, 200);
    // the nine HTML checks less Hreflang (not applicable: a single-language page), no HTTPS check (http was not selected)
    assert.equal(j.scanResult.seo.evaluated, 8);
    assert.deepEqual(j.scanResult.seo.skipped, ['Hreflang']);
    assert.ok(!j.scanResult.seo.checks.some((c: { name: string }) => c.name === 'HTTPS'));
  } finally { await s.close(); }
});

// ── 4. --only and the notes ──────────────────────────────────────────

test('check --only html --require-seo robots.txt: a real 404 robots.txt is noted by name, not silently passed', async () => {
  const s = await site({});
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { only: 'html', 'require-seo': 'robots.txt', 'min-score': '0' }));
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /note: SEO check "robots\.txt" not evaluated \(robots excluded by --only\)/);
  } finally { await s.close(); }
});

test('check --only robots --require-seo robots.txt: judged from the robots result, no false "SEO gates not evaluated"', async () => {
  const present = await site({ '/robots.txt': [200, 'User-agent: *\nAllow: /\n'] });
  const absent = await site({});
  try {
    const ok = await runCommand(() => cmdCheck(present.target, cfg(), { only: 'robots', 'require-seo': 'robots.txt', 'min-score': '0' }));
    assert.equal(ok.code, 0, ok.out);
    assert.doesNotMatch(ok.out, /SEO gates not evaluated/);
    const bad = await runCommand(() => cmdCheck(absent.target, cfg(), { only: 'robots', 'require-seo': 'robots.txt', 'min-score': '0' }));
    assert.equal(bad.code, 1, bad.out);
    assert.match(bad.out, /SEO check "robots\.txt" not passing on \//);
  } finally { await present.close(); await absent.close(); }
});

test('check --only robots --min-seo: only robots.txt/Sitemap can be judged, the rest is noted by name', async () => {
  const s = await site({ '/robots.txt': [200, 'User-agent: *\nAllow: /\n'] });
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { only: 'robots', 'min-seo': '50', 'require-seo': 'robots.txt', 'min-score': '0' }));
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /note: SEO gates other than robots\.txt\/Sitemap not evaluated \(html excluded by --only\)/);
    assert.doesNotMatch(r.out, /below --min-seo/, 'a robots-only partial score is not judged against --min-seo');
  } finally { await s.close(); }
});

// ── 5. sitemap named in robots.txt: present / absent / unknown ───────

test('named sitemap that answers 503: unknown (not rated good); --require-seo Sitemap fails "not evaluated (fetch failed)"', async () => {
  const s = await siteNamingSitemaps({ '/sm.xml': [503, 'unavailable'] });
  try {
    const { result, sitemap } = await scanRobotsDetailed(s.target, scanning());
    assert.equal(sitemap, 'unknown');
    assert.equal(result.sitemapState, 'unknown');
    assert.deepEqual(result.fetchFailed, ['/sm.xml']);
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { 'require-seo': 'Sitemap', 'min-score': '0', only: 'html,robots' }));
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /SEO check "Sitemap" not passing on \/ — not evaluated \(fetch failed\)/);
  } finally { await s.close(); }
});

test('named sitemap that answers 404: absent and rated missing (not good)', async () => {
  const s = await siteNamingSitemaps({ '/gone.xml': [404, 'nf'] });
  try {
    const r = await scanDomain(s.target, { config: scanning(), adultScoreThreshold: 30, skipWhois: true, skipAssets: true, only: ['http', 'html', 'robots'] });
    assert.equal(r.robots?.sitemapState, 'absent');
    const ch = r.seo?.checks.find((c) => c.name === 'Sitemap');
    assert.equal(ch?.rating, 'missing');
    assert.match(ch?.detail ?? '', /no sitemap is served/);
    const gate = await runCommand(() => cmdCheck(s.target, cfg(), { 'require-seo': 'Sitemap', 'min-score': '0', only: 'html,robots' }));
    assert.equal(gate.code, 1);
    assert.doesNotMatch(gate.out, /not evaluated \(fetch failed\)/);
  } finally { await s.close(); }
});

test('several named sitemaps: present if any is present; else unknown if any is unknown; else absent', async () => {
  const mixes: Array<[Record<string, Answer>, string]> = [
    [{ '/a.xml': [404, 'nf'], '/b.xml': [200, SITEMAP] }, 'present'],
    [{ '/a.xml': [404, 'nf'], '/b.xml': [503, 'x'] }, 'unknown'],
    [{ '/a.xml': [503, 'x'], '/b.xml': [200, SITEMAP] }, 'present'],
    [{ '/a.xml': [404, 'nf'], '/b.xml': [410, 'gone'] }, 'absent'],
  ];
  for (const [sitemaps, expected] of mixes) {
    const s = await siteNamingSitemaps(sitemaps);
    try {
      const { result } = await scanRobotsDetailed(s.target, scanning());
      assert.equal(result.sitemapState, expected, JSON.stringify(sitemaps));
    } finally { await s.close(); }
  }
});

// ── a sitemap named on another host is never contacted ───────────────

/** A site whose robots.txt text is given verbatim (it may name any URL). */
async function siteWithRobots(robots: (target: string) => string, extra: Record<string, Answer> = {}) {
  const table: Record<string, Answer> = { ...extra };
  const real = await site(table);
  table['/robots.txt'] = [200, robots(real.target)];
  return real;
}

test('sitemap named only on another host: never fetched, not listed in fetchFailed, rated as a named sitemap (good); gate passes', async () => {
  const s = await siteWithRobots(() => 'User-agent: *\nAllow: /\nSitemap: https://elsewhere.invalid/sm.xml\n');
  try {
    const r = await scanDomain(s.target, { config: scanning(), adultScoreThreshold: 30, skipWhois: true, skipAssets: true, only: ['http', 'html', 'robots'] });
    assert.equal(r.robots?.sitemapState, 'unverified');
    assert.equal(r.robots?.fetchFailed, undefined);
    assert.ok(!s.seen.includes('/sm.xml'), `requests: ${s.seen.join(' ')}`);
    const ch = r.seo?.checks.find((c) => c.name === 'Sitemap');
    assert.equal(ch?.rating, 'good');
    assert.match(ch?.detail ?? '', /^https:\/\/elsewhere\.invalid\/sm\.xml \(not verified: /, 'one label only: the printer adds "Sitemap:"');
    assert.doesNotMatch(ch?.detail ?? '', /^Sitemap:/i);
    const gate = await runCommand(() => cmdCheck(s.target, cfg(), { 'require-seo': 'robots.txt,Sitemap', 'min-score': '0', only: 'html,robots' }));
    assert.equal(gate.code, 0, gate.out);
    const text = await runCommand(() => cmdScan([s.target], cfg(), { only: 'robots,http', 'skip-whois': true }));
    assert.match(text.out, /Sitemap: not verified \(not all named sitemaps were checked\)/);
  } finally { await s.close(); }
});

test('sitemap on the www/apex alias of the target (any port) is verified and fetched from the target', async () => {
  const s = await siteWithRobots((t) => `Sitemap: http://www.localhost:${t.split(':')[1]}/sm.xml\nSitemap: http://localhost:9/other.xml\n`, { '/sm.xml': [200, SITEMAP], '/other.xml': [200, SITEMAP] });
  try {
    const { result } = await scanRobotsDetailed(`localhost:${s.target.split(':')[1]}`, scanning());
    assert.equal(result.sitemapState, 'present');
    assert.ok(s.seen.includes('/sm.xml') && s.seen.includes('/other.xml'), s.seen.join(' '));
  } finally { await s.close(); }
});

test('the sitemap query string is sent to the target', async () => {
  const s = await siteWithRobots((t) => `Sitemap: http://${t}/sm.xml?v=2\n`, { '/sm.xml': [200, SITEMAP] });
  try {
    const { result } = await scanRobotsDetailed(s.target, scanning());
    assert.equal(result.sitemapState, 'present');
    assert.ok(s.seen.includes('/sm.xml?v=2'), s.seen.join(' '));
  } finally { await s.close(); }
});

test('same-host sitemap 404 plus an other-host one: unverified, rated good; a 503 on the same host still wins as unknown', async () => {
  const mixed = await siteWithRobots((t) => `Sitemap: http://${t}/gone.xml\nSitemap: https://elsewhere.invalid/sm.xml\n`);
  const failing = await siteWithRobots((t) => `Sitemap: http://${t}/down.xml\nSitemap: https://elsewhere.invalid/sm.xml\n`, { '/down.xml': [503, 'x'] });
  try {
    const m = await scanRobotsDetailed(mixed.target, scanning());
    assert.equal(m.result.sitemapState, 'unverified');
    assert.equal(m.result.fetchFailed, undefined);
    const f = await scanRobotsDetailed(failing.target, scanning());
    assert.equal(f.result.sitemapState, 'unknown');
    assert.deepEqual(f.result.fetchFailed, ['/down.xml']);
  } finally { await mixed.close(); await failing.close(); }
});

test('at most five distinct same-host sitemaps are fetched', async () => {
  const names = ['s1', 's2', 's3', 's4', 's5', 's6', 's7'].map((n) => `/${n}.xml`);
  const s = await siteWithRobots((t) => names.map((n) => `Sitemap: http://${t}${n}\n`).join(''));
  try {
    await scanRobotsDetailed(s.target, scanning());
    assert.equal(s.seen.filter((u) => /^\/s\d\.xml$/.test(u)).length, 5, s.seen.join(' '));
  } finally { await s.close(); }
});

test('more than five named: when the five fetched are all 404 and the rest was never checked, the state is unverified, not absent', async () => {
  const names = ['a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7'].map((n) => `/${n}.xml`);
  const s = await siteWithRobots((t) => names.map((n) => `Sitemap: http://${t}${n}\n`).join(''), { '/a6.xml': [200, SITEMAP] });
  try {
    const { result } = await scanRobotsDetailed(s.target, scanning());
    assert.equal(result.sitemapState, 'unverified');
    assert.ok(!s.seen.includes('/a6.xml'), 'the sixth is beyond the cap');
    const gate = await runCommand(() => cmdCheck(s.target, cfg(), { 'require-seo': 'Sitemap', 'min-score': '0', only: 'html,robots' }));
    assert.equal(gate.code, 0, gate.out);
  } finally { await s.close(); }
});

test('a named sitemap that answers 200 with an HTML page is absent, and the detail does not claim a 404/410', async () => {
  const s = await siteWithRobots((t) => `Sitemap: http://${t}/sm.xml\n`, { '/sm.xml': [200, PAGE] });
  try {
    const r = await scanDomain(s.target, { config: scanning(), adultScoreThreshold: 30, skipWhois: true, skipAssets: true, only: ['http', 'html', 'robots'] });
    assert.equal(r.robots?.sitemapState, 'absent');
    // The detail names the sitemap URL: take the loopback host:port out first, or a port such as 54041 reads as a status.
    const detail = (r.seo?.checks.find((c) => c.name === 'Sitemap')?.detail ?? '').split(s.target).join('<host>');
    assert.doesNotMatch(detail, /404|410/);
  } finally { await s.close(); }
});

test('IP-literal detection covers IPv6 (`[::1]:port`); names are not literals', async () => {
  assert.equal(isIpLiteralDomain('[::1]:8080'), true);
  assert.equal(isIpLiteralDomain('[::1]'), true);
  assert.equal(isIpLiteralDomain('127.0.0.1:8080'), true);
  assert.equal(isIpLiteralDomain('localhost:8080'), false);
  const r = await scanDomain('[::1]:9', { config: { ...scanning(), scheme: undefined }, adultScoreThreshold: 30, skipWhois: false, only: ['whois'] });
  assert.deepEqual(r.errors, [{ scanner: 'whois', error: IP_LITERAL_SKIP_REASON }]);
});

test('check --only html on a page that is auth-gated fails too (the fetched page is the login challenge)', async () => {
  const srv = http.createServer((_q, res) => { res.writeHead(200, { 'content-type': 'text/html', 'cf-access-domain': 'login.example' }).end(PAGE); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    const r = await runCommand(() => cmdCheck(target, cfg(), { only: 'html', 'min-score': '0' }));
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /requires authentication \(cloudflare-access\)/);
  } finally { srv.closeAllConnections(); srv.close(); }
});

test('sitemapStateText derives the state for JSON written before 0.6.1', () => {
  assert.equal(sitemapStateText({ sitemapUrls: ['https://example.com/s.xml'] }), 'present');
  assert.equal(sitemapStateText({ sitemapUrls: [], fetchFailed: ['/robots.txt'] }), 'unknown (fetch failed)');
  assert.equal(sitemapStateText({ sitemapUrls: [] }), 'absent');
});

// ── text report through cmdScan (robots.txt line + sitemap line) ─────

test('scan text: a failed fetch prints "unknown (fetch failed)" for robots.txt and Sitemap; a 404 prints "absent"', async () => {
  const failing = await site({ '/robots.txt': [503, 'x'], '/sitemap.xml': [503, 'x'] });
  const missing = await site({});
  try {
    const f = await runCommand(() => cmdScan([failing.target], cfg(), { only: 'robots,http', 'skip-whois': true }));
    assert.match(f.out, /robots\.txt: unknown \(fetch failed\)/);
    assert.match(f.out, /Sitemap: unknown \(fetch failed\)/);
    const m = await runCommand(() => cmdScan([missing.target], cfg(), { only: 'robots,http', 'skip-whois': true }));
    assert.match(m.out, /robots\.txt: absent/);
    assert.match(m.out, /Sitemap: absent/);
    const named = await siteNamingSitemaps({ '/sm.xml': [200, SITEMAP] });
    try {
      const p = await runCommand(() => cmdScan([named.target], cfg(), { only: 'robots,http', 'skip-whois': true }));
      assert.match(p.out, /Sitemap: present — http:\/\/127\.0\.0\.1:\d+\/sm\.xml/);
    } finally { await named.close(); }
  } finally { await failing.close(); await missing.close(); }
});

// ── composition wired in the commands ────────────────────────────────

test('cmdCheck -j attaches the gate failures to scanResult.findings as check:<d>/<rule>', async () => {
  const s = await site({ '/': [503, 'unavailable'] });
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { format: 'json', 'min-score': '0' }));
    assert.equal(r.code, 1);
    const j = JSON.parse(r.out);
    assert.ok(j.scanResult.findings.some((f: { id: string }) => f.id === `check:${s.target}/site-unreachable-http-error`), JSON.stringify(j.scanResult.findings.map((f: { id: string }) => f.id)));
  } finally { await s.close(); }
});

test('cmdFleet -j attaches per-domain gate failures, so the fleet findings carry the check: rollup', async () => {
  const a = await site({});
  const b = await site({});
  try {
    const r = await runCommand(() => cmdFleet(cfg(), { format: 'json', only: 'http,html,robots', 'skip-whois': true, 'require-security-txt': true, 'min-score': '0' }, [a.target, b.target]));
    assert.equal(r.code, 0, 'fleet does not gate the exit code');
    const j = JSON.parse(r.out);
    assert.ok(j.findings.some((f: { id: string; count?: number }) => f.id === 'check:fleet/security-txt-missing' && f.count === 2), JSON.stringify(j.findings.map((f: { id: string }) => f.id)));
  } finally { await a.close(); await b.close(); }
});

// ── fleet rollup titles and error count ──────────────────────────────

test('fleet rollup: a domain whose security.txt fetch failed is "unknown", not "missing"; ids unchanged', async () => {
  const miss = await site({});
  const fail1 = await site({ '/.well-known/security.txt': [503, 'x'] });
  const fail2 = await site({ '/.well-known/security.txt': [503, 'x'] });
  try {
    const flags = { only: 'http,html,robots', 'skip-whois': true, 'require-security-txt': true, 'min-score': '0' };
    const mixed = await runCommand(() => cmdFleet(cfg(), flags, [miss.target, fail1.target]));
    assert.match(mixed.err, /same check fails on 2\/2 domains: security\.txt missing \(fetch failed on 1 of 2, unknown\)/);
    const allFailed = await runCommand(() => cmdFleet(cfg(), flags, [fail1.target, fail2.target]));
    assert.match(allFailed.err, /same check fails on 2\/2 domains: security\.txt not evaluated \(fetch failed\)/);
    assert.doesNotMatch(allFailed.err, /security\.txt missing/);
    const json = await runCommand(() => cmdFleet(cfg(), { ...flags, format: 'json' }, [fail1.target, fail2.target]));
    const j = JSON.parse(json.out);
    const f = j.findings.find((x: { id: string }) => x.id === 'check:fleet/security-txt-missing');
    assert.ok(f, 'id kept');
    assert.match(f.title, /fetch failed, not confirmed/);
  } finally { await miss.close(); await fail1.close(); await fail2.close(); }
});

test('fleet text: a failure unique to one domain also says "fetch failed", not "missing"', async () => {
  const good = await site({ '/.well-known/security.txt': [200, 'Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00.000Z\n'] });
  const fail = await site({ '/.well-known/security.txt': [503, 'x'] });
  try {
    const r = await runCommand(() => cmdFleet(cfg(), { only: 'http,html,robots', 'skip-whois': true, 'require-security-txt': true, 'min-score': '0' }, [good.target, fail.target]));
    assert.match(r.err, new RegExp(`${fail.target.replace(/\./g, '\\.')}\\s+security\\.txt not evaluated \\(fetch failed\\)`));
    assert.doesNotMatch(r.err, /security\.txt missing/);
  } finally { await good.close(); await fail.close(); }
});

test('fleet rollup: robots.txt / Sitemap "not evaluated" lines roll up as unknown, not as a miss', () => {
  const f = 'SEO check "Sitemap" not passing on / — not evaluated (fetch failed), required by --require-seo';
  assert.equal(isFetchFailedFailure(f), true);
  assert.equal(isFetchFailedFailure('SEO check "Sitemap" not passing on / — No sitemap referenced in robots.txt'), false);
  const rows = rollupCheckFailures([
    { domain: 'a.example', passed: false, failures: [f], notes: [] },
    { domain: 'b.example', passed: false, failures: ['SEO check "Sitemap" not passing on / — No sitemap referenced in robots.txt'], notes: [] },
  ]);
  assert.equal(rows.length, 1);
  assert.match(formatRollupLine(rows[0]), /Sitemap \(fetch failed on 1 of 2, unknown\)/);
});

test('rollupFindings: ids stay, the title says when members only failed to fetch', () => {
  const mk = (domain: string, title: string): ScanResult => ({ domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false, dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null, robots: null, content: null, security: null, seo: null, tech: null, errors: [], findings: [{ id: `check:${domain}/security-txt-missing`, scope: 'site', severity: 'crit', title }] } as ScanResult);
  const out = rollupFindings([mk('a.example', 'security.txt not found — its fetch failed, so it is not confirmed absent; required'), mk('b.example', 'security.txt not found — required by --require-security-txt')]);
  assert.equal(out[0].id, 'check:fleet/security-txt-missing');
  assert.match(out[0].title, /\(fetch failed on 1, not confirmed\)/);
});

test('fleet summary: deliberate skips (TLS/WHOIS on an http:// target) are not counted as errors', async () => {
  const a = await site({});
  const b = await site({});
  try {
    const r = await runCommand(() => cmdFleet(cfg(), { only: 'http,tls,whois' }, [a.target, b.target]));
    assert.doesNotMatch(r.err, /total errors across fleet/);
    assert.doesNotMatch(r.err, /\(\d+ err\)/);
  } finally { await a.close(); await b.close(); }
});

// ── 9. diff: changed root title ──────────────────────────────────────

test('peep diff reports a changed root page title (not only --pages routes)', () => {
  const mk = (title: string | null): ScanResult => ({ domain: 'a.example', url: 'https://a.example', timestamp: '', duration: 0, isNoindex: false, dns: null, http: null, tls: null, whois: null, html: title === undefined ? null : ({ title } as ScanResult['html']), analytics: null, assets: null, robots: null, content: null, security: null, seo: null, tech: null, errors: [] }) as ScanResult;
  const d = buildDiff({ scans: [mk('Old title')] }, { scans: [mk('New title')] }, 'a', 'b');
  assert.ok(d.changes.some((c) => c.type === 'page_change' && c.detail === 'a.example: title "Old title" → "New title"'), JSON.stringify(d.changes));
  assert.equal(d.summary.changed, 1);
  const same = buildDiff({ scans: [mk('Same')] }, { scans: [mk('Same')] }, 'a', 'b');
  assert.equal(same.changes.length, 0);
});

// ── 8. favicon: only a non-empty image is hashed ─────────────────────

const PNG = Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex');

test('isImageBody: empty, HTML and text are not images; image content-type or magic bytes are', () => {
  assert.equal(isImageBody(Buffer.alloc(0), 'image/x-icon'), false);
  assert.equal(isImageBody(Buffer.from('<!doctype html><html></html>'), 'text/html'), false);
  assert.equal(isImageBody(Buffer.from('plain text'), null), false);
  assert.equal(isImageBody(PNG, 'application/octet-stream'), true);
  assert.equal(isImageBody(Buffer.from('anything'), 'image/png'), true);
  assert.equal(isImageBody(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>'), 'text/plain'), true);
  assert.equal(isImageBody(Buffer.from('00000100', 'hex'), null), true);
});

test('scanAssets: an empty 200 or an HTML catch-all at /favicon.ico gets no hash; a real icon does', async () => {
  const run = async (answer: Answer, ct?: string) => {
    const srv = http.createServer((_q, res) => {
      if (answer === 'hang') return;
      res.writeHead(answer[0], { 'content-type': ct ?? 'text/html' }).end(answer[1]);
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
    try { return await scanAssets(target, '<html></html>', scanning()); } finally { srv.closeAllConnections(); srv.close(); }
  };
  assert.equal((await run([200, ''], 'image/x-icon')).faviconHash, null, 'empty body');
  assert.equal((await run([200, PAGE], 'text/html')).faviconHash, null, 'HTML catch-all');
  const real = await run([200, PNG.toString('latin1')], 'image/png');
  assert.ok(real.faviconHash && real.faviconHash.length > 0);
});

// ── 10. small ────────────────────────────────────────────────────────

test('check text: a partial SEO headline carries the score --min-seo judges', async () => {
  const s = await site({});
  try {
    const r = await runCommand(() => cmdCheck(s.target, cfg(), { only: 'html', 'min-score': '0' }));
    assert.match(r.out, /SEO \d+\/12 evaluated \(partial\), score \d+/);
  } finally { await s.close(); }
});

test('TLS timeout error names its duration', async () => {
  const s = await silentServer();
  try {
    await assert.rejects(scanTls(s.target, 200), /TLS connection timed out after 0\.2s/);
  } finally { await s.close(); }
});

test('README/.peeprc.example/lockfile agree with the release', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'));
  assert.equal(lock.packages[''].license, pkg.license);
  assert.equal(lock.packages[''].version, pkg.version);
  assert.equal(lock.version, pkg.version);
  assert.equal(JSON.parse(readFileSync(join(root, '.peeprc.example'), 'utf8')).scanning.hashContent, true);
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  assert.doesNotMatch(readme, /`check` only\. (Fail if the SEO|Comma-separated SEO|Comma-separated `glob:none`|Comma-separated route globs)/);
  assert.doesNotMatch(readme, /No critical scan errors \(DNS\/HTTP\/TLS\)/);
});

// ── previously untested behaviours ───────────────────────────────────

test('http fallback after an https timeout waits at most the cap (not the full timeout twice)', async () => {
  const s = await silentServer();
  const saved = httpFallbackCap.ms;
  httpFallbackCap.ms = 150;
  try {
    const start = Date.now();
    await assert.rejects(scanHttp(s.target, { ...scanning(), scheme: undefined, timeout: 700 }), /timed out/);
    const took = Date.now() - start;
    assert.ok(took >= 650, `first attempt waits the full timeout (${took} ms)`);
    assert.ok(took < 1200, `capped fallback ends well before 2 x 700 ms (${took} ms)`);
  } finally { httpFallbackCap.ms = saved; await s.close(); }
});

test('robots: after a hung robots.txt the sequential /sitemap.xml wait is capped', async () => {
  const s = await site({ '/robots.txt': 'hang', '/sitemap.xml': 'hang' });
  const saved = httpFallbackCap.ms;
  httpFallbackCap.ms = 150;
  try {
    const start = Date.now();
    const { result, sitemap } = await scanRobotsDetailed(s.target, { ...scanning(), timeout: 700 });
    const took = Date.now() - start;
    assert.equal(sitemap, 'unknown');
    assert.ok(result.fetchFailed?.includes('/sitemap.xml'));
    assert.ok(took >= 650 && took < 1200, `700 ms + capped 150 ms, not 1400 (${took} ms)`);
  } finally { httpFallbackCap.ms = saved; await s.close(); }
});

test('http timeout after a completed TLS handshake says "TLS handshake OK, no HTTP response"', async (t) => {
  let key: string; let cert: string;
  try {
    const dir = mkdtempSync(join(tmpdir(), 'peep-tls-'));
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'), '-subj', '/CN=localhost', '-days', '1'], { stdio: 'ignore' });
    key = readFileSync(join(dir, 'k.pem'), 'utf8');
    cert = readFileSync(join(dir, 'c.pem'), 'utf8');
  } catch { t.skip('openssl not available to mint a throwaway test certificate'); return; }
  const sockets = new Set<net.Socket>();
  const srv = tls.createServer({ key, cert }, (s) => { s.on('data', () => {}); s.on('error', () => {}); });
  srv.on('connection', (s) => { sockets.add(s); s.on('error', () => {}); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    // fetch() rejects the self-signed certificate on its own, so run the http scan
    // against the handshake-only server with verification off for this process.
    const prev = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
    try {
      const r = await scanDomain(target, { config: { ...scanning(), scheme: undefined, timeout: 500 }, adultScoreThreshold: 30, skipWhois: true, only: ['http', 'tls'] });
      const e = r.errors.find((x) => x.scanner === 'http');
      assert.ok(r.tls, 'the TLS handshake itself succeeded');
      assert.match(e?.error ?? '', /timed out after 0\.5s — TLS handshake OK, no HTTP response$/);
    } finally {
      if (prev === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED; else process.env.NODE_TLS_REJECT_UNAUTHORIZED = prev;
    }
  } finally { for (const s of sockets) s.destroy(); await new Promise<void>((r) => srv.close(() => r())); }
});
