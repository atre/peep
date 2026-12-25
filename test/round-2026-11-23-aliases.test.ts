// Acceptance tests for plans/2026-11-23-aliases-report.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports and parameters exist; tests then fail at runtime.
// Pure fixtures use *.example; the command tests use two loopback servers on ephemeral ports.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../src/config.js';
import * as findingsMod from '../src/findings.js';
import * as fleetMod from '../src/commands/fleet.js';
import * as reportMod from '../src/commands/report.js';
import * as correlateMod from '../src/commands/correlate.js';
import { cmdClassify } from '../src/commands/classify.js';
import { buildReport, formatReportText } from '../src/correlation/scoring.js';
import type { CorrelationReport, DnsResult, Finding, PeepConfig, ScanResult } from '../src/types.js';

type Alias = { from: string; to: string };
type FleetCheck = { domain: string; passed: boolean; failures: string[]; notes: string[] };
type RollupEntry = { route: string | null; name: string; count: number; totalDomains: number; domains: string[] };
type Clusters = Record<string, string[]>;

const { cmdFleet } = fleetMod;
const { cmdReport } = reportMod;
const { cmdCorrelate } = correlateMod;
const foldAliases = (correlateMod as unknown as {
  foldAliases?: <T extends { domain: string }>(rows: T[], aliases: Alias[]) => T[];
}).foldAliases;
const rollupCheckFailures = fleetMod.rollupCheckFailures as unknown as (r: FleetCheck[], aliases?: Alias[]) => RollupEntry[];
const fleetEnvelope = fleetMod.fleetEnvelope as unknown as (
  r: ScanResult[], check: { results: FleetCheck[]; rollup: RollupEntry[] }, aliases?: Alias[],
) => { results: ScanResult[]; findings: Finding[]; aliases?: Alias[] };
const spoofableSites = (fleetMod as unknown as {
  spoofableSites?: (r: ScanResult[], aliases?: Alias[]) => Array<{ domain: string; why: string }>;
}).spoofableSites;
const rollupFindings = findingsMod.rollupFindings as unknown as (r: ScanResult[], aliases?: Alias[]) => Finding[];
const perSiteSummaryLines = (reportMod as unknown as {
  perSiteSummaryLines?: (r: ScanResult[], aliases: Alias[], clusters: Clusters) => string[];
}).perSiteSummaryLines;
const reportFileText = (reportMod as unknown as {
  reportFileText?: (r: ScanResult[], aliases: Alias[], clusters: Clusters, report: CorrelationReport) => string;
}).reportFileText;

// ── pure fixtures ────────────────────────────────────────────────────

function scan(domain: string, over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}
/** A domain that receives mail and publishes no SPF and no DMARC. */
const noAuthDns = (domain: string): DnsResult => ({
  a: ['192.0.2.1'], aaaa: [], mx: [{ exchange: `mx.${domain}`, priority: 10 }], txt: [], ns: [], cname: [],
  googleVerification: null, microsoftVerification: null, facebookVerification: null,
  spf: null, dmarc: null, caa: [], dkim: [],
});
const finding = (id: string, severity: 'crit' | 'warn' = 'warn'): Finding => ({ id, scope: 'site', severity, title: id });
const chk = (domain: string, failures: string[]): FleetCheck => ({ domain, passed: failures.length === 0, failures, notes: [] });

const WWW_A: Alias = { from: 'www.a.example', to: 'a.example' };
const WWW_B: Alias = { from: 'www.b.example', to: 'b.example' };
const M_A: Alias = { from: 'm.a.example', to: 'a.example' };
const SCORE = 'Security score 40/100 is below threshold 50 — fix security headers';
const SECTXT = 'security.txt not found — required by --require-security-txt';
const WHOIS = 'Critical scanner error [whois]: unavailable';

// ── (1) one site, one row: the folding rule ──────────────────────────

test('foldAliases: an alias row is dropped when its target is in the list, kept when it is not', () => {
  assert.equal(typeof foldAliases, 'function', 'foldAliases must be exported from src/commands/correlate.ts');
  const rows = [{ domain: 'a.example' }, { domain: 'www.a.example' }, { domain: 'b.example' }];
  assert.deepEqual(foldAliases!(rows, [WWW_A]).map((r) => r.domain), ['a.example', 'b.example']);
  assert.deepEqual(
    foldAliases!([{ domain: 'www.a.example' }, { domain: 'b.example' }], [WWW_A]).map((r) => r.domain),
    ['www.a.example', 'b.example'],
    'the target is not listed, so the alias row is the only trace of that site and stays',
  );
  assert.deepEqual(foldAliases!(rows, []).map((r) => r.domain), ['a.example', 'www.a.example', 'b.example']);
});

// ── (2) fleet rollups ────────────────────────────────────────────────

test('rollupCheckFailures: apex and its www alias are one site — a shared failure counts once, over one domain', () => {
  const checks = [chk('a.example', [SCORE]), chk('www.a.example', [SCORE])];
  const folded = rollupCheckFailures(checks, [WWW_A]);
  assert.equal(folded.length, 1);
  assert.deepEqual(
    { count: folded[0].count, totalDomains: folded[0].totalDomains, domains: folded[0].domains },
    { count: 1, totalDomains: 1, domains: ['a.example'] },
  );
  // regression guard: without aliases nothing folds
  const plain = rollupCheckFailures(checks);
  assert.deepEqual({ count: plain[0].count, totalDomains: plain[0].totalDomains }, { count: 2, totalDomains: 2 });
});

test('rollupCheckFailures: a failure only the alias has stays under the alias; sites, not hosts, are counted', () => {
  const checks = [
    chk('a.example', [SCORE]),
    chk('www.a.example', [SCORE, WHOIS]),
    chk('m.a.example', [WHOIS]),
    chk('b.example', [SCORE]),
    chk('www.b.example', [SECTXT]),
  ];
  const r = rollupCheckFailures(checks, [WWW_A, M_A, WWW_B]);
  const by = (name: string) => r.find((e) => e.name === name);
  const score = by('Security score below threshold');
  assert.ok(score, JSON.stringify(r));
  assert.deepEqual({ count: score!.count, totalDomains: score!.totalDomains, domains: score!.domains }, { count: 2, totalDomains: 2, domains: ['a.example', 'b.example'] });
  const whois = by('Critical scanner error [whois]');
  assert.ok(whois, 'a failure the apex does not have must not vanish with the alias');
  assert.deepEqual({ count: whois!.count, domains: whois!.domains }, { count: 1, domains: ['www.a.example'] }, 'two aliases of one site count once');
  const sectxt = by('security.txt missing');
  assert.deepEqual({ count: sectxt?.count, domains: sectxt?.domains }, { count: 1, domains: ['www.b.example'] });
});

test('spoofableSites: a www alias with the same weak email auth as its apex is listed once', () => {
  assert.equal(typeof spoofableSites, 'function', 'spoofableSites must be exported from src/commands/fleet.ts');
  const rs = ['a.example', 'www.a.example', 'b.example'].map((d) => scan(d, { dns: noAuthDns(d) }));
  const rows = spoofableSites!(rs, [WWW_A]);
  assert.deepEqual(rows.map((r) => r.domain), ['a.example', 'b.example']);
  assert.match(rows[0].why, /SPF missing/);
  assert.match(rows[0].why, /DMARC missing/);
  assert.deepEqual(spoofableSites!(rs).map((r) => r.domain), ['a.example', 'www.a.example', 'b.example']);
});

test('rollupFindings: a finding the alias shares with its apex is counted and listed once', () => {
  const csp = (d: string) => finding(`sec:${d}/content-security-policy`);
  const a = scan('a.example', { findings: [csp('a.example')] });
  const www = scan('www.a.example', { findings: [csp('www.a.example'), finding('scan:www.a.example/whois', 'crit')] });
  const b = scan('b.example', { findings: [csp('b.example')] });

  assert.deepEqual(
    rollupFindings([a, www], [WWW_A]).map((x) => x.id),
    ['sec:a.example/content-security-policy', 'scan:www.a.example/whois'],
    'one site: no fleet rollup, the shared finding once, the alias-only finding kept',
  );

  const three = rollupFindings([a, www, b], [WWW_A]);
  const roll = three.find((x) => x.id === 'sec:fleet/content-security-policy');
  assert.ok(roll, JSON.stringify(three.map((x) => x.id)));
  assert.equal(roll!.count, 2);
  assert.deepEqual(roll!.domains, ['a.example', 'b.example']);
  assert.match(roll!.title, /on 2\/2 domains/);
  assert.ok(three.some((x) => x.id === 'scan:www.a.example/whois'));

  // regression guard: without aliases the two hosts still roll up
  assert.equal(rollupFindings([a, www]).find((x) => x.id === 'sec:fleet/content-security-policy')?.count, 2);
});

test('fleetEnvelope: aliases are named in the JSON when there are any, and the key is absent otherwise', () => {
  const rs = [scan('a.example', { findings: [] }), scan('www.a.example', { findings: [] })];
  const env = fleetEnvelope(rs, { results: [], rollup: [] }, [WWW_A]);
  assert.deepEqual(env.aliases, [WWW_A]);
  assert.equal(env.results.length, 2, 'results[] stays complete');
  assert.ok(!('aliases' in fleetEnvelope(rs, { results: [], rollup: [] })));
});

// ── (3) skipped correlation, and the report file ─────────────────────

test('formatReportText: a skipped correlation prints no "clean" verdict and no matrix', () => {
  const one = formatReportText(buildReport([scan('a.example')], [], { 'a.example': { 'a.example': 100 } }));
  assert.ok(one.includes('Isolation score: n/a'), one);
  assert.ok(!one.includes('Fleet looks clean'), one);
  assert.ok(!one.includes('Similarity Matrix'), one);
  assert.ok(one.includes('Not evaluated — correlation skipped.'), one);
  // regression guard: two domains keep the verdict and the matrix
  const two = formatReportText(buildReport([scan('a.example'), scan('b.example')], [], {
    'a.example': { 'a.example': 100, 'b.example': 0 }, 'b.example': { 'a.example': 0, 'b.example': 100 },
  }));
  assert.ok(two.includes('No correlation findings. Fleet looks clean.'), two);
  assert.ok(two.includes('Similarity Matrix'), two);
});

test('report: the Per-Site Summary shows an alias as one "→ target (same site)" line, and the --out text carries the summary', () => {
  assert.equal(typeof perSiteSummaryLines, 'function', 'perSiteSummaryLines must be exported from src/commands/report.ts');
  assert.equal(typeof reportFileText, 'function', 'reportFileText must be exported from src/commands/report.ts');
  const apex = scan('a.example');
  const www = scan('www.a.example', { errors: [{ scanner: 'whois', error: 'unavailable: RDAP query failed: 429' }] });
  const lines = perSiteSummaryLines!([apex, www], [WWW_A], {});
  assert.equal(lines[0], 'Per-Site Summary');
  assert.equal(lines.length, 4, lines.join('\n'));
  assert.match(lines[2], /^\s+a\.example\s.*content:\s+0/);
  assert.match(lines[3], /^\s+www\.a\.example\s+→ a\.example \(same site\)/);
  assert.ok(!lines[3].includes('content:'), lines[3]);
  assert.match(lines[3], /1err/, 'an alias keeps its own error count');

  const text = reportFileText!([apex, www], [WWW_A], {}, buildReport([apex], [], {}));
  const iSummary = text.indexOf('Per-Site Summary');
  const iReport = text.indexOf('PEEP Fleet Correlation Report');
  assert.ok(iSummary >= 0 && iReport > iSummary, text);
  assert.ok(text.includes('→ a.example (same site)'), text);
  assert.ok(!/\x1b\[/.test(text), 'no colour codes in the file');
});

// ── command harness (loopback only) ──────────────────────────────────

class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

/** Run a command in-process: process.exit becomes a throw, console/stdout are captured. */
async function runCommand(fn: () => Promise<unknown>): Promise<{ code: number; out: string; err: string }> {
  const origExit = process.exit;
  const origLog = console.log;
  const origErr = console.error;
  const origWrite = process.stdout.write;
  const origErrWrite = process.stderr.write;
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
  // `report` writes its progress line straight to stderr.
  process.stderr.write = ((chunk: unknown, ...rest: unknown[]) => {
    if (typeof chunk !== 'string') return (origErrWrite as (...a: unknown[]) => boolean).call(process.stderr, chunk, ...rest);
    err += chunk;
    return true;
  }) as typeof process.stderr.write;
  try { await fn(); } catch (e) { if (e instanceof ExitSignal) code = e.code; else throw e; }
  finally {
    process.exit = origExit; console.log = origLog; console.error = origErr;
    process.stdout.write = origWrite; process.stderr.write = origErrWrite;
  }
  const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '');
  return { code, out: strip(out), err: strip(err) };
}

// An empty config file in a temp dir: defaults only, and never the repo's own .peeprc.
// (An existing file on purpose — a missing explicit config path is not relied on.)
const TMP = mkdtempSync(join(tmpdir(), 'peep-aliases-'));
writeFileSync(join(TMP, 'peeprc.json'), '{}');

function cfg(): PeepConfig {
  const config = loadConfig(join(TMP, 'peeprc.json'));
  config.scanning = { ...config.scanning, timeout: 1500, scheme: 'http', hashContent: false };
  return config;
}

const page = (head = '', body = 'ok') =>
  `<!doctype html><html lang="en"><head><title>A fixture page for the alias suite</title>${head}</head><body>${body}</body></html>`;
const PAGE = page();
const NOINDEX_PAGE = page('<meta name="robots" content="noindex">');
// The two self-labels the content scanner scores as adult (see test/content.test.ts) — no adult text needed.
const LABELLED_PAGE = page('<meta name="rating" content="adult">', 'RTA-5042-1996-1400-1577-RTA');

/** Two loopback hosts: `alias` answers every request with a 301 to the same path on `site`, which serves `html` at `/`. */
async function aliasPair(html = PAGE) {
  const siteSrv = http.createServer((req, res) => {
    if (new URL(req.url ?? '/', 'http://x.test').pathname === '/') res.writeHead(200, { 'content-type': 'text/html' }).end(html);
    else res.writeHead(404, { 'content-type': 'text/plain' }).end('nf');
  });
  await new Promise<void>((r) => siteSrv.listen(0, '127.0.0.1', r));
  const site = `127.0.0.1:${(siteSrv.address() as AddressInfo).port}`;
  const aliasSrv = http.createServer((req, res) => { res.writeHead(301, { location: `http://${site}${req.url ?? '/'}` }).end(); });
  await new Promise<void>((r) => aliasSrv.listen(0, '127.0.0.1', r));
  const alias = `127.0.0.1:${(aliasSrv.address() as AddressInfo).port}`;
  const close = async () => {
    for (const s of [siteSrv, aliasSrv]) { s.closeAllConnections(); await new Promise<void>((r) => s.close(() => r())); }
  };
  return { site, alias, close };
}

const SCAN_FLAGS = { 'skip-whois': true, 'skip-assets': true, only: 'http,html,content' };

// ── (4) the commands ─────────────────────────────────────────────────

test('cmdReport --out: the text file holds the Per-Site Summary; one site after folding prints no "clean" verdict and no matrix', async () => {
  const p = await aliasPair();
  const out = join(TMP, 'report.txt');
  try {
    const r = await runCommand(() => cmdReport([p.alias, p.site], cfg(), { ...SCAN_FLAGS, out }));
    assert.equal(r.code, 0, r.err);
    const file = readFileSync(out, 'utf-8');
    assert.ok(file.includes('Per-Site Summary'), file);
    assert.ok(file.includes(`→ ${p.site} (same site)`), file);
    assert.ok(file.includes('PEEP Fleet Correlation Report'), file);
    assert.ok(r.out.includes(`→ ${p.site} (same site)`), r.out);
    assert.ok(r.out.includes('Isolation score: n/a'), r.out);
    assert.ok(!r.out.includes('Fleet looks clean'), r.out);
    assert.ok(!r.out.includes('Similarity Matrix'), r.out);
  } finally { await p.close(); }
});

test('cmdCorrelate: apex + alias is one site — skipped, with no "clean" verdict and no matrix', async () => {
  const p = await aliasPair();
  try {
    const r = await runCommand(() => cmdCorrelate([p.alias, p.site], cfg(), { ...SCAN_FLAGS, 'min-score': '0' }));
    assert.equal(r.code, 0, r.err);
    assert.ok(r.out.includes('Isolation score: n/a'), r.out);
    assert.ok(!r.out.includes('Fleet looks clean'), r.out);
    assert.ok(!r.out.includes('Similarity Matrix'), r.out);
  } finally { await p.close(); }
});

test('cmdClassify: a host that redirects to another scanned host is one "→ target (same site)" line, not a second CLEAN site', async () => {
  const p = await aliasPair();
  try {
    const r = await runCommand(() => cmdClassify([p.alias, p.site], cfg(), {}));
    assert.equal(r.code, 0, r.err);
    assert.equal((r.out.match(/\bCLEAN\b/g) ?? []).length, 1, r.out);
    assert.ok(r.out.includes(`→ ${p.site} (same site)`), r.out);
  } finally { await p.close(); }
});

test('cmdClassify -j: every host keeps its row; the alias row names its target in aliasOf', async () => {
  const p = await aliasPair();
  try {
    const r = await runCommand(() => cmdClassify([p.alias, p.site], cfg(), { format: 'json' }));
    assert.equal(r.code, 0, r.err);
    const rows = JSON.parse(r.out) as Array<{ domain: string; aliasOf?: string }>;
    assert.equal(rows.length, 2);
    assert.equal(rows.find((x) => x.domain === p.alias)?.aliasOf, p.site);
    assert.ok(!('aliasOf' in rows.find((x) => x.domain === p.site)!));
  } finally { await p.close(); }
});

test('regression guard — cmdClassify: an alias that is a clean-cluster violation is never folded', async () => {
  const p = await aliasPair(LABELLED_PAGE);
  try {
    const config = cfg();
    config.fleet = { ...config.fleet, clusters: { clean: [p.alias] } };
    const r = await runCommand(() => cmdClassify([p.alias, p.site], config, {}));
    assert.equal(r.code, 2, r.out);
    assert.ok(new RegExp(`VIOLATION\\s+${p.alias.replace(/\./g, '\\.')}\\s`).test(r.out), r.out);
    // 2, not 1: clusters are configured, so the unclustered target host counts as clean too (round 2026-12-25, lane L2)
    assert.ok(r.out.includes('2 violation(s)'), r.out);
  } finally { await p.close(); }
});

test('cmdFleet: the rollups count apex + alias as one site, and the output says which host was folded', async () => {
  const p = await aliasPair(NOINDEX_PAGE);
  try {
    const r = await runCommand(() => cmdFleet(cfg(), { 'skip-whois': true, only: 'http,html,robots', 'min-score': '0' }, [p.alias, p.site]));
    assert.equal(r.code, 0);
    assert.ok(r.err.includes(`${p.alias} → ${p.site} (same site, counted once)`), r.err);
    assert.ok(r.err.includes('1 site(s) still NOINDEX'), r.err);
    assert.ok(!/on 2\/2 domains/.test(r.err), r.err);
    assert.match(r.err, /domain-specific deploy-gate failure\(s\)/);
  } finally { await p.close(); }
});

test('cmdFleet -j: `aliases` names the folded host; check.rollup and findings count one site; results stay complete', async () => {
  const p = await aliasPair(NOINDEX_PAGE);
  try {
    const r = await runCommand(() => cmdFleet(cfg(), { format: 'json', 'skip-whois': true, only: 'http,html,robots', 'min-score': '0' }, [p.alias, p.site]));
    assert.equal(r.code, 0);
    const j = JSON.parse(r.out) as {
      aliases?: Alias[]; results: unknown[]; findings: Finding[];
      check: { results: unknown[]; rollup: RollupEntry[] };
    };
    assert.deepEqual(j.aliases, [{ from: p.alias, to: p.site }]);
    assert.equal(j.results.length, 2);
    assert.equal(j.check.results.length, 2);
    assert.ok(j.check.rollup.length > 0, 'the noindex fixture fails the gate');
    assert.ok(j.check.rollup.every((e) => e.totalDomains === 1 && e.count === 1), JSON.stringify(j.check.rollup));
    assert.ok(!j.findings.some((f) => /^[a-z]+:fleet\//.test(f.id)), JSON.stringify(j.findings.map((f) => f.id)));
  } finally { await p.close(); }
});
