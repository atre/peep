// Acceptance tests for plans/2026-12-25-correlation.md (lane L2) — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports and fields exist; tests then fail at runtime.
// A test whose name ends in "(guard)" passes at HEAD and must keep passing.
// Pure fixtures use *.example; the command tests use loopback servers on ephemeral ports.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../src/config.js';
import { computeCorrelation } from '../src/correlation/matrix.js';
import * as scoringMod from '../src/correlation/scoring.js';
import * as correlateMod from '../src/commands/correlate.js';
import * as classifyMod from '../src/commands/classify.js';
import { cmdReport } from '../src/commands/report.js';
import type { CorrelationFinding, CorrelationReport, HttpResult, PeepConfig, ScanResult } from '../src/types.js';

type Report = Omit<CorrelationReport, 'score'> & { score: number | null; contentHashSkipped?: boolean };
type Verdict = { exitCode: number; tone: string; line: string; caveat?: string };

const buildReport = scoringMod.buildReport as unknown as (
  results: ScanResult[],
  findings: CorrelationFinding[],
  matrix: Record<string, Record<string, number>>,
  opts?: { assetsSkipped?: boolean; contentHashSkipped?: boolean },
) => Report;
const formatReportText = scoringMod.formatReportText as unknown as (report: Report) => string;
const correlationVerdict = (scoringMod as unknown as {
  correlationVerdict?: (report: Report, warnThreshold: number) => Verdict;
}).correlationVerdict;
const { cmdCorrelate } = correlateMod;
const requireOutDir = (correlateMod as unknown as { requireOutDir?: (outFile: string) => void }).requireOutDir;
const { cmdClassify } = classifyMod;
const classifyHelpers = classifyMod as unknown as {
  isClusterViolation?: (cluster: string | null, isAdult: boolean, clustersConfigured: boolean) => boolean;
  classifyVerdictLine?: (violations: number, clustersConfigured: boolean) => string;
  classifyScoreLabel?: (adultScore: number, threshold: number) => string;
};

// ── pure fixtures ────────────────────────────────────────────────────

type Identifier = { kind: 'email' | 'profile' | 'handle'; value: string; source: string };

function scan(domain: string, over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}
let htmlSeq = 0;
/** An HTML result whose structure hashes are unique per call, so two fixture pages share nothing but what a test adds. */
const html = (over: Record<string, unknown> = {}): ScanResult['html'] => {
  htmlSeq++;
  return {
    title: null, metaGenerator: null, metaViewport: null, metaRating: null, metaDescription: null, metaRobots: null,
    ogTags: {}, twitterCards: {}, canonicalUrl: null, scriptSources: [], stylesheetSources: [], htmlLang: null,
    headStructureHash: `head-${htmlSeq}`, bodyStructureHash: `body-${htmlSeq}`, inlineScriptHashes: [], inlineStyleHashes: [], comments: [],
    jsonLd: [], formEndpoints: [], emails: [],
    ...over,
  } as unknown as ScanResult['html'];
};
const person = (sameAs: string[]) => ({ type: 'Person', name: 'Fixture Person', url: null, sameAs });
const httpRes = (headers: Record<string, string>): HttpResult => ({
  statusCode: 200, headers, serverHeader: null, poweredBy: null, contentType: null, timing: 0,
  redirectChain: [], setCookies: [], xRobotsTag: null, finalUrl: null, acceptLanguage: null,
}) as HttpResult;
const site = (domain: string, headers: Record<string, string>) => scan(domain, { http: httpRes(headers) });
const withIds = (domain: string, ids: Identifier[], over: Partial<ScanResult> = {}): ScanResult =>
  scan(domain, { exposedIdentifiers: ids, ...over });
const types = (findings: CorrelationFinding[]) => findings.map((f) => f.type).sort();
const byType = (findings: CorrelationFinding[], type: string) => findings.find((f) => f.type === type);
const noSummary = { critical: 0, high: 0, medium: 0, low: 0 };
const report = (over: Partial<Report> = {}): Report => ({
  timestamp: 't', domains: ['a.example', 'b.example'], findings: [], score: 96,
  matrix: { 'a.example': { 'a.example': 100, 'b.example': 4 }, 'b.example': { 'a.example': 4, 'b.example': 100 } },
  summary: noSummary,
  ...over,
});

const PROFILE = 'https://social.example/in/fixture-person';

// ── (1) a skipped correlation carries no score and no matrix ─────────

test('buildReport: one site → score null and an empty matrix, in the object and in its JSON', () => {
  const one = [scan('a.example')];
  const { findings, matrix } = computeCorrelation(one, {});
  const r = buildReport(one, findings, matrix);
  assert.equal(r.skipped, 'single domain — correlation skipped (need ≥ 2 domains)');
  assert.equal(r.score, null, 'a run that compared nothing has no score');
  assert.deepEqual(r.matrix, {}, 'no 1×1 matrix');
  const json = JSON.parse(JSON.stringify(r)) as { score: unknown; matrix: unknown };
  assert.equal(json.score, null);
  assert.deepEqual(json.matrix, {});
});

test('buildReport: two sites keep a numeric score and their matrix (guard)', () => {
  const two = [scan('a.example'), scan('b.example')];
  const { findings, matrix } = computeCorrelation(two, {});
  const r = buildReport(two, findings, matrix);
  assert.equal(r.score, 100);
  assert.equal(r.matrix['a.example']['b.example'], 0);
  assert.equal('skipped' in r, false);
});

// ── (2) the closing line and exit code, shared by correlate and report ──

test('correlationVerdict: skipped → exit 0 with the skip reason; below the threshold → exit 1 with the reason; critical → exit 2', () => {
  assert.equal(typeof correlationVerdict, 'function', 'correlationVerdict must be exported from src/correlation/scoring.ts');
  const skipped = correlationVerdict!(report({ score: null, matrix: {}, skipped: 'single domain — correlation skipped (need ≥ 2 domains)', domains: ['a.example'] }), 100);
  assert.deepEqual(
    { exitCode: skipped.exitCode, line: skipped.line },
    { exitCode: 0, line: 'single domain — correlation skipped (need ≥ 2 domains)' },
    'no score, so the threshold cannot fail (null < 100 is true in JavaScript)',
  );
  const below = correlationVerdict!(report({ score: 10 }), 40);
  assert.deepEqual({ exitCode: below.exitCode, line: below.line }, { exitCode: 1, line: 'Exit code 1: Isolation score 10/100 below warning threshold 40' });
  const critical = correlationVerdict!(report({ score: 75, summary: { ...noSummary, critical: 1 } }), 40);
  assert.deepEqual({ exitCode: critical.exitCode, line: critical.line }, { exitCode: 2, line: 'Exit code 2: 1 critical findings need immediate attention' });
  const good = correlationVerdict!(report({ score: 96 }), 40);
  assert.deepEqual({ exitCode: good.exitCode, line: good.line, caveat: good.caveat }, { exitCode: 0, line: 'Fleet isolation score: 96/100 — looks good', caveat: undefined });
  const down = correlationVerdict!(report({ score: 96, unreachable: [{ domain: 'b.example', reason: 'HTTP 522' }] }), 40);
  assert.equal(down.caveat, ' (1 of 2 sites unreachable — content-level correlation not evaluated for them)');
});

test('correlationVerdict: a partial comparison says so wherever the score is printed', () => {
  assert.equal(typeof correlationVerdict, 'function', 'correlationVerdict must be exported from src/correlation/scoring.ts');
  assert.equal(correlationVerdict!(report({ score: 94, assetsSkipped: true }), 40).line, 'Fleet isolation score: 94/100 (partial) — looks good');
  assert.equal(correlationVerdict!(report({ score: 94, contentHashSkipped: true }), 40).line, 'Fleet isolation score: 94/100 (partial) — looks good');
  assert.equal(correlationVerdict!(report({ score: 10, contentHashSkipped: true }), 40).line, 'Exit code 1: Isolation score 10/100 (partial) below warning threshold 40');
});

test('report text: skipped content hashing is named under the score, carried in JSON, and the score reads (partial)', () => {
  const two = [scan('a.example'), scan('b.example')];
  const { findings, matrix } = computeCorrelation(two, {});
  const skipped = buildReport(two, findings, matrix, { contentHashSkipped: true });
  assert.equal(skipped.contentHashSkipped, true);
  const lines = formatReportText(skipped).split('\n');
  const i = lines.findIndex((l) => l.startsWith('Isolation score:'));
  assert.equal(lines[i], 'Isolation score: 100/100 (partial)');
  assert.equal(lines[i + 1], '  content hashes skipped (--skip-content-hash) — CSS/JS compared by path only; a shared path may be identical or different files');

  const assetsOff = buildReport(two, findings, matrix, { assetsSkipped: true, contentHashSkipped: true });
  const off = formatReportText(assetsOff).split('\n');
  const j = off.findIndex((l) => l.startsWith('Isolation score:'));
  assert.equal(off[j], 'Isolation score: 100/100 (partial)');
  assert.equal(off[j + 1], '  assets skipped (--skip-assets) — favicon, CSS/JS and font signals not compared');
  assert.ok(!off.some((l) => l.includes('content hashes skipped')), 'with assets off the asset line already says it');

  const plain = buildReport(two, findings, matrix);
  assert.equal('contentHashSkipped' in plain, false, 'omitted when content was hashed');
  const text = formatReportText(plain);
  assert.ok(text.includes('Isolation score: 100/100\n'), text);
  assert.ok(!text.includes('(partial)'), text);
});

// ── (3) one shared fact is one penalty on a two-site fleet ───────────

test('two sites, one shared sameAs URL: the pairwise finding only, one HIGH, score 90', () => {
  const two = ['a.example', 'b.example'].map((d) => scan(d, { html: html({ jsonLd: [person([PROFILE])] }) }));
  const { findings, matrix } = computeCorrelation(two, {});
  assert.deepEqual(types(findings), ['shared-jsonld-sameas']);
  assert.equal(buildReport(two, findings, matrix).score, 90);
});

test('two sites, four shared sameAs URLs: still one finding, not one per URL', () => {
  const urls = ['one', 'two', 'three', 'four'].map((n) => `https://social.example/${n}`);
  const two = ['a.example', 'b.example'].map((d) => scan(d, { html: html({ jsonLd: [person(urls)] }) }));
  const { findings } = computeCorrelation(two, {});
  assert.deepEqual(types(findings), ['shared-jsonld-sameas']);
});

test('two sites: a shared form endpoint, a shared CSP form provider and a shared twitter:site each give the pairwise finding only', () => {
  const endpoint = ['a.example', 'b.example'].map((d) => scan(d, { html: html({ formEndpoints: ['https://forms.example/f/abc123'] }) }));
  assert.deepEqual(types(computeCorrelation(endpoint, {}).findings), ['shared-form-endpoint']);
  const provider = ['a.example', 'b.example'].map((d) => scan(d, { security: { score: 0, headers: [], formProviders: ['forms.example'] } as unknown as ScanResult['security'] }));
  assert.deepEqual(types(computeCorrelation(provider, {}).findings), ['shared-form-provider']);
  const twitter = ['a.example', 'b.example'].map((d) => scan(d, { html: html({ twitterCards: { 'twitter:site': '@fixture' } }) }));
  assert.deepEqual(types(computeCorrelation(twitter, {}).findings), ['shared-twitter-site']);
});

test('three sites sharing one sameAs URL still get the fleet-wide rollup (guard)', () => {
  const three = ['a.example', 'b.example', 'c.example'].map((d) => scan(d, { html: html({ jsonLd: [person([PROFILE])] }) }));
  const { findings } = computeCorrelation(three, {});
  const rollup = byType(findings, 'fleet-wide-jsonld-sameas');
  assert.ok(rollup, JSON.stringify(types(findings)));
  assert.deepEqual(rollup.domains, ['a.example', 'b.example', 'c.example']);
  assert.equal(findings.filter((f) => f.type === 'shared-jsonld-sameas').length, 3);
});

// ── (4) shared profile URLs and handles ──────────────────────────────

test('shared-profile: the same security.txt Contact profile on two sites is a HIGH finding naming the URL', () => {
  const ids: Identifier[] = [{ kind: 'profile', value: PROFILE, source: 'security.txt Contact' }];
  const { findings } = computeCorrelation([withIds('a.example', ids), withIds('b.example', ids)], {});
  const f = byType(findings, 'shared-profile');
  assert.ok(f, `expected shared-profile, got ${JSON.stringify(types(findings))}`);
  assert.equal(f.severity, 'high');
  assert.deepEqual(f.domains, ['a.example', 'b.example']);
  assert.equal(f.detail, `2 sites expose profile ${PROFILE}`);
  assert.equal(f.evidence, 'Same profile URL = same person or operator: a.example, b.example (security.txt Contact)');
});

test('shared-profile: one site names the profile in JSON-LD sameAs, the other only in security.txt → reported, sources listed', () => {
  const a = withIds('a.example', [{ kind: 'profile', value: PROFILE, source: 'JSON-LD sameAs' }], { html: html({ jsonLd: [person([PROFILE])] }) });
  const b = withIds('b.example', [{ kind: 'profile', value: PROFILE, source: 'security.txt Contact' }]);
  const { findings } = computeCorrelation([a, b], {});
  assert.equal(byType(findings, 'shared-jsonld-sameas'), undefined, 'only one site has it in sameAs');
  assert.equal(byType(findings, 'shared-profile')?.evidence, 'Same profile URL = same person or operator: a.example, b.example (JSON-LD sameAs, security.txt Contact)');
});

test('shared-profile: not restated when shared-jsonld-sameas already covers the value on every exposing site', () => {
  const mk = (d: string) => withIds(d, [
    { kind: 'profile', value: PROFILE, source: 'JSON-LD sameAs' },
    { kind: 'profile', value: PROFILE, source: 'security.txt Contact' },
  ], { html: html({ jsonLd: [person([PROFILE])] }) });
  const { findings } = computeCorrelation([mk('a.example'), mk('b.example')], {});
  assert.deepEqual(types(findings), ['shared-jsonld-sameas']);
});

test('shared-profile: a shared twitter:creator handle is reported; an identical twitter:site is left to shared-twitter-site', () => {
  const creator = (d: string) => withIds(d, [{ kind: 'handle', value: '@fixture', source: 'twitter:creator' }], { html: html({ twitterCards: { 'twitter:creator': '@fixture' } }) });
  const viaCreator = computeCorrelation([creator('a.example'), creator('b.example')], {}).findings;
  const f = byType(viaCreator, 'shared-profile');
  assert.ok(f, `expected shared-profile, got ${JSON.stringify(types(viaCreator))}`);
  assert.equal(f.detail, '2 sites expose handle @fixture');
  assert.equal(f.evidence, 'Same social handle = same person or operator: a.example, b.example (twitter:creator)');

  const siteTag = (d: string, raw: string) => withIds(d, [{ kind: 'handle', value: '@fixture', source: 'twitter:site' }], { html: html({ twitterCards: { 'twitter:site': raw } }) });
  const same = computeCorrelation([siteTag('a.example', '@fixture'), siteTag('b.example', '@fixture')], {}).findings;
  assert.deepEqual(types(same), ['shared-twitter-site']);
  // shared-twitter-site compares the raw strings, so a case difference slips past it — the handle is still one account
  const mixedCase = computeCorrelation([siteTag('a.example', '@Fixture'), siteTag('b.example', '@fixture')], {}).findings;
  assert.deepEqual(types(mixedCase), ['shared-profile']);
});

test('shared-profile: a profile or handle on one site only is not a finding (guard)', () => {
  const a = withIds('a.example', [{ kind: 'profile', value: PROFILE, source: 'security.txt Contact' }, { kind: 'handle', value: '@fixture', source: 'twitter:creator' }]);
  const b = withIds('b.example', [{ kind: 'profile', value: 'https://social.example/in/someone-else', source: 'security.txt Contact' }]);
  assert.deepEqual(types(computeCorrelation([a, b], {}).findings), []);
});

// ── (5) shared-header-policy: the CSP part says what it matches ──────

const PP = 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()';
const TRIO = {
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-embedder-policy': 'credentialless',
  'cross-origin-resource-policy': 'same-origin',
};
/** Nine directives, the same names in the same order on every site; `extra` is where the sites differ. */
const longCsp = (extra: { script?: string; style?: string; form?: string; worker?: string } = {}) => [
  "default-src 'none'",
  `script-src 'self'${extra.script ? ` ${extra.script}` : ''}`,
  `style-src 'self'${extra.style ? ` ${extra.style}` : ''}`,
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  `form-action 'self'${extra.form ? ` ${extra.form}` : ''}`,
  `worker-src ${extra.worker ?? "'none'"}`,
  'upgrade-insecure-requests',
].join('; ');

test('header policy: the same directive set with different allowed hosts is the "CSP directive set" part', () => {
  const a = site('a.example', { 'permissions-policy': PP, 'content-security-policy': longCsp(), ...TRIO });
  const b = site('b.example', {
    'permissions-policy': PP,
    'content-security-policy': longCsp({ script: 'https://stats.vendor.example', style: "'unsafe-inline'", form: 'https://forms.example' }),
    ...TRIO,
  });
  const { findings, matrix } = computeCorrelation([a, b], {});
  assert.equal(
    byType(findings, 'shared-header-policy')?.detail,
    'Same security-header policy: Permissions-Policy (6 directives), CSP directive set (9 directives), COOP/COEP/CORP (same-origin / credentialless / same-origin)',
  );
  assert.equal(matrix['a.example']['b.example'], 12, '+4 per matching part');
});

test('header policy: an identical policy is the "CSP policy" part, and the directive set is not counted beside it', () => {
  const headers = { 'permissions-policy': PP, 'content-security-policy': longCsp({ script: 'https://stats.vendor.example' }) };
  const { findings, matrix } = computeCorrelation([site('a.example', headers), site('b.example', headers)], {});
  assert.equal(
    byType(findings, 'shared-header-policy')?.detail,
    'Same security-header policy: Permissions-Policy (6 directives), CSP policy (9 directives)',
  );
  assert.equal(matrix['a.example']['b.example'], 8, 'two parts, not three');
});

test('header policy: one CSP alone is one part, however it matches; a different \'none\' directive or a short policy is no directive set (guard)', () => {
  // identical long CSP and nothing else: policy + directive set must not add up to two parts
  const alone = { 'content-security-policy': longCsp() };
  assert.equal(byType(computeCorrelation([site('a.example', alone), site('b.example', alone)], {}).findings, 'shared-header-policy'), undefined);
  // same names, but one site closes worker-src and the other does not: with only the Permissions-Policy beside it, one part
  const closed = { 'permissions-policy': PP, 'content-security-policy': longCsp() };
  const open = { 'permissions-policy': PP, 'content-security-policy': longCsp({ worker: "'self' blob:", script: 'https://stats.vendor.example' }) };
  assert.equal(byType(computeCorrelation([site('a.example', closed), site('b.example', open)], {}).findings, 'shared-header-policy'), undefined);
  // six directives with the same names and different hosts: below the directive-set minimum
  const short = (host: string) => ({
    'permissions-policy': PP,
    'content-security-policy': `default-src 'none'; script-src 'self' https://${host}; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'`,
  });
  assert.equal(byType(computeCorrelation([site('a.example', short('one.vendor.example')), site('b.example', short('two.vendor.example'))], {}).findings, 'shared-header-policy'), undefined);
});

// ── (6) classify: the rule, the closing line, the number ─────────────

test('classify helpers: an unclustered site counts as clean once clusters exist; with none, nothing is checked', () => {
  const { isClusterViolation, classifyVerdictLine, classifyScoreLabel } = classifyHelpers;
  assert.equal(typeof isClusterViolation, 'function', 'isClusterViolation must be exported from src/commands/classify.ts');
  assert.equal(typeof classifyVerdictLine, 'function', 'classifyVerdictLine must be exported from src/commands/classify.ts');
  assert.equal(typeof classifyScoreLabel, 'function', 'classifyScoreLabel must be exported from src/commands/classify.ts');
  assert.equal(isClusterViolation!(null, true, true), true, 'clusters configured, site in none, adult content');
  assert.equal(isClusterViolation!('clean-1', true, true), true);
  assert.equal(isClusterViolation!('Adult-test', true, true), false);
  assert.equal(isClusterViolation!(null, false, true), false);
  assert.equal(isClusterViolation!(null, true, false), false, 'no cluster configured: no check');
  assert.equal(classifyVerdictLine!(0, false), 'No clusters configured — violation check not run');
  assert.equal(classifyVerdictLine!(0, true), 'No cross-cluster violations detected');
  assert.equal(classifyVerdictLine!(2, true), '2 violation(s): adult content detected on clean-cluster sites');
  assert.equal(classifyScoreLabel!(0, 30), 'adult score 0, threshold 30');
});

test('requireOutDir: a path in a missing directory is a usage error; an existing directory passes', () => {
  assert.equal(typeof requireOutDir, 'function', 'requireOutDir must be exported from src/commands/correlate.ts');
  const dir = mkdtempSync(join(tmpdir(), 'peep-l2-out-'));
  assert.doesNotThrow(() => requireOutDir!(join(dir, 'report.md')));
  assert.throws(
    () => requireOutDir!(join(dir, 'no-such-dir', 'report.md')),
    (e: Error) => e.name === 'UsageError' && e.message === `--out: no such directory: ${join(dir, 'no-such-dir')}`,
  );
});

// ── command harness (loopback only) ──────────────────────────────────

class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

/** Run a command in-process: process.exit becomes a throw, console/stdout/stderr text is captured. */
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

// An empty config file in a temp dir: defaults only, and never a .peeprc found by lookup.
const TMP = mkdtempSync(join(tmpdir(), 'peep-l2-'));
writeFileSync(join(TMP, 'peeprc.json'), '{}');

function cfg(over: { hashContent?: boolean } = {}): PeepConfig {
  const config = loadConfig(join(TMP, 'peeprc.json'));
  config.scanning = { ...config.scanning, timeout: 1500, scheme: 'http', hashContent: over.hashContent ?? false };
  return config;
}

const INLINE = '<script>window.fixtureShared = "the one inline script both fixture sites carry";</script>';
const page = (title: string, head = '', body = title) =>
  `<!doctype html><html lang="en"><head><title>${title}</title>${head}</head><body>${body}</body></html>`;
// The two self-labels the content scanner scores as adult (see test/content.test.ts) — no adult text needed.
const LABELLED_PAGE = page('A labelled fixture page', '<meta name="rating" content="adult">', 'RTA-5042-1996-1400-1577-RTA');

/** Loopback sites, one per page; `hits()` is the number of requests any of them received. */
async function sites(pages: string[]) {
  let count = 0;
  const servers = pages.map((body) =>
    http.createServer((req, res) => {
      count++;
      if (new URL(req.url ?? '/', 'http://x.test').pathname === '/') res.writeHead(200, { 'content-type': 'text/html' }).end(body);
      else res.writeHead(404, { 'content-type': 'text/plain' }).end('nf');
    }));
  for (const s of servers) await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const hosts = servers.map((s) => `127.0.0.1:${(s.address() as AddressInfo).port}`);
  const close = async () => {
    for (const s of servers) { s.closeAllConnections(); await new Promise<void>((r) => s.close(() => r())); }
  };
  return { hosts, close, hits: () => count };
}
/** Two sites that share exactly one inline script: one MEDIUM finding, so the score is below 100. */
const linkedPair = () => sites([page('A fixture page about tea', INLINE), page('A fixture page about maps', INLINE)]);

/** Two loopback hosts: `alias` answers every request with a 301 to the same path on `site`. */
async function aliasPair() {
  const siteSrv = http.createServer((req, res) => {
    if (new URL(req.url ?? '/', 'http://x.test').pathname === '/') res.writeHead(200, { 'content-type': 'text/html' }).end(page('A fixture page for the alias pair'));
    else res.writeHead(404, { 'content-type': 'text/plain' }).end('nf');
  });
  await new Promise<void>((r) => siteSrv.listen(0, '127.0.0.1', r));
  const siteHost = `127.0.0.1:${(siteSrv.address() as AddressInfo).port}`;
  const aliasSrv = http.createServer((req, res) => { res.writeHead(301, { location: `http://${siteHost}${req.url ?? '/'}` }).end(); });
  await new Promise<void>((r) => aliasSrv.listen(0, '127.0.0.1', r));
  const alias = `127.0.0.1:${(aliasSrv.address() as AddressInfo).port}`;
  const close = async () => {
    for (const s of [siteSrv, aliasSrv]) { s.closeAllConnections(); await new Promise<void>((r) => s.close(() => r())); }
  };
  return { site: siteHost, alias, close };
}

const SCAN_FLAGS = { 'skip-whois': true, only: 'http,html,content' };

// ── (7) correlate ────────────────────────────────────────────────────

test('cmdCorrelate: an alias is said once, and -j of the skipped run carries score null and an empty matrix', async () => {
  const p = await aliasPair();
  try {
    const text = await runCommand(() => cmdCorrelate([p.alias, p.site], cfg(), { ...SCAN_FLAGS }));
    assert.equal(text.code, 0, text.err);
    const all = `${text.err}\n${text.out}`;
    assert.equal(all.split(`${p.alias} → ${p.site}`).length - 1, 1, `the alias line must appear once:\n${all}`);
    assert.ok(text.err.includes(`${p.alias} → ${p.site} (same site, counted once)`), text.err);

    const json = await runCommand(() => cmdCorrelate([p.alias, p.site], cfg(), { ...SCAN_FLAGS, format: 'json' }));
    assert.equal(json.code, 0, json.err);
    const parsed = JSON.parse(json.out) as { score: unknown; matrix: unknown; skipped?: string };
    assert.equal(parsed.score, null);
    assert.deepEqual(parsed.matrix, {});
    assert.ok(parsed.skipped);
  } finally { await p.close(); }
});

test('cmdCorrelate --skip-content-hash: the note under the score, (partial) on the last line, contentHashSkipped in -j', async () => {
  const s = await linkedPair();
  try {
    const skipped = await runCommand(() => cmdCorrelate(s.hosts, cfg({ hashContent: true }), { ...SCAN_FLAGS, 'skip-content-hash': true }));
    assert.equal(skipped.code, 0, skipped.err);
    assert.ok(skipped.out.includes('  content hashes skipped (--skip-content-hash) — CSS/JS compared by path only; a shared path may be identical or different files'), skipped.out);
    assert.match(skipped.out, /Fleet isolation score: \d+\/100 \(partial\) — looks good/);

    const json = await runCommand(() => cmdCorrelate(s.hosts, cfg({ hashContent: true }), { ...SCAN_FLAGS, 'skip-content-hash': true, format: 'json' }));
    assert.equal((JSON.parse(json.out) as { contentHashSkipped?: boolean }).contentHashSkipped, true);

    const hashed = await runCommand(() => cmdCorrelate(s.hosts, cfg({ hashContent: true }), { ...SCAN_FLAGS }));
    assert.ok(!hashed.out.includes('content hashes skipped'), hashed.out);
    assert.match(hashed.out, /Fleet isolation score: \d+\/100 — looks good/);
    assert.ok(!hashed.out.includes('(partial)'), hashed.out);
  } finally { await s.close(); }
});

// ── (8) report ───────────────────────────────────────────────────────

test('cmdReport: an exit code 1 comes with the reason correlate prints', async () => {
  const s = await linkedPair();
  try {
    const config = cfg({ hashContent: true });
    config.thresholds = { ...config.thresholds, correlationWarning: 100 };
    const r = await runCommand(() => cmdReport(s.hosts, config, { ...SCAN_FLAGS }));
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /Exit code 1: Isolation score \d+\/100 below warning threshold 100/);
  } finally { await s.close(); }
});

test('cmdReport -v: hash values in correlation findings, as the help says', async () => {
  const s = await linkedPair();
  try {
    const plain = await runCommand(() => cmdReport(s.hosts, cfg(), { ...SCAN_FLAGS }));
    assert.ok(plain.out.includes('1 shared inline script hash(es)\n'), plain.out);
    const verbose = await runCommand(() => cmdReport(s.hosts, cfg(), { ...SCAN_FLAGS, verbose: true }));
    assert.match(verbose.out, /1 shared inline script hash\(es\): [0-9a-f]{6,}/);
  } finally { await s.close(); }
});

test('report, correlate, classify --out into a missing directory: a usage error before the first request', async () => {
  const s = await linkedPair();
  const out = join(TMP, 'no-such-dir', 'out.json');
  const isUsage = (e: Error) => e.name === 'UsageError' && e.message.startsWith('--out: no such directory: ');
  try {
    await assert.rejects(runCommand(() => cmdReport(s.hosts, cfg(), { ...SCAN_FLAGS, out })), isUsage);
    await assert.rejects(runCommand(() => cmdCorrelate(s.hosts, cfg(), { ...SCAN_FLAGS, out })), isUsage);
    await assert.rejects(runCommand(() => cmdClassify(s.hosts, cfg(), { out })), isUsage);
    assert.equal(s.hits(), 0, 'nothing was scanned');
  } finally { await s.close(); }
});

// ── (9) classify ─────────────────────────────────────────────────────

test('cmdClassify with no clusters: says the violation check did not run, and explains the number', async () => {
  const s = await sites([page('A fixture page about tea')]);
  try {
    const r = await runCommand(() => cmdClassify(s.hosts, cfg(), {}));
    assert.equal(r.code, 0, r.err);
    assert.ok(r.out.includes('CLEAN (adult score 0, threshold 30)'), r.out);
    assert.ok(r.out.includes('No clusters configured — violation check not run'), r.out);
    assert.ok(!r.out.includes('No cross-cluster violations detected'), r.out);
  } finally { await s.close(); }
});

test('cmdClassify with clusters configured: an adult site in no cluster is a violation, in text and in -j', async () => {
  const s = await sites([LABELLED_PAGE, page('A fixture page about maps')]);
  try {
    const config = cfg();
    config.fleet = { ...config.fleet, clusters: { 'clean-1': [s.hosts[1]] } };
    const r = await runCommand(() => cmdClassify(s.hosts, config, {}));
    assert.equal(r.code, 2, r.out);
    assert.ok(new RegExp(`VIOLATION\\s+${s.hosts[0].replace(/\./g, '\\.')}\\s+ADULT .*\\[unclustered\\]`).test(r.out), r.out);
    assert.ok(r.out.includes('1 violation(s): adult content detected on clean-cluster sites'), r.out);
    const json = await runCommand(() => cmdClassify(s.hosts, config, { format: 'json' }));
    assert.equal(json.code, 2, json.out);

    // an adult-class cluster holding the site: no violation (guard on the other half of the rule)
    config.fleet = { ...config.fleet, clusters: { 'adult-1': [s.hosts[0]], 'clean-1': [s.hosts[1]] } };
    const ok = await runCommand(() => cmdClassify(s.hosts, config, {}));
    assert.equal(ok.code, 0, ok.out);
    assert.ok(ok.out.includes('No cross-cluster violations detected'), ok.out);
  } finally { await s.close(); }
});

test('cmdClassify judges by thresholds.adultScore and prints the threshold it used', async () => {
  const s = await sites([LABELLED_PAGE]);
  try {
    const config = cfg();
    config.thresholds = { ...config.thresholds, adultScore: 60 };
    const r = await runCommand(() => cmdClassify(s.hosts, config, {}));
    assert.equal(r.code, 0, r.out);
    assert.ok(r.out.includes('CLEAN (adult score 50, threshold 60)'), r.out);
  } finally { await s.close(); }
});
