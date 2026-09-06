// Acceptance tests for plans/2026-09-05-findings-contract.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports exist; tests then fail at runtime.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as findingsMod from '../src/findings.js';
import * as scanCmd from '../src/commands/scan.js';
import * as fleetCmd from '../src/commands/fleet.js';
import { evaluateCheck, type CheckGateOptions } from '../src/commands/check.js';
import type { Finding, ScanResult, SecurityHeader } from '../src/types.js';

const { toFindings } = findingsMod;
const rollupFindings = (findingsMod as unknown as { rollupFindings: (r: ScanResult[]) => Finding[] }).rollupFindings;
const scanEnvelope = (scanCmd as unknown as { scanEnvelope: (r: ScanResult[]) => unknown }).scanEnvelope;
const fleetEnvelope = (fleetCmd as unknown as { fleetEnvelope: (r: ScanResult[], check: unknown) => unknown }).fleetEnvelope;
const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = join(HERE, '..', 'src', 'index.js');
const README = join(HERE, '..', '..', 'README.md');

function scan(domain = 'example.com', over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain, url: `https://${domain}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}
const opts = (over: Partial<CheckGateOptions> = {}): CheckGateOptions =>
  ({ clusterOverride: null, securityThreshold: 50, requireSecurityTxt: false, expectNoindex: false, ...over }) as CheckGateOptions;
const sec = (headers: SecurityHeader[]) => ({ score: 50, headers, formProviders: [] });
const cspMissing: SecurityHeader = { name: 'Content-Security-Policy', present: false, value: null, rating: 'missing', detail: 'No CSP' };
const hstsMissing: SecurityHeader = { name: 'Strict-Transport-Security', present: false, value: null, rating: 'missing', detail: 'HSTS not set' };
const referrerBad: SecurityHeader = { name: 'Referrer-Policy', present: true, value: 'unsafe-url', rating: 'bad', detail: 'leaks full URL' };
const http = (finalUrl: string) => ({ finalUrl }) as unknown as ScanResult['http'];
const tls = (daysUntilExpiry: number) => ({ daysUntilExpiry }) as unknown as ScanResult['tls'];

// ── (2) a failed scanner is a finding, first in the list ─────────────

test('a real scanner failure emits scan:<domain>/<scanner> crit first; skips and pages errors do not', () => {
  const f = toFindings(scan('example.com', {
    security: sec([cspMissing]),
    errors: [
      { scanner: 'http', error: 'timeout after 15000ms' },
      { scanner: 'tls', error: 'skipped (explicit http:// target)' },
      { scanner: 'pages', error: 'no sitemap pages found' },
    ],
  }));
  assert.equal(f[0].id, 'scan:example.com/http');
  assert.equal(f[0].severity, 'crit');
  assert.match(f[0].title, /timeout after 15000ms/);
  assert.equal(f.filter((x) => x.id.startsWith('scan:')).length, 1);
  assert.deepEqual(toFindings(scan()), []);
});

// ── (3) severity policy ──────────────────────────────────────────────

test('missing hardening headers are warn; bad values, HSTS on a plain-HTTP host and an expiring cert are crit', () => {
  const byId = (r: ScanResult) => Object.fromEntries(toFindings(r).map((x) => [x.id, x.severity]));
  const https = byId(scan('example.com', { security: sec([cspMissing, hstsMissing, referrerBad]), http: http('https://example.com/') }));
  assert.equal(https['sec:example.com/content-security-policy'], 'warn');
  assert.equal(https['sec:example.com/strict-transport-security'], 'warn');
  assert.equal(https['sec:example.com/referrer-policy'], 'crit');
  const plain = byId(scan('example.com', { security: sec([hstsMissing]), http: http('http://example.com/') }));
  assert.equal(plain['sec:example.com/strict-transport-security'], 'crit');
  assert.equal(byId(scan('example.com', { tls: tls(10) }))['sec:example.com/tls-expiry'], 'crit');
  assert.equal(byId(scan('example.com', { tls: tls(20) }))['sec:example.com/tls-expiry'], 'warn');
  assert.equal(byId(scan('example.com', { tls: tls(60) }))['sec:example.com/tls-expiry'], undefined);
});

// ── (4) fleet rollup findings ────────────────────────────────────────

test('rollupFindings folds an id shared by ≥ 2 domains into sec:fleet/<slug> with count + domains, keeps unique ones', () => {
  const a = scan('a.example', { security: sec([cspMissing]) }); a.findings = toFindings(a);
  const b = scan('b.example', { security: sec([cspMissing]) }); b.findings = toFindings(b);
  const c = scan('c.example', { security: sec([referrerBad]) }); c.findings = toFindings(c);
  const r = rollupFindings([a, b, c]);
  assert.deepEqual(r.map((x) => x.id), ['sec:fleet/content-security-policy', 'sec:c.example/referrer-policy']);
  const shared = r[0] as Finding & { count?: number; domains?: string[] };
  assert.equal(shared.severity, 'warn');
  assert.equal(shared.title, 'content-security-policy on 2/3 domains');
  assert.equal(shared.count, 2);
  assert.deepEqual(shared.domains, ['a.example', 'b.example']);
});

// ── (2) check fails on any real scanner failure ──────────────────────

test('peep check fails on a failed robots scanner, not on a deliberate skip or a pages note', () => {
  const failed = evaluateCheck('example.com', scan('example.com', { security: sec([]), errors: [{ scanner: 'robots', error: 'boom' }] }), {}, opts());
  assert.ok(failed.failures.some((x) => x.startsWith('Critical scanner error [robots]: boom')), failed.failures.join('|'));
  const skipped = evaluateCheck('example.com', scan('example.com', { security: sec([]), errors: [{ scanner: 'tls', error: 'skipped (explicit http:// target)' }, { scanner: 'pages', error: 'no sitemap pages found' }] }), {}, opts());
  assert.ok(!skipped.failures.some((x) => x.includes('scanner error')), skipped.failures.join('|'));
});

// ── (1) one top-level findings[] on both envelopes ───────────────────

test('scanEnvelope: one domain → the report itself; many → {results, findings}; fleetEnvelope → {results, check, findings} rolled up', () => {
  const a = scan('a.example', { security: sec([cspMissing]) }); a.findings = toFindings(a);
  const b = scan('b.example', { security: sec([cspMissing]) }); b.findings = toFindings(b);
  assert.equal(scanEnvelope([a]), a);
  const many = scanEnvelope([a, b]) as { results: ScanResult[]; findings: Finding[] };
  assert.deepEqual(Object.keys(many).sort(), ['findings', 'results']);
  assert.deepEqual(many.findings, [...a.findings!, ...b.findings!]);
  const check = { results: [], rollup: [] };
  const fleet = fleetEnvelope([a, b], check) as { results: ScanResult[]; check: unknown; findings: Finding[] };
  assert.deepEqual(Object.keys(fleet).sort(), ['check', 'findings', 'results']);
  assert.equal(fleet.check, check);
  assert.deepEqual(fleet.findings, rollupFindings([a, b]));
});

// ── (5) docs ─────────────────────────────────────────────────────────

test('README documents the JSON envelopes and the repo-scan answer; --help points at gitleaks', () => {
  const readme = readFileSync(README, 'utf8');
  assert.match(readme, /`--json`[^\n]*\n(?:.*\n){0,40}?.*`\{ *results, *findings *\}`/);
  assert.match(readme, /`\{ *results, *check, *findings *\}`/);
  assert.match(readme, /"id": "sec:/);
  assert.match(readme, /gitleaks/);
  const h = spawnSync(process.execPath, [CLI, '--help'], { encoding: 'utf8' });
  assert.match(h.stdout + h.stderr, /gitleaks/);
});
