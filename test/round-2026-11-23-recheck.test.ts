// Release 0.7.0: findings of the pre-release re-check of the 2026-11-23 round.
// Pure fixtures use example.com; the command test uses two loopback servers on ephemeral ports
// and a config file it creates itself. Nothing here touches the network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../src/config.js';
import { commandHelp } from '../src/cli.js';
import { cmdCorrelate } from '../src/commands/correlate.js';
import { HSTS_PRELOADED_TLDS, hopsWithoutHsts, hstsHopNote, toFindings } from '../src/findings.js';
import { parseDmarc } from '../src/scanners/dns.js';
import { emailAuthChecks } from '../src/utils.js';
import type { DnsResult, HttpResult, PeepConfig, ScanResult } from '../src/types.js';

class ExitSignal extends Error {
  constructor(readonly code: number) { super(`exit ${code}`); }
}

/** Run a command in-process: process.exit becomes a throw, console output is captured. */
async function runCommand(fn: () => Promise<unknown>): Promise<{ code: number; out: string; err: string }> {
  const origExit = process.exit;
  const origLog = console.log;
  const origErr = console.error;
  let out = '';
  let err = '';
  let code = 0;
  process.exit = ((c?: number) => { throw new ExitSignal(c ?? 0); }) as typeof process.exit;
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  console.error = (...a: unknown[]) => { err += `${a.join(' ')}\n`; };
  try { await fn(); } catch (e) { if (e instanceof ExitSignal) code = e.code; else throw e; }
  finally { process.exit = origExit; console.log = origLog; console.error = origErr; }
  const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '');
  return { code, out: strip(out), err: strip(err) };
}

// An empty config file in a temp dir: defaults only, and never a .peeprc found by lookup.
const TMP = mkdtempSync(join(tmpdir(), 'peep-recheck-'));
writeFileSync(join(TMP, 'peeprc.json'), '{}');

function cfg(): PeepConfig {
  const config = loadConfig(join(TMP, 'peeprc.json'));
  config.scanning = { ...config.scanning, timeout: 1500, scheme: 'http', hashContent: false };
  return config;
}

/** Two unrelated loopback sites, each serving one page at `/`. */
async function twoSites() {
  const servers = ['A fixture page about tea', 'A fixture page about maps'].map((title) =>
    http.createServer((req, res) => {
      if (new URL(req.url ?? '/', 'http://x.test').pathname === '/') {
        res.writeHead(200, { 'content-type': 'text/html' })
          .end(`<!doctype html><html lang="en"><head><title>${title}</title></head><body>${title}</body></html>`);
      } else res.writeHead(404, { 'content-type': 'text/plain' }).end('nf');
    }));
  for (const s of servers) await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const hosts = servers.map((s) => `127.0.0.1:${(s.address() as AddressInfo).port}`);
  const close = async () => {
    for (const s of servers) { s.closeAllConnections(); await new Promise<void>((r) => s.close(() => r())); }
  };
  return { hosts, close };
}

const SCAN_FLAGS = { 'skip-whois': true, 'skip-assets': true, only: 'http,html,content' };

// ── correlate --brief ────────────────────────────────────────────────

test('correlate: --brief, which its help does not list, leaves the fleet scan output alone; -q still quiets it', async () => {
  assert.ok(!/^\s+--brief\b/m.test(commandHelp('correlate') ?? ''), 'correlate --help does not offer --brief');
  const s = await twoSites();
  try {
    const plain = await runCommand(() => cmdCorrelate(s.hosts, cfg(), { ...SCAN_FLAGS }));
    const brief = await runCommand(() => cmdCorrelate(s.hosts, cfg(), { ...SCAN_FLAGS, brief: true }));
    const quiet = await runCommand(() => cmdCorrelate(s.hosts, cfg(), { ...SCAN_FLAGS, quiet: true }));
    assert.ok(plain.err.includes('Scanning fleet:'), plain.err);
    assert.ok(brief.err.includes('Scanning fleet:'), `--brief must not act as -q on correlate:\n${brief.err}`);
    assert.ok(brief.err.includes('Fleet scan complete:'), brief.err);
    assert.ok(!quiet.err.includes('Scanning fleet:'), quiet.err);
    assert.equal(brief.code, plain.code);
  } finally { await s.close(); }
});

// ── emailAuthChecks: null MX under an enforcing organizational policy ─────────

function dns(over: Partial<DnsResult> = {}): DnsResult {
  return {
    a: [], aaaa: [], mx: [], txt: [], ns: [], cname: [],
    googleVerification: null, microsoftVerification: null, facebookVerification: null,
    spf: null, dmarc: null, caa: [], dkim: [],
    ...over,
  };
}

const enforcingOrg = { domain: 'example.com', record: parseDmarc('v=DMARC1; p=reject') };

test('emailAuthChecks: a null MX (0 .) counts as no MX — SPF is info under an enforcing inherited DMARC, as with no MX record', () => {
  const none = emailAuthChecks(dns({ mx: [], dmarcOrg: enforcingOrg }))!;
  const nullMx = emailAuthChecks(dns({ mx: [{ exchange: '.', priority: 0 }], dmarcOrg: enforcingOrg }))!;
  assert.deepEqual(nullMx.map((c) => [c.name, c.rating]), none.map((c) => [c.name, c.rating]));
  assert.equal(nullMx[0].rating, 'info');
  assert.match(nullMx[0].detail, /^no MX; covered by example\.com DMARC/);
});

test('emailAuthChecks: a real exchange next to an enforcing inherited DMARC still leaves SPF missing', () => {
  const checks = emailAuthChecks(dns({ mx: [{ exchange: 'mx.example.com', priority: 10 }], dmarcOrg: enforcingOrg }))!;
  assert.equal(checks[0].rating, 'missing');
});

// ── HSTS on a redirect hop: a preloaded TLD needs no header ─────────────────────

/** A scan of `www.<apex>` that 301s to the apex; the hop sends no HSTS, the final response does. */
function wwwScan(apex: string): ScanResult {
  const http: HttpResult = {
    statusCode: 200, headers: { 'strict-transport-security': 'max-age=31536000; includeSubDomains' }, serverHeader: null, poweredBy: null,
    contentType: 'text/html', timing: 10, redirectChain: [`https://${apex}/`], setCookies: [], xRobotsTag: null,
    finalUrl: `https://${apex}/`, acceptLanguage: null,
    hops: [{ url: `https://www.${apex}/`, status: 301, hsts: false }],
  };
  return {
    domain: `www.${apex}`, url: `https://www.${apex}`, timestamp: '', duration: 0, isNoindex: false,
    dns: null, http, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
  };
}
const HOP_ID = /\/hsts-redirect-hop$/;

test('a redirect hop without HSTS under a preloaded TLD (.dev, .app, .page) is no finding and no note; http.hops keeps the fact', () => {
  for (const tld of ['dev', 'app', 'page']) {
    assert.ok(HSTS_PRELOADED_TLDS.has(tld), tld);
    const r = wwwScan(`example.${tld}`);
    assert.deepEqual(hopsWithoutHsts(r), [], tld);
    assert.equal(hstsHopNote(r), null, tld);
    assert.equal(toFindings(r).filter((f) => HOP_ID.test(f.id)).length, 0, tld);
    assert.equal(r.http?.hops?.[0].hsts, false, 'the measured fact is not rewritten');
  }
});

test('the same hop under a TLD that is not preloaded is still the warn finding', () => {
  for (const apex of ['example.com', 'example.org', 'dev.example.com']) {
    const r = wwwScan(apex);
    assert.equal(hopsWithoutHsts(r).length, 1, apex);
    const hits = toFindings(r).filter((f) => HOP_ID.test(f.id));
    assert.equal(hits.length, 1, apex);
    assert.equal(hits[0].severity, 'warn');
    assert.equal(hits[0].id, `sec:www.${apex}/hsts-redirect-hop`);
  }
});
