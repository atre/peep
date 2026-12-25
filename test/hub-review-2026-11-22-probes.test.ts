// hub screenshot review 2026-11-22: security.txt probe state + HTTP timeout wording/caps.
// Local servers on 127.0.0.1 with ephemeral ports only; tiny timeouts keep it fast.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import { scanRobotsDetailed } from '../src/scanners/robots.js';
import { scanDomain, tlsHandshakeNote } from '../src/scanners/index.js';
import {
  scanHttp, asHttpTimeout, fallbackTimeoutMs, formatSeconds, HttpTimeoutError, HTTP_FALLBACK_TIMEOUT_CAP_MS,
} from '../src/scanners/http.js';
import { loadConfig } from '../src/config.js';
import { evaluateCheck } from '../src/commands/check.js';
import type { CheckGateOptions } from '../src/commands/check.js';
import { wellKnownState } from '../src/commands/scan.js';
import { classifyCheckFailure } from '../src/utils.js';
import type { ScanningConfig } from '../src/types.js';

// 150 ms was also the budget of every request that should ANSWER: under a loaded suite a loopback
// 404 missed it and read as a timeout (red in 2-4 of 12 runs). 800 ms keeps the hang cases short.
const TIMEOUT = 800;
const config: ScanningConfig = {
  concurrency: 1, timeout: TIMEOUT, userAgent: 'test', followRedirects: true, whoisEnabled: false, hashContent: false,
};
const httpConfig: ScanningConfig = { ...config, scheme: 'http' };

/** node:http server; `handler` answers per path. Returns "127.0.0.1:<port>" + close. */
async function httpServer(handler: (path: string, res: http.ServerResponse) => void) {
  const srv = http.createServer((req, res) => handler(new URL(req.url ?? '/', 'http://x.test').pathname, res));
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return { target, close: () => new Promise<void>((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}

/** TCP server that accepts and never says a word (no TLS, no HTTP). */
async function silentServer() {
  const sockets = new Set<net.Socket>();
  const srv = net.createServer((s) => { sockets.add(s); s.on('data', () => {}); s.on('error', () => {}); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return { target, close: () => new Promise<void>((r) => { for (const s of sockets) s.destroy(); srv.close(() => r()); }) };
}

/** A 127.0.0.1 port nothing listens on (bound, then released). */
async function closedPort(): Promise<string> {
  const srv = net.createServer();
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const port = (srv.address() as AddressInfo).port;
  await new Promise<void>((r) => srv.close(() => r()));
  return `127.0.0.1:${port}`;
}

function siteWithSecurityTxt(status: number | 'hang', body = 'Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00.000Z\n') {
  return httpServer((path, res) => {
    if (path === '/.well-known/security.txt') {
      if (status === 'hang') return; // never answers → client timeout
      res.writeHead(status, { 'content-type': 'text/plain' }).end(status === 200 ? body : 'x');
      return;
    }
    if (path === '/') { res.writeHead(200, { 'content-type': 'text/html' }).end('<html><head><title>t</title></head></html>'); return; }
    res.writeHead(404).end('not found');
  });
}

// ── Item 1: security.txt probe state ──

for (const [label, status] of [['403', 403], ['429', 429], ['503', 503], ['522', 522], ['timeout', 'hang']] as const) {
  test(`security.txt ${label} → probe state unknown`, async () => {
    const s = await siteWithSecurityTxt(status);
    try {
      const r = await scanRobotsDetailed(s.target, httpConfig);
      assert.equal(r.securityTxt, 'unknown');
      assert.equal(r.result.securityTxt, null); // RobotsResult shape unchanged
    } finally { await s.close(); }
  });
}

test('security.txt network error (refused) → unknown', async () => {
  const r = await scanRobotsDetailed(await closedPort(), httpConfig);
  assert.equal(r.securityTxt, 'unknown');
});

test('security.txt 404 / 410 → absent; 200 text → found', async () => {
  for (const [status, want] of [[404, 'absent'], [410, 'absent'], [200, 'found']] as const) {
    const s = await siteWithSecurityTxt(status);
    try {
      assert.equal((await scanRobotsDetailed(s.target, httpConfig)).securityTxt, want, String(status));
    } finally { await s.close(); }
  }
});

test('security.txt 200 with an HTML page → absent', async () => {
  const s = await siteWithSecurityTxt(200, '<!doctype html><html></html>');
  try {
    assert.equal((await scanRobotsDetailed(s.target, httpConfig)).securityTxt, 'absent');
  } finally { await s.close(); }
});

async function securityRows(status: number | 'hang', only = ['security', 'robots']) {
  const s = await siteWithSecurityTxt(status);
  try {
    const r = await scanDomain(s.target, { config: httpConfig, only, skipWhois: true });
    assert.ok(r.security, JSON.stringify(r.errors));
    return { rows: r.security.headers.filter((h) => h.name === 'security.txt'), score: r.security.score };
  } finally { await s.close(); }
}

test('scan: security.txt 503 / timeout → no "No security.txt" row and not scored', async () => {
  const notRun = await securityRows(404, ['security']); // robots scanner never ran
  const found = await securityRows(200);
  assert.notEqual(found.score, notRun.score); // sanity: the 5-point check moves the score
  for (const status of [503, 'hang'] as const) {
    const { rows, score } = await securityRows(status);
    assert.deepEqual(rows, [], String(status));
    assert.equal(score, notRun.score, String(status));
  }
});

test('scan: definitive 404 on security.txt still yields the "No security.txt" row', async () => {
  const { rows } = await securityRows(404);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].rating, 'missing');
  assert.match(rows[0].detail, /No security\.txt/);
});

test('scan: security.txt found → good row', async () => {
  const { rows } = await securityRows(200);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].rating, 'good');
});

// ── Item 2: timeout default, wording, fallback cap, TLS note ──

test('default scanning.timeout is 25000 ms', () => {
  assert.equal(loadConfig('does-not-exist.peeprc').scanning.timeout, 25000);
});

test('formatSeconds', () => {
  assert.equal(formatSeconds(25000), '25s');
  assert.equal(formatSeconds(10000), '10s');
  assert.equal(formatSeconds(150), '0.15s');
});

test('fetch path: timeout error names the duration from config.timeout', async () => {
  const s = await silentServer();
  try {
    await assert.rejects(scanHttp(s.target, httpConfig), (e: Error) => {
      assert.ok(e instanceof HttpTimeoutError);
      assert.match(e.message, new RegExp(`timed out after ${formatSeconds(TIMEOUT).replace('.', '\\.')}`));
      return true;
    });
  } finally { await s.close(); }
});

test('raw (--host) path: req timeout error names the duration too', async () => {
  const s = await silentServer();
  try {
    await assert.rejects(scanHttp(s.target, { ...httpConfig, hostOverride: 'preview.example.test' }), (e: Error) => {
      assert.ok(e instanceof HttpTimeoutError);
      assert.match(e.message, new RegExp(`timed out after ${formatSeconds(TIMEOUT).replace('.', '\\.')}`));
      return true;
    });
  } finally { await s.close(); }
});

test('refused connection is not worded as a timeout', async () => {
  const target = await closedPort();
  await assert.rejects(scanHttp(target, httpConfig), (e: Error) => {
    assert.ok(!(e instanceof HttpTimeoutError));
    assert.doesNotMatch(e.message, /timed out/);
    return true;
  });
  await assert.rejects(scanHttp(target, { ...httpConfig, hostOverride: 'preview.example.test' }), (e: Error) => {
    assert.doesNotMatch(e.message, /timed out/);
    return true;
  });
});

test('fetch connect timeout (undici) → timeout with its own duration', () => {
  const cause = Object.assign(new Error('Connect Timeout Error (attempted address: example.test:443, timeout: 10000ms)'), { code: 'UND_ERR_CONNECT_TIMEOUT' });
  const t = asHttpTimeout(new TypeError('fetch failed', { cause }), 'https://example.test/', 25000);
  assert.ok(t);
  assert.equal(t.message, 'connect timed out after 10s');
  assert.equal(asHttpTimeout(new TypeError('fetch failed', { cause: new Error('connect ECONNREFUSED') }), 'https://example.test/', 25000), null);
});

test('http fallback after an https timeout is capped at min(10 s, timeout)', () => {
  const hung = new HttpTimeoutError('request timed out after 25s', 'https://example.test/');
  assert.equal(HTTP_FALLBACK_TIMEOUT_CAP_MS, 10_000);
  assert.equal(fallbackTimeoutMs(25000, hung), 10_000);
  assert.equal(fallbackTimeoutMs(TIMEOUT, hung), TIMEOUT);
  // refusal / TLS error: fallback keeps the full timeout
  assert.equal(fallbackTimeoutMs(25000, new TypeError('fetch failed')), 25000);
});

test('https timeout → http fallback also hangs: error is the https timeout, both waits bounded', async () => {
  const s = await silentServer();
  const start = Date.now();
  try {
    await assert.rejects(scanHttp(s.target, config), (e: Error) => {
      assert.ok(e instanceof HttpTimeoutError);
      assert.equal(e.url, `https://${s.target}`);
      assert.match(e.message, new RegExp(`timed out after ${formatSeconds(TIMEOUT).replace('.', '\\.')}`));
      return true;
    });
    assert.ok(Date.now() - start < TIMEOUT * 2 + 1500, `took ${Date.now() - start} ms`);
  } finally { await s.close(); }
});

test('tlsHandshakeNote: TLS OK on the same https host → note; otherwise none', () => {
  assert.equal(tlsHandshakeNote('https://example.com', 'example.com', true), ' — TLS handshake OK, no HTTP response');
  assert.equal(tlsHandshakeNote('https://127.0.0.1:8443/', '127.0.0.1:8443', true), ' — TLS handshake OK, no HTTP response');
  assert.equal(tlsHandshakeNote('https://example.com', 'example.com', false), '');
  assert.equal(tlsHandshakeNote('https://www.example.net/', 'example.com', true), ''); // after a redirect
  assert.equal(tlsHandshakeNote('http://example.com/', 'example.com', true), '');
  assert.equal(tlsHandshakeNote('https://127.0.0.1:9443/', '127.0.0.1:8443', true), '');
});

test('scan: http timeout with no TLS → timeout wording, no handshake note', async () => {
  const s = await silentServer();
  try {
    const r = await scanDomain(s.target, { config, only: ['http', 'tls'], skipWhois: true });
    assert.equal(r.tls, null);
    const httpErr = r.errors.find((e) => e.scanner === 'http');
    assert.ok(httpErr, JSON.stringify(r.errors));
    assert.match(httpErr.error, new RegExp(`timed out after ${formatSeconds(TIMEOUT).replace('.', '\\.')}`));
    assert.doesNotMatch(httpErr.error, /TLS handshake/);
  } finally { await s.close(); }
});

// ── Pre-release review: --require-seo must not pass vacuously on an unknown probe ──

function siteWithRobotsFiles(status: number) {
  return httpServer((path, res) => {
    if (path === '/') { res.writeHead(200, { 'content-type': 'text/html' }).end('<html><head><title>t</title></head></html>'); return; }
    if (path === '/robots.txt' || path === '/sitemap.xml') { res.writeHead(status, { 'content-type': 'text/plain' }).end('x'); return; }
    res.writeHead(404).end('not found');
  });
}

async function requireSeoFailures(status: number, only?: string[]) {
  const s = await siteWithRobotsFiles(status);
  try {
    const r = await scanDomain(s.target, { config: httpConfig, only: only ?? ['http', 'html', 'robots', 'seo'], skipWhois: true });
    assert.ok(r.seo, JSON.stringify(r.errors));
    const gate = { clusterOverride: null, securityThreshold: 0, requireSecurityTxt: false, expectNoindex: false, requiredSeoChecks: ['robots.txt', 'Sitemap'], only: only ?? ['http', 'html', 'robots', 'seo'] } as unknown as CheckGateOptions;
    return { names: r.seo.checks.map((c) => c.name), failures: evaluateCheck(s.target, r, {}, gate).failures.filter((f) => f.startsWith('SEO check')) };
  } finally { await s.close(); }
}

test('check: --require-seo robots.txt,Sitemap fails closed when their fetch answered 503 (not evaluated)', async () => {
  const { names, failures } = await requireSeoFailures(503);
  assert.ok(!names.includes('robots.txt') && !names.includes('Sitemap'), names.join()); // unknown → not evaluated
  assert.equal(failures.length, 2, JSON.stringify(failures));
  assert.match(failures[0], /^SEO check "robots\.txt" not passing on \/ — not evaluated \(fetch failed\)/);
  assert.match(failures[1], /^SEO check "Sitemap" not passing on \/ — not evaluated \(fetch failed\)/);
});

test('check: --require-seo robots.txt,Sitemap on a definitive 404 fails once each, as before', async () => {
  const { failures } = await requireSeoFailures(404);
  assert.equal(failures.length, 2, JSON.stringify(failures));
  for (const f of failures) assert.doesNotMatch(f, /not evaluated/);
});

test('check: robots excluded by --only → required robots.txt is not failed as "fetch failed"', async () => {
  const { failures } = await requireSeoFailures(503, ['http', 'html']);
  assert.deepEqual(failures, []);
});

// ── Pre-release review: a failed fetch must not read as "absent" in the text report or JSON ──

test('robots: fetchFailed lists the paths whose fetch failed, and is omitted when every answer is definitive', async () => {
  const failing = await siteWithRobotsFiles(503);
  try {
    const { result } = await scanRobotsDetailed(failing.target, httpConfig);
    assert.deepEqual(result.fetchFailed, ['/robots.txt', '/sitemap.xml']);
    assert.equal(result.robotsTxt, null);
  } finally { await failing.close(); }
  const absent = await siteWithRobotsFiles(404);
  try {
    const { result } = await scanRobotsDetailed(absent.target, httpConfig);
    assert.equal('fetchFailed' in result, false);
  } finally { await absent.close(); }
});

test('scan text: a failed fetch reads "unknown (fetch failed)", a definitive miss reads "absent"', () => {
  const robots = { fetchFailed: ['/.well-known/security.txt', '/robots.txt'] };
  assert.equal(wellKnownState(robots, '/robots.txt', false), 'unknown (fetch failed)');
  assert.equal(wellKnownState(robots, '/.well-known/security.txt', false), 'unknown (fetch failed)');
  assert.equal(wellKnownState(robots, '/ads.txt', false), 'absent');
  assert.equal(wellKnownState({}, '/robots.txt', false), 'absent');
  assert.equal(wellKnownState(robots, '/robots.txt', true), 'present');
});

test('check: --require-security-txt fails closed on a failed fetch and says the fetch failed', async () => {
  const cases: Array<[number, RegExp]> = [[503, /its fetch failed/], [404, /^security\.txt not found — required by/]];
  for (const [status, expected] of cases) {
    const s = await siteWithSecurityTxt(status);
    try {
      const only = ['http', 'html', 'robots', 'security'];
      const r = await scanDomain(s.target, { config: httpConfig, only, skipWhois: true });
      const gate = { clusterOverride: null, securityThreshold: 0, requireSecurityTxt: true, expectNoindex: false, only } as unknown as CheckGateOptions;
      const failures = evaluateCheck(s.target, r, {}, gate).failures.filter((f) => f.startsWith('security.txt'));
      assert.equal(failures.length, 1, JSON.stringify(failures));
      assert.match(failures[0], expected);
      assert.equal(classifyCheckFailure(failures[0]).name, 'security.txt missing'); // same finding id either way
    } finally { await s.close(); }
  }
});
