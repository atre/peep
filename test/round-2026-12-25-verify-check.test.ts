// Verification follow-up for the check gate. Loopback servers only (ports 48550-48599).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { loadConfig } from '../src/config.js';
import { cmdCheck, gateHintFlags } from '../src/commands/check.js';
import { gateFailureKey } from '../src/findings.js';
import { rollupCheckFailures } from '../src/commands/fleet.js';
import { isRootAudit } from '../src/utils.js';
import type { Finding, PeepConfig } from '../src/types.js';

class ExitSignal extends Error {}

async function check(target: string, flags: Record<string, string | boolean>) {
  const config: PeepConfig = loadConfig('/nonexistent/peeprc.json');
  config.scanning = { ...config.scanning, timeout: 5000, scheme: 'http', whoisEnabled: true, hashContent: false };
  const exit = process.exit;
  const log = console.log;
  let out = '';
  process.exit = (() => { throw new ExitSignal(); }) as typeof process.exit;
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  try {
    await cmdCheck(target, config, { 'min-score': '0', format: 'json', ...flags });
  } catch (e) {
    if (!(e instanceof ExitSignal)) throw e;
  } finally {
    process.exit = exit;
    console.log = log;
  }
  const j = JSON.parse(out);
  return { failures: j.failures as string[], findings: j.scanResult.findings as Finding[] };
}

const PAGE = '<!doctype html><html lang="en"><head><title>A fixture page for the verify suite</title></head><body>ok</body></html>';
type Answer = [number, string, Record<string, string>?];
let port = 48550;

async function site(table: Record<string, Answer> = {}) {
  const srv = http.createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://x.example').pathname;
    const a = table[path] ?? (path === '/' ? [200, PAGE] as Answer : [404, 'nf'] as Answer);
    res.writeHead(a[0], { 'content-type': /\.(txt|xml)$/.test(path) ? 'text/plain' : 'text/html', ...(a[2] ?? {}) }).end(a[1]);
  });
  for (;; port++) {
    const ok = await new Promise<boolean>((r) => {
      srv.once('error', () => r(false));
      srv.listen(port, '127.0.0.1', () => r(true));
    });
    if (ok) break;
    if (port >= 48599) throw new Error('no free port');
  }
  const target = `127.0.0.1:${port++}`;
  return { target, close: () => new Promise<void>((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}

for (const [who, agent] of [['all crawlers', '*'], ['Googlebot', 'Googlebot']]) {
  for (const only of [undefined, 'robots']) {
    test(`a robots.txt block of ${who} is one failure under --require-seo robots.txt (only=${only})`, async () => {
      const s = await site({ '/robots.txt': [200, `User-agent: ${agent}\nDisallow: /\n`], '/a': [200, PAGE] });
      try {
        const r = await check(s.target, { 'require-seo': 'robots.txt', ...(only ? { only } : { pages: '/a' }) });
        const about = r.failures.filter((f) => f.includes('robots.txt'));
        assert.deepEqual(about, [`robots.txt blocks ${who} (Disallow: /) — remove the rule before deploying`]);
        assert.deepEqual(r.findings.filter((f) => f.id.startsWith('check:') && f.id.includes('robots')).map((f) => f.id), [`check:${s.target}/robots-txt-blocks-crawlers`]);
      } finally { await s.close(); }
    });
  }
}

test('a missing robots.txt still fails --require-seo robots.txt', async () => {
  const s = await site();
  try {
    const r = await check(s.target, { 'require-seo': 'robots.txt' });
    assert.equal(r.failures.filter((f) => f.startsWith('SEO check "robots.txt" not passing on /')).length, 1, JSON.stringify(r.failures));
  } finally { await s.close(); }
});

test('a route that redirects to an error names the hop, and rolls up as Route unreachable', async () => {
  const s = await site({ '/gone': [302, '', { location: '/missing' }] });
  try {
    const r = await check(s.target, { pages: '/gone' });
    const line = 'Route /gone returned HTTP 404 (redirects to /missing, 302)';
    assert.ok(r.failures.includes(line), JSON.stringify(r.failures));
    assert.deepEqual(gateFailureKey(line), { route: '/gone', name: 'Route unreachable' });
    assert.deepEqual(gateFailureKey('Route /gone unreachable (redirects to http://other.example/x, 301)'), { route: '/gone', name: 'Route unreachable' });
    assert.ok(r.findings.some((f) => f.id === `check:${s.target}/route-unreachable-gone`), JSON.stringify(r.findings.map((f) => f.id)));
    const rollup = rollupCheckFailures([
      { domain: 'a.example', passed: false, failures: [line], notes: [] },
      { domain: 'b.example', passed: false, failures: ['Route /gone returned HTTP 404'], notes: [] },
    ]);
    assert.equal(rollup.length, 1, JSON.stringify(rollup));
  } finally { await s.close(); }
});

test('the root named in --pages by full URL is judged once', async () => {
  const s = await site({ '/x': [200, PAGE] });
  try {
    for (const spelling of [`http://${s.target}/`, `http://${s.target}`, `http://${s.target}/#top`, '/.']) {
      const r = await check(s.target, { 'min-seo': '99', pages: `${spelling},/x` });
      const root = r.failures.filter((f) => /^SEO score \d+\/100 on /.test(f) && !f.includes(' on /x '));
      assert.equal(root.length, 1, `${spelling}: ${JSON.stringify(r.failures)}`);
      assert.ok(!r.findings.some((f) => f.id.startsWith('seo:') && f.id.includes('@') && !f.id.endsWith('@/x')), `${spelling}: no root twin`);
    }
  } finally { await s.close(); }
});

test('isRootAudit: another path, query, host or scheme is not the root', () => {
  const site_ = 'https://a.example';
  for (const url of ['https://a.example/x', 'https://a.example/?p=1', 'https://b.example/', 'http://a.example/']) {
    assert.equal(isRootAudit({ route: url, url }, site_), false, url);
  }
  assert.equal(isRootAudit({ route: 'HTTPS://A.example:443/', url: 'HTTPS://A.example:443/' }, site_), true);
});

test('a check hint carries --host and --dns (they change which server answers), and --config and --fleet as typed', () => {
  const hint = gateHintFlags({ 'min-score': '0', host: 'prod.example', dns: '192.0.2.1', config: '/Users/u/c.json', fleet: 'fleet.yaml' });
  assert.match(hint, /--host prod\.example/);
  assert.match(hint, /--dns 192\.0\.2\.1/);
  assert.match(hint, /--config \/Users\/u\/c\.json --fleet fleet\.yaml$/);
});
