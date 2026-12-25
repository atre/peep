// Round 2026-12-25b, lane gates. Loopback servers only (ephemeral ports).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../src/config.js';
import { cmdCheck, buildCheckGateOptions, gateHintFlags } from '../src/commands/check.js';
import { cmdFleet, fleetGateReason, rollupCheckFailures } from '../src/commands/fleet.js';
import { gateFailureKey, toFindings } from '../src/findings.js';
import { robotsDisallows, robotsPatternMatches } from '../src/indexability.js';
import { exitCodeFor } from '../src/cli.js';
import type { Finding, PageAudit, PeepConfig, ScanResult } from '../src/types.js';

type Flags = Record<string, string | boolean>;
class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

async function run(fn: () => Promise<unknown>): Promise<{ code: number; out: string; err: string }> {
  const saved = { exit: process.exit, log: console.log, error: console.error, write: process.stdout.write };
  let out = '';
  let err = '';
  let code = 0;
  process.exit = ((c?: number) => { throw new ExitSignal(c ?? 0); }) as typeof process.exit;
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  console.error = (...a: unknown[]) => { err += `${a.join(' ')}\n`; };
  process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
    if (typeof chunk !== 'string') return (saved.write as (...a: unknown[]) => boolean).call(process.stdout, chunk, ...rest);
    out += chunk;
    return true;
  }) as typeof process.stdout.write;
  try { await fn(); } catch (e) { if (e instanceof ExitSignal) code = e.code; else throw e; }
  finally { process.exit = saved.exit; console.log = saved.log; console.error = saved.error; process.stdout.write = saved.write; }
  const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '');
  return { code, out: strip(out), err: strip(err) };
}

function cfg(clusters: Record<string, string[]> = {}): PeepConfig {
  const config = loadConfig('/nonexistent/peeprc.json');
  config.scanning = { ...config.scanning, timeout: 5000, scheme: 'http', hashContent: false };
  config.fleet = { ...config.fleet, clusters };
  return config;
}

const html = (head = '', body = 'ok') => `<!doctype html><html lang="en"><head><title>A fixture page for the gates suite</title>${head}</head><body>${body}</body></html>`;
const canonical = (url: string) => html(`<link rel="canonical" href="${url}">`);
const NOINDEX = html('<meta name="robots" content="noindex, follow">');
const OPEN = 'User-agent: *\nDisallow:\n';
type Answer = [number, string, Record<string, string>?];

async function site(table: Record<string, Answer> = {}) {
  const srv = http.createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://x.example').pathname;
    const a = table[path] ?? (path === '/' ? [200, html()] as Answer : path === '/robots.txt' ? [200, OPEN] as Answer : [404, 'nf'] as Answer);
    res.writeHead(a[0], { 'content-type': /\.(txt|xml)$/.test(path) ? 'text/plain' : 'text/html', ...(a[2] ?? {}) }).end(a[1]);
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const target = `127.0.0.1:${(srv.address() as { port: number }).port}`;
  return { target, close: () => new Promise<void>((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}

const NO_DNS = 'http,html,robots,security,content';

async function check(target: string, flags: Flags) {
  const r = await run(() => cmdCheck(target, cfg(), { 'min-score': '0', only: NO_DNS, format: 'json', ...flags }));
  const j = JSON.parse(r.out);
  return { code: r.code, failures: j.failures as string[], notes: j.notes as string[], findings: j.scanResult.findings as Finding[], pages: (j.scanResult.pageAudits ?? []) as PageAudit[] };
}

// ── 1. --require-indexable ───────────────────────────────────────────

test('robots rules: longest match wins, Allow wins a tie, wildcards and $, own Googlebot group', () => {
  const d = (txt: string, path: string) => robotsDisallows(txt, path);
  assert.deepEqual(d('User-agent: *\nDisallow: /admin\n', '/admin/x'), { agent: '*', rule: '/admin' });
  assert.equal(d('User-agent: *\nDisallow: /admin\nAllow: /admin/public\n', '/admin/public/a'), null);
  assert.equal(d('User-agent: *\nDisallow: /a\nAllow: /a\n', '/a'), null);
  assert.equal(d('User-agent: *\nDisallow: /blog/\n', '/blog'), null, 'the pattern needs the slash');
  assert.equal(d('User-agent: *\nDisallow: /*.pdf$\n', '/a.pdf?x=1'), null);
  assert.deepEqual(d('User-agent: *\nDisallow: /*?sort=\n', '/shop?sort=asc'), { agent: '*', rule: '/*?sort=' });
  assert.deepEqual(d('User-agent: *\nDisallow:\n\nUser-agent: Googlebot/2.1\nDisallow: /g\n', '/g'), { agent: 'Googlebot', rule: '/g' });
  assert.equal(d('User-agent: AhrefsBot\nUser-agent: Googlebot-Image\nDisallow: /\n', '/'), null, 'another crawler is not Googlebot');
  assert.deepEqual(d('User-agent: *\nDisallow: /über\n', '/%c3%bcber/x'), { agent: '*', rule: '/über' });
  assert.equal(d('User-agent: *\nDisallow: # nothing\n', '/'), null);
  assert.ok(robotsPatternMatches('/a*b*c$', '/axbxbc') && !robotsPatternMatches('/a*b*c$', '/axbxcx'));
});

test('--require-indexable: each cause fails with its route; a clean site passes', async () => {
  const s = await site({
    '/robots.txt': [200, 'User-agent: *\nDisallow: /private\n'],
    '/ok': [200, html()], '/private/a': [200, html()], '/meta': [200, NOINDEX],
    '/none': [200, html('<meta name="googlebot" content="none">')],
    '/header': [200, html(), { 'x-robots-tag': 'noindex' }],
    '/old': [301, '', { location: '/private/a' }],
  });
  try {
    const good = await check(s.target, { 'require-indexable': true, pages: '/ok' });
    assert.deepEqual(good.failures, []);
    assert.equal(good.code, 0);
    const bad = await check(s.target, { 'require-indexable': true, pages: '/ok,/private/a,/meta,/none,/header,/old' });
    assert.equal(bad.code, 1);
    assert.deepEqual(bad.failures, [
      'Route /meta is NOINDEX (robots meta "noindex, follow") — remove noindex before deploying',
      'Route /none is NOINDEX (robots meta "none") — remove noindex before deploying',
      'Route /header is NOINDEX (X-Robots-Tag "noindex") — remove noindex before deploying',
      'Route /private/a is not indexable — robots.txt "Disallow: /private" (User-agent: *) covers it; required by --require-indexable',
      'Route /old is not indexable — robots.txt "Disallow: /private" (User-agent: *) covers it; required by --require-indexable (redirects to /private/a, 301)',
    ]);
    assert.deepEqual(gateFailureKey(bad.failures[4]), { route: '/old', name: 'Not indexable (robots.txt)' });
    const ids = bad.findings.map((f) => f.id);
    assert.ok(ids.includes(`check:${s.target}/not-indexable-robots-txt-private-a`), ids.join());
    assert.equal(new Set(ids).size, ids.length);
    const exempt = await check(s.target, { 'require-indexable': true, 'expect-noindex': '/meta,/private*', pages: '/meta,/private/a' });
    assert.deepEqual(exempt.failures, []);
    const without = await check(s.target, { pages: '/private/a' });
    assert.deepEqual(without.failures, [], 'opt-in');
  } finally { await s.close(); }
});

test('--require-indexable: a canonical on another host fails; the root canonical of a local target is taken as the host', async () => {
  const s = await site({
    '/': [200, canonical('https://www.prod.example/')],
    '/same': [200, canonical('https://prod.example/same')], '/rel': [200, canonical('/rel')], '/other': [200, canonical('https://other.example/x')],
  });
  try {
    const r = await check(s.target, { 'require-indexable': true, pages: '/same,/other' });
    assert.deepEqual(r.failures, ['Route /other is not indexable — canonical points to another host (https://other.example/x); required by --require-indexable']);
    assert.ok(r.notes.some((n) => n.startsWith('canonical host of / not compared on a local target')), JSON.stringify(r.notes));
    const host = await check(s.target, { 'require-indexable': true, host: 'other.example', pages: '/other,/rel' });
    assert.deepEqual(host.failures, ['Route / is not indexable — canonical points to another host (https://www.prod.example/); required by --require-indexable']);
  } finally { await s.close(); }
});

test('--require-indexable: a source that was not evaluated fails closed and is named', async () => {
  const s = await site();
  const down = await site({ '/robots.txt': [503, 'busy'] });
  try {
    const only = await check(s.target, { 'require-indexable': true, only: 'security' });
    assert.deepEqual(only.failures, ['Indexability not evaluated — robots.txt (robots excluded by --only), canonical of / (html excluded by --only); required by --require-indexable']);
    const seo = await check(s.target, { 'require-indexable': true, only: 'seo' });
    assert.deepEqual(seo.failures, []);
    const failed = await check(down.target, { 'require-indexable': true });
    assert.deepEqual(failed.failures, ['Indexability not evaluated — robots.txt (fetch failed); required by --require-indexable']);
    assert.deepEqual(gateFailureKey(failed.failures[0]), { route: null, name: 'Indexability not evaluated' });
  } finally { await s.close(); await down.close(); }
});

test('--require-indexable: a site-wide Disallow is one failure, not one per route', async () => {
  const s = await site({ '/robots.txt': [200, 'User-agent: *\nDisallow: /\n'], '/a': [200, html()] });
  try {
    const r = await check(s.target, { 'require-indexable': true, pages: '/a' });
    assert.deepEqual(r.failures, ['robots.txt blocks all crawlers (Disallow: /) — remove the rule before deploying']);
  } finally { await s.close(); }
});

test('--require-indexable contradicts every pre-launch flag (exit 64)', () => {
  for (const f of [{ expect: 'noindex' }, { prelaunch: true }, { 'allow-noindex': true }, { stage: 'pre-launch' }] as Flags[]) {
    assert.throws(() => buildCheckGateOptions({ 'require-indexable': true, ...f }), (e) => exitCodeFor(e) === 64 && /contradicts/.test((e as Error).message));
  }
  assert.equal(buildCheckGateOptions({ 'require-indexable': true, 'expect-noindex': '/404' }).requireIndexable, true);
});

// ── 2, 3, 8. fleet ───────────────────────────────────────────────────

const FLEET: Flags = { 'min-score': '0', only: NO_DNS };

test('fleet --gate: exit 1 with a reason when a gate fails; 0 on a clean fleet and without the flag; JSON unchanged', async () => {
  const ok = await site();
  const bad = await site({ '/': [200, NOINDEX] });
  try {
    const clean = await run(() => cmdFleet(cfg(), { ...FLEET, gate: true }, [ok.target]));
    assert.equal(clean.code, 0, clean.err);
    assert.doesNotMatch(clean.err, /Exit code/);
    const off = await run(() => cmdFleet(cfg(), FLEET, [ok.target, bad.target]));
    assert.equal(off.code, 0);
    assert.doesNotMatch(off.err, /Exit code/);
    const on = await run(() => cmdFleet(cfg(), { ...FLEET, gate: true }, [ok.target, bad.target]));
    assert.equal(on.code, 1);
    assert.match(on.err, /Exit code 1: deploy gates fail on 1 site\(s\)/);
    const json = await run(() => cmdFleet(cfg(), { ...FLEET, gate: true, format: 'json' }, [bad.target]));
    assert.equal(json.code, 1);
    assert.equal(JSON.parse(json.out).check.results[0].passed, false);
  } finally { await ok.close(); await bad.close(); }
});

test('fleet --gate: a scanner that failed is a reason; an alias counts with its site', async () => {
  const s = await site();
  await s.close();
  const r = await run(() => cmdFleet(cfg(), { ...FLEET, only: 'http', gate: true }, [s.target]));
  assert.equal(r.code, 1);
  assert.match(r.err, /Exit code 1: a scanner failed on 1 site\(s\)/);
  const row = (domain: string) => ({ domain, passed: false, failures: ['Site is NOINDEX — x'], notes: [] });
  assert.equal(fleetGateReason([row('a.example'), row('www.a.example')], [{ from: 'www.a.example', to: 'a.example' }]), 'deploy gates fail on 1 site(s)');
  assert.equal(fleetGateReason([]), null);
});

test('fleet --only html / robots judges the root status and noindex; the scan step of correlate does not fetch it', async () => {
  const down = await site({ '/': [503, html()] });
  const bad = await site({ '/': [200, NOINDEX] });
  try {
    for (const only of ['html', 'robots']) {
      const r = await run(() => cmdFleet(cfg(), { ...FLEET, only }, [down.target, bad.target]));
      assert.match(r.err, new RegExp(`${down.target} +HTTP 503`), only);
      assert.match(r.err, /1 site\(s\) still NOINDEX/, only);
      assert.match(r.err, /Site NOINDEX/, only);
    }
    let results: ScanResult[] = [];
    const config = cfg();
    config.fleet = { ...config.fleet, domains: [bad.target] };
    await run(async () => { results = await cmdFleet(config, { ...FLEET, only: 'robots' }); });
    assert.equal(results[0].http, null);
  } finally { await down.close(); await bad.close(); }
});

test('fleet: `scanning.only` of the config leaves the security score unjudged, not 0', async () => {
  const s = await site();
  try {
    const config = cfg();
    config.scanning.only = ['html'];
    const r = await run(() => cmdFleet(config, { gate: true }, [s.target]));
    assert.equal(r.code, 0, r.err);
  } finally { await s.close(); }
});

test('fleet: adult content on a site in no cluster is flagged once clusters are configured', async () => {
  const s = await site({ '/': [200, html('<meta name="rating" content="adult"><meta name="RATING" content="RTA-5042-1996-1400-1577-RTA">', 'porn xxx porn videos nude sex cams')] });
  try {
    const go = (clusters: Record<string, string[]>) => run(() => cmdFleet(cfg(clusters), { ...FLEET, gate: true }, [s.target]));
    const flagged = await go({ clean: ['a.example'] });
    assert.match(flagged.err, new RegExp(`1 clean-cluster site\\(s\\) with adult content:\\n +${s.target}`));
    assert.match(flagged.err, /Exit code 1: deploy gates fail on 1 site\(s\)/);
    assert.doesNotMatch(flagged.err, /all pass|no failure/);
    for (const quiet of [await go({}), await go({ adult: [s.target] })]) {
      assert.equal(quiet.code, 0, quiet.err);
      assert.doesNotMatch(quiet.err, /adult content/);
    }
  } finally { await s.close(); }
});

test('fleet: a canonical alias is folded and labelled; one into another cluster is not', async () => {
  const prod = await site();
  const preview = await site({ '/': [200, canonical(`http://${prod.target}/`)] });
  try {
    const go = (clusters: Record<string, string[]>) => run(() => cmdFleet(cfg(clusters), FLEET, [prod.target, preview.target]));
    assert.ok((await go({})).err.includes(`${preview.target} → ${prod.target} (alias (canonical), counted once)`));
    assert.doesNotMatch((await go({ a: [prod.target], b: [preview.target] })).err, /counted once/);
  } finally { await prod.close(); await preview.close(); }
});

test('check text names the headers a --headers-file supplied', async () => {
  const s = await site();
  const dir = mkdtempSync(join(tmpdir(), 'peep-gates-'));
  try {
    const file = join(dir, '_headers');
    writeFileSync(file, '/*\n  X-Frame-Options: DENY\n');
    const config = cfg();
    config.scanning.headersFile = file;
    const r = await run(() => cmdCheck(s.target, config, { 'min-score': '0', only: NO_DNS }));
    assert.match(r.out, /Headers from .*_headers: X-Frame-Options/i);
  } finally { rmSync(dir, { recursive: true, force: true }); await s.close(); }
});

// ── 4, 5, 6 ──────────────────────────────────────────────────────────

test('a hint carries --config, --fleet and --headers-file as typed', () => {
  assert.equal(gateHintFlags({ cluster: 'x', config: './my conf.json', fleet: '../fleet.yaml', 'headers-file': 'dist/_headers', 'require-indexable': true, gate: true }),
    '--cluster x --require-indexable --headers-file dist/_headers --config "./my conf.json" --fleet ../fleet.yaml');
});

test('SEO lines of a redirecting route name the hop, and roll up with a route that does not redirect', async () => {
  const s = await site({ '/old': [301, '', { location: '/new' }], '/new': [200, html()] });
  try {
    const r = await check(s.target, { 'min-seo': '99', 'require-seo': 'Open Graph', pages: '/old,/new' });
    const score = r.failures.find((f) => f.startsWith('SEO score') && f.includes(' on /old '))!;
    const og = r.failures.find((f) => f.startsWith('SEO check "Open Graph"') && f.includes(' on /old '))!;
    assert.match(score, / is below --min-seo 99 \(redirects to \/new, 301\) — failing: /);
    assert.match(og, / \(redirects to \/new, 301\)$/);
    assert.ok(r.failures.filter((f) => f.includes(' on /new ')).every((f) => !f.includes('redirects')));
    assert.deepEqual(gateFailureKey(score), { route: '/old', name: 'SEO score below --min-seo' });
    const plain = (f: string) => f.replace(' (redirects to /new, 301)', '');
    const rows = rollupCheckFailures([
      { domain: 'a.example', passed: false, failures: [score, og], notes: [] },
      { domain: 'b.example', passed: false, failures: [plain(score), plain(og)], notes: [] },
    ]);
    assert.deepEqual(rows.map((x) => [x.route, x.name, x.count]), [['/old', 'Open Graph', 2], ['/old', 'SEO score below --min-seo', 2]]);
  } finally { await s.close(); }
});

test('check text echoes --host and --dns; --brief keeps the note of an unjudged SEO gate', async () => {
  const s = await site();
  try {
    const config = cfg();
    config.scanning.hostOverride = 'prod.example';
    config.scanning.dnsServer = '192.0.2.1';
    const flags: Flags = { 'min-score': '0', only: 'http,html' };
    const full = await run(() => cmdCheck(s.target, config, flags));
    assert.match(full.out, /Host: prod\.example \(--host\)/);
    assert.match(full.out, /Resolver: 192\.0\.2\.1 \(--dns\)/);
    const plain = await run(() => cmdCheck(s.target, cfg(), { ...flags, brief: true }));
    assert.doesNotMatch(plain.out, /note:|Host:/);
    const brief = await run(() => cmdCheck(s.target, cfg(), { ...flags, brief: true, 'require-seo': 'Sitemap' }));
    assert.match(brief.out, /PASS[^]*note: SEO check "Sitemap" not evaluated \(robots excluded by --only\)/);
    assert.doesNotMatch(brief.out, /security score not evaluated/);
  } finally { await s.close(); }
});

test('a required SEO check that does not apply to the site is named in a note', async () => {
  const s = await site();
  try {
    const r = await check(s.target, { 'require-seo': 'Hreflang' });
    assert.deepEqual(r.failures, []);
    assert.ok(r.notes.some((n) => /^SEO check "Hreflang" not evaluated on \/ — /.test(n)), JSON.stringify(r.notes));
    const brief = await run(() => cmdCheck(s.target, cfg(), { 'min-score': '0', only: NO_DNS, brief: true, 'require-seo': 'Hreflang' }));
    assert.match(brief.out, /note: SEO check "Hreflang" not evaluated on \/ — /);
    assert.deepEqual((await check(s.target, {})).notes, []);
  } finally { await s.close(); }
});

// ── 7. site-level SEO checks ─────────────────────────────────────────

test('a missing robots.txt / sitemap is one finding and one gate failure for the site, whatever --pages lists', async () => {
  const s = await site({ '/robots.txt': [404, 'nf'], '/a': [200, html()], '/b': [200, html()] });
  try {
    const r = await check(s.target, { pages: '/a,/b', 'require-seo': 'robots.txt,Sitemap,Open Graph' });
    const ids = r.findings.map((f) => f.id);
    assert.deepEqual(ids.filter((i) => /^seo:.*\/(robots-txt|sitemap)/.test(i)), [`seo:${s.target}/robots-txt`, `seo:${s.target}/sitemap`]);
    assert.ok(ids.includes(`seo:${s.target}/open-graph@/a`) && ids.includes(`seo:${s.target}/open-graph@/b`));
    assert.equal(new Set(ids).size, ids.length);
    assert.equal(r.failures.filter((f) => f.startsWith('SEO check "robots.txt"')).length, 1);
    assert.equal(r.failures.filter((f) => f.startsWith('SEO check "Open Graph"')).length, 3);
  } finally { await s.close(); }
});

// ── 10. header drift ─────────────────────────────────────────────────

test('header drift between the page and its assets is one warn finding for the site; none without drift', () => {
  const scan = (headerDrift: unknown) => ({
    domain: 'a.example', url: 'https://a.example', errors: [], assets: { headerDrift },
  }) as unknown as ScanResult;
  const row = (path: string, header: string) => ({ url: `https://a.example${path}`, header, page: 'nosniff', asset: 'x' });
  const found = toFindings(scan([row('/a.js', 'X-Content-Type-Options'), row('/b.js', 'X-Content-Type-Options'), row('/a.js', 'Strict-Transport-Security')]));
  assert.deepEqual(found.map((f) => [f.id, f.severity]), [['sec:a.example/header-drift', 'warn']]);
  assert.match(found[0].title, /X-Content-Type-Options.*\+1 more header/);
  assert.deepEqual(toFindings(scan([])), []);
  assert.deepEqual(toFindings(scan(undefined)), []);
});

// ── 9. the real CLI entry ────────────────────────────────────────────

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'index.js');

function cli(args: string[]): Promise<{ code: number | null; out: string; err: string }> {
  const dir = mkdtempSync(join(tmpdir(), 'peep-gates-'));
  return new Promise((done) => {
    const p = spawn(process.execPath, [CLI, ...args], { cwd: dir, env: { PATH: process.env.PATH ?? '', HOME: dir }, timeout: 30000 });
    let out = '';
    let err = '';
    p.stdout.on('data', (d) => { out += d; });
    p.stderr.on('data', (d) => { err += d; });
    p.on('close', (code) => { rmSync(dir, { recursive: true, force: true }); done({ code, out, err }); });
  });
}

test('peep check <url> -j through the CLI entry: envelope and exit code, a report over 64 KiB is not cut', async () => {
  const s = await site({ '/robots.txt': [200, `${OPEN}${'# a comment that pads the file\n'.repeat(4000)}`], '/bad': [200, NOINDEX] });
  try {
    const args = ['check', `http://${s.target}`, '-j', '--only', NO_DNS, '--min-score', '0'];
    const pass = await cli(args);
    assert.equal(pass.code, 0, pass.err);
    assert.ok(pass.out.length > 65536, `fixture too small: ${pass.out.length}`);
    const j = JSON.parse(pass.out);
    assert.deepEqual(Object.keys(j), ['domain', 'passed', 'failures', 'notes', 'scanResult']);
    assert.equal(j.domain, s.target);
    assert.equal(j.passed, true);
    assert.equal(j.scanResult.http.statusCode, 200);
    const fail = await cli([...args, '--pages', '/bad']);
    assert.equal(fail.code, 1, fail.err);
    assert.equal(JSON.parse(fail.out).failures.length, 1);
    const fleet = await cli(['fleet', `http://${s.target}`, '-j', '--gate', '--only', NO_DNS, '--min-score', '0', '--pages', '/bad']);
    assert.equal(fleet.code, 1, fleet.err);
    assert.equal(JSON.parse(fleet.out).check.results.length, 1);
    const usage = await cli(['check', `http://${s.target}`, '--require-indexable', '--prelaunch']);
    assert.equal(usage.code, 64, usage.err);
  } finally { await s.close(); }
});
