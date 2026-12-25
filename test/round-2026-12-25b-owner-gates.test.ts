// Round 2026-12-25b, owner calls OC1, OC2, OC4 (deploy gates). Loopback servers and pure fixtures only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gateFailureKey, toFindings } from '../src/findings.js';
import { securityBreakdownLines } from '../src/commands/check.js';
import { scanSecurity } from '../src/scanners/security.js';
import type { Finding, ScanResult } from '../src/types.js';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'index.js');
const NO_DNS = 'http,html,robots,security,content';

interface Run { code: number | null; out: string; err: string }

/** The CLI in an empty directory, stdout and stderr through pipes; `config` is written there as c.json. */
function cli(args: string[], config?: unknown): Promise<Run> {
  const dir = mkdtempSync(join(tmpdir(), 'peep-owner-'));
  if (config !== undefined) writeFileSync(join(dir, 'c.json'), JSON.stringify(config));
  return new Promise((done) => {
    const argv = config === undefined ? args : [...args, '--config', 'c.json'];
    const p = spawn(process.execPath, [CLI, ...argv], { cwd: dir, env: { PATH: process.env.PATH ?? '', HOME: dir, NO_COLOR: '1' }, timeout: 30000 });
    let out = '';
    let err = '';
    p.stdout.on('data', (d) => { out += d; });
    p.stderr.on('data', (d) => { err += d; });
    p.on('close', (code) => {
      rmSync(dir, { recursive: true, force: true });
      const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '');
      done({ code, out: strip(out), err: strip(err) });
    });
  });
}

const html = (head = '', body = 'ok') => `<!doctype html><html lang="en"><head><title>A fixture page for the owner gates</title>${head}</head><body>${body}</body></html>`;
const NOINDEX = html('<meta name="robots" content="noindex">');
const ADULT = html('<meta name="rating" content="adult"><meta name="RATING" content="RTA-5042-1996-1400-1577-RTA">', 'porn xxx porn videos nude sex cams');
type Page = string | [number, string];

async function site(table: Record<string, Page> | ((host: string) => Record<string, Page>)) {
  let pages: Record<string, Page> = {};
  const srv = http.createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://x.example').pathname;
    const a = pages[path] ?? (path === '/' ? html() : path === '/robots.txt' ? 'User-agent: *\nDisallow:\n' : [404, 'nf'] as [number, string]);
    const [status, body] = typeof a === 'string' ? [200, a] : a;
    res.writeHead(status, { 'content-type': path.endsWith('.txt') ? 'text/plain' : path.endsWith('.xml') ? 'application/xml' : 'text/html' }).end(body);
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const target = `127.0.0.1:${(srv.address() as { port: number }).port}`;
  pages = typeof table === 'function' ? table(target) : table;
  return { target, url: `http://${target}`, close: () => new Promise<void>((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}

const GATE = ['--only', NO_DNS, '--min-score', '0'];
const clusters = (c: Record<string, string[]>) => ({ fleet: { clusters: c } });
const LOUD = /http-status|noindex|adult|site-unreachable/;

/** The findings of one run that speak of the status, the noindex or the adult content: id and severity. */
async function loud(args: string[], config?: unknown): Promise<string[]> {
  const r = await cli([...args, '-j'], config);
  assert.ok(r.out.startsWith('{'), `rc ${r.code}: ${r.err}`);
  const j = JSON.parse(r.out);
  return ((j.findings ?? j.scanResult.findings) as Finding[]).filter((f) => LOUD.test(f.id)).map((f) => `${f.id} ${f.severity}`);
}

test('OC1: scan findings name an error status, a noindex and adult content, once each, routes or not', async () => {
  const down = await site({ '/': [500, 'x'] });
  const hidden = await site({ '/': NOINDEX, '/a': NOINDEX });
  const adult = await site({ '/': ADULT });
  const ok = await site({});
  try {
    assert.deepEqual(await loud(['scan', down.url, '--only', NO_DNS]), [`scan:${down.target}/http-status crit`]);
    assert.deepEqual(await loud(['scan', hidden.url, '--only', NO_DNS, '--pages', '/,/a']), [`seo:${hidden.target}/noindex warn`]);
    assert.deepEqual(await loud(['scan', adult.url, '--only', NO_DNS]), [`content:${adult.target}/adult warn`]);
    assert.deepEqual(await loud(['scan', ok.url, '--only', NO_DNS]), []);
    const all = JSON.parse((await cli(['scan', down.url, hidden.url, adult.url, '--only', NO_DNS, '-j'])).out).findings as Finding[];
    assert.equal(new Set(all.map((f) => f.id)).size, all.length);
    const by = (id: string) => all.find((f) => f.id === id)!;
    assert.match(by(`scan:${down.target}/http-status`).title, /^HTTP 500 — /);
    assert.equal(by(`seo:${hidden.target}/noindex`).title, 'NOINDEX: robots meta "noindex" — the root page is kept out of search');
    assert.match(by(`content:${adult.target}/adult`).title, /^Adult content: the page is rated ADULT \(score: \d+\)$/);
    for (const [s, id] of [[down, 'scan:X/http-status'], [hidden, 'seo:X/noindex'], [adult, 'content:X/adult']] as const) {
      const want = id.replace('X', s.target);
      const hint = by(want).hint!;
      assert.ok(hint.startsWith(`peep scan http://${s.target} `), hint);
      assert.ok((await loud(hint.split(' ').slice(1))).some((l) => l.startsWith(want)), `the hint reproduces it: ${hint}`);
    }
  } finally { await down.close(); await hidden.close(); await adult.close(); await ok.close(); }
});

test('OC1: a declared noindex and adult content in an adult cluster are information, not findings', async () => {
  const hidden = await site({ '/': NOINDEX });
  const adult = await site({ '/': ADULT });
  try {
    for (const flag of [['--expect', 'noindex'], ['--prelaunch'], ['--allow-noindex'], ['--expect-noindex', '/']]) {
      assert.deepEqual(await loud(['check', hidden.url, ...GATE, ...flag]), [], flag.join(' '));
      assert.deepEqual(await loud(['fleet', hidden.url, ...GATE, ...flag]), [], flag.join(' '));
    }
    const red = clusters({ 'adult-1': [adult.target] });
    for (const command of ['scan', 'check', 'fleet']) assert.deepEqual(await loud([command, adult.url, '--only', NO_DNS], red), [], command);
    assert.deepEqual(await loud(['check', adult.url, ...GATE, '--cluster', 'adult']), []);
    assert.deepEqual(await loud(['check', adult.url, ...GATE]), [`content:${adult.target}/adult warn`], 'no cluster anywhere: no gate judges it, the fact stays');
  } finally { await hidden.close(); await adult.close(); }
});

test('OC1: where a gate failure says the same, check, fleet and the rollup hold one entry', async () => {
  const down = await site({ '/': [500, 'x'] });
  const down2 = await site({ '/': [500, 'x'] });
  const hidden = await site({ '/': NOINDEX });
  const adult = await site({ '/': ADULT });
  const config = clusters({ 'clean-1': ['a.example'] });
  try {
    for (const [s, id] of [[down, 'site-unreachable-http-error'], [hidden, 'site-noindex'], [adult, 'adult-content-on-clean-cluster']] as const) {
      for (const command of ['check', 'fleet']) {
        assert.deepEqual(await loud([command, s.url, ...GATE], config), [`check:${s.target}/${id} crit`], `${command} ${id}`);
      }
    }
    const rolled = await loud(['fleet', down.url, down2.url, hidden.url, ...GATE], config);
    assert.deepEqual(rolled, ['check:fleet/site-unreachable-http-error crit', `check:${hidden.target}/site-noindex crit`]);
  } finally { for (const s of [down, down2, hidden, adult]) await s.close(); }
});

test('OC2: a declared noindex on an indexable site passes with a note, in text, under --brief and in JSON', async () => {
  const open = await site({});
  const hidden = await site({ '/': NOINDEX });
  const blocked = await site({ '/robots.txt': 'User-agent: *\nDisallow: /\n' });
  const note = (flag: string) => `${flag}, but ${open.target} is indexable (no noindex in the header or a robots meta)`;
  try {
    for (const flag of [['--expect', 'noindex'], ['--prelaunch'], ['--allow-noindex'], ['--stage', 'pre-launch']]) {
      const args = ['check', open.url, ...GATE, ...flag];
      const json = await cli([...args, '-j']);
      assert.equal(json.code, 0);
      assert.deepEqual(JSON.parse(json.out).notes, [note(flag.join(' '))]);
      for (const more of [[], ['--brief']]) {
        const text = await cli([...args, ...more]);
        assert.equal(text.code, 0);
        assert.ok(text.out.includes(`note: ${note(flag.join(' '))}`), text.out);
      }
    }
    for (const s of [hidden, blocked]) assert.doesNotMatch((await cli(['check', s.url, ...GATE, '--prelaunch'])).out, /is indexable/);
    assert.doesNotMatch((await cli(['check', open.url, ...GATE])).out, /is indexable/);
  } finally { await open.close(); await hidden.close(); await blocked.close(); }
  const gone = await site({});
  await gone.close();
  assert.doesNotMatch((await cli(['check', gone.url, ...GATE, '--prelaunch'])).out, /is indexable/, 'a root that was not read says nothing');
});

test('OC4: a partial score names its base wherever the gate prints it; the verdict rule is unchanged', async () => {
  const s = await site({ '/a': html() });
  const busy = await site({ '/robots.txt': [503, 'busy'], '/sitemap.xml': [503, 'busy'], '/a': html() });
  try {
    const go = async (url: string, only: string, min: string) => {
      const args = ['check', url, '--only', only, '--min-score', '0', '--pages', '/a', '--min-seo', min];
      const j = JSON.parse((await cli([...args, '-j'])).out);
      return { failures: (j.failures as string[]).filter((f) => f.startsWith('SEO score')), seo: j.scanResult.seo, page: j.scanResult.pageAudits[0], text: await cli(args) };
    };
    for (const [url, only] of [[s.url, 'html'], [busy.url, NO_DNS]] as const) {
      const r = await go(url, only, '100');
      const root = `${r.seo.score}/100 on / over ${r.seo.evaluated} of 12 checks (partial) is below --min-seo 100 — failing: `;
      const page = `${r.page.seoScore}/100 on /a over ${r.page.seoEvaluated} of 12 checks (partial) is below --min-seo 100 — failing: `;
      assert.ok(r.seo.evaluated < 12 && r.page.seoEvaluated < 12);
      assert.ok(r.failures[0].startsWith(`SEO score ${root}`), r.failures[0]);
      assert.ok(r.failures[1].startsWith(`SEO score ${page}`), r.failures[1]);
      assert.deepEqual(r.failures.map(gateFailureKey), [{ route: '/', name: 'SEO score below --min-seo' }, { route: '/a', name: 'SEO score below --min-seo' }]);
      const pass = await go(url, only, '1');
      assert.deepEqual(pass.failures, []);
      assert.ok(pass.text.out.includes(`SEO ${r.seo.evaluated}/12 evaluated (partial), score ${r.seo.score}`), pass.text.out);
      assert.ok(pass.text.out.includes(`Routes: /a ${r.page.seoScore} over ${r.page.seoEvaluated} of 12 checks (partial)`), pass.text.out);
    }
    const full = await go(s.url, NO_DNS, '100');
    assert.match(full.failures[0], /^SEO score \d+\/100 on \/ is below --min-seo 100/);
    assert.doesNotMatch(full.text.out, /\(partial\)/);
  } finally { await s.close(); await busy.close(); }
});

const HSTS = 'max-age=63072000; includeSubDomains; preload';
const IGNORED = 'sent over plain http — browsers ignore it (RFC 6797 §8.1)';

/** A scan whose security rows come from the real scanner. */
function answered(url: string, finalUrl: string, headers: Record<string, string>, fetched = true): ScanResult {
  return {
    domain: new URL(url).host, url, errors: [], security: scanSecurity(headers, { pageUrl: finalUrl }),
    http: fetched ? { finalUrl, statusCode: 200, headers, hops: [] } : null,
  } as unknown as ScanResult;
}
const hstsFinding = (r: ScanResult) => toFindings(r).filter((f) => f.id.endsWith('/strict-transport-security'));

test('OC3: HSTS sent over plain http is the same finding as no HSTS — id, severity and hint', () => {
  for (const url of ['https://a.example', 'http://a.example', 'http://localhost:3000', 'http://127.0.0.1:8080']) {
    const final = url.replace(/^https:/, 'http:') + '/';
    const [none, sent] = [hstsFinding(answered(url, final, {})), hstsFinding(answered(url, final, { 'strict-transport-security': HSTS }))];
    assert.equal(sent.length, 1, url);
    assert.deepEqual([sent[0].id, sent[0].severity, sent[0].hint], [none[0].id, none[0].severity, none[0].hint], url);
    assert.equal(sent[0].severity, 'crit', url);
    assert.equal(sent[0].title, `Strict-Transport-Security: ${IGNORED}`);
    assert.equal(sent[0].detail, `${IGNORED} — host answers plain HTTP`);
  }
  const unknown = (h: Record<string, string>) => hstsFinding(answered('http://a.example', 'http://a.example/', h, false)).map((f) => f.severity);
  assert.deepEqual(unknown({ 'strict-transport-security': HSTS }), unknown({}), 'http result absent: as the missing case');
  assert.deepEqual(hstsFinding(answered('https://a.example', 'https://a.example/', { 'strict-transport-security': HSTS })), [], 'over https the header counts');
});

test('OC3: check -v names the ignored HSTS header as a row that costs points; other info rows stay out', () => {
  const r = answered('http://a.example', 'http://a.example/', { 'strict-transport-security': HSTS });
  assert.ok(securityBreakdownLines(r).includes(`- Strict-Transport-Security: ${IGNORED}`), securityBreakdownLines(r).join());
  r.security!.headers = [{ name: 'Content-Security-Policy', present: true, value: 'x', rating: 'good', info: true, detail: 'x' }];
  assert.deepEqual(securityBreakdownLines(r), []);
});

test('OC3: through the CLI, a loopback site that sends HSTS over http: one crit finding and the -v line', async () => {
  const srv = http.createServer((_q, res) => { res.writeHead(200, { 'content-type': 'text/html', 'strict-transport-security': HSTS }).end(html()); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const target = `127.0.0.1:${(srv.address() as { port: number }).port}`;
  try {
    const args = ['check', `http://${target}`, ...GATE];
    const f = (JSON.parse((await cli([...args, '-j'])).out).scanResult.findings as Finding[]).filter((x) => x.id.includes('strict-transport'));
    assert.deepEqual(f.map((x) => [x.id, x.severity]), [[`sec:${target}/strict-transport-security`, 'crit']]);
    assert.ok((await cli([...args, '-v'])).out.includes(`    - Strict-Transport-Security: ${IGNORED}`));
  } finally { srv.closeAllConnections(); await new Promise<void>((r) => srv.close(() => r())); }
});

// ── the verifier's pass on the owner calls ──

test('oc verify: the note of OC2 is printed only for a site that was seen to be indexable', async () => {
  const notes = async (table: Record<string, Page>, only = NO_DNS, ...more: string[]) => {
    const s = await site(table);
    try {
      const j = JSON.parse((await cli(['check', s.url, '-j', '--only', only, '--min-score', '0', '--expect', 'noindex', ...more])).out);
      return (j.notes as string[]).filter((n) => n.includes('is indexable')).length;
    } finally { await s.close(); }
  };
  assert.equal(await notes({}, 'http'), 0, 'robots.txt was not asked for');
  assert.equal(await notes({ '/robots.txt': [503, 'busy'] }), 0, 'robots.txt answered an error');
  assert.equal(await notes({ '/robots.txt': 'User-agent: *\nDisallow: /$\n' }), 0, 'the root is closed for *');
  assert.equal(await notes({ '/robots.txt': 'User-agent: Googlebot\nDisallow: /$\n' }), 0, 'the root is closed for Googlebot');
  assert.equal(await notes({ '/': [500, 'x'] }), 0);
  assert.equal(await notes({}), 1);
  assert.equal(await notes({ '/robots.txt': [404, 'nf'] }), 1, 'no robots.txt: open');
  assert.equal(await notes({ '/robots.txt': 'User-agent: *\nDisallow: /\nAllow: /\n' }), 1);
});

test('oc verify: an X-Robots-Tag noindex is a finding of scan whatever --only selected, where check fails it', async () => {
  for (const [tag, type] of [['noindex', 'text/html'], ['googlebot: noindex, nofollow', 'text/html'], ['none', 'text/plain']] as const) {
    const srv = http.createServer((_q, res) => { res.writeHead(200, { 'content-type': type, 'x-robots-tag': tag }).end(html()); });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const target = `127.0.0.1:${(srv.address() as { port: number }).port}`;
    try {
      const scan = JSON.parse((await cli(['scan', `http://${target}`, '--only', 'http', '-j'])).out);
      assert.equal(scan.isNoindex, true, tag);
      assert.deepEqual((scan.findings as Finding[]).filter((f) => LOUD.test(f.id)).map((f) => f.title), [`NOINDEX: X-Robots-Tag "${tag}" — the root page is kept out of search`]);
      assert.deepEqual(await loud(['check', `http://${target}`, '--only', 'http']), [`check:${target}/site-noindex crit`]);
    } finally { srv.closeAllConnections(); await new Promise<void>((r) => srv.close(() => r())); }
  }
});

test('oc verify: --expect noindex and --expect-noindex "/x" together: every noindex passes, each with its own reason', async () => {
  const s = await site({ '/': NOINDEX, '/x': NOINDEX, '/y': NOINDEX });
  try {
    const r = await cli(['check', s.url, '-j', ...GATE, '--expect', 'noindex', '--expect-noindex', '/x', '--pages', '/x,/y']);
    assert.equal(r.code, 0);
    assert.deepEqual(JSON.parse(r.out).notes, ['noindex (declared pre-launch)', '/x: noindex (expected by --expect-noindex)', '/y: noindex (declared pre-launch)']);
  } finally { await s.close(); }
});
