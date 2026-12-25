// Round 2026-12-25b, fix lane F (deploy gates). Loopback servers and the compiled CLI entry only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gateHintFlags } from '../src/commands/check.js';
import { gateFailureKey } from '../src/findings.js';
import { robotsDisallows } from '../src/indexability.js';
import { summarizeRobotsTxt } from '../src/scanners/robots.js';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'index.js');
const NO_DNS = 'http,html,robots,security,content';

interface Run { code: number | null; out: string; err: string }

/** The CLI in an empty directory, stdout and stderr through pipes; `config` is written there as c.json. */
function cli(args: string[], config?: unknown): Promise<Run> {
  const dir = mkdtempSync(join(tmpdir(), 'peep-fix-f-'));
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

const html = (head = '', body = 'ok') => `<!doctype html><html lang="en"><head><title>A fixture page for the fix-f suite</title>${head}</head><body>${body}</body></html>`;
const canonical = (...urls: string[]) => html(urls.map((u) => `<link rel="canonical" href="${u}">`).join(''));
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

/** `peep check` JSON with the score gate off. */
async function check(url: string, args: string[], config?: unknown) {
  const r = await cli(['check', url, '-j', '--only', NO_DNS, '--min-score', '0', ...args], config);
  assert.ok(r.out.startsWith('{'), `rc ${r.code}: ${r.err}`);
  const j = JSON.parse(r.out);
  return { code: r.code, failures: j.failures as string[], notes: j.notes as string[], pages: j.scanResult.pageAudits as Array<Record<string, unknown>> };
}

test('D4: a foreign canonical that is the second canonical of a route fails --require-indexable', async () => {
  const s = await site({ '/x': canonical('https://prod.example/x', 'https://evil.example/x'), '/ok': canonical('https://prod.example/ok') });
  try {
    const r = await check(s.url, ['--require-indexable', '--host', 'prod.example', '--pages', '/x,/ok']);
    assert.equal(r.code, 1);
    assert.deepEqual(r.failures, ['Route /x is not indexable — canonical points to another host (https://evil.example/x); required by --require-indexable']);
    assert.deepEqual(r.pages[0].canonicalUrls, ['https://prod.example/x', 'https://evil.example/x']);
    assert.ok(!('canonicalUrls' in r.pages[1]), 'one canonical: no list');
  } finally { await s.close(); }
});

test('D5: a local target with no known host compares its routes with each other, or says it did not', async () => {
  const s = await site({
    '/a': canonical('https://prod.example/a'), '/a2': canonical('https://www.prod.example/a2'),
    '/x': canonical('https://evil.example/x'), '/rel': canonical('/rel'), '/none': html(),
  });
  const NOTE = 'canonical host not compared (local target — pass --host <production host>)';
  try {
    const go = (pages: string, ...more: string[]) => check(s.url, ['--require-indexable', '--pages', pages, ...more]);
    const two = await go('/a,/a2,/x');
    assert.equal(two.code, 1);
    assert.deepEqual(two.failures, ['Canonicals name different hosts — prod.example (/a, /a2), evil.example (/x); pass --host <production host> to say which one is the site; required by --require-indexable']);
    assert.deepEqual(gateFailureKey(two.failures[0]), { route: null, name: 'Canonicals name different hosts' });
    const one = await go('/x,/rel');
    assert.deepEqual([one.code, one.failures, one.notes], [0, [], [NOTE]]);
    const nothing = await go('/none,/rel');
    assert.deepEqual([nothing.code, nothing.notes], [0, []], 'no canonical names a host: nothing was left uncompared');
    const host = await go('/a,/x', '--host', 'prod.example');
    assert.equal(host.failures.length, 1);
    assert.match(host.failures[0], /^Route \/x is not indexable/);
  } finally { await s.close(); }
});

test('D5: a relative canonical of a route stays on the site the root names', async () => {
  const s = await site({ '/': canonical('https://prod.example/'), '/rel': canonical('/rel'), '/x': canonical('//evil.example/x') });
  try {
    const r = await check(s.url, ['--require-indexable', '--pages', '/rel,/x']);
    assert.deepEqual(r.failures, ['Route /x is not indexable — canonical points to another host (//evil.example/x); required by --require-indexable']);
  } finally { await s.close(); }
});

test('D7: adult content on a site in no cluster is one gate failure everywhere', async () => {
  const s = await site({ '/': ADULT });
  const clusters = (c: Record<string, string[]>) => ({ fleet: { clusters: c } });
  const set = clusters({ 'clean-1': ['a.example'] });
  const gate = ['--only', NO_DNS, '--min-score', '0'];
  try {
    const one = await check(s.url, [], set);
    assert.equal(one.code, 1);
    assert.equal(one.failures.length, 1);
    assert.match(one.failures[0], new RegExp(`^Adult content detected on ${s.target}, a site in no cluster, judged as clean \\(score: \\d+\\)`));
    const text = await cli(['fleet', s.url, '--gate', ...gate], set);
    assert.equal(text.code, 1);
    assert.match(text.err, new RegExp(`1 clean-cluster site\\(s\\) with adult content:\\n +${s.target}\\n`));
    const json = await cli(['fleet', s.url, '--gate', '-j', ...gate], set);
    assert.equal(json.code, 1);
    const j = JSON.parse(json.out);
    assert.equal(j.check.results[0].passed, false);
    assert.deepEqual(j.check.results[0].failures, one.failures);
    assert.deepEqual(j.check.rollup.map((e: { name: string; domains: string[] }) => [e.name, e.domains]), [['Adult content on clean cluster', [s.target]]]);
    assert.ok(j.findings.some((f: { id: string }) => f.id === `check:${s.target}/adult-content-on-clean-cluster`));
    for (const [args, config] of [[[], clusters({})], [['--cluster', 'adult-x'], set], [[], clusters({ adult: [s.target] })]] as Array<[string[], unknown]>) {
      assert.deepEqual((await check(s.url, args, config)).failures, [], JSON.stringify([args, config]));
      const f = await cli(['fleet', s.url, '--gate', ...gate, ...args], config);
      assert.equal(f.code, 0, f.err);
    }
    assert.match((await check(s.url, ['--cluster', 'clean'])).failures[0], /on clean cluster "clean"/, '--cluster alone still names a class');
  } finally { await s.close(); }
});

test('D8: check refuses a numeric --pages; fleet keeps it and says the pages are not gate-audited', async () => {
  const s = await site((host) => ({
    '/robots.txt': `User-agent: *\nDisallow:\nSitemap: http://${host}/sitemap.xml\n`,
    '/sitemap.xml': `<urlset><url><loc>http://${host}/hidden</loc></url></urlset>`, '/hidden': NOINDEX,
  }));
  try {
    const base = ['--only', NO_DNS, '--min-score', '0'];
    const n = await cli(['check', s.url, '--pages', '5', ...base]);
    assert.equal(n.code, 64);
    assert.match(n.err, /check audits routes — pass --pages \/a,\/b or --pages all \(cap it with --pages-limit N\)/);
    assert.equal((await check(s.url, ['--pages', 'all', '--require-indexable'])).code, 1);
    const plain = await cli(['fleet', s.url, '--pages', '5', ...base]);
    assert.equal(plain.code, 0);
    assert.doesNotMatch(plain.err, /gate-audited/);
    for (const flag of [['--require-indexable'], ['--min-seo', '1'], ['--require-seo', 'Title'], ['--expect-noindex', '/hidden']]) {
      const r = await cli(['fleet', s.url, '--pages', '5', ...base, ...flag]);
      assert.equal(r.err.match(/Note: the 5 page\(s\) crawled by --pages 5 are not gate-audited/g)?.length, 1, `${flag[0]}: ${r.err}`);
    }
    assert.doesNotMatch((await cli(['fleet', s.url, '--pages', '/hidden', '--require-indexable', ...base])).err, /gate-audited/);
  } finally { await s.close(); }
  assert.equal(gateHintFlags({ pages: '5', 'min-seo': '90' }), '--min-seo 90', 'a fleet hint must not print a command check refuses');
  assert.equal(gateHintFlags({ pages: '/a' }), '--pages /a');
});

test('D10: check reads scanning.only of the config as fleet does; --only wins over it', async () => {
  const s = await site({});
  const config = { scanning: { only: ['http', 'html'] } };
  try {
    const fleet = await cli(['fleet', s.url, '--gate'], config);
    assert.equal(fleet.code, 0, fleet.err);
    const one = await cli(['check', s.url, '-j', '--require-security-txt'], config);
    assert.equal(one.code, 0, one.out.slice(0, 300));
    assert.deepEqual(JSON.parse(one.out).notes, ['security score not evaluated (excluded by --only)', 'security.txt not checked (robots excluded by --only)']);
    const flag = await cli(['check', s.url, '-j', '--only', 'http,security'], config);
    assert.equal(flag.code, 1);
    assert.match(JSON.parse(flag.out).failures[0], /^Security score/);
  } finally { await s.close(); }
});

test('D12: a report over 64 KiB is complete through a pipe — check text, check --brief, fleet --gate -v', async () => {
  const routes = Array.from({ length: 900 }, (_, i) => `/${'p'.repeat(60)}-${i}`);
  const s = await site({});
  try {
    const args = [s.url, '--only', NO_DNS, '--min-score', '0', '--pages', routes.join(',')];
    const text = await cli(['check', ...args]);
    assert.equal(text.code, 1);
    assert.ok(text.out.length > 100_000, `cut at ${text.out.length}`);
    assert.match(text.out, /Routes: .*-899 ✗\n/);
    const brief = await cli(['check', ...args, '--brief']);
    assert.equal(brief.code, 1);
    assert.match(brief.out, /-899 returned HTTP 404\n$/);
    const fleet = await cli(['fleet', ...args, '--gate', '-v']);
    assert.equal(fleet.code, 1);
    assert.match(fleet.err, /Exit code 1: deploy gates fail on 1 site\(s\)\n$/);
  } finally { await s.close(); }
});

test('D11: --brief keeps the note of every typed gate that was not evaluated, and no other', async () => {
  const s = await site({ '/': html('<meta name="description" content="A description that is long enough to be rated as good by the check, with some more words to spare here.">'), '/404': NOINDEX, '/x': canonical('https://evil.example/x') });
  try {
    const go = async (only: string, ...args: string[]) => (await cli(['check', s.url, '--brief', '--only', only, ...args])).out;
    const typed = await go('http', '--require-security-txt', '--require-email-auth', '--min-score', '60');
    assert.match(typed, /PASS/);
    assert.match(typed, /note: security\.txt not checked \(robots excluded by --only\)/);
    assert.match(typed, /note: email auth not checked \(dns excluded by --only\)/);
    assert.match(typed, /note: security score not evaluated/);
    assert.match(await go('http,html,robots', '--require-indexable', '--pages', '/x'), /PASS[^]*note: canonical host not compared/);
    const seo = await go('http,html,robots', '--require-seo', 'Meta Description', '--pages', '/404', '--expect-noindex', '/404');
    assert.match(seo, /note: \/404: Meta Description not evaluated \(noindex\)/);
    assert.doesNotMatch(seo, /expected by --expect-noindex/, 'an exemption is not an unevaluated gate');
    assert.doesNotMatch(await go('http'), /note:/);
  } finally { await s.close(); }
});

test('D19: --expect-noindex "/" (or a glob that matches it) exempts the root; exemptions are named', async () => {
  const s = await site({ '/': NOINDEX, '/ok': html(), '/private/a': html(), '/robots.txt': 'User-agent: *\nDisallow: /private\n' });
  const blockedRoot = await site({ '/robots.txt': 'User-agent: *\nDisallow: /$\n' });
  try {
    const NOTE = '/: noindex (expected by --expect-noindex)';
    for (const [args, code] of [[['--expect-noindex', '/'], 0], [['--expect-noindex', '/*'], 0], [['--expect-noindex', '/404*'], 1], [[], 1]] as Array<[string[], number]>) {
      for (const gate of [[], ['--require-indexable']]) {
        const r = await check(s.url, [...args, ...gate, '--pages', '/,/ok']);
        assert.equal(r.code, code, `${args} ${gate}: ${r.failures}`);
        assert.deepEqual(r.notes, code === 0 ? [NOTE] : []);
      }
    }
    const route = await check(s.url, ['--require-indexable', '--expect-noindex', '/,/private*', '--pages', '/private/a']);
    assert.deepEqual([route.code, route.notes], [0, [NOTE, '/private/a: robots.txt "Disallow: /private" (User-agent: *) covers it (expected by --expect-noindex)']]);
    assert.equal((await check(blockedRoot.url, ['--require-indexable'])).code, 1);
    const root = await check(blockedRoot.url, ['--require-indexable', '--expect-noindex', '/']);
    assert.deepEqual([root.code, root.notes], [0, ['/: robots.txt "Disallow: /$" (User-agent: *) covers it (expected by --expect-noindex)']]);
  } finally { await s.close(); await blockedRoot.close(); }
});

test('D20: a route closed for * only says that Googlebot is allowed by its own group', async () => {
  const s = await site({ '/robots.txt': 'User-agent: *\nDisallow: /blog/\n\nUser-agent: Googlebot\nAllow: /\nDisallow: /g/\n', '/blog/x': html(), '/g/x': html() });
  try {
    const r = await check(s.url, ['--require-indexable', '--pages', '/blog/x,/g/x']);
    assert.equal(r.code, 1);
    assert.deepEqual(r.failures, [
      'Route /blog/x is not indexable — blocked by robots.txt for * (Googlebot is allowed by its own group), rule "Disallow: /blog/"; required by --require-indexable',
      'Route /g/x is not indexable — robots.txt "Disallow: /g/" (User-agent: Googlebot) covers it; required by --require-indexable',
    ]);
    assert.deepEqual(gateFailureKey(r.failures[0]), { route: '/blog/x', name: 'Not indexable (robots.txt)' });
  } finally { await s.close(); }
  assert.deepEqual(robotsDisallows('User-agent: *\nDisallow: /a\n\nUser-agent: Googlebot\nDisallow: /a\n', '/a'), { agent: '*', rule: '/a' });
});

test('D20: a site closed for * only fails, says that Googlebot is allowed, and rolls up with a site closed for all', async () => {
  const google = (rule: string) => `User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\n${rule}\n`;
  const s = await site({ '/robots.txt': google('Allow: /') });
  const all = await site({ '/robots.txt': google('Disallow: /') });
  const LINE = 'robots.txt blocks crawlers for * (Googlebot is allowed by its own group) — remove the "Disallow: /" rule before deploying';
  const ALL = 'robots.txt blocks all crawlers (Disallow: /) — remove the rule before deploying';
  try {
    for (const gate of [[], ['--require-indexable']]) {
      const r = await check(s.url, gate);
      assert.deepEqual([r.code, r.failures], [1, [LINE]]);
    }
    assert.deepEqual((await check(all.url, [])).failures, [ALL]);
    assert.deepEqual(gateFailureKey(LINE), gateFailureKey(ALL));
    const pre = await check(s.url, ['--prelaunch']);
    assert.deepEqual([pre.code, pre.notes], [0, ['robots.txt blocks crawlers for * (Googlebot is allowed by its own group) (declared pre-launch)']]);
    const strip = async (url: string) => (await cli(['check', url, '--only', NO_DNS, '--min-score', '0'])).out;
    assert.match(await strip(s.url), /Index: BLOCKED \(robots\.txt for \*, Googlebot allowed\)/);
    assert.match(await strip(all.url), /Index: BLOCKED \(robots\.txt\)/);
  } finally { await s.close(); await all.close(); }
});

test('recheck N2: one matcher decides the site-wide robots.txt verdict — Allow counts', async () => {
  const sum = (rules: string, agent = '*') => summarizeRobotsTxt(`User-agent: ${agent}\n${rules}\n`);
  for (const open of ['Disallow: /\nAllow: /', 'Allow: /\nDisallow: /', 'Disallow: /\nAllow: /$', 'Disallow: /*\nAllow: /*', 'Disallow: /$']) {
    assert.deepEqual([sum(open).blocksAll, sum(open).blockedAgents], [false, []], open);
  }
  for (const closed of ['Disallow: /', 'Disallow: /*', 'Disallow: /\nAllow: /x', 'Disallow: /$\nDisallow: /', 'Allow: /\nDisallow: /*', 'Allow: /\n\nUser-agent: *\nDisallow: /*']) {
    assert.deepEqual([sum(closed).blocksAll, sum(closed).blockedAgents], [true, ['*']], closed);
  }
  assert.deepEqual(sum('Disallow: /', 'Googlebot/2.1').blockedAgents, ['Googlebot'], 'the token, as the route matcher reads it');
  assert.deepEqual(sum('Disallow: /\nAllow: /$').disallowPaths, ['/'], 'the text report still says that the rest is closed');
  assert.deepEqual(sum('Disallow: /\nAllow: /').disallowPaths, []);
  const many = Array.from({ length: 20000 }, (_, i) => `User-agent: bot${i}\n`).join('') + 'Disallow: /a\n'.repeat(20000) + 'Disallow: /\n';
  const start = Date.now();
  assert.equal(summarizeRobotsTxt(many).blockedAgents.length, 20000);
  assert.ok(Date.now() - start < 5000, 'linear in the size of the file');

  const tie = await site({ '/robots.txt': 'User-agent: *\nDisallow: /\nAllow: /\n', '/x': html() });
  const root = await site({ '/robots.txt': 'User-agent: *\nDisallow: /\nAllow: /$\nAllow: /x\n', '/x': html(), '/y': html() });
  try {
    for (const s of [tie, root]) {
      const r = await check(s.url, ['--require-indexable', '--require-seo', 'robots.txt', '--pages', '/x']);
      assert.deepEqual([r.code, r.failures], [0, []]);
    }
    const y = await check(root.url, ['--require-indexable', '--pages', '/x,/y']);
    assert.deepEqual(y.failures, ['Route /y is not indexable — robots.txt "Disallow: /" (User-agent: *) covers it; required by --require-indexable']);
    const text = await cli(['check', root.url, '--only', NO_DNS, '--min-score', '0']);
    assert.match(text.out, /PASS[^]*Index: LIVE/);
    const scan = await cli(['scan', root.url, '--only', 'robots']);
    assert.match(scan.out, /robots\.txt: .*1 disallow path\(s\): \//);
    assert.doesNotMatch(scan.out, /Disallow \/ \(/);
  } finally { await tie.close(); await root.close(); }
});
