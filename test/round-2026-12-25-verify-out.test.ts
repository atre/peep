// Verification gaps of round 2026-12-25, lane `out`: --out refusals, classify -j, the JS files note.
// Loopback servers only, ports 48700-48749.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { cmdClassify } from '../src/commands/classify.js';
import { cmdCorrelate, requireOutDir } from '../src/commands/correlate.js';
import { cmdReport } from '../src/commands/report.js';
import { cmdScan, jsFilesLine } from '../src/commands/scan.js';
import type { AssetResult, PeepConfig } from '../src/types.js';

const TMP = mkdtempSync(join(tmpdir(), 'peep-verify-out-'));
writeFileSync(join(TMP, 'peeprc.json'), '{}');
mkdirSync(join(TMP, 'locked'));
writeFileSync(join(TMP, 'locked', 'writable.json'), '');
writeFileSync(join(TMP, 'readonly.json'), '', { mode: 0o444 });
chmodSync(join(TMP, 'locked'), 0o555);
symlinkSync(join(TMP, 'no-such-dir', 'x.json'), join(TMP, 'dangling.json'));
after(() => { chmodSync(join(TMP, 'locked'), 0o755); rmSync(TMP, { recursive: true, force: true }); });

// Root writes through any mode bits.
const isRoot = process.getuid?.() === 0;

function cfg(): PeepConfig {
  const config = loadConfig(join(TMP, 'peeprc.json'));
  config.scanning = { ...config.scanning, timeout: 1500, scheme: 'http', hashContent: false };
  return config;
}

let nextPort = 48700;
async function site() {
  let hits = 0;
  const server = http.createServer((req, res) => {
    hits++;
    if (req.url !== '/') { res.writeHead(404).end(); return; }
    res.writeHead(200, { 'content-type': 'text/html' }).end('<title>a</title>');
  });
  for (;;) {
    const port = nextPort++;
    assert.ok(port <= 48749, 'out of ports');
    const ok = await new Promise<boolean>((done) => {
      server.once('error', () => done(false));
      server.listen(port, '127.0.0.1', () => done(true));
    });
    if (ok) return { host: `127.0.0.1:${port}`, hits: () => hits, close: () => new Promise((done) => server.close(done)) };
  }
}

async function capture(fn: () => Promise<unknown>): Promise<string> {
  const { log, error } = console;
  let out = '';
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  console.error = () => {};
  try { await fn(); } finally { console.log = log; console.error = error; }
  return out;
}

const badPaths: Array<[string, string, RegExp]> = [
  ['the working directory', '.', /^--out: is a directory: /],
  ['an existing directory', TMP, /^--out: is a directory: /],
  ['a new name with a trailing slash', `${join(TMP, 'newdir')}/`, /^--out: names a directory/],
  ['a missing directory', join(TMP, 'no-such-dir', 'o.json'), /^--out: no such directory: /],
  ['a dangling link into a missing directory', join(TMP, 'dangling.json'), /^--out: no such directory: /],
  ['a file as parent', join(TMP, 'peeprc.json', 'o.json'), /^--out: no such directory: /],
  ...(isRoot ? [] : [
    ['a new file in a read-only directory', join(TMP, 'locked', 'new.json'), /^--out: directory is not writable: /],
    ['a read-only file', join(TMP, 'readonly.json'), /^--out: file is not writable: /],
  ] as Array<[string, string, RegExp]>),
];

test('scan, correlate, report, classify: an unwritable --out is a usage error before the first request', async () => {
  const s = await site();
  const flags = { 'skip-whois': true, only: 'http', quiet: true };
  try {
    for (const [what, out, message] of badPaths) {
      const usage = (e: Error) => e.name === 'UsageError' && message.test(e.message);
      await assert.rejects(capture(() => cmdScan([s.host], cfg(), { ...flags, out })), usage, `scan: ${what}`);
      await assert.rejects(capture(() => cmdCorrelate([s.host], cfg(), { ...flags, out })), usage, `correlate: ${what}`);
      await assert.rejects(capture(() => cmdReport([s.host], cfg(), { ...flags, out })), usage, `report: ${what}`);
      await assert.rejects(capture(() => cmdClassify([s.host], cfg(), { out })), usage, `classify: ${what}`);
    }
    assert.equal(s.hits(), 0, 'nothing was scanned');
  } finally { await s.close(); }
});

test('requireOutDir: a writable file in a read-only directory and /dev/null still pass', () => {
  assert.doesNotThrow(() => requireOutDir(join(TMP, 'locked', 'writable.json')));
  if (process.platform !== 'win32') assert.doesNotThrow(() => requireOutDir('/dev/null'));
});

test('classify -j with no clusters carries violationCheckRun: false; with clusters the field is absent', async () => {
  const s = await site();
  try {
    const bare = JSON.parse(await capture(() => cmdClassify([s.host], cfg(), { format: 'json' })));
    assert.equal(bare[0].violationCheckRun, false);
    assert.equal(bare[0].domain, s.host);

    const out = join(TMP, 'classify.json');
    await capture(() => cmdClassify([s.host], cfg(), { out }));
    assert.equal(JSON.parse(readFileSync(out, 'utf-8'))[0].violationCheckRun, false);

    const config = cfg();
    config.fleet.clusters = { clean: [s.host] };
    const judged = JSON.parse(await capture(() => cmdClassify([s.host], config, { format: 'json' })));
    assert.equal('violationCheckRun' in judged[0], false);
  } finally { await s.close(); }
});

test('jsFilesLine: the assets count stands in for a missing html result; neither means no claim', () => {
  const jsHashes: AssetResult['jsHashes'] = [{ url: '/app.js', hash: 'aaaaaaaaaaaa' }];
  assert.equal(jsFilesLine({ jsHashes, unnamedScriptCount: 2 }, null), 'JS files: 1 — /app.js; 2 more off-site script(s) without a .js name are not hashed');
  assert.equal(jsFilesLine({ jsHashes, unnamedScriptCount: 0 }, null), 'JS files: 1 — /app.js');
  assert.equal(jsFilesLine({ jsHashes }, null), 'JS files: 1 — /app.js');
});
