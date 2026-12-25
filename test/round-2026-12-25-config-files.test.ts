// Acceptance tests for plans/2026-12-25-config-files.md (lane L3) — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports exist; tests then fail at runtime.
// Spawned runs use empty temp directories as cwd and HOME and never reach a scan: a run either
// stops at a usage error or prints --help. No test here touches the network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as cliMod from '../src/cli.js';
import * as configMod from '../src/config.js';
import * as fleetConfigMod from '../src/fleet-config.js';
import * as concurrencyMod from '../src/concurrency.js';
import type { FleetFile } from '../src/fleet-config.js';

const { exitCodeFor } = cliMod;
const { loadConfig, requireConfigFile } = configMod;
const { parseFleetYaml } = fleetConfigMod;
const { Semaphore, mapConcurrent } = concurrencyMod;
const configProblems = (configMod as unknown as {
  configProblems?: (parsed: Record<string, unknown>) => { unknown: string[]; invalid: string[] };
}).configProblems;
const fleetMod = fleetConfigMod as unknown as {
  readFleetYaml?: (text: string) => { file: FleetFile; unknownKeys: string[] };
  requireFleetFile?: (path: string | boolean) => void;
};

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = join(HERE, '..', 'src', 'index.js');
// test-dist*/test/ → repo root → test/fixtures (tsc does not copy .json files)
const FIXTURE = join(HERE, '..', '..', 'test', 'fixtures', 'fleet-yaml-cases.json');
const EMPTY: FleetFile = { domains: [], pages: [], locales: [], viewports: [] };

/** Run the compiled CLI with `cwd` files and `home` files in two separate empty temp dirs. */
function run(args: string[], cwdFiles: Record<string, string> = {}, homeFiles: Record<string, string> = {}): { status: number | null; stdout: string; stderr: string } {
  const cwd = mkdtempSync(join(tmpdir(), 'peep-l3-cwd-'));
  const home = mkdtempSync(join(tmpdir(), 'peep-l3-home-'));
  try {
    for (const [name, body] of Object.entries(cwdFiles)) writeFileSync(join(cwd, name), body);
    for (const [name, body] of Object.entries(homeFiles)) writeFileSync(join(home, name), body);
    const r = spawnSync(process.execPath, [CLI, ...args], {
      cwd, encoding: 'utf8', timeout: 20000,
      env: { PATH: process.env.PATH ?? '', HOME: home, NO_COLOR: '1' },
    });
    const strip = (s: string) => (s ?? '').replace(/\x1b\[[0-9;]*m/g, '');
    return { status: r.status, stdout: strip(r.stdout), stderr: strip(r.stderr) };
  } finally {
    rmSync(cwd, { recursive: true, force: true });
    rmSync(home, { recursive: true, force: true });
  }
}

/** The error thrown by fn, or null when it returns. */
function thrown(fn: () => unknown): Error | null {
  try { fn(); return null; } catch (e) { return e as Error; }
}

/** Run fn with console.error captured; returns what fn returned (or threw) and the captured lines. */
function withStderr<T>(fn: () => T): { value: T | undefined; error: Error | null; lines: string[] } {
  const orig = console.error;
  const lines: string[] = [];
  console.error = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
  try {
    return { value: fn(), error: null, lines };
  } catch (e) {
    return { value: undefined, error: e as Error, lines };
  } finally {
    console.error = orig;
  }
}

function tmpFile(name: string, body: string): { dir: string; path: string } {
  const dir = mkdtempSync(join(tmpdir(), 'peep-l3-'));
  const path = join(dir, name);
  writeFileSync(path, body);
  return { dir, path };
}

const TYPO_CONFIG = JSON.stringify({
  fleet: { domainz: ['a.example'] },
  tresholds: { correlationWarning: 99 },
  scanning: { whoisEnabled: false, bogus: 1 },
});

// ── (1) .peeprc values and keys are checked ──────────────────────────

test('configProblems: a complete valid config has no unknown key and no invalid value', () => {
  assert.equal(typeof configProblems, 'function', 'configProblems must be exported from src/config.ts');
  const full = {
    fleet: { domains: ['a.example', 'http://127.0.0.1:4321'], clusters: { 'clean-1': ['a.example'], adult: [] } },
    thresholds: { adultScore: 30, correlationWarning: 40, correlationCritical: 70 },
    scanning: {
      concurrency: 1, timeout: 25000, userAgent: 'x', followRedirects: true, whoisEnabled: false, hashContent: true,
      only: ['html', 'seo'], scheme: 'http', dnsServer: '192.0.2.53', acceptLanguage: 'de', hostOverride: 'a.example',
    },
  };
  assert.deepEqual(configProblems!(full), { unknown: [], invalid: [] });
  assert.deepEqual(configProblems!({}), { unknown: [], invalid: [] });
  // the shipped example must stay valid
  const example = JSON.parse(readFileSync(join(HERE, '..', '..', '.peeprc.example'), 'utf8'));
  assert.deepEqual(configProblems!(example), { unknown: [], invalid: [] });
});

test('configProblems: unknown keys are listed in file order, top-level and nested', () => {
  assert.equal(typeof configProblems, 'function', 'configProblems must be exported from src/config.ts');
  assert.deepEqual(configProblems!(JSON.parse(TYPO_CONFIG)), { unknown: ['fleet.domainz', 'tresholds', 'scanning.bogus'], invalid: [] });
  assert.deepEqual(configProblems!({ thresholds: { minScore: 5 }, bogus: 1 }).unknown, ['thresholds.minScore', 'bogus']);
});

test('configProblems: a value that would make a run do nothing, or cannot be read as intended, is named with its key', () => {
  assert.equal(typeof configProblems, 'function', 'configProblems must be exported from src/config.ts');
  const one = (parsed: Record<string, unknown>): string => {
    const r = configProblems!(parsed);
    assert.deepEqual(r.unknown, []);
    assert.equal(r.invalid.length, 1, JSON.stringify(r.invalid));
    return r.invalid[0];
  };
  for (const bad of [0, -3, 1.5, '5', null]) {
    assert.equal(one({ scanning: { concurrency: bad } }), `scanning.concurrency must be an integer of 1 or more (found ${JSON.stringify(bad)})`);
  }
  for (const bad of [0, -1, 'abc']) {
    assert.equal(one({ scanning: { timeout: bad } }), `scanning.timeout must be a number above 0 (found ${JSON.stringify(bad)})`);
  }
  for (const key of ['adultScore', 'correlationWarning', 'correlationCritical']) {
    assert.equal(one({ thresholds: { [key]: 'abc' } }), `thresholds.${key} must be a number (found "abc")`);
  }
  assert.equal(one({ fleet: { domains: 'a.example' } }), 'fleet.domains must be a list of strings (found "a.example")');
  assert.equal(one({ fleet: { clusters: ['a.example'] } }), 'fleet.clusters must be an object of string lists (found ["a.example"])');
  assert.equal(one({ scanning: { whoisEnabled: 'no' } }), 'scanning.whoisEnabled must be true or false (found "no")');
  assert.equal(one({ scanning: { only: 'html' } }), 'scanning.only must be a list of strings (found "html")');
  assert.equal(one({ scanning: { scheme: 'ftp' } }), 'scanning.scheme must be "https" or "http" (found "ftp")');
  assert.equal(one({ scanning: 5 }), 'scanning must be an object (found 5)');
  // every problem is reported, not only the first
  assert.equal(configProblems!({ scanning: { concurrency: 0, timeout: -1 } }).invalid.length, 2);
  // 0 and 100 are legitimate thresholds
  assert.deepEqual(configProblems!({ thresholds: { correlationWarning: 0, adultScore: 100 } }), { unknown: [], invalid: [] });
});

// ── (2) an explicit --config must hold a usable object ───────────────

test('requireConfigFile: a file that parses but is not an object is a usage error naming what it holds', () => {
  for (const [body, kind] of [['null', 'null'], ['"str"', 'a string'], ['[1,2]', 'an array'], ['5', 'a number'], ['true', 'a boolean']] as const) {
    const f = tmpFile('c.json', body);
    try {
      const e = thrown(() => requireConfigFile(f.path));
      assert.ok(e, `--config holding ${body} must throw`);
      assert.equal(e.message, `--config: ${f.path} must hold a JSON object (found ${kind})`);
      assert.equal(exitCodeFor(e), 64);
    } finally {
      rmSync(f.dir, { recursive: true, force: true });
    }
  }
});

test('requireConfigFile: a path that cannot be read says "cannot read", a file that does not parse still says "cannot parse"', () => {
  const dir = mkdtempSync(join(tmpdir(), 'peep-l3-'));
  try {
    const asDir = join(dir, 'a-directory');
    mkdirSync(asDir);
    const e1 = thrown(() => requireConfigFile(asDir));
    assert.ok(e1, 'a directory as --config must throw');
    assert.ok(e1.message.startsWith(`--config: cannot read ${asDir}: `), e1.message);
    assert.match(e1.message, /EISDIR/);
    assert.equal(exitCodeFor(e1), 64);

    // an unreadable file (skipped for root, which can read anything)
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      const locked = join(dir, 'locked.json');
      writeFileSync(locked, '{}');
      chmodSync(locked, 0o000);
      const e2 = thrown(() => requireConfigFile(locked));
      chmodSync(locked, 0o600);
      assert.ok(e2, 'an unreadable --config must throw');
      assert.ok(e2.message.startsWith(`--config: cannot read ${locked}: `), e2.message);
    }

    // regression guard (passes at HEAD): a JSON syntax error keeps its wording
    const broken = join(dir, 'broken.json');
    writeFileSync(broken, '{ "fleet": ');
    const e3 = thrown(() => requireConfigFile(broken));
    assert.ok(e3 && e3.message.startsWith(`--config: cannot parse ${broken}: `), e3?.message);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('requireConfigFile: an invalid value or an unknown key in an explicit --config is fatal and named; a valid file passes', () => {
  const zero = tmpFile('c0.json', JSON.stringify({ scanning: { concurrency: 0 } }));
  const two = tmpFile('c2.json', JSON.stringify({ scanning: { concurrency: 0, timeout: -1 }, thresholds: { correlationWarning: 'abc' } }));
  const typo = tmpFile('typo.json', TYPO_CONFIG);
  const good = tmpFile('good.json', JSON.stringify({ fleet: { domains: ['a.example'] }, thresholds: { correlationWarning: 99 } }));
  try {
    const e1 = thrown(() => requireConfigFile(zero.path));
    assert.ok(e1, 'concurrency 0 must throw');
    assert.equal(e1.message, `--config: ${zero.path}: scanning.concurrency must be an integer of 1 or more (found 0)`);
    assert.equal(exitCodeFor(e1), 64);

    const e2 = thrown(() => requireConfigFile(two.path));
    assert.ok(e2, 'three invalid values must throw');
    assert.equal(
      e2.message,
      `--config: ${two.path}: scanning.concurrency must be an integer of 1 or more (found 0); scanning.timeout must be a number above 0 (found -1); thresholds.correlationWarning must be a number (found "abc")`,
    );

    const e3 = thrown(() => requireConfigFile(typo.path));
    assert.ok(e3, 'unknown keys must throw under an explicit --config');
    assert.equal(e3.message, `--config: unknown key(s) in ${typo.path}: fleet.domainz, tresholds, scanning.bogus`);
    assert.equal(exitCodeFor(e3), 64);

    assert.equal(thrown(() => requireConfigFile(good.path)), null);
  } finally {
    for (const f of [zero, two, typo, good]) rmSync(f.dir, { recursive: true, force: true });
  }
});

// ── (3) loadConfig: lenient about a missing file, loud about what it adopts ──

test('loadConfig: unknown keys warn and the rest of the file still applies', () => {
  const f = tmpFile('peeprc.json', JSON.stringify({ tresholds: { correlationWarning: 99 }, thresholds: { adultScore: 55 }, scanning: { bogus: 1, concurrency: 2 } }));
  try {
    const r = withStderr(() => loadConfig(f.path));
    assert.equal(r.error, null);
    assert.equal(r.value!.thresholds.adultScore, 55);
    assert.equal(r.value!.thresholds.correlationWarning, 40, 'the misspelt section must not apply');
    assert.equal(r.value!.scanning.concurrency, 2);
    assert.deepEqual(r.lines, [`Warning: unknown key(s) in config ${f.path}: tresholds, scanning.bogus — ignored`]);
  } finally {
    rmSync(f.dir, { recursive: true, force: true });
  }
});

test('loadConfig: an invalid value in a file it adopts is a usage error naming the key, never a silent default', () => {
  const f = tmpFile('peeprc.json', JSON.stringify({ scanning: { concurrency: 0 } }));
  try {
    const r = withStderr(() => loadConfig(f.path));
    assert.ok(r.error, 'concurrency 0 must throw');
    assert.equal(r.error.message, `config ${f.path}: scanning.concurrency must be an integer of 1 or more (found 0)`);
    assert.equal(exitCodeFor(r.error), 64);
  } finally {
    rmSync(f.dir, { recursive: true, force: true });
  }
});

test('loadConfig: a file that is not an object is skipped with a warning that says so; a missing file stays silent', () => {
  const f = tmpFile('peeprc.json', 'null');
  try {
    const r = withStderr(() => loadConfig(f.path));
    assert.equal(r.error, null);
    assert.equal(r.value!.scanning.concurrency, 5);
    assert.deepEqual(r.lines, [`Warning: config at ${f.path} is not a JSON object (found null) — ignored`]);
  } finally {
    rmSync(f.dir, { recursive: true, force: true });
  }
  // regression guard (passes at HEAD): a missing path yields the defaults and says nothing
  const missing = withStderr(() => loadConfig('/nonexistent/path/that/does/not/exist/.peeprc'));
  assert.equal(missing.error, null);
  assert.deepEqual(missing.lines, []);
  assert.equal(missing.value!.scanning.timeout, 25000);
});

test('spawned: --config with concurrency 0 stops with exit 64 before anything is scanned', () => {
  // HEAD: `fleet` prints "Scanning fleet: 1 domains (concurrency: 0)", scans nothing and exits 0.
  const r = run(['fleet', 'a.example', '--skip-whois', '--config', 'c0.json'], { 'c0.json': JSON.stringify({ scanning: { concurrency: 0 } }) });
  assert.match(r.stderr, /Fatal: --config: c0\.json: scanning\.concurrency must be an integer of 1 or more \(found 0\)/);
  assert.doesNotMatch(r.stderr, /Scanning fleet/);
  assert.equal(r.status, 64);
});

test('spawned: an implicit ./.peeprc with concurrency 0 stops with exit 64 and names the file', () => {
  const r = run(['fleet', 'a.example', '--skip-whois'], { '.peeprc': JSON.stringify({ scanning: { concurrency: 0 } }) });
  assert.match(r.stderr, /Fatal: config \.\/\.peeprc: scanning\.concurrency must be an integer of 1 or more \(found 0\)/);
  assert.doesNotMatch(r.stderr, /Scanning fleet/);
  assert.equal(r.status, 64);
});

test('spawned: unknown keys are fatal under an explicit --config and a warning in an implicit ./.peeprc', () => {
  // --help prints the command help and exits 0 at HEAD: nothing is scanned either way
  const explicit = run(['scan', '--help', '--config', 'typo.json'], { 'typo.json': TYPO_CONFIG });
  assert.match(explicit.stderr, /Fatal: --config: unknown key\(s\) in typo\.json: fleet\.domainz, tresholds, scanning\.bogus/);
  assert.equal(explicit.status, 64);

  const implicit = run(['scan', '--help'], { '.peeprc': TYPO_CONFIG });
  assert.match(implicit.stderr, /Warning: unknown key\(s\) in config \.\/\.peeprc: fleet\.domainz, tresholds, scanning\.bogus — ignored/);
  assert.equal(implicit.status, 0);
});

// ── (4) an adopted implicit config file is announced ─────────────────

test('spawned: an implicit config file is named on stderr; an explicit --config, --help, version and diff are not', () => {
  // `classify` with no domains stops at its usage error (exit 64): nothing is scanned
  const cwdRc = run(['classify'], { '.peeprc': '{}' });
  assert.match(cwdRc.stderr, /^Note: config from \.\/\.peeprc$/m);
  assert.equal(cwdRc.status, 64);

  const cwdJson = run(['classify'], { '.peeprc.json': '{}' });
  assert.match(cwdJson.stderr, /^Note: config from \.\/\.peeprc\.json$/m);

  const homeRc = run(['classify'], {}, { '.peeprc': '{}' });
  assert.match(homeRc.stderr, /^Note: config from ~\/\.peeprc$/m);

  // ./.peeprc wins over ~/.peeprc, and only the adopted one is named
  const both = run(['classify'], { '.peeprc': '{}' }, { '.peeprc': '{}' });
  assert.match(both.stderr, /^Note: config from \.\/\.peeprc$/m);
  assert.doesNotMatch(both.stderr, /~\/\.peeprc/);

  // regression guards (pass at HEAD): no note without a file, with an explicit --config, under --help, for version and diff
  assert.doesNotMatch(run(['classify']).stderr, /Note: config from/);
  assert.doesNotMatch(run(['classify', '--config', 'x.json'], { 'x.json': '{}', '.peeprc': '{}' }).stderr, /Note: config from/);
  assert.doesNotMatch(run(['scan', '--help'], { '.peeprc': '{}' }).stderr, /Note: config from/);
  assert.doesNotMatch(run(['version'], { '.peeprc': '{}' }).stderr, /Note: config from/);
  assert.doesNotMatch(run(['diff', 'a.json'], { '.peeprc': '{}' }).stderr, /Note: config from/);
});

// ── (5) fleet.yaml is read as looksy reads it ────────────────────────

test('shared fixture: every case of test/fixtures/fleet-yaml-cases.json parses to its expected lists', () => {
  const { cases } = JSON.parse(readFileSync(FIXTURE, 'utf8')) as { cases: Array<{ name: string; yaml: string; expect: FleetFile }> };
  assert.equal(cases.length, 13);
  for (const c of cases) assert.deepEqual(parseFleetYaml(c.yaml), c.expect, c.name);
});

test('parseFleetYaml: quotes and comments are stripped, an inline list may carry a comment, a scalar is one item', () => {
  // the field case: a quoted domain was scanned as the literal `"a.example"`
  assert.deepEqual(
    parseFleetYaml('domains:\n  - "a.example"   # apex\n  - www.a.example # www\npages: ["/"]\n'),
    { ...EMPTY, domains: ['a.example', 'www.a.example'], pages: ['/'] },
  );
  // HEAD: the value no longer ends in `]`, so the list was dropped
  assert.deepEqual(parseFleetYaml('domains: [a.example, b.example]  # both hosts\n').domains, ['a.example', 'b.example']);
  // HEAD: a scalar reset the key
  assert.deepEqual(parseFleetYaml('domains: a.example\n').domains, ['a.example']);
  assert.deepEqual(parseFleetYaml("domains: 'a.example'\n").domains, ['a.example']);
  // a comment after a CRLF line end is stripped too
  assert.deepEqual(parseFleetYaml('domains:\r\n  - a.example # apex\r\n').domains, ['a.example']);
  // regression guard (passes at HEAD)
  assert.deepEqual(parseFleetYaml(''), EMPTY);
});

test('readFleetYaml: keys outside the four known ones are reported once each, and their items do not leak', () => {
  assert.equal(typeof fleetMod.readFleetYaml, 'function', 'readFleetYaml must be exported from src/fleet-config.ts');
  const r = fleetMod.readFleetYaml!('domain: [a.example]\nowner:\n  - someone\npages: [/]\nowner: again\n');
  assert.deepEqual(r.unknownKeys, ['domain', 'owner']);
  assert.deepEqual(r.file, { ...EMPTY, pages: ['/'] });
  assert.deepEqual(fleetMod.readFleetYaml!('domains: [a.example]\n'), { file: { ...EMPTY, domains: ['a.example'] }, unknownKeys: [] });
});

// ── (6) an explicit --fleet must name a usable file ──────────────────

test('requireFleetFile: bare, missing, unreadable and domain-less files are usage errors that name the file; a good file passes', () => {
  assert.equal(typeof fleetMod.requireFleetFile, 'function', 'requireFleetFile must be exported from src/fleet-config.ts');
  const req = fleetMod.requireFleetFile!;
  const dir = mkdtempSync(join(tmpdir(), 'peep-l3-'));
  try {
    const e0 = thrown(() => req(true));
    assert.ok(e0, 'a bare --fleet must throw');
    assert.equal(e0.message, '--fleet needs a path');
    assert.equal(exitCodeFor(e0), 64);

    const missing = join(dir, 'nope.yaml');
    const e1 = thrown(() => req(missing));
    assert.ok(e1, 'a missing --fleet path must throw');
    assert.equal(e1.message, `--fleet: no such file: ${missing}`);
    assert.equal(exitCodeFor(e1), 64);

    const asDir = join(dir, 'a-directory');
    mkdirSync(asDir);
    const e2 = thrown(() => req(asDir));
    assert.ok(e2, 'a directory as --fleet must throw');
    assert.ok(e2.message.startsWith(`--fleet: cannot read ${asDir}: `), e2.message);

    const pagesOnly = join(dir, 'pages-only.yaml');
    writeFileSync(pagesOnly, 'pages: [/, /de/]\n');
    const e3 = thrown(() => req(pagesOnly));
    assert.ok(e3, 'a --fleet file without domains must throw');
    assert.equal(e3.message, `--fleet: ${pagesOnly} has no domains`);
    assert.equal(exitCodeFor(e3), 64);

    const typo = join(dir, 'typo.yaml');
    writeFileSync(typo, 'domain:\n  - a.example\npages: [/]\n');
    const e4 = thrown(() => req(typo));
    assert.ok(e4, 'a --fleet file whose only domain key is misspelt must throw');
    assert.equal(e4.message, `--fleet: ${typo} has no domains (unknown key(s): domain — known: domains, pages, locales, viewports)`);

    const garbage = join(dir, 'garbage.yaml');
    writeFileSync(garbage, '{{{ not yaml at all\n\x00\x01\n');
    const e5 = thrown(() => req(garbage));
    assert.ok(e5, 'a --fleet file that holds nothing usable must throw');
    assert.equal(e5.message, `--fleet: ${garbage} has no domains`);

    const good = join(dir, 'fleet.yaml');
    writeFileSync(good, 'domains:\n  - "a.example"  # apex\n');
    assert.equal(thrown(() => req(good)), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('spawned: a missing or domain-less --fleet is fatal with exit 64, also with a positional domain', () => {
  // --help exits 0 at HEAD, so nothing is scanned either way
  const missing = run(['check', 'a.example', '--help', '--fleet', 'nope.yaml']);
  assert.match(missing.stderr, /Fatal: --fleet: no such file: nope\.yaml/);
  assert.equal(missing.status, 64);

  const typo = run(['fleet', '--help', '--fleet', 'typo.yaml'], { 'typo.yaml': 'domain: [a.example]\n' });
  assert.match(typo.stderr, /Fatal: --fleet: typo\.yaml has no domains \(unknown key\(s\): domain — known: domains, pages, locales, viewports\)/);
  assert.equal(typo.status, 64);

  // a good explicit file passes this check (regression guard, passes at HEAD)
  const good = run(['fleet', '--help', '--fleet', 'f.yaml'], { 'f.yaml': 'domains: [a.example]\n' });
  assert.equal(good.status, 0);
  assert.doesNotMatch(good.stderr, /--fleet:/);
});

test('spawned: the implicit ./fleet.yaml stays optional — missing is silent, pages-only is fine, an unknown key warns', () => {
  // regression guards (pass at HEAD)
  const none = run(['scan', '--help']);
  assert.equal(none.status, 0);
  assert.doesNotMatch(none.stderr, /fleet/);
  const pagesOnly = run(['scan'], { 'fleet.yaml': 'pages: [/, /de/]\n' });
  assert.match(pagesOnly.stderr, /Note: pages from \.\/fleet\.yaml \(2 routes\)/);
  assert.doesNotMatch(pagesOnly.stderr, /has no domains/);

  const typo = run(['scan', '--help'], { 'fleet.yaml': 'domain: [a.example]\npages: [/]\n' });
  assert.match(typo.stderr, /^Warning: unknown key\(s\) in \.\/fleet\.yaml: domain — known: domains, pages, locales, viewports$/m);
  assert.equal(typo.status, 0);
});

// ── (7) a concurrency that grants nothing fails loudly ───────────────

test('Semaphore / mapConcurrent: a cap below 1, or not an integer, throws instead of waiting forever', async () => {
  for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => new Semaphore(bad), RangeError, `new Semaphore(${bad}) must throw`);
  }
  assert.throws(() => new Semaphore(0), /concurrency must be an integer of 1 or more \(got 0\)/);
  // HEAD: this promise never settles (the semaphore grants nothing) — the race turns that into a value
  const outcome = await Promise.race([
    mapConcurrent([1, 2], 0, async (n) => n).then(() => 'resolved', (e: Error) => e),
    new Promise<string>((res) => setTimeout(() => res('hung'), 300)),
  ]);
  assert.ok(outcome instanceof RangeError, `expected a RangeError, got ${String(outcome)}`);
  // regression guard (passes at HEAD)
  assert.deepEqual(await mapConcurrent([1, 2, 3], 1, async (n) => n * 2), [2, 4, 6]);
});
