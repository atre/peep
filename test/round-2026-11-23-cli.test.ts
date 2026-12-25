// Acceptance tests for plans/2026-11-23-cli-strictness.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports exist; tests then fail at runtime.
// Spawned runs use an empty temp directory as cwd and HOME, and never pass a domain that would
// be scanned: no test here touches the network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as cliMod from '../src/cli.js';
import * as configMod from '../src/config.js';
import * as fleetConfigMod from '../src/fleet-config.js';
import * as checkMod from '../src/commands/check.js';
import * as securityMod from '../src/scanners/security.js';
import type { FleetFile } from '../src/fleet-config.js';
import type { ScanResult, SecurityHeader } from '../src/types.js';

type Flags = Record<string, string | boolean>;

const { parseArgs, commandHelp, printHelp } = cliMod;
const { buildCheckGateOptions, securityBreakdownLines } = checkMod;
const { loadConfig } = configMod;
const cli = cliMod as unknown as {
  EXIT_USAGE?: number;
  UsageError?: new (message: string) => Error;
  exitCodeFor?: (err: unknown) => number;
  validateCommandFlags?: (command: string, flags: Flags) => void;
  FLAG_COMMANDS?: Record<string, readonly string[]>;
};
const requireConfigFile = (configMod as unknown as { requireConfigFile?: (path: string | boolean) => void }).requireConfigFile;
const adoptFleetPages = (fleetConfigMod as unknown as {
  adoptFleetPages?: (command: string, flags: Flags, fleetFile: FleetFile | null, label?: string) => { pages: string | null; note: string | null };
}).adoptFleetPages;
const SCORED_SECURITY_ROWS = (securityMod as unknown as { SCORED_SECURITY_ROWS?: readonly string[] }).SCORED_SECURITY_ROWS;

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = join(HERE, '..', 'src', 'index.js');
const COMMANDS = ['scan', 'fleet', 'correlate', 'classify', 'report', 'diff', 'check'];

/** Run the compiled CLI in an empty temp dir (cwd and HOME), optionally seeded with files. */
function run(args: string[], files: Record<string, string> = {}): { status: number | null; stdout: string; stderr: string } {
  const dir = mkdtempSync(join(tmpdir(), 'peep-cli-'));
  try {
    for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body);
    const r = spawnSync(process.execPath, [CLI, ...args], {
      cwd: dir, encoding: 'utf8', timeout: 20000,
      env: { PATH: process.env.PATH ?? '', HOME: dir, NO_COLOR: '1' },
    });
    const strip = (s: string) => (s ?? '').replace(/\x1b\[[0-9;]*m/g, '');
    return { status: r.status, stdout: strip(r.stdout), stderr: strip(r.stderr) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain: 'example.com', url: 'https://example.com', timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: { score: 80, headers: [], formProviders: [] }, seo: null, tech: null, errors: [],
    ...over,
  };
}
const row = (name: string, rating: SecurityHeader['rating'], detail: string): SecurityHeader =>
  ({ name, present: rating !== 'missing', value: rating === 'missing' ? null : 'x', rating, detail });

/** The error thrown by fn, or null when it returns. */
function thrown(fn: () => unknown): Error | null {
  try { fn(); return null; } catch (e) { return e as Error; }
}

/** Flag keys of a help text: `--format`, `-v`, … — one per line that starts a flag entry. */
function flagKeys(help: string): string[] {
  return help.split('\n').map((l) => /^  (-{1,2}[a-z][a-z-]*)/.exec(l)?.[1]).filter((k): k is string => Boolean(k));
}

function bareHelp(): string {
  const orig = console.log;
  let out = '';
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  try { printHelp(); } finally { console.log = orig; }
  return out;
}

// ── (1) a usage error exits 64, not 1 ──

test('exitCodeFor: a UsageError maps to 64 (EX_USAGE), any other error to 1', () => {
  assert.equal(cli.EXIT_USAGE, 64, 'EXIT_USAGE must be exported from src/cli.ts');
  assert.equal(typeof cli.UsageError, 'function', 'UsageError must be exported from src/cli.ts');
  assert.equal(typeof cli.exitCodeFor, 'function', 'exitCodeFor must be exported from src/cli.ts');
  const e = new cli.UsageError!('bad flag');
  assert.ok(e instanceof Error);
  assert.equal(e.message, 'bad flag');
  assert.equal(cli.exitCodeFor!(e), 64);
  assert.equal(cli.exitCodeFor!(new Error('scan blew up')), 1);
  assert.equal(cli.exitCodeFor!('not an error'), 1);
});

test('the four gate-flag errors and the --json/--format conflict are usage errors, messages unchanged', () => {
  assert.equal(typeof cli.exitCodeFor, 'function', 'exitCodeFor must be exported from src/cli.ts');
  const cases: Array<[() => unknown, RegExp]> = [
    [() => buildCheckGateOptions({ 'require-seo': 'OpenGraph' }), /^unknown --require-seo check: OpenGraph \(known: /],
    [() => buildCheckGateOptions({ 'expect-hreflang': '/blog/*' }), /^invalid --expect-hreflang entry "\/blog\/\*" — expected <glob>:none/],
    [() => buildCheckGateOptions({ 'expect-noindex': true }), /^--expect-noindex needs a route list/],
    [() => buildCheckGateOptions({ stage: 'bogus' }), /^unknown --stage value: bogus \(only "pre-launch" is supported\)$/],
    [() => parseArgs(['node', 'peep', 'scan', 'example.com', '--json', '--format', 'text']), /^--json conflicts with --format text/],
  ];
  for (const [fn, message] of cases) {
    const e = thrown(fn);
    assert.ok(e, `expected a throw for ${message}`);
    assert.match(e.message, message);
    assert.equal(cli.exitCodeFor!(e), 64, `not a usage error: ${e.message}`);
  }
});

test('spawned: a missing argument exits 64 on every command, with the message it prints today', () => {
  const expected: Array<[string, RegExp]> = [
    ['scan', /Usage: peep scan <domain> \[domain\.\.\.\]/],
    ['check', /Usage: peep check <domain> \[flags\]/],
    ['fleet', /No domains specified/],
    ['correlate', /No domains specified/],
    ['classify', /No domains specified/],
    ['report', /No domains specified/],
    ['diff', /Usage: peep diff <file1\.json> <file2\.json>/],
  ];
  for (const [command, message] of expected) {
    const r = run([command]);
    assert.match(r.stderr, message, `${command}: stderr`);
    assert.equal(r.status, 64, `peep ${command} with no argument must exit 64, got ${r.status}`);
  }
});

test('spawned: an unknown --require-seo name exits 64 before any scan; so does an unreadable diff input', () => {
  const typo = run(['check', 'a.example', '--require-seo', 'OpenGraph']);
  assert.match(typo.stderr, /Fatal: unknown --require-seo check: OpenGraph/);
  assert.equal(typo.status, 64);
  // Exit 1 until 0.9.0; the owner reversed that on 2026-12-25.
  const unreadable = run(['diff', 'missing-a.json', 'missing-b.json']);
  assert.match(unreadable.stderr, /^Fatal: cannot read missing-a\.json: ENOENT/m);
  assert.equal(unreadable.status, 64);
});

// ── (2) an explicit --config that is missing or unparsable is fatal ──

test('requireConfigFile: a missing path, an unparsable file and a bare --config are usage errors; a valid file passes', () => {
  assert.equal(typeof requireConfigFile, 'function', 'requireConfigFile must be exported from src/config.ts');
  assert.equal(typeof cli.exitCodeFor, 'function', 'exitCodeFor must be exported from src/cli.ts');
  const dir = mkdtempSync(join(tmpdir(), 'peep-cfg-'));
  try {
    const missing = join(dir, 'missing.peeprc');
    const broken = join(dir, 'broken.peeprc');
    const good = join(dir, 'good.peeprc');
    writeFileSync(broken, '{ "fleet": ');
    writeFileSync(good, JSON.stringify({ fleet: { domains: ['a.example'] } }));

    const e1 = thrown(() => requireConfigFile!(missing));
    assert.ok(e1, 'a missing --config path must throw');
    assert.equal(e1.message, `--config: no such file: ${missing}`);
    assert.equal(cli.exitCodeFor!(e1), 64);

    const e2 = thrown(() => requireConfigFile!(broken));
    assert.ok(e2, 'an unparsable --config file must throw');
    assert.ok(e2.message.startsWith(`--config: cannot parse ${broken}: `), e2.message);
    assert.equal(cli.exitCodeFor!(e2), 64);

    const e3 = thrown(() => requireConfigFile!(true));
    assert.ok(e3, 'a bare --config must throw');
    assert.equal(e3.message, '--config needs a path');
    assert.equal(cli.exitCodeFor!(e3), 64);

    assert.equal(thrown(() => requireConfigFile!(good)), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('regression guard: loadConfig itself stays lenient — a missing path still yields the defaults', () => {
  // The implicit search paths and six existing tests rely on this; only the CLI's explicit --config is strict.
  const c = loadConfig('/nonexistent/path/that/does/not/exist/.peeprc');
  assert.deepEqual(c.fleet.domains, []);
  assert.equal(c.scanning.timeout, 25000);
});

test('spawned: --config pointing at a missing file is fatal with exit 64 and names the path', () => {
  const r = run(['scan', '--config', 'missing.peeprc']);
  assert.match(r.stderr, /Fatal: --config: no such file: missing\.peeprc/);
  assert.equal(r.status, 64);
});

// ── (3) --min-score / --min-seo range; check -v lists only rows that cost points ──

test('--min-score / --min-seo outside 0–100, non-numeric or bare is a usage error; valid values parse; absent keeps the defaults', () => {
  assert.equal(typeof cli.exitCodeFor, 'function', 'exitCodeFor must be exported from src/cli.ts');
  for (const bad of ['101', '-1', 'abc', '', true] as Array<string | boolean>) {
    const e = thrown(() => buildCheckGateOptions({ 'min-score': bad }));
    assert.ok(e, `--min-score ${String(bad)} must throw`);
    assert.match(e.message, /^invalid --min-score: .* — expected a number from 0 to 100$/);
    assert.equal(cli.exitCodeFor!(e), 64);
  }
  assert.equal(thrown(() => buildCheckGateOptions({ 'min-score': '101' }))!.message, 'invalid --min-score: 101 — expected a number from 0 to 100');
  assert.equal(buildCheckGateOptions({ 'min-score': '0' }).securityThreshold, 0);
  assert.equal(buildCheckGateOptions({ 'min-score': '70' }).securityThreshold, 70);
  assert.equal(buildCheckGateOptions({ 'min-score': '100' }).securityThreshold, 100);
  assert.equal(buildCheckGateOptions({}).securityThreshold, 50);
  // --min-seo follows the same rule: 101 and "abc" are usage errors, 90 parses, absent is null
  for (const bad of ['101', 'abc']) {
    const e = thrown(() => buildCheckGateOptions({ 'min-seo': bad }));
    assert.ok(e, `--min-seo ${bad} must throw`);
    assert.equal(e.message, `invalid --min-seo: ${bad} — expected a number from 0 to 100`);
    assert.equal(cli.exitCodeFor!(e), 64);
  }
  assert.equal(buildCheckGateOptions({ 'min-seo': '90' }).minSeoScore, 90);
  assert.equal(buildCheckGateOptions({}).minSeoScore, null);
});

test('SCORED_SECURITY_ROWS names exactly the rows scanSecurity scores: the 11 header checks and security.txt', () => {
  assert.ok(Array.isArray(SCORED_SECURITY_ROWS), 'SCORED_SECURITY_ROWS must be exported from src/scanners/security.ts');
  assert.equal(SCORED_SECURITY_ROWS!.length, 12);
  const rows = securityMod.scanSecurity({ 'access-control-allow-origin': '*' }, { hasSecurityTxt: false, comments: ['hero section', 'footer section'] }).headers;
  assert.deepEqual(
    rows.filter((r) => !SCORED_SECURITY_ROWS!.includes(r.name)).map((r) => r.name),
    ['Access-Control-Allow-Origin', 'HTML comments'],
  );
  assert.equal(rows.filter((r) => SCORED_SECURITY_ROWS!.includes(r.name)).length, 12);
});

test('securityBreakdownLines lists only rows that cost points: informational rows are left out', () => {
  const lines = securityBreakdownLines(scan({ security: { score: 70, formProviders: [], headers: [
    row('Content-Security-Policy', 'missing', 'No CSP'),
    row('Access-Control-Allow-Origin', 'warning', 'CORS allows all origins (*)'),
    row('HTML comments', 'warning', '2 HTML comment(s) present'),
    row('CSP script allowlist', 'warning', 'Script(s) loaded from origin(s) not in CSP: cdn.example'),
    row('Server header', 'warning', 'nginx/1.2 — version disclosed'),
    row('security.txt', 'missing', 'No security.txt'),
    row('Strict-Transport-Security', 'good', 'HSTS set'),
  ] } }));
  assert.deepEqual(lines, [
    '- Content-Security-Policy: No CSP',
    '~ Server header: nginx/1.2 — version disclosed',
    '- security.txt: No security.txt',
  ]);
  // a 100/100 site whose only non-good row is the ACAO default: nothing costs the score
  assert.deepEqual(securityBreakdownLines(scan({ security: { score: 100, formProviders: [], headers: [
    row('Strict-Transport-Security', 'good', 'HSTS set'),
    row('Access-Control-Allow-Origin', 'warning', 'CORS allows all origins (*)'),
  ] } })), []);
});

// ── (4) peep <command> --help lists that command's flags only ──

test('commandHelp filters the FLAGS block per command', () => {
  const has = (cmd: string) => flagKeys(commandHelp(cmd)!);
  const expectations: Record<string, { includes: string[]; excludes: string[] }> = {
    diff: { includes: ['--format', '--json'], excludes: ['--cluster', '--min-seo', '--pages', '--only', '--config', '--skip-whois', '--out', '--fleet', '-v'] },
    check: { includes: ['--format', '--config', '--only', '--pages', '--pages-limit', '-v', '--brief', '--cluster', '--min-score', '--require-security-txt', '--require-email-auth', '--min-seo', '--require-seo', '--expect-hreflang', '--expect-noindex', '--expect', '--stage', '--dns', '--fleet'], excludes: ['--out', '--skip-assets', '--hash-content', '--skip-content-hash', '-q'] },
    report: { includes: ['--out', '--config', '--only', '--skip-whois', '--skip-assets', '--hash-content', '--skip-content-hash', '--pages', '--fleet'], excludes: ['--format', '--json', '--cluster', '--min-score', '--require-seo', '-q', '--brief'] },
    classify: { includes: ['--format', '--json', '--out', '--config', '--fleet'], excludes: ['--pages', '--only', '--cluster', '--min-seo', '--skip-assets', '-v'] },
    scan: { includes: ['--format', '--out', '--only', '--skip-whois', '--skip-assets', '--hash-content', '--skip-content-hash', '--pages', '-q', '--brief', '--host', '--lang'], excludes: ['--cluster', '--min-score', '--min-seo', '--require-seo', '--expect', '--stage', '-v'] },
    fleet: { includes: ['--format', '--only', '--pages', '-v', '-q', '--brief', '--cluster', '--min-score', '--require-email-auth', '--expect-noindex'], excludes: ['--out'] },
    correlate: { includes: ['--format', '--out', '--only', '--skip-whois', '--pages', '-v', '-q'], excludes: ['--cluster', '--min-score', '--require-seo', '--stage'] },
  };
  for (const [cmd, { includes, excludes }] of Object.entries(expectations)) {
    const keys = has(cmd);
    for (const k of includes) assert.ok(keys.includes(k), `${cmd} --help lacks ${k}`);
    for (const k of excludes) assert.ok(!keys.includes(k), `${cmd} --help still lists ${k}`);
    assert.match(commandHelp(cmd)!, new RegExp(`^Usage: peep ${cmd} [^\\n]*\\n\\nFLAGS\\n  -`));
  }
  assert.equal(commandHelp('nope'), null);
});

test('every flag of the bare help is mapped to a command; per-command help reuses the bare lines verbatim', () => {
  assert.equal(typeof cli.FLAG_COMMANDS, 'object', 'FLAG_COMMANDS must be exported from src/cli.ts');
  const help = bareHelp();
  const block = help.slice(help.indexOf('\nFLAGS\n') + 1, help.indexOf('\nEXIT CODES\n'));
  const keys = flagKeys(block);
  assert.ok(keys.length >= 29, `bare help lost flag entries: ${keys.length}`);
  for (const k of new Set(keys)) {
    const cmds = cli.FLAG_COMMANDS![k];
    assert.ok(Array.isArray(cmds) && cmds.length > 0, `FLAG_COMMANDS has no entry for ${k}`);
    for (const c of cmds) assert.ok(COMMANDS.includes(c), `FLAG_COMMANDS[${k}] names an unknown command: ${c}`);
  }
  const bareLines = new Set(block.split('\n'));
  const shown = new Set<string>();
  for (const cmd of COMMANDS) {
    const text = commandHelp(cmd)!;
    for (const line of text.split('\n').slice(3)) assert.ok(bareLines.has(line), `${cmd} --help prints a line the bare help does not have: ${line}`);
    for (const k of flagKeys(text)) shown.add(k);
  }
  assert.deepEqual([...shown].sort(), [...new Set(keys)].sort(), 'a flag of the bare help is shown by no command');
});

// ── (5) report -j is refused instead of ignored ──

test('validateCommandFlags: report with -j, --json or -f json is a usage error naming the alternatives', () => {
  assert.equal(typeof cli.validateCommandFlags, 'function', 'validateCommandFlags must be exported from src/cli.ts');
  for (const argv of [['report', 'a.example', '-j'], ['report', '--json'], ['report', '-f', 'json'], ['report', '--format=json']]) {
    const { command, flags } = parseArgs(['node', 'peep', ...argv]);
    const e = thrown(() => cli.validateCommandFlags!(command, flags));
    assert.ok(e, `peep ${argv.join(' ')} must be refused`);
    assert.equal(
      e.message,
      'report has no JSON output on stdout — use "peep report --out <file>.json" (scans + correlation), "peep correlate -j" (correlation) or "peep fleet -j" (scans + gate rollup)',
    );
    assert.equal(cli.exitCodeFor!(e), 64);
  }
  for (const argv of [['report', 'a.example'], ['report', '--out', 'audit.json'], ['report', '-f', 'text'], ['correlate', '-j'], ['fleet', '--json'], ['scan', 'a.example', '-j']]) {
    const { command, flags } = parseArgs(['node', 'peep', ...argv]);
    assert.equal(thrown(() => cli.validateCommandFlags!(command, flags)), null, `peep ${argv.join(' ')} must pass`);
  }
});

test('spawned: peep report -j is refused with exit 64 before anything is scanned', () => {
  const r = run(['report', '-j']);
  assert.match(r.stderr, /Fatal: report has no JSON output on stdout/);
  assert.equal(r.status, 64);
  assert.equal(r.stdout, '');
});

// ── (6) scan says when its pages come from ./fleet.yaml, and --only limits them ──

test('adoptFleetPages: adopted with a note; an explicit --pages wins silently; scan --only without html/seo leaves them out', () => {
  assert.equal(typeof adoptFleetPages, 'function', 'adoptFleetPages must be exported from src/fleet-config.ts');
  const file: FleetFile = { domains: [], pages: ['/', '/de/'], locales: [], viewports: [] };
  const none = { pages: null, note: null };

  assert.deepEqual(adoptFleetPages!('scan', {}, file), { pages: '/,/de/', note: 'Note: pages from ./fleet.yaml (2 routes) — pass --pages to override.' });
  assert.deepEqual(adoptFleetPages!('check', {}, { ...file, pages: ['/de/'] }, 'sites/fleet.yaml'), { pages: '/de/', note: 'Note: pages from sites/fleet.yaml (1 route) — pass --pages to override.' });
  for (const cmd of ['fleet', 'correlate', 'report']) assert.equal(adoptFleetPages!(cmd, {}, file).pages, '/,/de/', cmd);

  // explicit --pages: nothing adopted, nothing said
  assert.deepEqual(adoptFleetPages!('scan', { pages: '/en/' }, file), none);
  // no fleet.yaml, or one without pages
  assert.deepEqual(adoptFleetPages!('scan', {}, null), none);
  assert.deepEqual(adoptFleetPages!('scan', {}, { ...file, pages: [] }), none);
  // commands that read no --pages, and --help
  for (const cmd of ['diff', 'classify', 'help', 'version']) assert.deepEqual(adoptFleetPages!(cmd, {}, file), none, cmd);
  assert.deepEqual(adoptFleetPages!('scan', { help: true }, file), none);

  // scan --only that names neither html nor seo: routes are not audited, and the note says so
  assert.deepEqual(adoptFleetPages!('scan', { only: 'whois' }, file), {
    pages: null,
    note: 'Note: pages from ./fleet.yaml (2 routes) not audited — --only whois selects neither html nor seo.',
  });
  assert.equal(adoptFleetPages!('scan', { only: 'dns,tls' }, file).pages, null);
  // scan --only that does name html or seo: adopted as usual
  assert.equal(adoptFleetPages!('scan', { only: 'seo' }, file).pages, '/,/de/');
  assert.equal(adoptFleetPages!('scan', { only: 'dns, html' }, file).pages, '/,/de/');
  // only scan is limited: a gate keeps its routes, correlation keeps its subpage identifiers
  for (const cmd of ['check', 'fleet', 'correlate', 'report']) {
    assert.deepEqual(adoptFleetPages!(cmd, { only: 'whois' }, file), { pages: '/,/de/', note: 'Note: pages from ./fleet.yaml (2 routes) — pass --pages to override.' }, cmd);
  }
});

test('spawned: the fleet.yaml note is wired into the CLI (stderr), in both variants', () => {
  const fleetYaml = { 'fleet.yaml': 'pages: [/, /de/]\n' };
  // no domain → usage exit, nothing is scanned; the note is printed before that
  const adopted = run(['scan'], fleetYaml);
  assert.match(adopted.stderr, /Note: pages from \.\/fleet\.yaml \(2 routes\) — pass --pages to override\./);
  const limited = run(['scan', '--only', 'whois'], fleetYaml);
  assert.match(limited.stderr, /Note: pages from \.\/fleet\.yaml \(2 routes\) not audited — --only whois selects neither html nor seo\./);
  const explicit = run(['scan', '--pages', '/en/'], fleetYaml);
  assert.doesNotMatch(explicit.stderr, /pages from/);
});
