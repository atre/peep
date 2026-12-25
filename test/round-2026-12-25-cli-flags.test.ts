// Acceptance tests for plans/2026-12-25-cli-flags.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Casts keep the build green until the third parameter of validateCommandFlags and
// validateClusterFlag exist; tests then fail at runtime.
// Spawned runs use an empty temp directory as cwd and HOME and never name a domain, so no test
// here touches the network — before the plan or after it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as cliMod from '../src/cli.js';
import { buildCheckGateOptions } from '../src/commands/check.js';
import { SELECTABLE_SCANNERS } from '../src/scanners/index.js';

type Flags = Record<string, string | boolean>;
interface Ctx { positionals?: readonly string[]; scanners?: readonly string[] }

const { parseArgs, commandHelp, printHelp, FLAG_COMMANDS } = cliMod;
const cli = cliMod as unknown as {
  validateCommandFlags: (command: string, flags: Flags, ctx?: Ctx) => void;
  validateClusterFlag?: (flags: Flags, configured: readonly string[]) => void;
  exitCodeFor: (err: unknown) => number;
};

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = join(HERE, '..', 'src', 'index.js');
const COMMANDS = ['scan', 'fleet', 'correlate', 'classify', 'report', 'diff', 'check'];
const KNOWN_SCANNERS = 'dns, http, tls, whois, html, analytics, assets, robots, content, security, tech, seo';

/** Positionals a command is normally given: two files for diff, one domain otherwise. */
const targets = (command: string): string[] => (command === 'diff' ? ['a.json', 'b.json'] : ['a.example']);

/** Run the compiled CLI in an empty temp dir (cwd and HOME), optionally seeded with files. */
function run(args: string[], files: Record<string, string> = {}): { status: number | null; stdout: string; stderr: string } {
  const dir = mkdtempSync(join(tmpdir(), 'peep-flags-'));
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

/** The error thrown by fn, or null when it returns. */
function thrown(fn: () => unknown): Error | null {
  try { fn(); return null; } catch (e) { return e as Error; }
}

/** Parse and validate as main() does. Returns the flags that survive, or the error. */
function validate(argv: string[]): { flags: Flags; domains: string[]; error: Error | null } {
  let flags: Flags = {};
  let domains: string[] = [];
  const error = thrown(() => {
    const parsed = parseArgs(['node', 'peep', ...argv]);
    flags = parsed.flags;
    domains = parsed.domains;
    cli.validateCommandFlags(parsed.command, parsed.flags, { positionals: parsed.domains, scanners: SELECTABLE_SCANNERS });
  });
  return { flags, domains, error };
}

function assertRefused(argv: string[], message: RegExp): void {
  const { error } = validate(argv);
  assert.ok(error, `peep ${argv.join(' ')} must be refused`);
  assert.match(error.message, message, `peep ${argv.join(' ')}`);
  assert.equal(cli.exitCodeFor(error), 64, `not a usage error: ${error.message}`);
}

function assertAccepted(argv: string[]): void {
  const { error } = validate(argv);
  assert.equal(error, null, `peep ${argv.join(' ')} must be accepted, got: ${error?.message}`);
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

/** One valid spelling of every flag the help documents. A new help entry needs a row here. */
const SAMPLE: Record<string, string[]> = {
  '--format': ['--format', 'text'],
  '--json': ['--json'],
  '--out': ['--out', 'out.json'],
  '--config': ['--config', 'c.peeprc'],
  '--only': ['--only', 'dns'],
  '--skip-whois': ['--skip-whois'],
  '--skip-assets': ['--skip-assets'],
  '--hash-content': ['--hash-content'],
  '--skip-content-hash': ['--skip-content-hash'],
  '--pages': ['--pages', '/a/'],
  '--pages-limit': ['--pages-limit', '5'],
  '-v': ['-v'],
  '-q': ['-q'],
  '--brief': ['--brief'],
  '--cluster': ['--cluster', 'clean'],
  '--min-score': ['--min-score', '50'],
  '--require-security-txt': ['--require-security-txt'],
  '--require-email-auth': ['--require-email-auth'],
  '--require-indexable': ['--require-indexable'],
  '--gate': ['--gate'],
  '--pair': ['--pair', 'a.example=b.example'],
  '--fail-on-regression': ['--fail-on-regression'],
  '--headers-file': ['--headers-file', '_headers'],
  '--min-seo': ['--min-seo', '50'],
  '--require-seo': ['--require-seo', 'Sitemap'],
  '--expect-hreflang': ['--expect-hreflang', '/b/*:none'],
  '--expect-noindex': ['--expect-noindex', '/404*'],
  '--expect': ['--expect', 'noindex'],
  '--stage': ['--stage', 'pre-launch'],
  '--dns': ['--dns', '192.0.2.1'],
  '--lang': ['--lang', 'de'],
  '--host': ['--host', 'a.example'],
  '--fleet': ['--fleet', 'fleet.yaml'],
};

// ── (1) a flag the command does not read is refused ──

test('every command refuses a flag peep does not know', () => {
  for (const command of COMMANDS) {
    assertRefused(
      [command, ...targets(command), '--bogus-flag'],
      new RegExp(`^unknown flag: --bogus-flag — "peep ${command} --help" lists the flags ${command} reads$`),
    );
    assertRefused([command, ...targets(command), '-x'], /^unknown flag: -x — /);
  }
  // the field cases: a typo drops a gate, an unknown flag in front of the targets eats one
  assertRefused(['check', 'a.example', '--min-se0', '99'], /^unknown flag: --min-se0 — /);
  assertRefused(['check', 'a.example', '--min-scroe', '80'], /^unknown flag: --min-scroe — /);
  assertRefused(['fleet', '--no-such-flag', 'a.example', 'b.example'], /^unknown flag: --no-such-flag — /);
});

test('every flag of the help is accepted where its help entry is shown and refused everywhere else', () => {
  const help = bareHelp();
  const block = help.slice(help.indexOf('\nFLAGS\n') + 1, help.indexOf('\nEXIT CODES\n'));
  const documented = [...new Set(flagKeys(block))];
  assert.ok(documented.length >= 28, `bare help lost flag entries: ${documented.length}`);
  for (const key of documented) assert.ok(SAMPLE[key], `SAMPLE has no row for the documented flag ${key}`);

  for (const command of COMMANDS) {
    const shown = flagKeys(commandHelp(command)!);
    for (const key of documented) {
      const argv = [command, ...targets(command), ...SAMPLE[key]];
      if (shown.includes(key)) {
        assertAccepted(argv);
      } else if (command === 'report' && key === '--json') {
        assertRefused(argv, /^report has no JSON output on stdout — /); // its own message, since 0.7.0
      } else if (command === 'report' && key === '--format') {
        assertAccepted(argv); // `report -f text` states the default
      } else {
        const esc = key.replace(/-/g, '\\-');
        assertRefused(argv, new RegExp(`^${esc} is not a flag of peep ${command} \\(it works on: [a-z, ]+\\)$`));
      }
    }
    assertAccepted([command, ...targets(command), '--help']);
  }
});

test('aliases the help names inside another entry are in the table', () => {
  assert.deepEqual(FLAG_COMMANDS['--prelaunch'], ['check', 'fleet']);
  assert.deepEqual(FLAG_COMMANDS['--allow-noindex'], ['check', 'fleet']);
  for (const argv of [
    ['check', 'a.example', '--prelaunch'],
    ['check', 'a.example', '--allow-noindex'],
    ['fleet', '--prelaunch'],
    ['fleet', 'a.example', '--verbose'],
    ['check', 'a.example', '--verbose'],
    ['scan', 'a.example', '--quiet'],
    ['report', 'a.example', '-v'],
    ['report', 'a.example', '--verbose'],
    ['report', '-f', 'text'],
    // the shapes gate scripts pass today
    ['check', 'a.example', '--cluster', 'clean-2', '--skip-whois'],
    ['fleet', '-j', '--config', 'c.peeprc', '--skip-whois'],
  ]) assertAccepted(argv);
  assertRefused(['scan', 'a.example', '--prelaunch'], /^--prelaunch is not a flag of peep scan \(it works on: check, fleet\)$/);
  assertRefused(['classify', 'a.example', '--allow-noindex'], /^--allow-noindex is not a flag of peep classify \(it works on: check, fleet\)$/);
  assertRefused(['scan', 'a.example', '--verbose'], /^-v is not a flag of peep scan \(it works on: check, fleet, correlate, report\)$/);
  assertRefused(['check', 'a.example', '--quiet'], /^-q is not a flag of peep check \(it works on: scan, fleet, correlate\)$/);
});

test('the flags the two site reviews saw ignored are refused, naming where they work', () => {
  const cases: Array<[string[], RegExp]> = [
    [['check', 'a.example', '--out', 'chk.json'], /^--out is not a flag of peep check \(it works on: scan, classify, correlate, report\)$/],
    [['fleet', 'a.example', '--out', 'f.json'], /^--out is not a flag of peep fleet \(it works on: scan, classify, correlate, report\)$/],
    [['diff', 'a.json', 'b.json', '--out', 'd.json'], /^--out is not a flag of peep diff /],
    [['diff', 'a.json', 'b.json', '--config', 'c.peeprc'], /^--config is not a flag of peep diff /],
    [['diff', 'a.json', 'b.json', '--skip-whois'], /^--skip-whois is not a flag of peep diff /],
    [['classify', 'a.example', '--skip-whois'], /^--skip-whois is not a flag of peep classify \(it works on: scan, fleet, correlate, report, check\)$/],
    [['classify', 'a.example', '--require-email-auth'], /^--require-email-auth is not a flag of peep classify \(it works on: check, fleet\)$/],
    [['classify', 'a.example', '-q'], /^-q is not a flag of peep classify /],
    [['scan', 'a.example', '--cluster', 'clean'], /^--cluster is not a flag of peep scan \(it works on: check, fleet\)$/],
    [['classify', 'a.example', '--cluster', 'clean'], /^--cluster is not a flag of peep classify /],
    [['scan', 'a.example', '-v'], /^-v is not a flag of peep scan /],
    [['check', 'a.example', '-q'], /^-q is not a flag of peep check /],
    [['report', 'a.example', '-q'], /^-q is not a flag of peep report /],
    [['correlate', 'a.example', 'b.example', '--brief'], /^--brief is not a flag of peep correlate \(it works on: scan, check, fleet\)$/],
    [['scan', 'a.example', '--min-score', '70'], /^--min-score is not a flag of peep scan \(it works on: check, fleet\)$/],
    [['classify', 'a.example', '--min-score', '70'], /^--min-score is not a flag of peep classify /],
    [['report', 'a.example', '--min-score', '70'], /^--min-score is not a flag of peep report /],
    [['correlate', 'a.example', 'b.example', '--min-score', '70'], /^--min-score is not a flag of peep correlate /],
  ];
  for (const [argv, message] of cases) assertRefused(argv, message);
});

// ── (2) an unknown command exits 64 ──

test('validateCommandFlags: an unknown command is a usage error naming the commands; help and version are left alone', () => {
  const e = thrown(() => cli.validateCommandFlags('frobnicate', {}));
  assert.ok(e, 'an unknown command must be refused');
  assert.equal(e.message, 'unknown command: frobnicate (known: scan, fleet, correlate, classify, report, diff, check, help, version)');
  assert.equal(cli.exitCodeFor(e), 64);
  assert.equal(thrown(() => cli.validateCommandFlags('help', { bogus: true })), null);
  assert.equal(thrown(() => cli.validateCommandFlags('version', { bogus: true })), null);
});

test('spawned: an unknown command exits 64 with one line on stderr; help and --version still exit 0', () => {
  const r = run(['frobnicate']);
  assert.equal(r.status, 64, `peep frobnicate must exit 64, got ${r.status}`);
  assert.match(r.stderr, /^Fatal: unknown command: frobnicate \(known: scan, fleet, /);
  assert.equal(r.stdout, '', 'no help text on stdout for an unknown command');
  // regression guards (pass at HEAD)
  const help = run(['help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /\nUSAGE\n/);
  const bare = run([]);
  assert.equal(bare.status, 0);
  assert.match(bare.stdout, /\nUSAGE\n/);
  const version = run(['--version']);
  assert.equal(version.status, 0);
  assert.match(version.stdout, /^peep \d+\.\d+\.\d+/);
});

// ── (3) an unknown --only name is a usage error; empty entries are ignored ──

test('--only: an unknown scanner name is refused on every command that reads it; empty entries are dropped', () => {
  for (const command of ['scan', 'fleet', 'correlate', 'report', 'check']) {
    assertRefused(
      [command, 'a.example', '--only', 'bogus'],
      new RegExp(`^unknown scanner\\(s\\) in --only: bogus \\(known: ${KNOWN_SCANNERS}\\)$`),
    );
  }
  assertRefused(['scan', 'a.example', '--only', 'dns,bogus,nope'], /^unknown scanner\(s\) in --only: bogus, nope \(known: /);
  assertRefused(['scan', 'a.example', '--only', ','], /^--only needs a value$/);
  assert.equal(validate(['scan', 'a.example', '--only', 'dns,,']).flags.only, 'dns');
  assert.equal(validate(['scan', 'a.example', '--only', 'dns,,']).error, null);
  assert.equal(validate(['check', 'a.example', '--only', ' dns , tls ']).flags.only, 'dns,tls');
  assertAccepted(['scan', 'a.example', '--only', 'seo']); // the derived score is a selectable name
  // the two-argument call of the 0.7.0 tests keeps working
  assert.equal(thrown(() => cli.validateCommandFlags('scan', { only: 'dns' })), null);
});

test('spawned: --only bogus exits 64 before anything runs, naming the scanners', () => {
  const r = run(['scan', '--only', 'bogus']);
  assert.equal(r.status, 64);
  assert.match(r.stderr, new RegExp(`^Fatal: unknown scanner\\(s\\) in --only: bogus \\(known: ${KNOWN_SCANNERS}\\)`));
  assert.equal(r.stdout, '');
});

// ── (4) --format is validated on every command ──

test('--format: a value other than text or json is refused on every command', () => {
  for (const command of ['scan', 'fleet', 'correlate', 'classify', 'diff', 'check']) {
    assertRefused([command, ...targets(command), '--format', 'xml'], /^invalid --format: xml — expected text or json$/);
    assertRefused([command, ...targets(command), '-f', 'yaml'], /^invalid --format: yaml — expected text or json$/);
    assertAccepted([command, ...targets(command), '--format', 'text']);
    assertAccepted([command, ...targets(command), '-f', 'json']);
  }
  assertRefused(['scan', 'a.example', '--format', 'table'], /^invalid --format: table — /);
  assertRefused(['scan', 'a.example', '--format=JSON'], /^invalid --format: JSON — /);
  assert.ok(validate(['report', 'a.example', '-f', 'yaml']).error, 'report -f yaml must be refused');
});

test('spawned: scan -f xml exits 64 with the format error and prints nothing on stdout', () => {
  const r = run(['scan', '-f', 'xml']);
  assert.equal(r.status, 64);
  assert.match(r.stderr, /^Fatal: invalid --format: xml — expected text or json/);
  assert.equal(r.stdout, '');
});

// ── (5) a value flag with no value, or an empty one, is a usage error ──

test('parseArgs: a value flag takes the next token — an empty string, a command name, a negative number', () => {
  const empty = parseArgs(['node', 'peep', 'fleet', 'a.example', '--pages', '']);
  assert.equal(empty.flags.pages, '', '--pages "" keeps the empty value');
  assert.deepEqual(empty.domains, ['a.example'], 'the empty value must not become a nameless domain');

  const named = parseArgs(['node', 'peep', 'correlate', 'a.example', '--out', 'report']);
  assert.equal(named.flags.out, 'report', 'a file named like a command is still the value of --out');
  assert.deepEqual(named.domains, ['a.example']);

  for (const flag of ['min-score', 'min-seo']) {
    const neg = parseArgs(['node', 'peep', 'check', 'a.example', `--${flag}`, '-1']);
    assert.equal(neg.flags[flag], '-1', `--${flag} -1 reads -1 as the value`);
    assert.equal(neg.flags['1'], undefined, '-1 is not a short flag');
    assert.deepEqual(neg.domains, ['a.example']);
    const e = thrown(() => buildCheckGateOptions(neg.flags));
    assert.ok(e);
    assert.equal(e.message, `invalid --${flag}: -1 — expected a number from 0 to 100`);
  }

  // regression guards (pass at HEAD): another flag is never taken as a value, a boolean never eats a domain
  const next = parseArgs(['node', 'peep', 'scan', 'a.example', '--out', '--skip-whois']);
  assert.equal(next.flags.out, true);
  assert.equal(next.flags['skip-whois'], true);
  const bool = parseArgs(['node', 'peep', 'scan', '--skip-whois', 'a.example']);
  assert.deepEqual(bool.domains, ['a.example']);
});

test('a value flag with no value, or an empty one, is refused by name', () => {
  const bare: Array<[string, string, string]> = [
    ['scan', '--format', '--format'], ['scan', '--out', '--out'], ['scan', '--config', '--config'], ['scan', '--only', '--only'],
    ['scan', '--pages', '--pages'], ['scan', '--pages-limit', '--pages-limit'], ['check', '--cluster', '--cluster'],
    ['check', '--min-score', '--min-score'], ['check', '--min-seo', '--min-seo'], ['check', '--require-seo', '--require-seo'],
    ['check', '--expect-hreflang', '--expect-hreflang'],
    ['check', '--expect', '--expect'], ['check', '--stage', '--stage'], ['scan', '--dns', '--dns'], ['scan', '--lang', '--lang'],
    ['scan', '--host', '--host'], ['scan', '--fleet', '--fleet'],
    ['scan', '-o', '--out'], ['scan', '-f', '--format'], ['scan', '-c', '--config'],
  ];
  for (const [command, typed, shown] of bare) {
    const esc = shown.replace(/-/g, '\\-');
    assertRefused([command, 'a.example', typed], new RegExp(`^${esc} needs a value$`));
  }
  assertRefused(['correlate', 'a.example', '--out'], /^--out needs a value$/);
  assertRefused(['fleet', 'a.example', '--pages', ''], /^--pages needs a value$/);
  assertRefused(['fleet', 'a.example', '--pages='], /^--pages needs a value$/);
  assertRefused(['scan', 'a.example', '--out', ''], /^--out needs a value$/);

  // a bare --expect-noindex keeps the message that names the flag the user meant (regression guard, passes at HEAD)
  const bareRoutes = validate(['check', 'a.example', '--expect-noindex']);
  assert.equal(bareRoutes.error, null);
  assert.match(thrown(() => buildCheckGateOptions(bareRoutes.flags))!.message, /^--expect-noindex needs a route list/);

  // a boolean flag given a value used to be stored as a string and then ignored
  assertRefused(['scan', 'a.example', '--skip-whois=false'], /^--skip-whois takes no value$/);
  assertRefused(['scan', 'a.example', '--json=1'], /^--json takes no value$/);
  assertRefused(['check', 'a.example', '--verbose=1'], /^-v takes no value$/);
});

// ── (6) flag values are checked where they are parsed ──

test('--dns, --expect and --pages-limit refuse a value they cannot use', () => {
  for (const command of ['scan', 'check', 'fleet']) {
    assertRefused([command, 'a.example', '--dns', '999.1.1.1'], /^invalid --dns: 999\.1\.1\.1 — expected an IP address, e\.g\. 1\.1\.1\.1$/);
    assertRefused([command, 'a.example', '--dns', 'not-an-ip'], /^invalid --dns: not-an-ip — /);
  }
  assertRefused(['scan', 'a.example', '--dns', 'dns.example'], /^invalid --dns: dns\.example — /);
  for (const ok of ['192.0.2.1', '192.0.2.1:53', '2001:db8::1', '[2001:db8::1]:53']) assertAccepted(['scan', 'a.example', '--dns', ok]);

  assertRefused(['check', 'a.example', '--expect', 'indexed'], /^unknown --expect value: indexed \(only "noindex" is supported\)$/);
  assertRefused(['fleet', 'a.example', '--expect', 'live'], /^unknown --expect value: live \(only "noindex" is supported\)$/);
  assertAccepted(['check', 'a.example', '--expect', 'noindex']);
  assertAccepted(['check', 'a.example', '--expect', 'NOINDEX']);

  for (const bad of ['abc', '0', '-3', '1.5']) {
    assertRefused(['scan', 'a.example', '--pages', 'all', '--pages-limit', bad], /^invalid --pages-limit: .+ — expected a whole number above 0$/);
  }
  assertAccepted(['scan', 'a.example', '--pages', 'all', '--pages-limit', '20']);
});

test('positionals: a third diff file and an empty argument are usage errors', () => {
  const three = thrown(() => cli.validateCommandFlags('diff', {}, { positionals: ['a.json', 'b.json', 'c.json'] }));
  assert.ok(three, 'peep diff a.json b.json c.json must be refused');
  assert.equal(three.message, 'diff takes two files — got 3: a.json, b.json, c.json');
  assert.equal(cli.exitCodeFor(three), 64);
  assert.equal(thrown(() => cli.validateCommandFlags('diff', {}, { positionals: ['a.json', 'b.json'] })), null);
  assert.equal(thrown(() => cli.validateCommandFlags('diff', {}, { positionals: ['a.json'] })), null, 'cmdDiff prints its own usage line');
  assert.equal(thrown(() => cli.validateCommandFlags('scan', {}, { positionals: ['a.example', 'b.example', 'c.example'] })), null);

  const empty = thrown(() => cli.validateCommandFlags('fleet', {}, { positionals: ['a.example', ''] }));
  assert.ok(empty, 'an empty positional must be refused');
  assert.equal(empty.message, 'empty argument — a domain is an empty string');
  assert.equal(thrown(() => cli.validateCommandFlags('diff', {}, { positionals: ['a.json', ''] }))?.message, 'empty argument — a file name is an empty string');
});

test('spawned: diff with a third file or an unknown flag exits 64 before a file is read', () => {
  const three = run(['diff', 'a.json', 'b.json', 'c.json']);
  assert.equal(three.status, 64, `got ${three.status}: ${three.stderr}`);
  assert.match(three.stderr, /^Fatal: diff takes two files — got 3: a\.json, b\.json, c\.json/);
  const bogus = run(['diff', 'a.json', 'b.json', '--bogus']);
  assert.equal(bogus.status, 64, `got ${bogus.status}: ${bogus.stderr}`);
  assert.match(bogus.stderr, /^Fatal: unknown flag: --bogus — /);
  const out = run(['fleet', '--out', 'f.json']);
  assert.equal(out.status, 64);
  assert.match(out.stderr, /^Fatal: --out is not a flag of peep fleet /);
});

test('validateClusterFlag: clean*, adult* and a configured cluster pass; anything else is a usage error', () => {
  assert.equal(typeof cli.validateClusterFlag, 'function', 'validateClusterFlag must be exported from src/cli.ts');
  const check = (value: string | boolean | undefined, configured: string[] = []) =>
    thrown(() => cli.validateClusterFlag!(value === undefined ? {} : { cluster: value }, configured));
  for (const ok of ['clean', 'adult', 'Clean', 'clean-2', 'adult-test', 'ADULT-2']) assert.equal(check(ok), null, `--cluster ${ok}`);
  assert.equal(check(undefined), null);
  assert.equal(check('grey-1', ['grey-1', 'clean-2']), null, 'a cluster of the config passes under any name');

  const e = check('nonsense');
  assert.ok(e, '--cluster nonsense must be refused');
  assert.equal(e.message, 'unknown --cluster value: nonsense — expected a name that starts with "clean" or "adult"');
  assert.equal(cli.exitCodeFor(e), 64);
  assert.equal(
    check('gray', ['grey-1', 'clean-2'])?.message,
    'unknown --cluster value: gray — expected a name that starts with "clean" or "adult", or a cluster of the config (grey-1, clean-2)',
  );
});

test('spawned: --cluster is checked against the loaded config before the command runs', () => {
  const bad = run(['check', '--cluster', 'nonsense']);
  assert.equal(bad.status, 64);
  assert.match(bad.stderr, /^Fatal: unknown --cluster value: nonsense — /m);
  // regression guard (passes at HEAD): a cluster the config defines gets as far as the missing-domain usage text
  const rc = JSON.stringify({ fleet: { domains: [], clusters: { 'grey-1': [] } } });
  const ok = run(['check', '--cluster', 'grey-1', '--config', 'c.peeprc'], { 'c.peeprc': rc });
  assert.equal(ok.status, 64);
  assert.match(ok.stderr, /Usage: peep check <domain> \[flags\]/);
  assert.doesNotMatch(ok.stderr, /unknown --cluster/);
});

// ── (7) help matches the flag table ──

test('help: the entries say what the validator does', () => {
  const help = bareHelp();
  assert.match(help, /--only <scanners>\s+Comma-separated scanner list to run \(scan, fleet,\n\s+correlate, report, check\)\. An unknown name is a\n\s+usage error\./);
  assert.doesNotMatch(help, /see below/, 'the --host entry points at a section that does not exist');
  assert.doesNotMatch(help, /\(clean\|adult\)/, '--cluster takes more than the two literal names');
  assert.match(help, /--cluster <name>\s+Cluster context for check\/fleet gate: a name starting\n\s+with clean or adult, or a cluster of the config/);
  assert.match(help, /Only "noindex" is accepted — anything\n\s+else is a usage error\./);
  assert.match(help, /\n  64 Usage error — unknown command, unknown flag, a flag the command does not\n/);

  assert.ok(flagKeys(commandHelp('report')!).includes('-v'), 'report --help lists -v');
  assert.ok(flagKeys(commandHelp('check')!).includes('--skip-whois'), 'check --help lists --skip-whois');
  assert.ok(!flagKeys(commandHelp('correlate')!).includes('--min-score'), 'correlate does not read --min-score');
  assert.ok(!flagKeys(commandHelp('scan')!).includes('-v'), 'scan does not read -v');
});
