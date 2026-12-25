// Gaps found by the verification of round 2026-12-25, lane cli. No network: in-process calls and
// spawned runs that stop at a usage error or print help.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, validateCommandFlags, validateInfoFlags, exitCodeFor } from '../src/cli.js';
import { readFleetYaml, requireFleetFile } from '../src/fleet-config.js';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'index.js');

/** Parse and validate as main() does; the usage error's message, or null. */
function refusal(...argv: string[]): string | null {
  try {
    const { command, domains, flags } = parseArgs(['node', 'peep', ...argv]);
    validateInfoFlags(command, flags);
    validateCommandFlags(command, flags, { positionals: domains });
    return null;
  } catch (e) {
    assert.equal(exitCodeFor(e), 64, (e as Error).message);
    return (e as Error).message;
  }
}

function inTemp<T>(files: Record<string, string>, fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), 'peep-verify-cli-'));
  try {
    for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body);
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const run = (args: string[], files: Record<string, string> = {}) =>
  inTemp(files, (dir) => spawnSync(process.execPath, [CLI, ...args], {
    cwd: dir, encoding: 'utf8', timeout: 20000, env: { PATH: process.env.PATH ?? '', HOME: dir },
  }));

test('an empty --expect-noindex is a usage error with the route-list message', () => {
  for (const argv of [['--expect-noindex', ''], ['--expect-noindex=']]) {
    for (const command of ['check', 'fleet']) {
      assert.match(refusal(command, 'a.example', ...argv) ?? '', /^--expect-noindex needs a route list/);
    }
  }
  assert.equal(refusal('check', 'a.example', '--expect-noindex'), null, 'bare flag: check.ts refuses it');
});

test('a list flag with no entries is a usage error; empty entries beside a real one are fine', () => {
  for (const flag of ['only', 'pages', 'require-seo', 'expect-hreflang', 'expect-noindex']) {
    for (const value of [',', ' ', ' , ,']) {
      assert.match(refusal('check', 'a.example', `--${flag}`, value) ?? '', new RegExp(`^--${flag} needs a`), `${flag} "${value}"`);
    }
  }
  assert.equal(refusal('check', 'a.example', '--pages', '/a/,', '--require-seo', ',Sitemap'), null);
});

test('a single-dash token is an unknown flag, never a domain', () => {
  for (const token of ['-min-seo', '-xx', '-', '-jq', '-10', '-x']) {
    const argv = ['check', 'a.example', token];
    assert.ok(refusal(...argv)?.startsWith(`unknown flag: ${token} — `), `${token}: ${refusal(...argv)}`);
    assert.deepEqual(parseArgs(['node', 'peep', ...argv]).domains, ['a.example']);
  }
  assert.match(refusal('check', 'a.example', '-min-seo', '100') ?? '', /^unknown flag: -min-seo /);
  assert.match(refusal('check', 'a.example', '--min-score', '-1') ?? '', /^invalid --min-score: -1 /);
});

test('help and version refuse an unknown flag, also in the first position', () => {
  for (const argv of [['--bogus'], ['-x'], ['-xx'], ['-'], ['help', '--bogus'], ['version', '--bogus'], ['--version', '--bogus'], ['--help', '-x'], ['--bogus', 'check', 'a.example']]) {
    assert.match(refusal(...argv) ?? '', /^unknown flag: /, argv.join(' '));
  }
  for (const argv of [[], ['help'], ['version'], ['--help'], ['-h'], ['help', '-h'], ['--version'], ['-v'], ['--json'], ['help', 'check']]) {
    assert.equal(refusal(...argv), null, argv.join(' '));
  }
  assert.equal(run(['--bogus']).status, 64);
  assert.equal(run([]).status, 0);
  assert.equal(run(['-h']).status, 0);
});

test('flag names that are Object.prototype members are unknown flags', () => {
  for (const name of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
    for (const argv of [['check', 'a.example', `--${name}`, 'x'], ['check', 'a.example', `--${name}=x`], ['help', `--${name}`]]) {
      assert.ok(refusal(...argv)?.startsWith(`unknown flag: --${name} — `), `${argv.join(' ')}: ${refusal(...argv)}`);
    }
  }
  assert.equal(refusal('check', 'a.example', '--help=no'), '--help takes no value');
});

test('--min-score / --min-seo take plain digits from 0 to 100', () => {
  for (const flag of ['min-score', 'min-seo']) {
    for (const bad of ['1e2', '50.5', '0x10', ' 90', '90 ', '+5', '101']) {
      assert.equal(refusal('check', 'a.example', `--${flag}`, bad), `invalid --${flag}: ${bad} — expected a whole number from 0 to 100`);
    }
    for (const good of ['0', '90', '100']) assert.equal(refusal('check', 'a.example', `--${flag}`, good), null);
  }
});

test('--dns refuses a port outside 1-65535 and keeps ip and ip:port', () => {
  for (const bad of ['1.1.1.1:99999', '1.1.1.1:65536', '1.1.1.1:0', '[2001:db8::1]:70000']) {
    assert.match(refusal('scan', 'a.example', '--dns', bad) ?? '', /^invalid --dns: /, bad);
  }
  for (const good of ['1.1.1.1', '1.1.1.1:53', '1.1.1.1:65535', '2001:db8::1', '[2001:db8::1]', '[2001:db8::1]:5353']) {
    assert.equal(refusal('scan', 'a.example', '--dns', good), null, good);
  }
});

const BROKEN = 'domains: [http://127.0.0.1:1\n{{{ not yaml\n: : :\n';

test('fleet.yaml lines outside the subset are problems with their line number', () => {
  assert.deepEqual(readFleetYaml(BROKEN).problems, [
    'line 1: unclosed inline list of "domains"', 'line 2: cannot read "{{{ not yaml"', 'line 3: cannot read ": : :"',
  ]);
  for (const text of ['domains:\n  a.example\n', 'domains: a.example\n  - b.example\n', '- a.example\n', 'domains: [a.example] x\n', 'domains : a.example\n']) {
    assert.ok(readFleetYaml(text).problems, text);
  }
  for (const text of ['---\ndomains:\n  - a.example\n  -\n...\n', '\uFEFFdomains: [a.example]\n', 'owner:\n  name: x\n  - y\nnotes: |\n  free text\ndomains: [a.example]\n']) {
    assert.equal(readFleetYaml(text).problems, undefined, text);
    assert.deepEqual(readFleetYaml(text).file.domains, ['a.example'], text);
  }
});

test('an unreadable line is fatal under --fleet and a warning for ./fleet.yaml', () => {
  inTemp({ 'f.yaml': BROKEN }, (dir) => {
    const path = join(dir, 'f.yaml');
    assert.throws(() => requireFleetFile(path), (e: Error) => exitCodeFor(e) === 64 && e.message.startsWith(`--fleet: ${path} line 1: `));
  });
  const explicit = run(['check', 'a.example', '--help', '--fleet', 'f.yaml'], { 'f.yaml': 'domains: [a.example]\n{{{ not yaml\n' });
  assert.equal(explicit.status, 64);
  assert.match(explicit.stderr, /^Fatal: --fleet: f\.yaml line 2: cannot read/);
  const implicit = run(['check', 'a.example', '--help'], { 'fleet.yaml': 'domains: [a.example]\n{{{ not yaml\n' });
  assert.equal(implicit.status, 0);
  assert.match(implicit.stderr, /^Warning: \.\/fleet\.yaml line 2: cannot read/);
});
