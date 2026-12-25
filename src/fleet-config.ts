import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { UsageError } from './cli.js';

/**
 * Shared per-repo fleet config, also read by looksy/texter/trusty — the schema
 * is exactly these four keys. peep consumes `domains` and `pages`; `locales`
 * and `viewports` are ignored (other tools' concern).
 */
export interface FleetFile {
  domains: string[];
  pages: string[];
  locales: string[];
  viewports: string[];
}

const FLEET_KEY_NAMES = ['domains', 'pages', 'locales', 'viewports'] as const;
const FLEET_KEYS = new Set<string>(FLEET_KEY_NAMES);
const KNOWN_KEYS_TEXT = `known: ${FLEET_KEY_NAMES.join(', ')}`;

function stripQuotes(s: string): string {
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) {
    return s.slice(1, -1);
  }
  return s;
}

function parseInlineList(raw: string): string[] {
  const inner = raw.trim().replace(/^\[/, '').replace(/\]\s*$/, '');
  if (!inner.trim()) return [];
  return inner.split(',').map((s) => stripQuotes(s.trim())).filter(Boolean);
}

/**
 * Minimal zero-dep YAML subset, read the way looksy reads the same file
 * (`~/git/looksy/src/fleet-config.ts` in the fleet; the shared cases live in
 * `test/fixtures/fleet-yaml-cases.json`): top-level `key: value` scalars,
 * `key: [a, b]` inline lists and `key:` + `- item` block lists. A `#` starts a
 * comment that runs to the line end; matching quotes around a value are
 * stripped. No nesting, no anchors, no multi-line scalars.
 *
 * `unknownKeys` lists every top-level key outside the four known ones, once
 * each, in file order — their values are ignored and never leak into a list.
 * `problems` (absent when there is none) lists the lines outside the subset, as
 * `line <n>: …`. Indented lines and `- item` lines of an unknown key are not
 * problems: the key itself is already reported.
 */
export function readFleetYaml(text: string): { file: FleetFile; unknownKeys: string[]; problems?: string[] } {
  const file: FleetFile = { domains: [], pages: [], locales: [], viewports: [] };
  const unknownKeys: string[] = [];
  const problems: string[] = [];
  let currentKey: keyof FleetFile | null = null;
  let inUnknownKey = false;

  for (const [index, rawLine] of text.replace(/^\uFEFF/, '').split('\n').entries()) {
    const line = rawLine.replace(/\r$/, '').replace(/#.*$/, '');
    if (!line.trim() || /^(---|\.\.\.)\s*$/.test(line)) continue;

    const blockItem = /^\s*-\s*(.+)$/.exec(line);
    if (blockItem && currentKey) {
      file[currentKey].push(stripQuotes(blockItem[1].trim()));
      continue;
    }

    const kv = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(line);
    if (!kv) {
      const emptyItem = currentKey !== null && line.trim() === '-';
      const ofUnknownKey = inUnknownKey && /^(\s|-)/.test(line);
      if (!emptyItem && !ofUnknownKey) {
        const shown = line.trim();
        problems.push(`line ${index + 1}: cannot read "${shown.length > 40 ? `${shown.slice(0, 40)}…` : shown}"`);
      }
      continue;
    }
    const [, key, rest] = kv;
    if (rest.trim().startsWith('[') && !rest.trim().endsWith(']')) {
      problems.push(`line ${index + 1}: unclosed inline list of "${key}"`);
    }
    inUnknownKey = !FLEET_KEYS.has(key);
    if (inUnknownKey) {
      currentKey = null;
      if (!unknownKeys.includes(key)) unknownKeys.push(key);
      continue;
    }
    const fleetKey = key as keyof FleetFile;
    const value = rest.trim();

    if (!value) {
      currentKey = fleetKey; // block list follows on subsequent `- item` lines
      file[fleetKey] = [];
    } else if (value.startsWith('[')) {
      file[fleetKey] = parseInlineList(value);
      currentKey = null;
    } else {
      file[fleetKey] = [stripQuotes(value)];
      currentKey = null;
    }
  }

  return { file, unknownKeys, ...(problems.length > 0 ? { problems } : {}) };
}

/** The four lists of a fleet.yaml text — see readFleetYaml for the accepted subset. */
export function parseFleetYaml(text: string): FleetFile {
  return readFleetYaml(text).file;
}

/** Load `fleet.yaml` from the given path, or `./fleet.yaml` by default.
 *  Returns null when the file doesn't exist — a missing fleet file is the
 *  common case, not an error. A file that cannot be read, or that holds a key
 *  outside the four known ones, is said on stderr. An explicit `--fleet` path
 *  is checked first by requireFleetFile. */
export function loadFleetFile(path?: string): FleetFile | null {
  const label = path || './fleet.yaml';
  const p = resolve(process.cwd(), path || 'fleet.yaml');
  if (!existsSync(p)) return null;
  let text: string;
  try {
    text = readFileSync(p, 'utf-8');
  } catch (e) {
    console.error(`Warning: cannot read ${label}: ${(e as Error).message}`);
    return null;
  }
  const { file, unknownKeys, problems = [] } = readFleetYaml(text);
  for (const problem of problems) console.error(`Warning: ${label} ${problem}`);
  if (unknownKeys.length > 0) {
    console.error(`Warning: unknown key(s) in ${label}: ${unknownKeys.join(', ')} — ${KNOWN_KEYS_TEXT}`);
  }
  return file;
}

/**
 * An explicit `--fleet <path>` must exist, be readable, name at least one
 * domain (the rule looksy applies to the same file) and hold no unreadable line. Without this a typo in
 * the path or in the `domains:` key leaves the run on its positional domains
 * (or on "No domains specified") with no word about the fleet file. The
 * implicit `./fleet.yaml` is not checked here: it is optional.
 */
export function requireFleetFile(path: string | boolean): void {
  if (typeof path !== 'string' || path === '') throw new UsageError('--fleet needs a path');
  const p = resolve(process.cwd(), path);
  if (!existsSync(p)) throw new UsageError(`--fleet: no such file: ${path}`);
  let text: string;
  try {
    text = readFileSync(p, 'utf-8');
  } catch (e) {
    throw new UsageError(`--fleet: cannot read ${path}: ${(e as Error).message}`);
  }
  const { file, unknownKeys, problems = [] } = readFleetYaml(text);
  if (file.domains.length === 0) {
    const hint = unknownKeys.length > 0 ? ` (unknown key(s): ${unknownKeys.join(', ')} — ${KNOWN_KEYS_TEXT})` : '';
    throw new UsageError(`--fleet: ${path} has no domains${hint}`);
  }
  if (problems.length > 0) throw new UsageError(`--fleet: ${path} ${problems.join('; ')}`);
}

/** Commands that read `--pages`: scan / check / fleet / report directly, correlate through fleet. */
const PAGES_COMMANDS = new Set(['scan', 'check', 'fleet', 'correlate', 'report']);

/**
 * fleet.yaml `pages` as the default `--pages` of a run, with the stderr note
 * that says so. An explicit `--pages` always wins (nothing adopted, no note).
 * `scan` under an `--only` list that names neither `html` nor `seo` does not
 * adopt them: `scan --only whois` must not grow page audits because a
 * fleet.yaml sits in the directory. Only `scan` is limited — on `check` / `fleet`
 * the routes are a gate, and `correlate` / `report` compare subpage identifiers.
 */
export function adoptFleetPages(
  command: string,
  flags: Record<string, string | boolean>,
  fleetFile: FleetFile | null,
  label = './fleet.yaml',
): { pages: string | null; note: string | null } {
  if (flags.pages || flags.help === true || !fleetFile || fleetFile.pages.length === 0 || !PAGES_COMMANDS.has(command)) {
    return { pages: null, note: null };
  }
  const n = fleetFile.pages.length;
  const from = `pages from ${label} (${n} route${n === 1 ? '' : 's'})`;
  if (command === 'scan' && typeof flags.only === 'string') {
    const only = flags.only.split(',').map((s) => s.trim());
    if (!only.includes('html') && !only.includes('seo')) {
      return { pages: null, note: `Note: ${from} not audited — --only ${flags.only} selects neither html nor seo.` };
    }
  }
  return { pages: fleetFile.pages.join(','), note: `Note: ${from} — pass --pages to override.` };
}
