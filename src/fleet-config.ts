import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';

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

const FLEET_KEYS = new Set<keyof FleetFile>(['domains', 'pages', 'locales', 'viewports']);

/**
 * Minimal zero-dep YAML subset: top-level `key: [a, b]` flow lists and
 * `key:` + indented `- item` block lists only. No nesting, no anchors, no
 * scalars — anything else on a recognized key's line resets that key.
 */
export function parseFleetYaml(text: string): FleetFile {
  const result: FleetFile = { domains: [], pages: [], locales: [], viewports: [] };
  let currentKey: keyof FleetFile | null = null;

  for (const rawLine of text.split(/\r?\n/)) {
    if (!rawLine.trim()) continue;

    const blockItem = /^\s*-\s*(.+)$/.exec(rawLine);
    if (blockItem && currentKey) {
      result[currentKey].push(blockItem[1].trim());
      continue;
    }

    const kv = /^(\w+):\s*(.*)$/.exec(rawLine);
    if (!kv) { currentKey = null; continue; }
    const [, key, rest] = kv;
    if (!FLEET_KEYS.has(key as keyof FleetFile)) { currentKey = null; continue; }
    const fleetKey = key as keyof FleetFile;
    const value = rest.trim();

    if (value.startsWith('[') && value.endsWith(']')) {
      result[fleetKey] = value.slice(1, -1).split(',').map((s) => s.trim()).filter(Boolean);
      currentKey = null;
    } else if (value === '') {
      currentKey = fleetKey; // block list follows on subsequent `- item` lines
    } else {
      currentKey = null;
    }
  }

  return result;
}

/** Load `fleet.yaml` from the given path, or `./fleet.yaml` by default.
 *  Returns null when the file doesn't exist or fails to parse — a missing
 *  fleet file is the common case, not an error. */
export function loadFleetFile(path?: string): FleetFile | null {
  const p = resolve(process.cwd(), path || 'fleet.yaml');
  if (!existsSync(p)) return null;
  try {
    return parseFleetYaml(readFileSync(p, 'utf-8'));
  } catch {
    return null;
  }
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
