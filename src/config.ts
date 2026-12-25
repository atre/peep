import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import type { PeepConfig } from './types.js';
import { normalizeDomain, allExplicitHttp } from './utils.js';
import type { FleetFile } from './fleet-config.js';
import { UsageError, isDnsServer } from './cli.js';

const DEFAULTS: PeepConfig = {
  fleet: {
    domains: [],
    clusters: {},
  },
  thresholds: {
    adultScore: 30,
    correlationWarning: 40,
    correlationCritical: 70,
  },
  scanning: {
    concurrency: 5,
    // Above a CDN edge's own origin timeout (~19 s for a 522), so a dead
    // origin reports the edge's 5xx instead of a bare client-side timeout.
    timeout: 25000,
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
    followRedirects: true,
    whoisEnabled: true,
    hashContent: true,
  },
};

// ── Validation of a parsed config file ──

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isStr = (v: unknown): boolean => typeof v === 'string';
const isBool = (v: unknown): boolean => typeof v === 'boolean';
const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);
const isStrList = (v: unknown): boolean => Array.isArray(v) && v.every(isStr);

/** What a JSON value is, for "found …" in a message about a file that is not an object. */
function jsonKind(v: unknown): string {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'an array';
  return `a ${typeof v}`;
}

/** A value as it stands in the file, shortened. */
function found(v: unknown): string {
  const s = JSON.stringify(v) ?? String(v);
  return s.length > 40 ? `${s.slice(0, 40)}…` : s;
}

type ConfigRule = [ok: (v: unknown) => boolean, must: string];

/** Every key a config file may hold, with the check its value must pass. A key
 *  that is not listed here is unknown: it is ignored by merge(), so a typo
 *  (`tresholds`) would silently drop a gate. */
const CONFIG_RULES: Record<string, Record<string, ConfigRule>> = {
  fleet: {
    domains: [isStrList, 'must be a list of strings'],
    clusters: [(v) => isObj(v) && Object.values(v).every(isStrList), 'must be an object of string lists'],
  },
  thresholds: {
    adultScore: [isNum, 'must be a number'],
    correlationWarning: [isNum, 'must be a number'],
    correlationCritical: [isNum, 'must be a number'],
  },
  scanning: {
    concurrency: [(v) => Number.isInteger(v) && (v as number) >= 1, 'must be an integer of 1 or more'],
    timeout: [(v) => isNum(v) && v > 0, 'must be a number above 0'],
    userAgent: [isStr, 'must be a string'],
    followRedirects: [isBool, 'must be true or false'],
    whoisEnabled: [isBool, 'must be true or false'],
    hashContent: [isBool, 'must be true or false'],
    only: [isStrList, 'must be a list of strings'],
    scheme: [(v) => v === 'https' || v === 'http', 'must be "https" or "http"'],
    dnsServer: [(v) => typeof v === 'string' && isDnsServer(v), 'must be an IP address, with an optional port, e.g. "1.1.1.1" or "1.1.1.1:5353"'],
    acceptLanguage: [isStr, 'must be a string'],
    hostOverride: [isStr, 'must be a string'],
  },
};

const own = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

/**
 * Problems of a parsed config object: `unknown` keys (in file order, nested as
 * `section.key`) and `invalid` values (one message per value, naming the key).
 */
export function configProblems(parsed: Record<string, unknown>): { unknown: string[]; invalid: string[] } {
  const unknown: string[] = [];
  const invalid: string[] = [];
  for (const [section, value] of Object.entries(parsed)) {
    if (!own(CONFIG_RULES, section)) { unknown.push(section); continue; }
    if (!isObj(value)) { invalid.push(`${section} must be an object (found ${found(value)})`); continue; }
    const rules = CONFIG_RULES[section];
    for (const [key, v] of Object.entries(value)) {
      if (!own(rules, key)) { unknown.push(`${section}.${key}`); continue; }
      const [ok, must] = rules[key];
      if (!ok(v)) invalid.push(`${section}.${key} ${must} (found ${found(v)})`);
    }
  }
  return { unknown, invalid };
}

/** Label of the implicit config file the last loadConfig() call adopted
 *  (`./.peeprc`, `./.peeprc.json`, `~/.peeprc`); null for an explicit path or the defaults. */
let adoptedConfig: string | null = null;

/** Commands that read no config, so the adoption note would be noise there. */
const NO_CONFIG_NOTE = new Set(['help', 'version', 'diff']);

/**
 * `Note: config from ./.peeprc` when the run adopted an implicit config file —
 * a cluster or threshold that came from a file nobody named on the command
 * line. Null for an explicit `--config`, for the defaults, under `--help`, and
 * for the commands that read no config. Call after loadConfig().
 */
export function configAdoptionNote(command: string, flags: Record<string, string | boolean>): string | null {
  if (!adoptedConfig || flags.help === true || NO_CONFIG_NOTE.has(command)) return null;
  return `Note: config from ${adoptedConfig}`;
}

/**
 * @param fleetFile When given and the loaded/default `.peeprc` doesn't
 *   explicitly set `fleet.domains`, its `domains` become the default fleet —
 *   an explicit `.peeprc` domains list always wins over `fleet.yaml`.
 *
 * Lenient about what is absent (a missing file, a file that does not parse or
 * is not an object: warning, next candidate, else the defaults). Strict about
 * what it adopts: an invalid value in the adopted file is a UsageError naming
 * the key, and unknown keys are a warning.
 */
export function loadConfig(customPath?: string, fleetFile?: FleetFile | null): PeepConfig {
  adoptedConfig = null;
  const candidates: Array<{ path: string; label: string }> = customPath
    ? [{ path: customPath, label: customPath }]
    : [
        { path: resolve(process.cwd(), '.peeprc'), label: './.peeprc' },
        { path: resolve(process.cwd(), '.peeprc.json'), label: './.peeprc.json' },
        { path: resolve(process.env.HOME || '~', '.peeprc'), label: '~/.peeprc' },
      ];

  for (const { path: p, label } of candidates) {
    if (existsSync(p)) {
      try {
        const raw = readFileSync(p, 'utf-8');
        const parsed = JSON.parse(raw);
        if (!isObj(parsed)) {
          console.error(`Warning: config at ${label} is not a JSON object (found ${jsonKind(parsed)}) — ignored`);
          continue;
        }
        const { unknown, invalid } = configProblems(parsed);
        if (invalid.length > 0) throw new UsageError(`config ${label}: ${invalid.join('; ')}`);
        if (unknown.length > 0) console.error(`Warning: unknown key(s) in config ${label}: ${unknown.join(', ')} — ignored`);
        const overrides = parsed as Partial<PeepConfig>;
        const merged = merge(DEFAULTS, overrides);
        if (fleetFile?.domains.length && !overrides.fleet?.domains?.length) {
          merged.fleet.domains = fleetFile.domains;
        }
        if (!customPath) adoptedConfig = label;
        return postProcess(merged);
      } catch (e) {
        if (e instanceof UsageError) throw e;
        console.error(`Warning: failed to parse config at ${p}: ${(e as Error).message}`);
      }
    }
  }

  const config = fleetFile?.domains.length
    ? { ...DEFAULTS, fleet: { ...DEFAULTS.fleet, domains: fleetFile.domains } }
    : DEFAULTS;
  return postProcess(config);
}

/**
 * An explicit `--config` must exist, be readable, parse, hold an object, and
 * carry only known keys with usable values. Falling back to DEFAULTS would
 * silently drop a gate's clusters and thresholds. `loadConfig` itself stays
 * lenient about a missing file: the implicit search paths (./.peeprc,
 * ~/.peeprc) are optional.
 */
export function requireConfigFile(path: string | boolean): void {
  if (typeof path !== 'string' || path === '') throw new UsageError('--config needs a path');
  if (!existsSync(path)) throw new UsageError(`--config: no such file: ${path}`);
  let raw: string;
  try {
    raw = readFileSync(path, 'utf-8');
  } catch (e) {
    throw new UsageError(`--config: cannot read ${path}: ${(e as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    throw new UsageError(`--config: cannot parse ${path}: ${(e as Error).message}`);
  }
  if (!isObj(parsed)) throw new UsageError(`--config: ${path} must hold a JSON object (found ${jsonKind(parsed)})`);
  const { unknown, invalid } = configProblems(parsed);
  if (invalid.length > 0) throw new UsageError(`--config: ${path}: ${invalid.join('; ')}`);
  if (unknown.length > 0) throw new UsageError(`--config: unknown key(s) in ${path}: ${unknown.join(', ')}`);
}

// Keys that must never leak into merged config (prototype pollution prevention)
const BANNED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function sanitize<T extends Record<string, unknown>>(obj: T): T {
  for (const key of BANNED_KEYS) {
    if (key in obj) delete (obj as Record<string, unknown>)[key];
  }
  return obj;
}

function postProcess(config: PeepConfig): PeepConfig {
  const rawEntries = config.fleet.domains.length > 0 ? config.fleet.domains : Object.values(config.fleet.clusters).flat();
  const explicitHttp = allExplicitHttp(rawEntries);
  // Normalize all domain entries
  const normalizedDomains = config.fleet.domains.map(normalizeDomain);

  // Normalize cluster entries
  const normalizedClusters: Record<string, string[]> = {};
  for (const [name, domains] of Object.entries(config.fleet.clusters)) {
    if (BANNED_KEYS.has(name)) continue;
    normalizedClusters[name] = domains.map(normalizeDomain);
  }

  // Auto-merge clusters → domains if domains list is empty
  const finalDomains = [...normalizedDomains];
  if (finalDomains.length === 0 && Object.keys(normalizedClusters).length > 0) {
    const seen = new Set<string>();
    for (const domains of Object.values(normalizedClusters)) {
      for (const d of domains) {
        if (!seen.has(d)) {
          seen.add(d);
          finalDomains.push(d);
        }
      }
    }
  }

  return {
    ...config,
    fleet: {
      domains: finalDomains,
      clusters: normalizedClusters,
      ...(explicitHttp ? { explicitHttp: true } : {}),
    },
  };
}

function merge(defaults: PeepConfig, overrides: Partial<PeepConfig>): PeepConfig {
  return {
    fleet: sanitize({ ...defaults.fleet, ...overrides.fleet }),
    thresholds: sanitize({ ...defaults.thresholds, ...overrides.thresholds }),
    scanning: sanitize({ ...defaults.scanning, ...overrides.scanning }),
  };
}
