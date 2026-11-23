import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import type { PeepConfig } from './types.js';
import { normalizeDomain, allExplicitHttp } from './utils.js';
import type { FleetFile } from './fleet-config.js';
import { UsageError } from './cli.js';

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

/**
 * @param fleetFile When given and the loaded/default `.peeprc` doesn't
 *   explicitly set `fleet.domains`, its `domains` become the default fleet —
 *   an explicit `.peeprc` domains list always wins over `fleet.yaml`.
 */
export function loadConfig(customPath?: string, fleetFile?: FleetFile | null): PeepConfig {
  const paths = customPath
    ? [customPath]
    : [
        resolve(process.cwd(), '.peeprc'),
        resolve(process.cwd(), '.peeprc.json'),
        resolve(process.env.HOME || '~', '.peeprc'),
      ];

  for (const p of paths) {
    if (existsSync(p)) {
      try {
        const raw = readFileSync(p, 'utf-8');
        const parsed = JSON.parse(raw);
        const merged = merge(DEFAULTS, parsed);
        if (fleetFile?.domains.length && !parsed.fleet?.domains?.length) {
          merged.fleet.domains = fleetFile.domains;
        }
        return postProcess(merged);
      } catch (e) {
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
 * An explicit `--config` must exist and parse. Falling back to DEFAULTS would
 * silently drop a gate's clusters and thresholds. `loadConfig` itself stays
 * lenient: the implicit search paths (./.peeprc, ~/.peeprc) are optional.
 */
export function requireConfigFile(path: string | boolean): void {
  if (typeof path !== 'string' || path === '') throw new UsageError('--config needs a path');
  if (!existsSync(path)) throw new UsageError(`--config: no such file: ${path}`);
  try {
    JSON.parse(readFileSync(path, 'utf-8'));
  } catch (e) {
    throw new UsageError(`--config: cannot parse ${path}: ${(e as Error).message}`);
  }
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
