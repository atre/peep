import { readFileSync } from 'node:fs';

/** The version of this peep, from its package.json: one level up from `dist/`, two from a test build. */
export const PEEP_VERSION: string = (() => {
  for (const path of ['../package.json', '../../package.json']) {
    try {
      const pkg = JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf-8')) as { name?: string; version?: string };
      if (pkg.name === 'peep' && pkg.version) return pkg.version;
    } catch { /* not there: try the next one */ }
  }
  return '0.0.0';
})();
