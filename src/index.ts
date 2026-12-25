#!/usr/bin/env node

import { parseArgs, printHelp, printVersion, commandHelp, validateCommandFlags, validateInfoFlags, exitCodeFor, EXIT_USAGE } from './cli.js';
import { loadConfig, requireConfigFile } from './config.js';
import { configAdoptionNote } from './config.js';
import { loadFleetFile, adoptFleetPages } from './fleet-config.js';
import { requireFleetFile } from './fleet-config.js';
import { headersFileNotes } from './headers-file.js';
import { cmdScan } from './commands/scan.js';
import { cmdFleet } from './commands/fleet.js';
import { cmdCorrelate } from './commands/correlate.js';
import { cmdClassify } from './commands/classify.js';
import { cmdReport } from './commands/report.js';
import { cmdDiff } from './commands/diff.js';
import { cmdCheck } from './commands/check.js';
import { normalizeDomain, strippedPath, allExplicitHttp } from './utils.js';
import { installDnsOverride } from './resolver.js';

import { validateClusterFlag } from './cli.js';
import { SELECTABLE_SCANNERS } from './scanners/index.js';

async function main(): Promise<void> {
  const { command, domains, flags } = parseArgs(process.argv);
  validateInfoFlags(command, flags);
  validateCommandFlags(command, flags, { positionals: domains, scanners: SELECTABLE_SCANNERS });
  if (flags.config !== undefined) requireConfigFile(flags.config);
  if (flags.fleet !== undefined) requireFleetFile(flags.fleet);
  const fleetFile = loadFleetFile(flags.fleet ? String(flags.fleet) : undefined);
  const config = loadConfig(flags.config ? String(flags.config) : undefined, fleetFile);
  validateClusterFlag(flags, Object.keys(config.fleet.clusters ?? {}));
  // Say which implicit config file the run adopted, as the fleet.yaml pages note does.
  const configNote = configAdoptionNote(command, flags);
  if (configNote) console.error(configNote);

  // fleet.yaml `pages` becomes the default --pages routes for the commands that
  // read --pages, and the run says so on stderr — --pages always wins. `scan`
  // under an --only list without html/seo leaves them out (see adoptFleetPages).
  const fleetPages = adoptFleetPages(command, flags, fleetFile, typeof flags.fleet === 'string' ? flags.fleet : './fleet.yaml');
  if (fleetPages.pages) flags.pages = fleetPages.pages;
  if (fleetPages.note) console.error(fleetPages.note);

  // Normalize all user-supplied domain inputs
  const normalizedDomains = domains.map(normalizeDomain);

  // Honor an explicit http:// target (LAN IP, pre-TLS staging): every scanner
  // fetch uses this scheme instead of assuming https. Only when ALL inputs are
  // explicitly http — mixed-scheme multi-domain scans keep the https default.
  if (domains.length > 0 ? allExplicitHttp(domains) : config.fleet.explicitHttp === true) {
    config.scanning.scheme = 'http';
    console.error('Note: explicit http:// target — scanning over plain HTTP.');
  }

  // --dns <server>: pin the dns scanner's own queries to this server, and give
  // every fetch()/tls.connect()-based scanner (http, tls, robots, assets, ...)
  // the same fallback when the OS resolver disagrees with it. Installed once,
  // for the whole process, regardless of command — see src/resolver.ts for why
  // this is the one fix that makes every scanner resolve through the same path.
  if (typeof flags.dns === 'string' && flags.dns.length > 0) {
    config.scanning.dnsServer = flags.dns;
  }
  installDnsOverride(config.scanning.dnsServer);

  // --lang <xx>: Accept-Language to send. Default (unset) sends none at all —
  // matches Googlebot, avoids skewing a locale-default site toward EN.
  if (typeof flags.lang === 'string' && flags.lang.length > 0) {
    config.scanning.acceptLanguage = flags.lang;
  }

  // --host <domain>: TLS SNI + HTTP Host header override — the scan still
  // connects to the literal target URL/domain, only what's presented as
  // SNI/Host changes. Independent of the explicit http:// skip logic above:
  // usable on a normal https scan (e.g. a preview URL scanned as if it were
  // the real production domain).
  if (typeof flags.host === 'string' && flags.host.length > 0) {
    config.scanning.hostOverride = flags.host;
  }

  // Missing, unreadable or without a rule: a UsageError before any scan.
  if (flags['headers-file'] !== undefined) for (const note of headersFileNotes(flags['headers-file'])) console.error(note);
  // --headers-file <path>: a _headers file whose rules are overlaid on the fetched response headers.
  if (typeof flags['headers-file'] === 'string' && flags['headers-file'].length > 0) {
    config.scanning.headersFile = flags['headers-file'];
  }

  // Warn when a path/query/fragment is silently dropped — peep audits the apex
  // only, so scanning "example.com/de" would otherwise return apex data mislabeled
  // as a /de audit. (stderr, so JSON output on stdout stays clean.)
  if (command !== 'diff') { // diff's positionals are files, not domains
    domains.forEach((raw, i) => {
      const path = strippedPath(raw);
      if (path) {
        console.error(
          `Note: "${raw}" includes a path ("${path}") — peep scans the apex ${normalizedDomains[i]}. ` +
          `To audit that route, pass it via --pages ${path}.`,
        );
      }
    });
  }

  if (flags.help === true) {
    const h = commandHelp(command);
    if (h) {
      console.log(h);
      process.exit(0);
    }
  }

  switch (command) {
    case 'scan':
      if (normalizedDomains.length === 0) {
        console.error('Usage: peep scan <domain> [domain...]\n');
        process.exit(EXIT_USAGE);
      }
      await cmdScan(normalizedDomains, config, flags);
      break;

    case 'fleet':
      await cmdFleet(config, flags, normalizedDomains);
      break;

    case 'correlate':
      await cmdCorrelate(normalizedDomains, config, flags);
      break;

    case 'classify':
      await cmdClassify(normalizedDomains, config, flags);
      break;

    case 'report':
      await cmdReport(normalizedDomains, config, flags);
      break;

    case 'diff':
      // Positionals as parsed (flag values already consumed) — the old
      // argv filter would have taken `-o report.json`'s value as a file.
      await cmdDiff(domains[0] ?? '', domains[1] ?? '', flags);
      break;

    case 'check':
      if (normalizedDomains.length === 0) {
        console.error(`${commandHelp('check')}\n`);
        process.exit(EXIT_USAGE);
      }
      await cmdCheck(normalizedDomains[0], config, flags);
      break;

    case 'version':
      printVersion();
      break;

    case 'help':
    default:
      printHelp();
      break;
  }
}

main().catch((err) => {
  console.error(`Fatal: ${err.message}`);
  process.exit(exitCodeFor(err));
});
