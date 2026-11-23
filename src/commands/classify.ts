import { scanDomain } from '../scanners/index.js';
import { mapConcurrent } from '../concurrency.js';
import type { PeepConfig, OutputFormat } from '../types.js';
import { c, severityColor, getCluster, writeOutputFile, isAdultCluster, describeHttpStatus, isErrorStatus } from '../utils.js';
import { collapseRedirectAliases } from './correlate.js';
import { EXIT_USAGE } from '../cli.js';

export async function cmdClassify(
  domains: string[],
  config: PeepConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const format = (flags.format as OutputFormat) || 'text';
  const outFile = flags.out ? String(flags.out) : null;
  const targetDomains = domains.length > 0 ? domains : config.fleet.domains;

  if (targetDomains.length === 0) {
    console.error('No domains specified. Pass domains as arguments or configure .peeprc');
    process.exit(EXIT_USAGE);
  }

  if (format === 'text') {
    console.log(`\nClassifying ${c('cyan', String(targetDomains.length))} domain(s)...\n`);
  }

  const results = await mapConcurrent(targetDomains, config.scanning.concurrency, async (domain) => {
    return scanDomain(domain, {
      config: config.scanning,
      skipWhois: true,
      skipAssets: true,
      only: ['http', 'content', 'analytics'],
    });
  });

  // A host that redirects to another scanned host (www → apex) is the same site.
  const aliasOf = new Map(collapseRedirectAliases(results).aliases.map((a) => [a.from, a.to]));

  // classify only has a structured (JSON) serialization, used for both --out and -j
  const output = results.map((r) => ({
    domain: r.domain,
    // A site that never answered is not "CLEAN, score 0" — flag it so JSON
    // consumers don't treat an outage as a clean verdict.
    classified: r.content != null,
    error: r.content ? null : (r.errors.find((e) => e.scanner === 'http')?.error
      ?? (isErrorStatus(r.http?.statusCode) ? `HTTP ${r.http!.statusCode}` : 'no HTML body')),
    isAdult: r.content?.isAdult ?? false,
    adultScore: r.content?.adultScore ?? 0,
    signals: r.content?.signals ?? [],
    affiliateLinks: r.content?.affiliateLinks ?? [],
    adNetworks: r.content?.adNetworks ?? [],
    cluster: getCluster(r.domain, config.fleet.clusters),
    ...(aliasOf.has(r.domain) ? { aliasOf: aliasOf.get(r.domain) } : {}),
  }));

  if (outFile) {
    if (!outFile.endsWith('.json')) {
      console.error(`Note: 'peep classify --out' writes JSON; ${outFile} will contain JSON.`);
    }
    const full = writeOutputFile(outFile, JSON.stringify(output, null, 2));
    console.error(`\nClassification written to ${c('cyan', full)}`);
  }

  // Violation count is needed for the exit code in every format, so compute it
  // before the JSON early-return — `-j` used to always exit 0, silently
  // passing any CI gate built on `peep classify`.
  const violationDomains = output.filter((o) => {
    const cluster = o.cluster;
    return cluster != null && !isAdultCluster(cluster) && o.isAdult;
  });

  if (format === 'json') {
    console.log(JSON.stringify(output, null, 2));
    if (violationDomains.length > 0) process.exit(2);
    return;
  }

  // Text output
  let violations = 0;

  for (const r of results) {
    const cls = r.content;
    if (!cls) {
      // Say why — "SCAN FAILED" alone hides an outage behind a scanner shrug.
      const httpErr = r.errors.find((e) => e.scanner === 'http')?.error;
      const status = r.http?.statusCode;
      const why = httpErr ? httpErr : isErrorStatus(status) ? `HTTP ${status} — ${describeHttpStatus(status)}` : 'no HTML body';
      console.log(`  ${r.domain.padEnd(30)} ${c('yellow', 'NOT CLASSIFIED')} ${c('dim', `(${why})`)}`);
      continue;
    }

    const cluster = getCluster(r.domain, config.fleet.clusters);
    const isCleanCluster = cluster && !isAdultCluster(cluster);
    const label = cls.isAdult ? c('red', 'ADULT') : c('green', 'CLEAN');
    const scoreStr = `score: ${cls.adultScore}`;
    const clusterStr = cluster ? c('gray', `[${cluster}]`) : '';

    // Flag violations: adult content on clean cluster
    const violation = isCleanCluster && cls.isAdult;
    const sameSiteAs = aliasOf.get(r.domain);
    if (sameSiteAs !== undefined && !violation) {
      // One site, one verdict. A violation is never folded.
      console.log(`  ${r.domain.padEnd(30)} ${c('dim', `→ ${sameSiteAs} (same site)`)}`);
      continue;
    }
    if (violation) violations++;

    const prefix = violation ? c('red', 'VIOLATION ') : '  ';
    console.log(`${prefix}${r.domain.padEnd(30)} ${label} (${scoreStr}) ${clusterStr}`);

    // Show signals: all (top 5) for adult/violations; the top 3 for CLEAN too,
    // so a reader can see *what* scored without re-running `scan`.
    const shown = cls.isAdult || violation ? 5 : 3;
    if (cls.signals.length > 0) {
      for (const s of cls.signals.slice(0, shown)) {
        const col = severityColor(s.severity);
        console.log(`    ${c(col, `[${s.severity}]`)} ${s.type}: ${s.value}${s.location ? c('dim', ` — ${s.location}`) : ''}`);
      }
      if (cls.signals.length > shown) {
        console.log(`    ${c('dim', `... +${cls.signals.length - shown} more signal(s)`)}`);
      }
    }

    // Show adult affiliates/ads on any site
    const adultAff = cls.affiliateLinks.filter((a) => a.isAdult);
    if (adultAff.length > 0 && isCleanCluster) {
      console.log(`    ${c('red', 'Adult affiliates:')} ${adultAff.map((a) => a.network).join(', ')}`);
    }
    const adultAds = cls.adNetworks.filter((a) => a.isAdult);
    if (adultAds.length > 0 && isCleanCluster) {
      console.log(`    ${c('red', 'Adult ad networks:')} ${adultAds.map((a) => a.name).join(', ')}`);
    }
  }

  console.log('');
  if (violations > 0) {
    console.log(c('red', `${violations} violation(s): adult content detected on clean-cluster sites`));
    process.exit(2);
  } else {
    console.log(c('green', 'No cross-cluster violations detected'));
  }
}

