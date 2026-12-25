import { exitAfterFlush } from '../flush.js';
import { scanDomain } from '../scanners/index.js';
import { mapConcurrent } from '../concurrency.js';
import type { PeepConfig, OutputFormat } from '../types.js';
import { c, severityColor, getCluster, writeOutputFile, isAdultCluster, describeHttpStatus, isErrorStatus } from '../utils.js';
import { aliasLabel, collapseRedirectAliases, requireOutDir } from './correlate.js';
import { EXIT_USAGE } from '../cli.js';

/** True when a site's content breaks its cluster's class. With clusters configured, a site in no
 *  cluster counts as clean — the rule of `computeCorrelation`: the half-configured site is where an
 *  adult leak goes unseen. With no cluster configured at all, nothing is checked. */
export function isClusterViolation(cluster: string | null, isAdult: boolean, clustersConfigured: boolean): boolean {
  return clustersConfigured && !isAdultCluster(cluster) && isAdult;
}

/** The closing line of `classify` text output. */
export function classifyVerdictLine(violations: number, clustersConfigured: boolean): string {
  if (!clustersConfigured) return 'No clusters configured — violation check not run';
  return violations > 0
    ? `${violations} violation(s): adult content detected on clean-cluster sites`
    : 'No cross-cluster violations detected';
}

/** What stands in brackets after CLEAN / ADULT: the number, what it measures and the threshold it is judged against. */
export function classifyScoreLabel(adultScore: number, threshold: number): string {
  return `adult score ${adultScore}, threshold ${threshold}`;
}

/** A site of an adult* cluster that scores exactly 0 is the other half-configured case. Null when there is nothing to say. */
export function adultZeroWarning(cluster: string | null, adultScore: number): string | null {
  return isAdultCluster(cluster) && adultScore === 0
    ? 'adult cluster site scores 0 — scan blocked, age gate, or wrong cluster?'
    : null;
}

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
  if (outFile) requireOutDir(outFile);
  const clustersConfigured = Object.keys(config.fleet.clusters).length > 0;

  if (format === 'text') {
    console.log(`\nClassifying ${c('cyan', String(targetDomains.length))} domain(s)...\n`);
  }

  const results = await mapConcurrent(targetDomains, config.scanning.concurrency, async (domain) => {
    return scanDomain(domain, {
      config: config.scanning,
      adultScoreThreshold: config.thresholds.adultScore,
      skipWhois: true,
      skipAssets: true,
      only: ['http', 'html', 'content', 'analytics'], // html: the canonical names a preview host's site
    });
  });

  // A host that redirects to another scanned host (www → apex), or names it as canonical, is the same site.
  const aliasOf = new Map(collapseRedirectAliases(results, config.fleet.clusters).aliases.map((a) => [a.from, a]));
  const zeroWarning = (r: (typeof results)[number]): string | null =>
    r.content && !aliasOf.has(r.domain) ? adultZeroWarning(getCluster(r.domain, config.fleet.clusters), r.content.adultScore) : null;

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
    ...(aliasOf.has(r.domain) ? { aliasOf: aliasOf.get(r.domain)!.to } : {}),
    ...(aliasOf.get(r.domain)?.via ? { aliasVia: aliasOf.get(r.domain)!.via } : {}),
    ...(zeroWarning(r) ? { warning: zeroWarning(r) } : {}),
    // Without clusters no row is judged: say so, or `-j` reads as "checked, no violation".
    ...(clustersConfigured ? {} : { violationCheckRun: false }),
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
  const violationDomains = output.filter((o) => isClusterViolation(o.cluster, o.isAdult, clustersConfigured));

  if (format === 'json') {
    console.log(JSON.stringify(output, null, 2));
    if (violationDomains.length > 0) await exitAfterFlush(2);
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
    const isCleanCluster = clustersConfigured && !isAdultCluster(cluster);
    const label = cls.isAdult ? c('red', 'ADULT') : c('green', 'CLEAN');
    const scoreStr = classifyScoreLabel(cls.adultScore, config.thresholds.adultScore);
    const clusterStr = cluster ? c('gray', `[${cluster}]`) : clustersConfigured ? c('gray', '[unclustered]') : '';

    // Flag violations: adult content on a clean-class site (a site in no cluster counts as clean)
    const violation = isClusterViolation(cluster, cls.isAdult, clustersConfigured);
    const sameSiteAs = aliasOf.get(r.domain);
    if (sameSiteAs !== undefined && !violation) {
      // One site, one verdict. A violation is never folded.
      console.log(`  ${r.domain.padEnd(30)} ${c('dim', `→ ${sameSiteAs.to} (${aliasLabel(sameSiteAs)})`)}`);
      continue;
    }
    if (violation) violations++;

    const prefix = violation ? c('red', 'VIOLATION ') : '  ';
    console.log(`${prefix}${r.domain.padEnd(30)} ${label} (${scoreStr}) ${clusterStr}`);
    const warning = zeroWarning(r);
    if (warning) console.log(`    ${c('yellow', `⚠ ${warning}`)}`);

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
  const verdictLine = classifyVerdictLine(violations, clustersConfigured);
  if (violations > 0) {
    console.log(c('red', verdictLine));
    await exitAfterFlush(2);
  } else {
    console.log(c(clustersConfigured ? 'green' : 'yellow', verdictLine));
  }
}

