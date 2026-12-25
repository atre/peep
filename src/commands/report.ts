import { scanDomain } from '../scanners/index.js';
import { mapConcurrent } from '../concurrency.js';
import { computeCorrelation } from '../correlation/matrix.js';
import { buildReport, correlationVerdict, formatReportText, formatReportJson } from '../correlation/scoring.js';
import { collapseRedirectAliases, requireOutDir } from './correlate.js';
import type { CorrelationReport, PeepConfig, ScanResult } from '../types.js';
import { c, formatDuration, getCluster, parsePagesFlag, realErrors, writeOutputFile } from '../utils.js';
import { EXIT_USAGE } from '../cli.js';

export async function cmdReport(
  domains: string[],
  config: PeepConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const outFile = flags.out ? String(flags.out) : null;

  // If domains passed as CLI args, use those instead of fleet config
  const effectiveConfig = domains.length > 0
    ? { ...config, fleet: { ...config.fleet, domains } }
    : config;
  const effectiveDomains = effectiveConfig.fleet.domains;

  if (effectiveDomains.length === 0) {
    console.error('No domains specified. Add domains to .peeprc or pass them as arguments.');
    process.exit(EXIT_USAGE);
  }
  if (outFile) requireOutDir(outFile);

  console.log(`\n${c('bold', 'PEEP Full Fleet Audit')}`);
  console.log(`Scanning ${c('cyan', String(effectiveDomains.length))} domains...\n`);

  const start = Date.now();
  let completed = 0;

  // Honor scan-style flags so the audit sees the same signals a standalone scan
  // would — notably --pages, which populates html.formEndpoints and drives the
  // exact shared-endpoint correlation findings.
  const { pages, pageRoutes, allPages, pagesLimit } = parsePagesFlag(flags);
  const skipWhois = flags['skip-whois'] === true;
  const skipAssets = flags['skip-assets'] === true;
  const only = flags.only ? String(flags.only).split(',') : effectiveConfig.scanning.only;

  const results: ScanResult[] = await mapConcurrent(
    effectiveDomains,
    effectiveConfig.scanning.concurrency,
    async (domain) => {
      const result = await scanDomain(domain, {
        config: effectiveConfig.scanning,
        adultScoreThreshold: effectiveConfig.thresholds.adultScore,
        skipWhois,
        skipAssets,
        only,
        pages,
        pageRoutes,
        allPages,
        pagesLimit,
      });
      completed++;
      const pct = Math.round((completed / effectiveDomains.length) * 100);
      process.stderr.write(`\r  Progress: ${pct}% (${completed}/${effectiveDomains.length})`);
      return result;
    },
  );

  console.error(`\n  Fleet scan: ${formatDuration(Date.now() - start)}\n`);

  // Correlation
  console.error('Computing correlation...');
  // No alias line here: the Per-Site Summary below has one `→ <target> (same site)` row per alias.
  const { kept, aliases } = collapseRedirectAliases(results);
  const { findings, matrix } = computeCorrelation(kept, effectiveConfig.fleet.clusters, { verbose: flags.verbose === true });
  const report = buildReport(kept, findings, matrix, {
    assetsSkipped: skipAssets,
    contentHashSkipped: effectiveConfig.scanning.hashContent === false,
  });

  // Per-site summary
  const summary = perSiteSummaryLines(results, aliases, config.fleet.clusters);
  console.log(`\n${c('bold', summary[0])}`);
  for (const line of summary.slice(1)) console.log(line);

  // Full correlation report
  console.log('');
  console.log(formatReportText(report));

  // Write to file if requested
  if (outFile) {
    const isJson = outFile.endsWith('.json');
    const content = isJson
      ? JSON.stringify({ scans: results, correlation: report, ...(aliases.length > 0 ? { aliases } : {}) }, null, 2)
      : reportFileText(results, aliases, config.fleet.clusters, report);
    const fullPath = writeOutputFile(outFile, content);
    console.log(`\nReport written to ${c('cyan', fullPath)}`);
  }

  // Exit code, with the reason `correlate` prints for the same result
  const verdict = correlationVerdict(report, config.thresholds.correlationWarning);
  if (verdict.exitCode !== 0) {
    console.log(c(verdict.tone, `\n${verdict.line}`));
    process.exit(verdict.exitCode);
  }
}


/** The Per-Site Summary block: heading, rule, then one row per host. A host that redirects to another scanned host is one `→ target (same site)` line. */
export function perSiteSummaryLines(results: ScanResult[], aliases: Array<{ from: string; to: string }>, clusters: Record<string, string[]>): string[] {
  const target = new Map(aliases.map((a) => [a.from, a.to]));
  const lines = ['Per-Site Summary', '-'.repeat(70)];
  for (const r of results) {
    const to = target.get(r.domain);
    if (to === undefined) { lines.push(siteSummaryLine(r, clusters)); continue; }
    const errCount = realErrors(r.errors).length;
    lines.push(`  ${r.domain.padEnd(28)} ${c('dim', `→ ${to} (same site)`)}${errCount > 0 ? ` ${c('yellow', `${errCount}err`)}` : ''}`);
  }
  return lines;
}

/** What `report --out <file>` writes for a non-JSON path: the Per-Site Summary, then the correlation report — the text stdout shows, without colour codes. */
export function reportFileText(results: ScanResult[], aliases: Array<{ from: string; to: string }>, clusters: Record<string, string[]>, report: CorrelationReport): string {
  return [...perSiteSummaryLines(results, aliases, clusters), '', formatReportText(report)].join('\n').replace(/\x1b\[[0-9;]*m/g, '');
}

/** One per-site line of the `report` summary; the number is the adult-content score, labelled as such. */
export function siteSummaryLine(r: ScanResult, clusters: Record<string, string[]>): string {
  const cluster = getCluster(r.domain, clusters) ?? '-';
  const adult = r.content?.isAdult ? c('red', 'ADULT') : c('green', 'CLEAN');
  const score = r.content?.adultScore ?? 0;
  const errCount = realErrors(r.errors).length;
  const ip = r.dns?.a?.[0] ?? '-';
  const indexStatus = r.isNoindex ? c('yellow', 'NOINDEX') : c('green', 'LIVE');
  return (
    `  ${r.domain.padEnd(28)} ${adult.padEnd(20)} ${indexStatus.padEnd(16)} content:${String(score).padStart(3)} ` +
    `IP:${ip.padEnd(16)} cluster:${cluster.padEnd(10)} ` +
    `${errCount > 0 ? c('yellow', `${errCount}err`) : ''}`
  );
}
