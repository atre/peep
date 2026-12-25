import { cmdFleet } from './fleet.js';
import { computeCorrelation, type CorrelationOptions } from '../correlation/matrix.js';
import { existsSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { buildReport, correlationVerdict, formatReportText, formatReportJson } from '../correlation/scoring.js';
import type { PeepConfig, OutputFormat, ScanResult } from '../types.js';
import { c, resolveScanningConfig, writeOutputFile } from '../utils.js';
import { UsageError } from '../cli.js';

/** `--out` must point into an existing directory. Checked before the scan, so a mistyped path does not cost a full fleet scan. */
export function requireOutDir(outFile: string): void {
  const dir = dirname(resolve(process.cwd(), outFile));
  if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new UsageError(`--out: no such directory: ${dir}`);
}

/** Drop results whose final URL lands on another scanned host (e.g. www → apex): same site, not a pair. */
export function collapseRedirectAliases(results: ScanResult[]): { kept: ScanResult[]; aliases: Array<{ from: string; to: string }> } {
  const scanned = new Set(results.map((r) => r.domain));
  const kept: ScanResult[] = [];
  const aliases: Array<{ from: string; to: string }> = [];
  for (const r of results) {
    let host: string | null = null;
    try { host = new URL(r.http?.finalUrl ?? '').host.toLowerCase(); } catch { /* no final URL */ }
    if (host && host !== r.domain && scanned.has(host)) aliases.push({ from: r.domain, to: host });
    else kept.push(r);
  }
  return { kept, aliases };
}

/** One site, one row: drop a redirect alias from a per-domain list when the host it lands on is in the same list. An alias whose target is not listed stays. */
export function foldAliases<T extends { domain: string }>(rows: T[], aliases: Array<{ from: string; to: string }>): T[] {
  const target = new Map(aliases.map((a) => [a.from, a.to]));
  const present = new Set(rows.map((r) => r.domain));
  return rows.filter((r) => {
    const to = target.get(r.domain);
    return to === undefined || !present.has(to);
  });
}

export async function cmdCorrelate(
  domains: string[],
  config: PeepConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const format = (flags.format as OutputFormat) || 'text';
  const outFile = flags.out ? String(flags.out) : null;
  if (outFile) requireOutDir(outFile);

  // If domains passed as CLI args, use those instead of fleet config
  const effectiveConfig = domains.length > 0
    ? { ...config, fleet: { ...config.fleet, domains } }
    : config;

  // First, scan the entire fleet (show progress in text mode, suppress for JSON)
  const fleetFlags: Record<string, string | boolean> = { ...flags, format: format === 'json' ? 'text' : format };
  // `--brief` is a red-only mode of scan / check / fleet. correlate has none and its help
  // does not list the flag, so it must not quiet the fleet scan underneath (`-q` does that).
  delete fleetFlags.brief;
  const results = await cmdFleet(effectiveConfig, fleetFlags);

  if (format === 'text') {
    console.log(`\n${c('bold', 'Computing cross-site correlation...')}\n`);
  }

  // Compute correlation
  const corrOpts: CorrelationOptions = { verbose: flags.verbose === true };
  // No alias line here: the fleet scan above already printed `<from> → <to> (same site, counted once)`.
  const { kept } = collapseRedirectAliases(results);
  const { findings, matrix } = computeCorrelation(kept, effectiveConfig.fleet.clusters, corrOpts);
  const report = buildReport(kept, findings, matrix, {
    assetsSkipped: flags['skip-assets'] === true,
    contentHashSkipped: resolveScanningConfig(flags, effectiveConfig.scanning).hashContent === false,
  });

  if (outFile) {
    // .json → JSON report; any other extension → the human-readable text report
    const content = outFile.endsWith('.json') ? formatReportJson(report) : formatReportText(report);
    const full = writeOutputFile(outFile, content);
    console.error(`\nReport written to ${c('cyan', full)}`); // stderr keeps JSON stdout clean
  }

  const verdict = correlationVerdict(report, config.thresholds.correlationWarning);
  if (format === 'json') {
    console.log(formatReportJson(report));
  } else {
    console.log(formatReportText(report));
    console.log(c(verdict.tone, `\n${verdict.line}`) + (verdict.caveat ? c('yellow', verdict.caveat) : ''));
  }

  // Gate outside the format branch: JSON is what CI consumes, so it must exit
  // non-zero too. Previously `-j` always exited 0, silently passing any gate.
  if (verdict.exitCode !== 0) process.exit(verdict.exitCode);
}
