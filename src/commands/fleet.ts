import { scanDomain, type ScanOptions } from '../scanners/index.js';
import { mapConcurrent } from '../concurrency.js';
import { evaluateCheck, buildCheckGateOptions } from './check.js';
import { rollupFindings, checkFindings } from '../findings.js';
import type { PeepConfig, ScanResult, OutputFormat, Finding } from '../types.js';
import { c, formatDuration, getCluster, resolveScanningConfig, isAdultCluster, describeHttpStatus, isErrorStatus, emailAuthChecks, parsePagesFlag, classifyCheckFailure, isFetchFailedFailure, realErrors, hasNoRegistrableDomain, type EmailAuthCheck } from '../utils.js';

/**
 * Fleet-wide gate result: `evaluateCheck()` run per domain (same gate as
 * `check`, same flags via `buildCheckGateOptions`), so the fleet's failure
 * list is the natural rollup input — see `rollupCheckFailures()`.
 */
export interface FleetCheckResult {
  domain: string;
  passed: boolean;
  failures: string[];
  notes: string[];
}

export interface FailureRollupEntry {
  /** Route the check fired on (e.g. `/contact/`), or null for a site-level check. */
  route: string | null;
  /** Check name, e.g. `"DMARC missing"` or `"Title"`. */
  name: string;
  count: number;
  totalDomains: number;
  domains: string[];
  /** Subset of `domains` whose failure was a failed fetch (file unknown), not a
   *  confirmed miss. Omitted when none (since 0.6.1). */
  fetchFailed?: string[];
}

/**
 * Group per-domain check failures by check name (+ route, for per-page SEO
 * checks) so the same failure recurring across a fleet prints once instead
 * of once per domain — "same check fails on 6/10 domains: DMARC missing".
 * Returns entries sorted by count desc (most-shared first); a failure unique
 * to one domain still gets its own entry (count 1) so nothing is dropped —
 * callers decide how to render the count-1 tail.
 */
/** Fold each domain's deploy-gate failures into its `findings` so the rollup sees them. */
export function attachCheckFindings(results: ScanResult[], checkResults: FleetCheckResult[]): void {
  for (const cr of checkResults) {
    if (cr.failures.length === 0) continue;
    const r = results.find((x) => x.domain === cr.domain);
    if (r) r.findings = [...(r.findings ?? []), ...checkFindings(r, cr.failures)];
  }
}

export function rollupCheckFailures(results: FleetCheckResult[]): FailureRollupEntry[] {
  const totalDomains = results.length;
  const byKey = new Map<string, { route: string | null; name: string; domains: string[]; fetchFailed: string[] }>();

  for (const r of results) {
    const seenInDomain = new Set<string>();
    for (const failure of r.failures) {
      const { route, name } = classifyCheckFailure(failure);
      const key = route ? `${route}\0${name}` : name;
      if (seenInDomain.has(key)) continue; // one domain counts once per check, even if it fired twice
      seenInDomain.add(key);
      let entry = byKey.get(key);
      if (!entry) {
        entry = { route, name, domains: [], fetchFailed: [] };
        byKey.set(key, entry);
      }
      entry.domains.push(r.domain);
      if (isFetchFailedFailure(failure)) entry.fetchFailed.push(r.domain);
    }
  }

  return [...byKey.values()]
    .map((e) => ({
      route: e.route, name: e.name, count: e.domains.length, totalDomains, domains: e.domains,
      ...(e.fetchFailed.length > 0 ? { fetchFailed: e.fetchFailed } : {}),
    }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

/** Render one rollup entry as the "same check fails on N/10 domains" line (or
 *  its route-scoped form, `/contact/: Title on 4/10 domains`). */
export function formatRollupLine(e: FailureRollupEntry): string {
  const name = rollupDisplayName(e);
  return e.route
    ? `${e.route}: ${name} on ${e.count}/${e.totalDomains} domains`
    : `same check fails on ${e.count}/${e.totalDomains} domains: ${name}`;
}

/** The entry's name as shown: the stable name (`security.txt missing`) unless some
 *  of its domains only failed to fetch the file — then it says so instead of "missing". */
export function rollupDisplayName(e: FailureRollupEntry): string {
  const failed = e.fetchFailed?.length ?? 0;
  if (failed === 0) return e.name;
  const base = e.name.replace(/ missing$/, '');
  if (failed === e.count) return `${base} not evaluated (fetch failed)`;
  return `${e.name} (fetch failed on ${failed} of ${e.count}, unknown)`;
}

/**
 * Top-level JSON shape for `fleet`: additive `findings[]` — the fleet-rollup
 * form of `rollupFindings()` — alongside the existing `results`/`check` keys,
 * so a generic consumer reads one `findings[]` regardless of which command
 * produced the JSON (see `scanEnvelope` in commands/scan.ts).
 */
export function fleetEnvelope(
  results: ScanResult[],
  check: { results: FleetCheckResult[]; rollup: FailureRollupEntry[] },
): { results: ScanResult[]; check: { results: FleetCheckResult[]; rollup: FailureRollupEntry[] }; findings: Finding[] } {
  return { results, check, findings: rollupFindings(results) };
}

/**
 * Build the per-domain ScanOptions (minus `config`, which needs the resolved
 * scanning config) that `cmdFleet` passes to every `scanDomain` call. Pulled
 * out so the flag wiring — notably --pages/--page-routes — is unit-testable
 * without a network-touching fleet scan: `correlate` scans via cmdFleet, so a
 * flag dropped here silently starves html.formEndpoints fleet-wide (only
 * homepage markup gets scanned), which in turn means shared-form-endpoint /
 * fleet-wide-form-endpoint correlation findings never fire.
 */
export function buildFleetScanOptions(
  config: PeepConfig,
  flags: Record<string, string | boolean>,
): Omit<ScanOptions, 'config'> {
  const { pages, pageRoutes, allPages, pagesLimit } = parsePagesFlag(flags);
  return {
    adultScoreThreshold: config.thresholds.adultScore,
    skipWhois: flags['skip-whois'] === true,
    skipAssets: flags['skip-assets'] === true,
    only: flags.only ? String(flags.only).split(',') : config.scanning.only,
    pages,
    pageRoutes,
    allPages,
    pagesLimit,
    expectHreflang: buildCheckGateOptions(flags).expectHreflang,
  };
}

export function resolveFleetDomains(config: PeepConfig, positional: string[]): string[] { return positional.length > 0 ? positional : config.fleet.domains; }

export async function cmdFleet(
  config: PeepConfig,
  flags: Record<string, string | boolean>,
  positional: string[] = [],
): Promise<ScanResult[]> {
  const format = (flags.format as OutputFormat) || 'text';
  const domains = resolveFleetDomains(config, positional);
  const scanConfig = resolveScanningConfig(flags, config.scanning);
  const quiet = flags.quiet === true || flags.brief === true; // --brief implies -q: summary blocks only
  const verbose = flags.verbose === true;
  const fleetScanOptions = buildFleetScanOptions(config, flags);
  // Same deploy-gate `check` runs per domain, reusing its flag parsing
  // (--min-score, --require-security-txt, --min-seo, --require-seo,
  // --require-email-auth, --expect/--prelaunch, --cluster, ...) so `fleet`
  // gets check-style failures for free and they roll up below.
  const gateOpts = buildCheckGateOptions(flags);

  if (domains.length === 0) {
    console.error('No domains specified. Add domains to .peeprc or pass them as arguments.');
    process.exit(1);
  }

  if (format === 'text' && !quiet) {
    console.error(`\nScanning fleet: ${c('cyan', String(domains.length))} domains (concurrency: ${config.scanning.concurrency})\n`);
  }

  let completed = 0;
  const start = Date.now();

  // For large fleets, add per-domain delay to avoid WHOIS/DNS rate limits
  const delayOpts = domains.length > 5 ? { delayMs: 200, jitterMs: 300 } : undefined;

  const results = await mapConcurrent(domains, config.scanning.concurrency, async (domain) => {
    const result = await scanDomain(domain, {
      config: scanConfig,
      ...fleetScanOptions,
    });

    completed++;
    if (format === 'text' && !quiet) {
      const pct = Math.round((completed / domains.length) * 100);
      const errStr = realErrors(result.errors).length > 0 ? c('yellow', ` (${realErrors(result.errors).length} err)`) : '';
      const adultStr = result.content?.isAdult ? c('red', ' [ADULT]') : '';
      const noindexStr = result.isNoindex ? c('yellow', ' [NOINDEX]') : '';
      const downStr = isErrorStatus(result.http?.statusCode) ? c('red', ` [HTTP ${result.http!.statusCode}]`) : '';
      console.error(`  [${String(pct).padStart(3)}%] ${domain.padEnd(30)} ${formatDuration(result.duration)}${errStr}${adultStr}${noindexStr}${downStr}`);
    }

    return result;
  }, delayOpts);

  const totalTime = Date.now() - start;

  const checkResults: FleetCheckResult[] = results.map((r) => {
    const { failures, notes } = evaluateCheck(r.domain, r, config.fleet.clusters, gateOpts);
    return { domain: r.domain, passed: failures.length === 0, failures, notes };
  });
  attachCheckFindings(results, checkResults);
  const rollup = rollupCheckFailures(checkResults);

  if (format === 'text') {
    if (!quiet) {
      console.error(`\nFleet scan complete: ${domains.length} domains in ${formatDuration(totalTime)}`);
    }
    const errCount = results.reduce((sum, r) => sum + realErrors(r.errors).length, 0);
    if (errCount > 0) console.error(`  ${c('yellow', `${errCount} total errors across fleet`)}`);

    const adultOnClean = results.filter((r) => {
      if (!r.content?.isAdult) return false;
      const cluster = getCluster(r.domain, config.fleet.clusters);
      return cluster && !isAdultCluster(cluster);
    });
    if (adultOnClean.length > 0) {
      console.error(`  ${c('red', `${adultOnClean.length} clean-cluster sites with adult content!`)}`);
    }

    const downSites = results.filter((r) => isErrorStatus(r.http?.statusCode));
    if (downSites.length > 0) {
      const label = quiet ? '' : '  ';
      console.error(`${label}${c('red', `${downSites.length} site(s) returning an error status:`)}`);
      for (const r of downSites) {
        const code = r.http!.statusCode;
        console.error(`    ${r.domain.padEnd(30)} HTTP ${code} — ${describeHttpStatus(code)}`);
      }
    }

    // Email posture: a fleet-level list of spoofable domains (no SPF/DMARC or
    // DMARC p=none) — the same fact per-domain in `scan`, rolled up here.
    const spoofable = results
      .map((r) => ({ domain: r.domain, checks: emailAuthChecks(r.dns, hasNoRegistrableDomain(r)) }))
      .filter((x): x is { domain: string; checks: EmailAuthCheck[] } => !!x.checks && x.checks.some((ch) => ch.rating !== 'good' && ch.rating !== 'info'));
    if (spoofable.length > 0) {
      const label = quiet ? '' : '  ';
      console.error(`${label}${c('yellow', `${spoofable.length} site(s) with weak or missing email authentication (spoofable):`)}`);
      for (const x of spoofable) {
        const why = x.checks.filter((ch) => ch.rating !== 'good' && ch.rating !== 'info').map((ch) => `${ch.name} ${ch.rating === 'missing' ? 'missing' : ch.value}`).join(', ');
        console.error(`    ${x.domain.padEnd(30)} ${why}`);
      }
    }

    const noindexSites = results.filter((r) => r.isNoindex);
    if (noindexSites.length > 0) {
      const label = quiet ? '' : '  ';
      console.error(`${label}${c('yellow', `${noindexSites.length} site(s) still NOINDEX (placeholder/staging):`)}`);
      for (const r of noindexSites) {
        console.error(`    ${r.domain}`);
      }
    }

    // Deploy-gate rollup: the same `check` failure recurring across domains
    // prints once ("same check fails on 6/10 domains: DMARC missing")
    // instead of once per domain — see rollupCheckFailures(). Full per-domain
    // detail is still one flag away: -v here, or always in --format json.
    const shared = rollup.filter((e) => e.count >= 2);
    const unique = rollup.filter((e) => e.count === 1);
    const label = quiet ? '' : '  ';
    if (shared.length > 0) {
      console.error(`${label}${c('red', `${shared.length} deploy-gate check(s) failing across multiple domains:`)}`);
      for (const e of shared) {
        console.error(`    ${formatRollupLine(e)}`);
      }
    }
    if (unique.length > 0) {
      console.error(`${label}${c('yellow', `${unique.length} domain-specific deploy-gate failure(s):`)}`);
      for (const e of unique) {
        console.error(`    ${e.domains[0].padEnd(30)} ${e.route ? `${e.route}: ${rollupDisplayName(e)}` : rollupDisplayName(e)}`);
      }
    }
    if (verbose && checkResults.some((cr) => cr.failures.length > 0)) {
      console.error(`${label}${c('dim', 'Per-domain deploy-gate detail (-v):')}`);
      for (const cr of checkResults) {
        if (cr.failures.length === 0) continue;
        console.error(`    ${c('cyan', cr.domain)}`);
        for (const f of cr.failures) console.error(`      ${c('red', '✗')} ${f}`);
      }
    }
  } else if (format === 'json') {
    console.log(JSON.stringify(fleetEnvelope(results, { results: checkResults, rollup }), null, 2));
  }

  return results;
}

