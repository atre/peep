import { scanDomain, type ScanOptions } from '../scanners/index.js';
import { mapConcurrent } from '../concurrency.js';
import { evaluateCheck, buildCheckGateOptions, gateHintFlags, isPageCount, findingContext } from './check.js';
import { rollupFindings, withCheckFindings, gateFailureKey, type FindingContext } from '../findings.js';
import { collapseRedirectAliases, foldAliases, aliasLabel } from './correlate.js';
import type { PeepConfig, ScanResult, OutputFormat, Finding } from '../types.js';
import { c, formatDuration, resolveScanningConfig, describeHttpStatus, isErrorStatus, emailAuthChecks, parsePagesFlag, isFetchFailedFailure, realErrors, hasNoRegistrableDomain, type EmailAuthCheck } from '../utils.js';
import { EXIT_USAGE } from '../cli.js';
import { exitAfterFlush } from '../flush.js';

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
/** Fold each domain's deploy-gate failures into its `findings` so the rollup sees them, one entry per fact. */
export function attachCheckFindings(results: ScanResult[], checkResults: FleetCheckResult[], gateFlags = '', contextOf: (domain: string) => FindingContext = () => ({ cluster: null })): void {
  for (const cr of checkResults) {
    const r = results.find((x) => x.domain === cr.domain);
    if (r) r.findings = withCheckFindings(r, cr.failures, contextOf(r.domain), gateFlags);
  }
}

export function rollupCheckFailures(results: FleetCheckResult[], aliases: Array<{ from: string; to: string }> = []): FailureRollupEntry[] {
  // A host that redirects to another scanned host is the same site: it leaves the
  // denominator, and a failure it shares with that site counts once.
  const scanned = new Set(results.map((r) => r.domain));
  const siteOf = new Map(aliases.filter((a) => scanned.has(a.to)).map((a) => [a.from, a.to]));
  const totalDomains = results.filter((r) => !siteOf.has(r.domain)).length;
  const ordered = [...results.filter((r) => !siteOf.has(r.domain)), ...results.filter((r) => siteOf.has(r.domain))];
  const byKey = new Map<string, { route: string | null; name: string; domains: string[]; fetchFailed: string[] }>();
  const seenOnSite = new Set<string>();

  for (const r of ordered) {
    const site = siteOf.get(r.domain) ?? r.domain;
    for (const failure of r.failures) {
      const { route, name } = gateFailureKey(failure);
      const key = route ? `${route}\0${name}` : name;
      if (seenOnSite.has(`${site}\n${key}`)) continue; // one site counts once per check, even if it fired twice or on its alias too
      seenOnSite.add(`${site}\n${key}`);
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

/**
 * Per-domain failure lists for the `-v` detail, folded like the rollup: a host
 * that redirects to another scanned host lists only the failures its site does
 * not list (same route and check), and drops out when none are left. `site` is
 * the host an alias row belongs to, null for a site's own row. Passing rows are left out.
 */
export function foldCheckDetail(
  results: FleetCheckResult[],
  aliases: Array<{ from: string; to: string }> = [],
): Array<{ domain: string; site: string | null; failures: string[] }> {
  const byDomain = new Map(results.map((r) => [r.domain, r]));
  const siteOf = new Map(aliases.filter((a) => byDomain.has(a.to)).map((a) => [a.from, a.to]));
  const keyOf = (failure: string): string => {
    const { route, name } = gateFailureKey(failure);
    return route ? `${route}\0${name}` : name;
  };
  const out: Array<{ domain: string; site: string | null; failures: string[] }> = [];
  for (const r of results) {
    const site = siteOf.get(r.domain) ?? null;
    const siteKeys = site ? new Set(byDomain.get(site)!.failures.map(keyOf)) : null;
    const failures = siteKeys ? r.failures.filter((f) => !siteKeys.has(keyOf(f))) : r.failures;
    if (failures.length > 0) out.push({ domain: r.domain, site, failures });
  }
  return out;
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
  aliases: Array<{ from: string; to: string }> = [],
): { results: ScanResult[]; check: { results: FleetCheckResult[]; rollup: FailureRollupEntry[] }; findings: Finding[]; aliases?: Array<{ from: string; to: string }> } {
  return { results, check, findings: rollupFindings(results, aliases), ...(aliases.length > 0 ? { aliases } : {}) };
}

/** Sites with weak or missing email authentication, one row per site: a redirect alias is dropped when the host it lands on is listed too. */
export function spoofableSites(results: ScanResult[], aliases: Array<{ from: string; to: string }> = []): Array<{ domain: string; why: string }> {
  const rows = results
    .map((r) => ({ domain: r.domain, checks: emailAuthChecks(r.dns, hasNoRegistrableDomain(r)) }))
    .filter((x): x is { domain: string; checks: EmailAuthCheck[] } => !!x.checks && x.checks.some((ch) => ch.rating !== 'good' && ch.rating !== 'info'))
    .map((x) => ({
      domain: x.domain,
      why: x.checks.filter((ch) => ch.rating !== 'good' && ch.rating !== 'info').map((ch) => `${ch.name} ${ch.rating === 'missing' ? 'missing' : ch.value}`).join(', '),
    }));
  return foldAliases(rows, aliases);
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

/**
 * Why `fleet --gate` exits 1, or null when it passes. A failure an alias shares with its site counts
 * once. A failed scanner is a gate failure like any other and is named apart. Read from the gate
 * results only, so the exit code and `check.results` cannot disagree.
 */
export function fleetGateReason(
  results: FleetCheckResult[],
  aliases: Array<{ from: string; to: string }> = [],
): string | null {
  const rows = foldCheckDetail(results, aliases);
  const isScanner = (f: string): boolean => f.startsWith('Critical scanner error [');
  const sites = (pick: (f: string) => boolean): number => new Set(rows.filter((r) => r.failures.some(pick)).map((r) => r.site ?? r.domain)).size;
  const gates = sites((f) => !isScanner(f));
  const scanners = sites(isScanner);
  const parts: string[] = [];
  if (gates > 0) parts.push(`deploy gates fail on ${gates} site(s)`);
  if (scanners > 0) parts.push(`a scanner failed on ${scanners} site(s)`);
  return parts.length > 0 ? parts.join(', ') : null;
}

/** Gate flags that judge every audited route, not only the root. */
const ROUTE_GATE_FLAGS = ['require-indexable', 'min-seo', 'require-seo', 'expect-noindex'];

export function resolveFleetDomains(config: PeepConfig, positional: string[]): string[] { return positional.length > 0 ? positional : config.fleet.domains; }

export async function cmdFleet(
  config: PeepConfig,
  flags: Record<string, string | boolean>,
  positional?: string[],
): Promise<ScanResult[]> {
  const format = (flags.format as OutputFormat) || 'text';
  const domains = resolveFleetDomains(config, positional ?? []);
  const scanConfig = resolveScanningConfig(flags, config.scanning);
  const quiet = flags.quiet === true || flags.brief === true; // --brief implies -q: summary blocks only
  const verbose = flags.verbose === true;
  // The `fleet` command always passes its positional list, and judges the root's status and index
  // state whatever --only selected, as `check` does. `correlate` runs this scan without the list:
  // it keeps exactly the scanners it asked for.
  const fleetScanOptions = { ...buildFleetScanOptions(config, flags), retainHttp: positional !== undefined };
  // Same deploy-gate `check` runs per domain, reusing its flag parsing
  // (--min-score, --require-security-txt, --min-seo, --require-seo,
  // --require-email-auth, --expect/--prelaunch, --cluster, ...) so `fleet`
  // gets check-style failures for free and they roll up below.
  // `scanning.only` of the config narrows the scan as --only does, so the gates must know it too.
  const gateOpts = { ...buildCheckGateOptions(flags), only: fleetScanOptions.only };

  if (domains.length === 0) {
    console.error('No domains specified. Add domains to .peeprc or pass them as arguments.');
    process.exit(EXIT_USAGE);
  }

  const routeGates = ROUTE_GATE_FLAGS.filter((f) => flags[f] !== undefined && flags[f] !== false);
  if (isPageCount(flags) && fleetScanOptions.pages && routeGates.length > 0) {
    console.error(`Note: the ${fleetScanOptions.pages} page(s) crawled by --pages ${fleetScanOptions.pages} are not gate-audited: only the root is judged by ${routeGates.map((f) => `--${f}`).join(', ')} — pass --pages /a,/b or --pages all`);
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
  attachCheckFindings(results, checkResults, gateHintFlags(flags), (d) => findingContext(d, config.fleet.clusters, gateOpts));
  const { aliases } = collapseRedirectAliases(results, config.fleet.clusters);
  const rollup = rollupCheckFailures(checkResults, aliases);

  if (format === 'text') {
    if (!quiet) {
      console.error(`\nFleet scan complete: ${domains.length} domains in ${formatDuration(totalTime)}`);
    }
    const errCount = results.reduce((sum, r) => sum + realErrors(r.errors).length, 0);
    if (errCount > 0) console.error(`  ${c('yellow', `${errCount} total errors across fleet`)}`);
    for (const a of aliases) console.error(`${quiet ? '' : '  '}${c('dim', `${a.from} → ${a.to} (${aliasLabel(a)}, counted once)`)}`);

    const adultOnClean = foldAliases(checkResults.filter((r) => r.failures.some((f) => f.startsWith('Adult content detected'))), aliases);
    if (adultOnClean.length > 0) {
      console.error(`${quiet ? '' : '  '}${c('red', `${adultOnClean.length} clean-cluster site(s) with adult content:`)}`);
      for (const r of adultOnClean) console.error(`    ${r.domain}`);
    }

    const downSites = foldAliases(results.filter((r) => isErrorStatus(r.http?.statusCode)), aliases);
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
    const spoofable = spoofableSites(results, aliases);
    if (spoofable.length > 0) {
      const label = quiet ? '' : '  ';
      console.error(`${label}${c('yellow', `${spoofable.length} site(s) with weak or missing email authentication (spoofable):`)}`);
      for (const x of spoofable) console.error(`    ${x.domain.padEnd(30)} ${x.why}`);
    }

    const noindexSites = foldAliases(results.filter((r) => r.isNoindex), aliases);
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
    if (rollup.length === 0) {
      // Never silent on a clean run — and never "all pass" when --only left gates unjudged.
      const sites = foldAliases(checkResults, aliases).length;
      const only = fleetScanOptions.only;
      console.error(only?.length
        ? `${label}${c('yellow', `deploy gates: ${sites} site(s), no failure — only ${only.join(',')} scanned, other gates not evaluated`)}`
        : `${label}${c('green', `deploy gates: ${sites} site(s), all pass`)}`);
    }
    const detail = verbose ? foldCheckDetail(checkResults, aliases) : [];
    if (detail.length > 0) {
      console.error(`${label}${c('dim', 'Per-domain deploy-gate detail (-v):')}`);
      for (const row of detail) {
        console.error(`    ${c('cyan', row.domain)}${row.site ? c('dim', ` → ${row.site} (same site; shared failures are listed there)`) : ''}`);
        for (const f of row.failures) console.error(`      ${c('red', '✗')} ${f}`);
      }
    }
  } else if (format === 'json') {
    console.log(JSON.stringify(fleetEnvelope(results, { results: checkResults, rollup }, aliases), null, 2));
  }

  const reason = flags.gate === true ? fleetGateReason(checkResults, aliases) : null;
  if (reason) {
    console.error(c('red', `\nExit code 1: ${reason}`)); // stderr: JSON on stdout stays as it is
    // The text report is on stderr, and a pipe there is cut by process.exit just as stdout is.
    await new Promise<void>((done) => { process.stderr.write('', () => done()); });
    await exitAfterFlush(1);
  }

  return results;
}

