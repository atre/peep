import type { AlsoCounted, CorrelationFinding, CorrelationReport, ScanResult, SiteAlias } from '../types.js';
import { describeHttpStatus, isAdultCluster, isErrorStatus } from '../utils.js';

export function buildReport(
  results: ScanResult[],
  findings: CorrelationFinding[],
  matrix: Record<string, Record<string, number>>,
  opts: { assetsSkipped?: boolean; contentHashSkipped?: boolean; alsoCounted?: AlsoCounted[]; aliases?: SiteAlias[] } = {},
): CorrelationReport {
  const summary = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    summary[f.severity]++;
  }

  // Fewer than two sites: nothing was compared. No score and no matrix, so a
  // consumer reading `.score` never sees a clean 100 for a run that compared nothing.
  const skipped = results.length < 2;
  // Overall fleet isolation score (0-100, higher = better isolated)
  const score = skipped ? null : computeIsolationScore(findings, results.length);

  return {
    timestamp: new Date().toISOString(),
    domains: results.map((r) => r.domain),
    unreachable: unreachableDomains(results),
    findings,
    score,
    matrix: skipped ? {} : matrix,
    ...(!skipped && opts.alsoCounted?.length ? { alsoCounted: opts.alsoCounted } : {}),
    ...(opts.aliases?.length ? { aliases: opts.aliases } : {}),
    summary,
    ...(skipped ? { skipped: 'single domain — correlation skipped (need ≥ 2 domains)' } : {}),
    ...(opts.assetsSkipped ? { assetsSkipped: true } : {}),
    ...(opts.contentHashSkipped ? { contentHashSkipped: true } : {}),
  };
}

/** The isolation score as printed: `94/100`, plus ` (partial)` when asset or content-hash signals were not compared; `n/a` when correlation was skipped. */
export function scoreLabel(report: CorrelationReport): string {
  if (report.score === null) return 'n/a';
  return `${report.score}/100${report.assetsSkipped || report.contentHashSkipped ? ' (partial)' : ''}`;
}

export interface CorrelationVerdict {
  exitCode: 0 | 1 | 2;
  tone: 'red' | 'yellow' | 'dim' | 'green';
  line: string;
  /** Appended to a passing line when some sites were unreachable. */
  caveat?: string;
}

/** The closing line and exit code of `correlate` and `report`: 2 on a critical finding, 1 below the
 *  warning threshold, 0 otherwise. A skipped correlation has no score and never fails the threshold. */
export function correlationVerdict(report: CorrelationReport, warnThreshold: number): CorrelationVerdict {
  if (report.summary.critical > 0) {
    return { exitCode: 2, tone: 'red', line: `Exit code 2: ${report.summary.critical} critical findings need immediate attention${cleanAdultNote(report.findings.filter((f) => f.severity === 'critical'))}` };
  }
  if (report.score === null) {
    return { exitCode: 0, tone: 'dim', line: report.skipped ?? 'correlation skipped' };
  }
  if (report.score < warnThreshold) {
    return { exitCode: 1, tone: 'yellow', line: `Exit code 1: Isolation score ${scoreLabel(report)} below warning threshold ${warnThreshold}${cleanAdultNote(report.findings)}` };
  }
  const down = report.unreachable?.length ?? 0;
  return {
    exitCode: 0,
    tone: 'green',
    line: `Fleet isolation score: ${scoreLabel(report)} — looks good`,
    ...(down > 0 ? { caveat: ` (${down} of ${report.domains.length} sites unreachable — content-level correlation not evaluated for them)` } : {}),
  };
}

/** ` (clean↔adult: b.example is in adult-1; a.example is in no cluster, counted as clean)`: which side is
 *  which, over all the given clean↔adult findings. '' when there is none. */
function cleanAdultNote(findings: CorrelationFinding[]): string {
  const marked = findings.filter((f) => f.cleanAdult);
  if (marked.length === 0) return '';
  const byCluster = new Map<string | null, string[]>();
  for (const [domain, cluster] of Object.entries(Object.assign({}, ...marked.map((f) => f.clusterOf ?? {})) as Record<string, string | null>)) {
    (byCluster.get(cluster) ?? byCluster.set(cluster, []).get(cluster)!).push(domain);
  }
  if (byCluster.size === 0) return ' (clean↔adult)'; // a report written before `clusterOf`
  const adultFirst = [...byCluster].sort(([x], [y]) => Number(isAdultCluster(y)) - Number(isAdultCluster(x)));
  return ` (clean↔adult: ${adultFirst.map(([cluster, domains]) => {
    const names = `${domains.slice(0, 3).join(', ')}${domains.length > 3 ? ` +${domains.length - 3} more` : ''}`;
    return `${names} ${domains.length > 1 ? 'are' : 'is'} in ${cluster ?? 'no cluster, counted as clean'}`;
  }).join('; ')})`;
}

/** Domains whose site content was never observed (fetch error or error status). */
export function unreachableDomains(results: ScanResult[]): Array<{ domain: string; reason: string }> {
  const out: Array<{ domain: string; reason: string }> = [];
  for (const r of results) {
    const httpErr = r.errors.find((e) => e.scanner === 'http');
    if (httpErr) { out.push({ domain: r.domain, reason: httpErr.error }); continue; }
    if (isErrorStatus(r.http?.statusCode)) {
      const code = r.http!.statusCode;
      out.push({ domain: r.domain, reason: `HTTP ${code} — ${describeHttpStatus(code)}` });
    }
  }
  return out;
}

// Fleet-wide finding types are already deduplicated and represent fleet-level problems.
// Their penalties apply at full weight regardless of fleet size.
// Pairwise findings scale with C(n,2) — normalize them so larger fleets don't auto-zero.
const FLEET_WIDE_TYPES = new Set([
  'fleet-wide-tracking-id',
  'cross-cluster-adult',
  'cross-cluster-adult-ads',
  'cross-cluster-adult-affiliate',
  'shared-google-verification',
  'shared-ms-verification',
  'shared-facebook-verification',
  'shared-ads-txt-pubid',
  'shared-affiliate-redirect-path',
  'report-address-on-fleet-domain',
  'spf-references-fleet-domain',
  'shared-report-mailbox',
  'shared-caa-account',
]);

const SEVERITY_PENALTY: Record<string, number> = { critical: 25, high: 10, medium: 5, low: 2 };

// Commodity signals shared by "any Cloudflare + Astro" site (shared NS/MX, popular
// webfonts, framework sitemap/robots templates, generic generator/server headers).
// They're real but weak — without discounting them, a fleet of unrelated brands on
// the same stack accrues enough penalty to drown out genuine links. We keep the
// findings (still informative) but scale their score impact down.
const COMMODITY_TYPES = new Set([
  'shared-nameservers',
  'shared-mx',
  'shared-fonts',
  'shared-generator',
  'shared-robots',
  'shared-cookies',
  'shared-head-structure',
  'shared-css-hash',
  'shared-js-hash-cdn',
  'shared-css-path',
  'shared-js-path',
  'shared-sitemap-structure',
  'shared-sitemap-hash',
  'shared-ip-same-cluster',
  'shared-securitytxt-shape',
  'shared-jsonld-shape',
]);
const COMMODITY_DISCOUNT = 0.4;

function computeIsolationScore(findings: CorrelationFinding[], domainCount: number): number {
  let fleetPenalty = 0;
  let pairwisePenalty = 0;

  for (const f of findings) {
    let weight = SEVERITY_PENALTY[f.severity] ?? 0;
    if (COMMODITY_TYPES.has(f.type)) weight = Math.max(1, Math.round(weight * COMMODITY_DISCOUNT));
    if (FLEET_WIDE_TYPES.has(f.type)) {
      fleetPenalty += weight;
    } else {
      pairwisePenalty += weight;
    }
  }

  // Normalize pairwise penalties by pair count so large fleets don't automatically score 0.
  // For 2-3 domains the normalizer is 1 (unchanged). For 9 domains (36 pairs) it's 12.
  const pairs = Math.max(1, domainCount * (domainCount - 1) / 2);
  const normalizer = Math.max(1, Math.ceil(pairs / 3));

  return Math.max(0, 100 - fleetPenalty - Math.round(pairwisePenalty / normalizer));
}

// Commodity pairwise traits that go fleet-wide turn into N×(N-1)/2 identical lines
// (45 for a 10-site fleet). In the human report we collapse each such trait to one
// rollup line; the full pairwise set stays in report.findings (JSON) and the matrix.
const COMMODITY_COLLAPSE_TYPES = new Set([
  'shared-fonts',
  'shared-mx',
  'shared-nameservers',
  'shared-form-provider',
  'shared-sitemap-structure',
  'shared-sitemap-hash',
  'shared-js-hash-cdn',
  'shared-css-path',
  'shared-js-path',
  'shared-header-policy',
  'shared-robots',
  'shared-cookies',
  'shared-ip-same-cluster',
  'shared-securitytxt-shape',
  'shared-jsonld-shape',
]);

// Pairwise type → its fleet-wide rollup. When the rollup already covers a group's
// domains, the pairwise lines are dropped entirely (the rollup line says it all).
const ROLLUP_FOR: Record<string, string> = {
  'shared-form-provider': 'fleet-wide-form-provider',
};

const COLLAPSE_MIN_PAIRS = 3;
const SEV_RANK: Record<string, number> = { critical: 3, high: 2, medium: 1, low: 0 };

/** The shared value of a finding: `detail` without the per-pair content hashes `-v` adds to a path. */
const sharedValue = (f: CorrelationFinding): string => f.detail.replace(/ \((?:[0-9a-f]+ ≠ [0-9a-f]+|bytes not compared)\)/g, '');
/** `detail` without anything `-v` adds: the hashes of a path, `(hash: …)`, a hash list after the count. What `diff` compares. */
export const plainDetail = (detail: string): string => detail
  .replace(/ \((?:[^\s()]+ ≠ [^\s()]+|bytes not compared|hash: [^()]*)\)/g, '')
  .replace(/( hash\(es\)): .*$/, '$1');
/** A clean↔adult pair never disappears into the rollup of the ordinary pairs. */
const collapseKey = (f: CorrelationFinding): string => `${f.type}\n${sharedValue(f)}\n${f.cleanAdult ? 'clean-adult' : ''}`;

/**
 * Replace redundant commodity pairwise findings with a single rollup line for the
 * human report. Groups by (type, detail) — identical detail means the same shared
 * value across many pairs. A group is collapsed when it spans ≥3 pairs, or dropped
 * outright when a fleet-wide rollup already covers its domains. Non-commodity and
 * small (1–2 pair) groups pass through unchanged.
 */
export function collapseCommodityPairwise(findings: CorrelationFinding[]): CorrelationFinding[] {
  const groups = new Map<string, CorrelationFinding[]>();
  for (const f of findings) {
    if (!COMMODITY_COLLAPSE_TYPES.has(f.type)) continue;
    const key = collapseKey(f);
    (groups.get(key) ?? groups.set(key, []).get(key)!).push(f);
  }

  const rollupDomains = new Map<string, Set<string>[]>();
  const rollupTypes = new Set(Object.values(ROLLUP_FOR));
  for (const f of findings) {
    if (!rollupTypes.has(f.type)) continue;
    (rollupDomains.get(f.type) ?? rollupDomains.set(f.type, []).get(f.type)!).push(new Set(f.domains));
  }
  const coveredByRollup = (type: string, domains: string[]): boolean => {
    const sets = rollupDomains.get(ROLLUP_FOR[type] ?? '');
    return sets ? sets.some((s) => domains.every((d) => s.has(d))) : false;
  };

  const emitted = new Set<string>();
  const out: CorrelationFinding[] = [];
  for (const f of findings) {
    if (!COMMODITY_COLLAPSE_TYPES.has(f.type)) { out.push(f); continue; }
    const key = collapseKey(f);
    if (emitted.has(key)) continue;
    emitted.add(key);
    const group = groups.get(key)!;
    const union = [...new Set(group.flatMap((g) => g.domains))].sort();

    if (coveredByRollup(f.type, union)) continue;
    if (group.length < COLLAPSE_MIN_PAIRS) { out.push(...group); continue; }

    const top = group.reduce((m, g) => (SEV_RANK[g.severity] > SEV_RANK[m.severity] ? g : m), group[0]);
    out.push({
      type: f.type,
      severity: top.severity,
      domains: union,
      detail: sharedValue(f),
      ...(top.cleanAdult ? { cleanAdult: true as const } : {}),
      ...(top.raisedFrom ? { raisedFrom: top.raisedFrom } : {}),
      ...(top.cleanAdult ? {
        adultDomains: union.filter((d) => group.some((g) => g.adultDomains?.includes(d))),
        clusterOf: Object.assign({}, ...group.map((g) => g.clusterOf ?? {})) as Record<string, string | null>,
      } : {}),
      evidence: `Fleet-wide commodity trait — shared across ${union.length} sites (collapsed from ${group.length} pairs)`,
    });
  }
  return out;
}

export function formatReportText(report: CorrelationReport, opts: { verbose?: boolean } = {}): string {
  const lines: string[] = [];

  lines.push('PEEP Fleet Correlation Report');
  lines.push('='.repeat(50));
  lines.push(`Scan time: ${report.timestamp}`);
  lines.push(`Domains: ${report.domains.length}`);
  // Folding on a canonical rests on what the page says about itself, so the report names it.
  for (const a of report.aliases ?? []) {
    if (a.via === 'canonical') lines.push(`  ${a.from} → ${a.to} — alias (canonical), not compared`);
  }
  lines.push(report.score === null ? `Isolation score: n/a — ${report.skipped ?? 'correlation skipped'}` : `Isolation score: ${scoreLabel(report)}`);
  if (report.assetsSkipped) lines.push('  assets skipped (--skip-assets) — favicon, CSS/JS and font signals not compared');
  else if (report.contentHashSkipped) lines.push('  content hashes skipped (--skip-content-hash) — CSS/JS compared by path only; a shared path may be identical or different files');
  const unreachable = report.unreachable ?? [];
  if (unreachable.length > 0) {
    // Without this, a fleet where 7 of 10 sites are down reads "93/100 — looks
    // good": the down sites simply had no HTML/analytics/asset signals to share.
    lines.push(`Coverage: ${report.domains.length - unreachable.length}/${report.domains.length} sites reachable — content signals NOT evaluated for:`);
    for (const u of unreachable) lines.push(`  ${u.domain.padEnd(30)} ${u.reason}`);
  }
  lines.push('');

  // Summary
  lines.push('Findings Summary');
  lines.push('-'.repeat(30));
  if (report.summary.critical > 0) lines.push(`  CRITICAL: ${report.summary.critical}`);
  if (report.summary.high > 0) lines.push(`  HIGH:     ${report.summary.high}`);
  if (report.summary.medium > 0) lines.push(`  MEDIUM:   ${report.summary.medium}`);
  if (report.summary.low > 0) lines.push(`  LOW:      ${report.summary.low}`);
  if (Object.values(report.summary).every((v) => v === 0)) {
    lines.push(report.skipped ? '  Not evaluated — correlation skipped.' : '  No correlation findings. Fleet looks clean.');
  }
  lines.push('');

  // Findings by severity — collapse fleet-wide commodity pairwise spam for display.
  const displayFindings = collapseCommodityPairwise(report.findings);
  const collapsed = report.findings.length - displayFindings.length;
  if (collapsed > 0) {
    lines.push(`(${collapsed} redundant pairwise line(s) rolled up — full pairwise set in JSON output)`);
    lines.push('');
  }
  const grouped = groupBySeverity(displayFindings);
  for (const severity of ['critical', 'high', 'medium', 'low'] as const) {
    const items = grouped[severity];
    if (!items?.length) continue;

    lines.push(`${severity.toUpperCase()} Findings`);
    lines.push('-'.repeat(30));
    for (const f of items) {
      lines.push(`  [${f.type}] ${f.detail}${cleanAdultNote([f])}${f.cleanAdult && f.raisedFrom ? ` — raised from ${f.raisedFrom}` : ''}`);
      lines.push(`    Domains: ${f.domains.join(', ')}`);
      lines.push(`    Evidence: ${f.evidence}`);
      lines.push('');
    }
  }

  // Similarity matrix (if manageable size)
  if (!report.skipped && report.domains.length <= 20) {
    lines.push('Similarity Matrix');
    lines.push('-'.repeat(30));
    const maxLen = Math.max(...report.domains.map((d) => d.length));
    const header = ' '.repeat(maxLen + 2) + report.domains.map((d) => d.slice(0, 12).padStart(13)).join('');
    lines.push(header);
    for (const d1 of report.domains) {
      const row = d1.padEnd(maxLen + 2) + report.domains
        .map((d2) => {
          const val = report.matrix[d1]?.[d2] ?? 0;
          return String(val).padStart(13);
        })
        .join('');
      lines.push(row);
    }
    lines.push('');
  }

  if (opts.verbose && report.alsoCounted?.length) {
    lines.push('Similarity Without A Finding');
    lines.push('-'.repeat(30));
    for (const p of report.alsoCounted) {
      lines.push(`  ${p.domains.join(' ↔ ')}`);
      for (const s of p.signals) lines.push(`    also counted: ${s.signal} (+${s.points})`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function formatReportJson(report: CorrelationReport): string {
  return JSON.stringify(report, null, 2);
}

function groupBySeverity(
  findings: CorrelationFinding[],
): Record<string, CorrelationFinding[]> {
  const groups: Record<string, CorrelationFinding[]> = {};
  for (const f of findings) {
    if (!groups[f.severity]) groups[f.severity] = [];
    groups[f.severity].push(f);
  }
  return groups;
}
