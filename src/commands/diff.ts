import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { ScanResult, CorrelationReport, DiffReport, DiffEntry, Severity } from '../types.js';
import { c, emailAuthChecks } from '../utils.js';
import { EXIT_USAGE } from '../cli.js';

const CHANGE_TYPES = new Set<DiffEntry['type']>(['analytics_change', 'noindex_change', 'adult_score_change', 'score_change', 'page_change', 'opsec_change']);

/** Fields buildDiff deliberately never compares — deploy-to-deploy noise
 *  (timestamps, timing, per-build asset hashes) that would make every diff
 *  report drift even when nothing semantic changed. */
export const VOLATILE_FIELDS = [
  'timestamp',
  'duration',
  'http.timing',
  'tls.daysUntilExpiry',
  'tls.validTo',
  'assets.cssHashes',
  'assets.jsHashes',
  'html.inlineScriptHashes',
];

/** Running count of semantic fields actually compared, for the "compared N
 *  fields, ignored M volatile" footer. */
interface DiffStats { fields: number }

export interface DiffInput {
  // Could be a single scan, array of scans, or a correlation report
  scans?: ScanResult[];
  correlation?: CorrelationReport;
  // Or a flat scan result
  domain?: string;
}

/** Compare two loaded inputs into a DiffReport. Pure (no I/O) so it can be unit-tested. */
export function buildDiff(a: DiffInput, b: DiffInput, fileA: string, fileB: string): DiffReport {
  const changes: DiffEntry[] = [];
  const stats: DiffStats = { fields: 0 };
  const skipped: string[] = [];
  let routesAdded = 0;
  let routesRemoved = 0;

  const scansA = a.scans ?? [];
  const scansB = b.scans ?? [];

  const domainsA = new Set(scansA.map((s) => s.domain));
  const domainsB = new Set(scansB.map((s) => s.domain));
  const mapA = new Map(scansA.map((s) => [s.domain, s]));
  const mapB = new Map(scansB.map((s) => [s.domain, s]));

  // New domains
  for (const d of domainsB) {
    if (!domainsA.has(d)) {
      changes.push({ type: 'new_domain', domain: d, detail: `New domain: ${d}` });
    }
  }

  // Removed domains
  for (const d of domainsA) {
    if (!domainsB.has(d)) {
      changes.push({ type: 'removed_domain', domain: d, detail: `Removed domain: ${d}` });
    }
  }

  // Per-domain diffs
  for (const domain of domainsB) {
    if (!domainsA.has(domain)) continue;
    const sa = mapA.get(domain)!;
    const sb = mapB.get(domain)!;

    stats.fields++; // isNoindex
    // noindex change
    if (sa.isNoindex !== sb.isNoindex) {
      if (sa.isNoindex && !sb.isNoindex) {
        changes.push({ type: 'noindex_change', domain, detail: `${domain}: NOINDEX → LIVE (now indexable)` });
      } else {
        changes.push({ type: 'noindex_change', domain, detail: `${domain}: LIVE → NOINDEX (now blocked)` });
      }
    }

    stats.fields++; // adultScore
    // Adult score change
    const scoreA = sa.content?.adultScore ?? 0;
    const scoreB = sb.content?.adultScore ?? 0;
    if (Math.abs(scoreA - scoreB) >= 10) {
      changes.push({
        type: 'adult_score_change',
        domain,
        detail: `${domain}: adult score ${scoreA} → ${scoreB}${scoreB > scoreA ? ' (increased)' : ' (decreased)'}`,
      });
    }

    // Analytics changes (GA4, AdSense, GTM)
    diffIdSet(stats, changes, domain, 'GA4', sa.analytics?.ga4, sb.analytics?.ga4);
    diffIdSet(stats, changes, domain, 'AdSense', sa.analytics?.adsense, sb.analytics?.adsense);
    diffIdSet(stats, changes, domain, 'GTM', sa.analytics?.gtm, sb.analytics?.gtm);
    diffIdSet(stats, changes, domain, 'Facebook Pixel', sa.analytics?.facebook, sb.analytics?.facebook);
    diffIdSet(stats, changes, domain, 'Clarity', sa.analytics?.clarity, sb.analytics?.clarity);
    // Third-party account IDs (Stripe key, pixels, chat widgets…) — a new
    // vendor key appearing on a deploy is exactly the drift a baseline should catch.
    // DNS:* entries are DNS TXT tokens, compared separately below.
    const otherIds = (a: typeof sa) => (a.analytics?.other ?? []).filter((o) => !o.name.startsWith('DNS:')).map((o) => `${o.name}: ${o.id}`);
    diffIdSet(stats, changes, domain, 'third-party', otherIds(sa), otherIds(sb));
    // Email posture: an SPF/DMARC record that vanished (or appeared) between snapshots
    const badAuth = (['spf', 'dmarc'] as const).find((k) => [sa.dns, sb.dns].some((d) => {
      const v = section(d)?.[k];
      return v != null && (typeof v !== 'object' || Array.isArray(v));
    }));
    if (badAuth) skipped.push(`${domain}: dns.${badAuth}`);
    else guarded(skipped, domain, 'dns.spf/dns.dmarc', () => diffEmailAuth(stats, changes, domain, sa.dns, sb.dns));

    // Score drift (security headers, SEO) — the deploy-to-deploy regressions a
    // baseline exists to catch. Volatile fields (timestamps, timing, asset
    // hashes of per-build chunks) are deliberately never compared.
    diffScore(stats, changes, domain, 'security score', sa.security?.score, sb.security?.score);
    diffScore(stats, changes, domain, 'SEO score', sa.seo?.score, sb.seo?.score);
    diffFailingChecks(stats, changes, domain, '', sa.seo?.checks, sb.seo?.checks);

    // Root page title — only when both snapshots scanned the page (a missing
    // html section means "not scanned", not "title removed").
    if (sa.html && sb.html) {
      stats.fields++;
      const ta = sa.html.title ?? null;
      const tb = sb.html.title ?? null;
      if (ta !== tb) changes.push({ type: 'page_change', domain, detail: `${domain}: title ${ta == null ? '(none)' : `"${ta}"`} → ${tb == null ? '(none)' : `"${tb}"`}` });
    }

    // OPSEC surface: identity and linkage fields. Each one is compared only
    // when BOTH snapshots carry it (see section() / strList() / scalar()).
    const ha = section(sa.html);
    const hb = section(sb.html);
    guarded(skipped, domain, 'html.canonicalUrl', () => diffValue(stats, changes, domain, 'canonical', scalar(ha?.canonicalUrl), scalar(hb?.canonicalUrl), 'page_change'));
    guarded(skipped, domain, 'html.jsonLd', () => {
      const ja = jsonLdNodes(ha?.jsonLd);
      const jb = jsonLdNodes(hb?.jsonLd);
      diffList(stats, changes, domain, 'JSON-LD type', ja?.types, jb?.types);
      diffList(stats, changes, domain, 'JSON-LD sameAs', ja?.sameAs, jb?.sameAs);
    });
    guarded(skipped, domain, 'html.emails', () => diffList(stats, changes, domain, 'exposed email', strList(ha?.emails), strList(hb?.emails)));
    guarded(skipped, domain, 'html.formEndpoints', () => diffList(stats, changes, domain, 'form endpoint', strList(ha?.formEndpoints), strList(hb?.formEndpoints)));
    guarded(skipped, domain, 'exposedIdentifiers', () => diffList(stats, changes, domain, 'exposed identifier', identifierKeys(sa.exposedIdentifiers), identifierKeys(sb.exposedIdentifiers)));
    guarded(skipped, domain, 'assets.faviconHash', () => diffValue(stats, changes, domain, 'favicon hash', scalar(section(sa.assets)?.faviconHash), scalar(section(sb.assets)?.faviconHash)));
    guarded(skipped, domain, 'dns.caa', () => diffList(stats, changes, domain, 'CAA record', strList(section(sa.dns)?.caa), strList(section(sb.dns)?.caa)));
    guarded(skipped, domain, 'whois.dnssec', () => diffValue(stats, changes, domain, 'DNSSEC', dnssecState(scalar(section(sa.whois)?.dnssec)), dnssecState(scalar(section(sb.whois)?.dnssec))));
    guarded(skipped, domain, 'whois.registrantOrg', () => diffValue(stats, changes, domain, 'WHOIS registrant', scalar(section(sa.whois)?.registrantOrg), scalar(section(sb.whois)?.registrantOrg)));
    guarded(skipped, domain, 'tls.issuer', () => diffValue(stats, changes, domain, 'TLS issuer', scalar(section(sa.tls)?.issuer), scalar(section(sb.tls)?.issuer)));
    guarded(skipped, domain, 'tls.san', () => diffList(stats, changes, domain, 'TLS SAN', strList(section(sa.tls)?.san), strList(section(sb.tls)?.san)));

    // Per-page audits (--pages routes): a page that lost its og:image or
    // flipped to noindex between deploys shows up here.
    const pagesA = new Map((sa.pageAudits ?? []).map((p) => [p.route, p]));
    const pagesB = new Map((sb.pageAudits ?? []).map((p) => [p.route, p]));
    for (const [route, pb] of pagesB) {
      const pa = pagesA.get(route);
      if (!pa) { changes.push({ type: 'page_change', domain, detail: `${domain}${route}: route added` }); routesAdded++; continue; }
      stats.fields += 4; // ok, isNoindex, canonicalUrl, title
      if (pa.ok !== pb.ok) {
        changes.push({ type: 'page_change', domain, detail: `${domain}${route}: ${pa.ok ? 'OK' : 'unreachable'} → ${pb.ok ? 'OK' : `unreachable (HTTP ${pb.statusCode ?? '?'})`}` });
        continue;
      }
      if (pa.isNoindex !== pb.isNoindex) {
        changes.push({ type: 'page_change', domain, detail: `${domain}${route}: ${pa.isNoindex ? 'NOINDEX → indexable' : 'indexable → NOINDEX'}` });
      }
      if ((pa.canonicalUrl ?? null) !== (pb.canonicalUrl ?? null)) {
        changes.push({ type: 'page_change', domain, detail: `${domain}${route}: canonical ${pa.canonicalUrl ?? '(none)'} → ${pb.canonicalUrl ?? '(none)'}` });
      }
      if ((pa.title ?? null) !== (pb.title ?? null)) changes.push({ type: 'page_change', domain, detail: `${domain}${route}: title ${pa.title == null ? '(none)' : `"${pa.title}"`} → ${pb.title == null ? '(none)' : `"${pb.title}"`}` });
      diffScore(stats, changes, domain, `${route} SEO score`, pa.seoScore, pb.seoScore, 'page_change');
      diffFailingChecks(stats, changes, domain, route, pa.seoIssues, pb.seoIssues, 'page_change');
    }
    for (const route of pagesA.keys()) if (!pagesB.has(route)) { changes.push({ type: 'page_change', domain, detail: `${domain}${route}: route removed` }); routesRemoved++; }
  }

  // Correlation findings diff
  const findingsA = a.correlation?.findings ?? [];
  const findingsB = b.correlation?.findings ?? [];

  const fingerprintFinding = (f: { type: string; domains: string[]; detail: string }) =>
    `${f.type}:${[...f.domains].sort().join(',')}:${f.detail}`;

  const setA = new Set(findingsA.map(fingerprintFinding));
  const setB = new Set(findingsB.map(fingerprintFinding));

  for (const f of findingsB) {
    if (!setA.has(fingerprintFinding(f))) {
      changes.push({
        type: 'new_finding',
        detail: `NEW: [${f.severity.toUpperCase()}] ${f.detail} (${f.domains.join(', ')})`,
        severity: f.severity as Severity,
      });
    }
  }

  for (const f of findingsA) {
    if (!setB.has(fingerprintFinding(f))) {
      changes.push({
        type: 'resolved_finding',
        detail: `RESOLVED: [${f.severity.toUpperCase()}] ${f.detail} (${f.domains.join(', ')})`,
        severity: f.severity as Severity,
      });
    }
  }

  const summary = {
    added: changes.filter((ch) => ch.type === 'new_domain' || ch.type === 'new_finding').length + routesAdded,
    removed: changes.filter((ch) => ch.type === 'removed_domain' || ch.type === 'resolved_finding').length + routesRemoved,
    changed: changes.filter((ch) => CHANGE_TYPES.has(ch.type)).length - routesAdded - routesRemoved,
  };

  return { fileA, fileB, timestamp: new Date().toISOString(), changes, summary, compared: { fields: stats.fields, ignored: VOLATILE_FIELDS, skipped } };
}

/** Run one comparison. A field that is present but not shaped the way peep
 *  writes it (hand-edited JSON, a much older peep) is skipped and named in
 *  `compared.skipped` as `<domain>: <field>` instead of crashing the diff. */
function guarded(skipped: string[], domain: string, field: string, fn: () => void): void {
  try { fn(); } catch { skipped.push(`${domain}: ${field}`); }
}

/** A scanner section as a loose record; undefined when the snapshot has none
 *  (scanner skipped or failed), so every field read from it is "not carried". */
function section(s: unknown): Record<string, unknown> | undefined {
  return s !== null && typeof s === 'object' && !Array.isArray(s) ? (s as Record<string, unknown>) : undefined;
}

/** A list-of-strings field. undefined = the snapshot does not carry it; throws on any other shape. */
function strList(v: unknown): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) throw new TypeError('unexpected shape');
  return v as string[];
}

/** A string-or-null field. undefined = the snapshot does not carry it; throws on any other shape. */
function scalar(v: unknown): string | null | undefined {
  if (v === undefined) return undefined;
  if (v !== null && typeof v !== 'string') throw new TypeError('unexpected shape');
  return v as string | null;
}

/** JSON-LD nodes folded into the two lists diff compares: every non-null `type`, every `sameAs` URL. */
function jsonLdNodes(v: unknown): { types: string[]; sameAs: string[] } | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  const types: string[] = [];
  const sameAs: string[] = [];
  for (const n of v) {
    const node = section(n);
    if (!node) throw new TypeError('unexpected shape');
    const type = scalar(node.type);
    if (type) types.push(type);
    sameAs.push(...(strList(node.sameAs) ?? []));
  }
  return { types, sameAs };
}

/** `exposedIdentifiers` as `<kind> <value>` keys: the source is left out, so the
 *  same mailbox seen in a second place is not a new identifier. */
function identifierKeys(v: unknown): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new TypeError('unexpected shape');
  return v.map((i) => {
    const id = section(i);
    if (!id || typeof id.kind !== 'string' || typeof id.value !== 'string') throw new TypeError('unexpected shape');
    return `${id.kind} ${id.value}`;
  });
}

/** WHOIS prints `signedDelegation`, RDAP gives `signed`: one state, so a lookup
 *  that falls back from one source to the other does not read as drift. */
function dnssecState(v: string | null | undefined): string | null | undefined {
  if (v == null) return v;
  return /unsigned/i.test(v) ? 'unsigned' : /sign/i.test(v) ? 'signed' : v.trim().toLowerCase();
}

/** Added / removed entries of a list field (set difference, never index-wise).
 *  Not compared and not counted when either snapshot does not carry the field. */
function diffList(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  label: string,
  a: string[] | undefined,
  b: string[] | undefined,
): void {
  if (a === undefined || b === undefined) return;
  stats.fields++;
  const setA = new Set(a);
  const setB = new Set(b);
  for (const v of setB) if (!setA.has(v)) changes.push({ type: 'opsec_change', domain, detail: `${domain}: new ${label}: ${v}` });
  for (const v of setA) if (!setB.has(v)) changes.push({ type: 'opsec_change', domain, detail: `${domain}: removed ${label}: ${v}` });
}

/** A changed string-or-null field; null prints as `(none)`. Same both-sides rule as diffList. */
function diffValue(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  label: string,
  a: string | null | undefined,
  b: string | null | undefined,
  type: DiffEntry['type'] = 'opsec_change',
): void {
  if (a === undefined || b === undefined) return;
  stats.fields++;
  if (a === b) return;
  changes.push({ type, domain, detail: `${domain}: ${label} ${a ?? '(none)'} → ${b ?? '(none)'}` });
}

function diffScore(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  label: string,
  a: number | null | undefined,
  b: number | null | undefined,
  type: DiffEntry['type'] = 'score_change',
): void {
  if (a == null || b == null) return;
  stats.fields++;
  if (a === b) return;
  changes.push({
    type,
    domain,
    detail: `${domain}: ${label} ${a} → ${b}${b < a ? ' (regressed)' : ' (improved)'}`,
  });
}

/**
 * Compare the set of non-good SEO checks by name. Only the failing set is
 * compared (not detail text) so a title that changed wording but stayed
 * "good" doesn't register — while "Open Graph: good → warning" does.
 */
function diffFailingChecks(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  route: string,
  checksA: Array<{ name: string; rating: string; detail: string }> | undefined,
  checksB: Array<{ name: string; rating: string; detail: string }> | undefined,
  type: DiffEntry['type'] = 'score_change',
): void {
  if (!checksA || !checksB) return;
  stats.fields += checksB.length;
  const failA = new Map(checksA.filter((ch) => ch.rating !== 'good').map((ch) => [ch.name, ch]));
  const failB = new Map(checksB.filter((ch) => ch.rating !== 'good').map((ch) => [ch.name, ch]));
  const where = `${domain}${route}`;
  for (const [name, ch] of failB) {
    if (!failA.has(name)) changes.push({ type, domain, detail: `${where}: SEO check now failing — ${name}: ${ch.detail}` });
  }
  for (const name of failA.keys()) {
    if (!failB.has(name)) changes.push({ type, domain, detail: `${where}: SEO check fixed — ${name}` });
  }
}

/** SPF/DMARC drift between two dns results — only when both snapshots carry the fields. */
function diffEmailAuth(stats: DiffStats, changes: DiffEntry[], domain: string, a: ScanResult['dns'], b: ScanResult['dns']): void {
  const ca = emailAuthChecks(a);
  const cb = emailAuthChecks(b);
  if (!ca || !cb) return;
  stats.fields += cb.length;
  for (const after of cb) {
    const before = ca.find((x) => x.name === after.name);
    if (!before || (before.rating === after.rating && before.value === after.value)) continue;
    changes.push({
      type: 'score_change',
      domain,
      detail: `${domain}: ${after.name} ${before.rating} → ${after.rating} (${before.value} → ${after.value})`,
      severity: after.rating === 'good' || after.rating === 'info' ? undefined : after.rating === 'bad' || after.rating === 'missing' ? 'high' : 'medium',
    });
  }
}

/** Emit added/removed entries for a single analytics ID set (e.g. GA4) on a domain. */
function diffIdSet(
  stats: DiffStats,
  changes: DiffEntry[],
  domain: string,
  label: string,
  idsA: string[] | undefined,
  idsB: string[] | undefined,
): void {
  stats.fields++;
  const a = new Set(idsA ?? []);
  const b = new Set(idsB ?? []);
  for (const id of b) {
    if (!a.has(id)) changes.push({ type: 'analytics_change', domain, detail: `${domain}: new ${label} ID: ${id}` });
  }
  for (const id of a) {
    if (!b.has(id)) changes.push({ type: 'analytics_change', domain, detail: `${domain}: removed ${label} ID: ${id}` });
  }
}

function loadFile(filePath: string): DiffInput {
  const fullPath = resolve(process.cwd(), filePath);
  const raw = readFileSync(fullPath, 'utf-8');
  const parsed = JSON.parse(raw);

  // Detect format
  if (Array.isArray(parsed)) {
    // Array of scan results
    return { scans: parsed as ScanResult[] };
  }
  if (parsed.scans && parsed.correlation) {
    // Full report
    return { scans: parsed.scans as ScanResult[], correlation: parsed.correlation as CorrelationReport };
  }
  if (parsed.domain && parsed.timestamp) {
    // Single scan result
    return { scans: [parsed as ScanResult] };
  }
  if (Array.isArray(parsed.results)) {
    // scanEnvelope/fleetEnvelope: { results, findings } or { results, check, findings }
    return { scans: parsed.results as ScanResult[] };
  }
  if (parsed.findings && parsed.domains) {
    // Correlation report only
    return { correlation: parsed as CorrelationReport };
  }
  // Fallback: treat as array
  return { scans: Array.isArray(parsed) ? parsed : [parsed] };
}

export async function cmdDiff(
  file1: string,
  file2: string,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const format = flags.format === 'json' || flags.j === true ? 'json' : 'text';

  if (!file1 || !file2) {
    console.error('Usage: peep diff <file1.json> <file2.json>');
    process.exit(EXIT_USAGE);
  }

  let a: DiffInput;
  let b: DiffInput;

  try {
    a = loadFile(file1);
  } catch (e) {
    console.error(`Failed to read ${file1}: ${(e as Error).message}`);
    process.exit(1);
  }

  try {
    b = loadFile(file2);
  } catch (e) {
    console.error(`Failed to read ${file2}: ${(e as Error).message}`);
    process.exit(1);
  }

  const report = buildDiff(a, b, file1, file2);
  const { changes, summary } = report;

  if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  // Text output
  console.log(`\n${c('bold', 'PEEP Diff Report')}`);
  console.log(`  ${file1}  →  ${file2}`);
  console.log(`  ${changes.length} change(s): +${summary.added} added, -${summary.removed} removed, ~${summary.changed} changed\n`);

  const skipped = report.compared?.skipped ?? [];
  for (const s of skipped) console.log(c('yellow', `  skipped: ${s} (unexpected shape)`));
  if (skipped.length > 0) console.log('');

  const comparedFooter = report.compared
    ? `  compared ${report.compared.fields} field(s), ignored ${report.compared.ignored.length} volatile (${report.compared.ignored.join(', ')})`
    : '';

  if (changes.length === 0) {
    console.log(skipped.length > 0
      ? c('yellow', `  No differences in the compared fields — ${skipped.length} field(s) skipped.`)
      : c('green', '  No differences found.'));
    if (comparedFooter) console.log(c('dim', comparedFooter));
    return;
  }

  // Group by type
  const newFindings = changes.filter((ch) => ch.type === 'new_finding');
  const resolved = changes.filter((ch) => ch.type === 'resolved_finding');
  const domainChanges = changes.filter((ch) => ch.type === 'new_domain' || ch.type === 'removed_domain');
  const other = changes.filter((ch) => CHANGE_TYPES.has(ch.type));

  if (newFindings.length > 0) {
    console.log(c('red', `  New Findings (${newFindings.length})`));
    for (const ch of newFindings) {
      console.log(`    ${ch.detail}`);
    }
    console.log('');
  }

  if (resolved.length > 0) {
    console.log(c('green', `  Resolved Findings (${resolved.length})`));
    for (const ch of resolved) {
      console.log(`    ${ch.detail}`);
    }
    console.log('');
  }

  if (domainChanges.length > 0) {
    console.log(c('cyan', `  Domain Changes (${domainChanges.length})`));
    for (const ch of domainChanges) {
      console.log(`    ${ch.detail}`);
    }
    console.log('');
  }

  if (other.length > 0) {
    console.log(c('yellow', `  Other Changes (${other.length})`));
    for (const ch of other) {
      console.log(`    ${ch.detail}`);
    }
    console.log('');
  }

  if (comparedFooter) console.log(c('dim', comparedFooter));
}
