import { exitAfterFlush } from '../flush.js';
import { cmdFleet } from './fleet.js';
import { computeCorrelation, type CorrelationOptions } from '../correlation/matrix.js';
import { accessSync, constants, existsSync, lstatSync, readlinkSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { buildReport, correlationVerdict, formatReportText, formatReportJson } from '../correlation/scoring.js';
import type { PeepConfig, OutputFormat, ScanResult, SiteAlias } from '../types.js';
import { c, getCluster, isAdultCluster, resolveScanningConfig, writeOutputFile } from '../utils.js';
import { UsageError } from '../cli.js';

/** `--out` must be a file that can be written: not a directory, not read-only, and — when it
 *  does not exist yet — inside an existing writable directory. Checked before the scan, so a
 *  mistyped path does not cost a full fleet scan. An existing writable file in a read-only
 *  directory passes (`/dev/null`): writing it creates nothing. */
export function requireOutDir(outFile: string): void {
  let path = resolve(process.cwd(), outFile);
  // A dangling link is written through: judge the path it points at. Bounded against link loops.
  for (let hops = 0; hops < 8 && !existsSync(path) && isSymlink(path); hops++) {
    path = resolve(dirname(path), readlinkSync(path));
  }
  const dir = dirname(path);
  if (existsSync(path)) {
    if (statSync(path).isDirectory()) throw new UsageError(`--out: is a directory: ${path}`);
    if (!isWritable(path, constants.W_OK)) throw new UsageError(`--out: file is not writable: ${path}`);
    return;
  }
  if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new UsageError(`--out: no such directory: ${dir}`);
  // `resolve` drops a trailing slash, which would write a file where a directory was named.
  if (/[/\\]$/.test(outFile)) throw new UsageError(`--out: names a directory, not a file: ${outFile}`);
  if (!isWritable(dir, constants.W_OK | constants.X_OK)) throw new UsageError(`--out: directory is not writable: ${dir}`);
}

function isSymlink(path: string): boolean {
  try { return lstatSync(path).isSymbolicLink(); } catch { return false; }
}

function isWritable(path: string, mode: number): boolean {
  try { accessSync(path, mode); return true; } catch { return false; }
}

const twinOf = (host: string): string => (host.startsWith('www.') ? host.slice(4) : `www.${host}`);

/** A page that can stand for a site: it answered 2xx and does not read as an error page. */
function isLivePage(r: ScanResult): boolean {
  const status = r.http?.statusCode ?? 0;
  return status >= 200 && status < 300 && !r.html?.errorPage && !r.seo?.soft404;
}

/** The scanned host a page names in `rel=canonical`, when the page can speak for its whole host:
 *  one canonical, on a live page the host served itself, for the same path or the target's root. */
function canonicalTarget(r: ScanResult, byDomain: Map<string, ScanResult>): string | null {
  const href = r.html?.canonicalUrl;
  if (!href || (r.html?.canonicalUrls?.length ?? 0) > 1 || !isLivePage(r) || r.http?.authGate) return null;
  let url: URL;
  try { url = new URL(href); } catch { return null; } // a relative canonical names the host itself
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  const host = url.host.toLowerCase();
  const to = [host, twinOf(host)].find((h) => byDomain.has(h));
  if (to === undefined || to === r.domain) return null;

  const pathOf = (p: string) => p.replace(/\/index\.html?$/i, '/').replace(/\/+$/, '');
  let served = '';
  try { served = pathOf(new URL(r.http?.finalUrl ?? '').pathname); } catch { /* no final URL: the root was asked for */ }
  return pathOf(url.pathname) === '' || pathOf(url.pathname) === served ? to : null;
}

/** The one rule for every fold, asked for the host and the one it ends on: folding must not hide a link
 *  or a live site. Two clusters, or two content verdicts, stay a pair. A site in no cluster counts as
 *  clean once clusters are configured, so it is one site with an adult-cluster host only when its own
 *  content is adult. A canonical must end on a live page; a redirect target is the page the host serves. */
function mayFold(from: ScanResult, to: ScanResult, via: SiteAlias['via'], clusters: Record<string, string[]>): boolean {
  if (via === 'canonical' && !isLivePage(to)) return false;
  const adult = (r: ScanResult): boolean => r.content?.isAdult === true;
  if (adult(from) !== adult(to)) return false;
  // `www.` that redirects to its own apex, or names it as canonical (or back), is that host, also when only one of the two is in a cluster.
  if (to.domain === twinOf(from.domain) && [from, to].some((r) => getCluster(r.domain, clusters) === null)) return true;
  const [a, b] = [getCluster(from.domain, clusters), getCluster(to.domain, clusters)];
  if (a !== null && b !== null) return a === b;
  return isAdultCluster(a ?? b) ? adult(from) : true; // `to` has the same verdict
}

/** Drop results that are another scanned host: the final URL lands there (www → apex), or the page
 *  names it as its canonical (a preview host → production, `via: 'canonical'`). Same site, not a pair.
 *  Pass the clusters: a host that ends in another cluster is a link to report, not an alias to fold. */
export function collapseRedirectAliases(
  results: ScanResult[],
  clusters: Record<string, string[]> = {},
): { kept: ScanResult[]; aliases: SiteAlias[] } {
  const byDomain = new Map(results.map((r) => [r.domain, r]));
  const direct = new Map<string, SiteAlias>();
  for (const r of results) {
    let host: string | null = null;
    try { host = new URL(r.http?.finalUrl ?? '').host.toLowerCase(); } catch { /* no final URL */ }
    if (host && host !== r.domain && byDomain.has(host)) { direct.set(r.domain, { from: r.domain, to: host }); continue; }
    const canonical = canonicalTarget(r, byDomain);
    if (canonical !== null) direct.set(r.domain, { from: r.domain, to: canonical, via: 'canonical' });
  }
  /** The steps of a chain (preview → www → apex), the last one naming its end; null when it runs in a circle. */
  const chainOf = (from: string): SiteAlias[] | null => {
    const chain: SiteAlias[] = [];
    for (let next = direct.get(from); next; next = direct.get(next.to)) {
      if (chain.includes(next)) return null;
      chain.push(next);
    }
    return chain;
  };
  // Canonicals that point at each other name no production host: none of them folds.
  const circular = [...direct.values()].filter((a) => a.via === 'canonical' && chainOf(a.from) === null);
  for (const a of circular) direct.delete(a.from);

  // Judged on the two ends, not step by step: A → B → C must not carry a clean site into an adult one.
  // A canonical that ends on a dead or error page stops at the last live host before it.
  const ends = new Map<string, string>();
  for (const a of direct.values()) {
    const chain = chainOf(a.from) ?? [a];
    while (chain.some((step) => step.via === 'canonical') && !isLivePage(byDomain.get(chain[chain.length - 1].to)!)) chain.pop();
    if (chain.length === 0) continue;
    const to = chain[chain.length - 1].to;
    const via = chain.some((step) => step.via === 'canonical') ? 'canonical' : undefined;
    if (mayFold(byDomain.get(a.from)!, byDomain.get(to)!, via, clusters)) ends.set(a.from, to);
  }
  // A redirect serves the target's own page: when only the target's canonical was refused, it is still that target.
  for (const a of direct.values()) {
    if (a.via === undefined && !ends.has(a.from) && !ends.has(a.to) && mayFold(byDomain.get(a.from)!, byDomain.get(a.to)!, undefined, clusters)) ends.set(a.from, a.to);
  }

  // An alias names a host that is kept.
  for (const [from, to] of [...ends]) if (ends.has(to)) ends.delete(from);

  const kept: ScanResult[] = [];
  const aliases: SiteAlias[] = [];
  for (const r of results) {
    const end = ends.get(r.domain);
    if (end !== undefined) aliases.push({ ...direct.get(r.domain)!, to: end });
    else kept.push(r);
  }
  return { kept, aliases };
}

/** Why an alias is one: `same site` for a redirect, `alias (canonical)` when the page itself names the other host. */
export function aliasLabel(alias: { via?: 'canonical' }): string {
  return alias.via === 'canonical' ? 'alias (canonical)' : 'same site';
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
  const { kept, aliases } = collapseRedirectAliases(results, effectiveConfig.fleet.clusters);
  const { findings, matrix, alsoCounted } = computeCorrelation(kept, effectiveConfig.fleet.clusters, corrOpts);
  const report = buildReport(kept, findings, matrix, {
    assetsSkipped: flags['skip-assets'] === true,
    contentHashSkipped: resolveScanningConfig(flags, effectiveConfig.scanning).hashContent === false,
    alsoCounted,
    aliases,
  });

  if (outFile) {
    // .json → JSON report; any other extension → the human-readable text report
    const content = outFile.endsWith('.json') ? formatReportJson(report) : formatReportText(report, corrOpts);
    const full = writeOutputFile(outFile, content);
    console.error(`\nReport written to ${c('cyan', full)}`); // stderr keeps JSON stdout clean
  }

  const verdict = correlationVerdict(report, config.thresholds.correlationWarning);
  if (format === 'json') {
    console.log(formatReportJson(report));
  } else {
    console.log(formatReportText(report, corrOpts));
    console.log(c(verdict.tone, `\n${verdict.line}`) + (verdict.caveat ? c('yellow', verdict.caveat) : ''));
  }

  // Gate outside the format branch: JSON is what CI consumes, so it must exit
  // non-zero too. Previously `-j` always exited 0, silently passing any gate.
  if (verdict.exitCode !== 0) await exitAfterFlush(verdict.exitCode);
}
