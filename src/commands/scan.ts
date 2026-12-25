import { exitAfterFlush } from '../flush.js';
import { isIP } from 'node:net';
import { emailPolicyLines } from '../scanners/dns.js';
import { httpsRecordLine } from '../scanners/svcb.js';
import { whoisExpiryLine, whoisRegionLine } from '../scanners/whois.js';
import { scanDomain, validateScannerNames, SELECTABLE_SCANNERS } from '../scanners/index.js';
import { analyticsVendors } from '../scanners/analytics.js';
import { expandScanners } from '../scanners/index.js';
import { SEO_CHECK_NAMES } from '../scanners/seo.js';
import { softNotFoundText } from '../scanners/soft-404.js';
import { jsonLdHintLine, jsonLdIdLines } from '../scanners/jsonld.js';
import type {
  PeepConfig,
  ScanResult,
  DnsResult,
  OutputFormat,
  RobotsResult,
  RobotsTxtSummary,
  SecurityTxtSummary,
  SeoResult,
  PageAudit,
  Finding,
  HttpResult,
} from '../types.js';
import { hstsHopNote, isIgnoredHsts, withoutDeclared } from '../findings.js';
import { headersFileLines } from '../headers-file.js';
import { headerDriftLines } from '../header-drift.js';
import { requireOutDir } from './correlate.js';
import {
  c,
  formatDuration,
  severityColor,
  getCluster,
  writeOutputFile,
  scoreColor,
  resolveScanningConfig,
  parsePagesFlag,
  oneClickDnssecProvider,
  isAdultCluster,
  describeHttpStatus,
  isErrorStatus,
  emailAuthChecks,
  type EmailAuthCheck,
  mailExchanges,
  EXPLICIT_HTTP_TARGET_SKIP_REASON,
  IP_LITERAL_SKIP_REASON,
  hasNoRegistrableDomain,
  realErrors,
  formatExposedIdentifiers,
} from '../utils.js';

/** Text state of a well-known file: `present`, `absent` (the site answered
 *  without it) or `unknown (fetch failed)` — a failed fetch proves nothing
 *  about the file, so it must not read as absent. */
export function wellKnownState(
  robots: Pick<RobotsResult, 'fetchFailed'>,
  path: string,
  present: boolean,
): 'present' | 'absent' | 'unknown (fetch failed)' {
  if (present) return 'present';
  return robots.fetchFailed?.includes(path) ? 'unknown (fetch failed)' : 'absent';
}

/** Text state of the sitemap: `present`, `absent` (answered 404/410, or nothing
 *  named and nothing at /sitemap.xml) or `unknown (fetch failed)`. Reads the
 *  stored `sitemapState`; older JSON without it is derived from the URLs and
 *  the failed-fetch list. */
export function sitemapStateText(
  robots: Pick<RobotsResult, 'sitemapUrls' | 'fetchFailed' | 'sitemapState'>,
): 'present' | 'absent' | 'unknown (fetch failed)' | 'not verified (not all named sitemaps were checked)' {
  const state = robots.sitemapState
    ?? (robots.sitemapUrls.length > 0 ? 'present'
      : robots.fetchFailed?.some((p) => p === '/robots.txt' || p === '/sitemap.xml') ? 'unknown' : 'absent');
  return state === 'unknown' ? 'unknown (fetch failed)' : state === 'unverified' ? 'not verified (not all named sitemaps were checked)' : state;
}

/** Explains an empty DNS section for IP-literal targets (with or without port). */
export function pageHreflangLine(p: PageAudit): string | null {
  if (p.hreflang.length) return `hreflang (${p.hreflang.length}): ${p.hreflang.map((h) => h.lang).join(', ')}`;
  return p.seoIssues.some((ch) => ch.name === 'Hreflang') ? null : 'hreflang: none';
}

/** `301 → 200` when redirect hops were recorded, else the bare final status. */
export function httpStatusText(http: Pick<HttpResult, 'statusCode' | 'hops'>): string {
  return [...(http.hops ?? []).map((h) => h.status), http.statusCode].join(' → ');
}

/** `301 → <Location>` per hop, comma-separated. JSON written before `hops` existed
 *  prints the bare chain joined by ` → `. null when nothing redirected. */
export function httpRedirectsText(http: Pick<HttpResult, 'redirectChain' | 'hops'>): string | null {
  if (http.redirectChain.length === 0) return null;
  const hops = http.hops ?? [];
  if (hops.length !== http.redirectChain.length) return http.redirectChain.join(' → ');
  return http.redirectChain.map((location, i) => `${hops[i].status} → ${location}`).join(', ');
}

/** ` → /new/ (308)` for a `--pages` route that redirected, else ''. A target on the
 *  route's own host prints as path + query, any other host in full. */
export function pageRedirectNote(p: Pick<PageAudit, 'url' | 'redirectStatus' | 'redirectedTo'>): string {
  if (!p.redirectStatus || !p.redirectedTo) return '';
  let shown = p.redirectedTo;
  try {
    const from = new URL(p.url);
    const to = new URL(p.redirectedTo);
    if (to.host === from.host) shown = `${to.pathname}${to.search}`;
  } catch { /* keep the raw target */ }
  return ` → ${shown} (${p.redirectStatus})`;
}

/** The DNS block's CAA line. `inheritedFrom` is the parent name the records were found at. */
export function dnsCaaLine(caa: string[], inheritedFrom?: string): string {
  if (caa.length === 0) return 'CAA: none — any CA may issue certificates for this domain';
  return inheritedFrom ? `CAA: inherited from ${inheritedFrom} — ${caa.join(', ')}` : `CAA: ${caa.join(', ')}`;
}

/** One entry per ad network name, in first-seen order, with how many scripts matched it. */
export function adNetworkGroups(
  ads: Array<{ name: string; isAdult: boolean }>,
): Array<{ name: string; isAdult: boolean; count: number }> {
  const out: Array<{ name: string; isAdult: boolean; count: number }> = [];
  for (const ad of ads) {
    const seen = out.find((o) => o.name === ad.name);
    if (seen) seen.count++;
    else out.push({ name: ad.name, isAdult: ad.isAdult, count: 1 });
  }
  return out;
}

/** The Assets block's Images line: inline `<svg>` elements are named apart from image files.
 *  JSON written before `inlineSvgCount` existed prints the bare total, as before. */
export function imagesLine(assets: { imageCount: number; ogImages: string[]; inlineSvgCount?: number }): string {
  const svg = assets.inlineSvgCount ?? 0;
  const parts = [`${assets.imageCount - svg} in page`];
  if (svg > 0) parts.push(`${svg} inline SVG`);
  if (assets.ogImages.length > 0) parts.push(`${assets.ogImages.length} OG/meta`);
  return `Images: ${parts.join(' + ')}`;
}

/** The Assets block's JS line. The site's own scripts and the `.js` ones are hashed; when the
 *  page lists more scripts than that, say how many were left out. */
export function jsFilesLine(
  assets: { jsHashes: Array<{ url: string }>; unnamedScriptCount?: number },
  html: { scriptSources: string[] } | null,
): string {
  const n = assets.jsHashes.length;
  const list = n > 0 ? ` — ${assets.jsHashes.map((h) => shortenUrl(h.url)).join(', ')}` : '';
  // The assets scanner's own count; the html result stands in when it has none.
  const others = assets.unnamedScriptCount ?? (html ? html.scriptSources.length - n : 0);
  const note = others > 0 ? `; ${others} more off-site script(s) without a .js name are not hashed` : '';
  return `JS files: ${n}${list}${note}`;
}

/** Analytics block: DNS verification ids come from the dns scanner — say so when `--only` left it out. */
export function dnsIdsNote(result: Pick<ScanResult, 'dns'>, only?: string[]): string | null {
  if (!only || result.dns || expandScanners(only).includes('dns')) return null;
  return 'DNS verification IDs not evaluated (dns excluded by --only)';
}

/** Security block: the identifier sources (html, dns, robots) that `--only` left out. */
export function identifiersNote(result: Pick<ScanResult, 'html' | 'dns' | 'robots'>, only?: string[]): string | null {
  if (!only) return null;
  const selected = expandScanners(only);
  const missing = (['html', 'dns', 'robots'] as const).filter((s) => !result[s] && !selected.includes(s));
  return missing.length > 0 ? `identifiers from ${missing.join(', ')} not evaluated (excluded by --only)` : null;
}

/** Security block: rows read from the page, absent when `--only` left the html scanner out. */
export function pageRowsNote(result: Pick<ScanResult, 'html' | 'security'>, only?: string[]): string | null {
  if (!only || result.html || expandScanners(only).includes('html')) return null;
  const hasCsp = result.security?.headers.some((h) => h.name === 'Content-Security-Policy' && h.present) ?? false;
  return `HTML comments${hasCsp ? ' and CSP script allowlist' : ''} not evaluated (html excluded by --only)`;
}

/** Names of the SEO checks a partial run neither scored nor skipped on purpose. */
export function seoNotEvaluated(seo: Pick<SeoResult, 'checks' | 'skipped'>): string[] {
  const seen = new Set<string>([...seo.checks.map((ch) => ch.name), ...(seo.skipped ?? [])]);
  return SEO_CHECK_NAMES.filter((name) => !seen.has(name));
}

/** `headers/SEO from final URL <url>` when the graded response came from another host than
 *  the one scanned (a `www` that redirects to the apex). null when the hosts match or the
 *  http result was not kept. */
export function finalUrlNote(result: { url: string; http: { finalUrl: string | null } | null }): string | null {
  const finalUrl = result.http?.finalUrl;
  if (!finalUrl) return null;
  try {
    if (new URL(finalUrl).host.toLowerCase() === new URL(result.url).host.toLowerCase()) return null;
  } catch {
    return null;
  }
  return `headers/SEO from final URL ${finalUrl}`;
}

/** Echo of `--host` and `--dns`: which name the request presented and which resolver answered. */
export function overrideLines(scanning: { hostOverride?: string; dnsServer?: string }, domain: string): string[] {
  const lines: string[] = [];
  if (scanning.hostOverride) {
    lines.push(`Host: ${scanning.hostOverride} (--host) — sent as TLS SNI and HTTP Host; DNS records are those of ${domain}`);
  }
  if (scanning.dnsServer) lines.push(`Resolver: ${scanning.dnsServer} (--dns)`);
  return lines;
}

/** The DNS block's MX line: exchanges with priority, a null MX said as such, or `MX: none`. */
export function dnsMxLine(mx: DnsResult['mx'], mxError?: string): string {
  if (mxError) return `MX: not evaluated (lookup failed: ${mxError})`;
  if (mx.length === 0) return 'MX: none';
  const real = mailExchanges(mx);
  if (real.length === 0) return 'MX: null MX (0 .) — accepts no mail';
  return `MX: ${real.map((m) => `${m.exchange} (${m.priority})`).join(', ')}`;
}

/** What the email block prints after `SPF: `, `DMARC: ` or `DKIM: `. A row's `detail`
 *  also stands alone (findings, check, --brief), so it repeats what `value` says;
 *  next to the value each fact is said once. */
export function emailAuthText(ch: Pick<EmailAuthCheck, 'name' | 'rating' | 'value' | 'detail'>): { value: string | null; detail: string } {
  let { value, detail } = ch;
  // "none" adds nothing to a detail that opens with the missing record or with "not evaluated".
  if (value === 'none') return { value: /^(?:not evaluated|no (?:SPF|DMARC|DKIM|_dmarc)) /i.test(detail) ? null : value, detail };
  if (ch.name === 'SPF') detail = detail.replace(/^SPF (?:ends in|has) \S+(?: terminal)? — /, '');
  if (ch.name === 'DMARC') {
    detail = detail
      .replace(/^p=none — /, '')
      .replace(/^p=\w+ applies to only \d+% of mail$/, 'the policy does not cover all mail')
      .replace(/^DMARC record present but policy is missing — malformed$/, 'malformed, the record names no policy')
      .replace(/^DMARC record present but policy is .* — malformed$/, 'malformed policy')
      // inherited rows: the value names the organizational domain and its policy
      .replace(/ — \S+ sp=\S+ applies( \(RFC [^)]*\))?, /, '$1, ')
      .replace(/ — \S+ sp=\S+ applies: /, ' — ')
      .replace(/ — \S+ record applies but its policy is .* — malformed$/, ' — malformed policy');
  }
  if (ch.name === 'DKIM') {
    const found = /^DKIM key found at selector\(s\): (.*)$/.exec(detail);
    if (found) [value, detail] = [found[1]!, 'key found'];
    else detail = detail.replace(/^(weak RSA key) at selector\(s\): .*? — /, '$1 — ');
  }
  return { value, detail };
}

/** The WHOIS block's DNSSEC line. `warn` → printed yellow behind a ⚠. States
 *  what the registry reports; both causes are named because WHOIS cannot tell
 *  "off at the DNS host" from "on, but the DS record never reached the registry".
 *  Registries spell the off state `unsigned`, `Inactive` or `no`. */
export function whoisDnssecLine(dnssec: string, nameservers: string[]): { text: string; warn: boolean } {
  const off = /unsigned|\binactive\b|^\s*(?:no|none|not signed|disabled)\s*$/i.test(dnssec);
  if (!off) return { text: `DNSSEC: ${dnssec}`, warn: false };
  const provider = oneClickDnssecProvider(nameservers);
  if (!provider) {
    return { text: `DNSSEC: ${dnssec} at the registry — either DNSSEC is off at the DNS host, or its DS record has not reached the registry`, warn: true };
  }
  return {
    text: `DNSSEC: ${dnssec} at the registry — if DNSSEC is already on at ${provider}, the DS record has not reached the registry; if it is off, ${provider} enables it in one click`,
    warn: true,
  };
}

export function dnsSectionNote(domain: string): string | null {
  try {
    return isIP(new URL(`http://${domain}`).hostname.replace(/^\[|\]$/g, '')) !== 0 ? '(IP literal — no DNS records)' : null;
  } catch {
    return null;
  }
}

export async function cmdScan(
  domains: string[],
  config: PeepConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const format = (flags.format as OutputFormat) || 'text';
  const only = flags.only ? String(flags.only).split(',') : config.scanning.only;
  if (only) {
    const unknown = validateScannerNames(only);
    if (unknown.length > 0) {
      console.error(
        `Warning: unknown scanner(s) in --only: ${unknown.join(', ')}. Known: ${SELECTABLE_SCANNERS.join(', ')}`,
      );
    }
  }
  const skipWhois = flags['skip-whois'] === true;
  const skipAssets = flags['skip-assets'] === true;
  const scanConfig = resolveScanningConfig(flags, config.scanning);
  const { pages, pageRoutes, allPages, pagesLimit } = parsePagesFlag(flags);
  const verbose = flags.verbose === true;
  const brief = flags.brief === true;
  const quiet = flags.quiet === true || brief; // --brief implies -q: no "Scanning... done" progress line
  const outFile = flags.out ? String(flags.out) : null;
  // One file for all domains, written after the last one: refuse a bad path before the first.
  if (outFile) requireOutDir(outFile);

  const results: ScanResult[] = [];

  for (const domain of domains) {
    if (format === 'text' && !quiet) {
      process.stdout.write(`Scanning ${c('cyan', domain)}...`);
    }

    const result = await scanDomain(domain, {
      config: scanConfig,
      adultScoreThreshold: config.thresholds.adultScore,
      skipWhois,
      skipAssets,
      only,
      pages,
      pageRoutes,
      allPages,
      pagesLimit,
    });

    // The cluster is in the config, not in the scan: adult content in an adult* cluster is no finding.
    result.findings = withoutDeclared(result, { cluster: getCluster(domain, config.fleet.clusters) });
    results.push(result);

    if (format === 'text' && !quiet) {
      const errCount = realErrors(result.errors).length;
      const errStr = errCount > 0 ? ` ${c('yellow', `(${errCount} errors)`)}` : '';
      const noindexStr = result.isNoindex ? ` ${c('yellow', '[NOINDEX]')}` : '';
      const gateStr = result.http?.authGate ? ` ${c('yellow', '[AUTH-GATED]')}` : '';
      const downStr = isErrorStatus(result.http?.statusCode)
        ? ` ${c('red', `[HTTP ${result.http!.statusCode}]`)}`
        : '';
      console.log(
        ` done in ${formatDuration(result.duration)}${errStr}${noindexStr}${gateStr}${downStr}`,
      );
      printScanResult(result, config, verbose, only, skipWhois);
    } else if (format === 'text' && brief) {
      printScanResult(result, config, verbose, only, skipWhois, true);
    }
  }

  const jsonOut = JSON.stringify(scanEnvelope(results), null, 2);

  if (outFile) {
    // scan has no plain-text serialization, so --out always writes JSON
    if (!outFile.endsWith('.json')) {
      console.error(`Note: 'peep scan --out' writes JSON; ${outFile} will contain JSON.`);
    }
    const full = writeOutputFile(outFile, jsonOut);
    if (!quiet) console.error(`\nScan results written to ${c('cyan', full)}`);
  } else if (format === 'json') {
    console.log(jsonOut);
  }

  // Exit code based on findings
  const hasAdultOnClean = results.some((r) => {
    if (!r.content) return false;
    const cluster = getCluster(r.domain, config.fleet.clusters);
    return cluster && !isAdultCluster(cluster) && r.content.isAdult;
  });

  if (hasAdultOnClean) await exitAfterFlush(2);
}

/**
 * Top-level JSON shape for `scan`: a single domain stays the bare report
 * (already has `findings[]`); two or more get a top-level `findings[]` too,
 * so a generic consumer always reads `findings` at the top of the envelope
 * instead of needing `[].findings` for one shape and `results[].findings`
 * for the other.
 */
export function scanEnvelope(
  results: ScanResult[],
): ScanResult | { results: ScanResult[]; findings: Finding[] } {
  if (results.length === 1) return results[0];
  return { results, findings: results.flatMap((r) => r.findings ?? []) };
}

/** Per-page SEO label: appends "(N/total pass)" so a "92/100" with one `~` line
 *  is self-explanatory. Falls back to the bare score for older JSON without
 *  `seoEvaluated`. */
export function pageSeoLabel(p: PageAudit): string {
  if (p.seoScore === null) return 'SEO n/a';
  if (p.seoEvaluated === undefined) return `SEO ${p.seoScore}/100`;
  const passing = p.seoEvaluated - p.seoIssues.length;
  return `SEO ${p.seoScore}/100 (${passing}/${p.seoEvaluated} pass)`;
}

/** SEO headline: the plain score when a full scan ran, or an "N/total evaluated
 *  (partial)" label when a `--only` selection (or a failed dependency) left some
 *  checks unevaluated — a bare "100/100" there would misread as a full pass.
 *  Checks skipped deliberately (noindex) don't count toward "partial". */
export function seoHeadline(seo: SeoResult | null): string {
  if (!seo) return 'SEO: not scanned';
  if (seo.score === null) return 'SEO not evaluated (fetch failed)';
  const skippedCount = seo.skipped?.length ?? 0;
  if (seo.evaluated + skippedCount < seo.total) {
    return `SEO ${seo.evaluated}/${seo.total} evaluated (partial)`;
  }
  return `SEO ${seo.score}/100`;
}

/** WHOIS section replacement when the scanner was selected/enabled but produced
 *  no usable data — `--only whois` on a scan that failed used to print nothing.
 *  A deliberate skip (explicit http:// target) reads as "skipped (...)",
 *  distinct from a real lookup failure reading as "unavailable (...)". */
export function whoisStatusLine(result: ScanResult, only?: string[]): string | null {
  if (only && !only.includes('whois')) return null;
  if (
    result.whois &&
    (result.whois.registrar || result.whois.createdDate || result.whois.expiryDate)
  )
    return null;
  const reason = result.errors.find((e) => e.scanner === 'whois')?.error ?? 'no data found';
  if (reason === EXPLICIT_HTTP_TARGET_SKIP_REASON || reason === IP_LITERAL_SKIP_REASON) return `WHOIS: ${reason}`;
  return `WHOIS: unavailable (${reason})`;
}

/** TLS section replacement when the scanner was deliberately skipped — mirrors
 *  whoisStatusLine's convention. Only fires for the skip reason (not other TLS
 *  failures, which stay silent in text output as before — see errCount). */
export function tlsStatusLine(result: ScanResult, only?: string[]): string | null {
  if (only && !only.includes('tls')) return null;
  if (result.tls) return null;
  const reason = result.errors.find((e) => e.scanner === 'tls')?.error;
  return reason === EXPLICIT_HTTP_TARGET_SKIP_REASON ? `TLS: ${reason}` : null;
}

/** Red-only summary for gate/hook use: at most 10 lines — header (domain +
 *  SEO/SEC scores + NOINDEX/HTTP-error flags), then only missing/bad checks
 *  and scan errors. Warnings and good/`+` lines are deliberately dropped. */
export function briefLines(r: ScanResult): string[] {
  const flags: string[] = [];
  if (r.isNoindex) flags.push('[NOINDEX]');
  if (r.http?.authGate) flags.push('[AUTH-GATED]');
  if (isErrorStatus(r.http?.statusCode)) flags.push(`[HTTP ${r.http!.statusCode}]`);
  const headerParts = [r.domain];
  if (r.seo?.score != null) headerParts.push(`SEO ${r.seo.score}`);
  if (r.security?.score != null) headerParts.push(`SEC ${r.security.score}`);
  const header = [headerParts.join('  '), ...flags].join('  ');

  const isRed = (rating: string) => rating === 'missing' || rating === 'bad';
  const details: string[] = [];
  // Auth-gated: SEO/security checks graded the IdP login page, not the site —
  // one line saying so replaces those artifact details. Email auth (DNS) stays.
  const gate = r.http?.authGate;
  if (gate) {
    details.push(`  - target requires authentication (${gate.provider}) — ${gate.detail}`);
  }
  for (const check of gate ? [] : (r.seo?.checks ?? [])) {
    if (isRed(check.rating)) details.push(`  - ${check.name}: ${check.detail}`);
  }
  for (const h of gate ? [] : (r.security?.headers ?? [])) {
    // an HSTS header sent over plain http is a crit finding like a missing one: --brief names it too
    if (isRed(h.rating) || isIgnoredHsts(h)) details.push(`  - ${h.name}: ${h.detail}`);
  }
  for (const ch of emailAuthChecks(r.dns, hasNoRegistrableDomain(r)) ?? []) {
    if (isRed(ch.rating)) details.push(`  - ${ch.name}: ${ch.detail}`);
  }
  for (const e of realErrors(r.errors)) {
    details.push(`  ! [${e.scanner}] ${e.error}`);
  }

  const bodyBudget = 9; // 10 total minus the header line
  if (details.length > bodyBudget) {
    const shown = details.slice(0, bodyBudget - 1);
    shown.push(`  … +${details.length - (bodyBudget - 1)} more`);
    return [header, ...shown];
  }
  return [header, ...details];
}

export function printScanResult(
  result: ScanResult,
  config: PeepConfig,
  verbose = false,
  only?: string[],
  skipWhois = false,
  brief = false,
): void {
  if (brief) {
    for (const line of briefLines(result)) console.log(line);
    return;
  }

  console.log('');

  for (const line of overrideLines(config.scanning, result.domain)) console.log(`  ${line}`);
  for (const line of headersFileLines(result)) console.log(`  ${line}`);

  // Error response (prominent) — everything below reflects the error page,
  // not the site: security score is Cloudflare's, SEO is 0, content is empty.
  if (isErrorStatus(result.http?.statusCode)) {
    const code = result.http!.statusCode;
    console.log(c('red', `  ✗ HTTP ${code} — ${describeHttpStatus(code)}`));
    console.log(c('dim', '    Scores below describe the error response, not the site.'));
  }

  // Noindex status (prominent)
  if (result.isNoindex) {
    console.log(
      c('yellow', '  ⚠ NOINDEX — site is not indexable by search engines (placeholder/staging)'),
    );
  }

  // Auth gate (prominent) — the fetched document is the IdP challenge page,
  // so every HTML-derived section below describes THAT page, not the site.
  if (result.http?.authGate) {
    const g = result.http.authGate;
    console.log(
      c(
        'yellow',
        `  ⚠ AUTH-GATED (${g.provider}) — ${g.detail}; HTML/security/SEO sections describe the login page, not the site`,
      ),
    );
  }

  // DNS
  if (result.dns) {
    console.log(c('bold', '  DNS'));
    const ipNote = dnsSectionNote(result.domain);
    if (ipNote) console.log(`    ${c('dim', ipNote)}`);
    if (result.dns.a.length) console.log(`    A:  ${result.dns.a.join(', ')}`);
    if (result.dns.aaaa.length) console.log(`    AAAA: ${result.dns.aaaa.join(', ')}`);
    if (result.dns.mx.length || !ipNote) console.log(`    ${dnsMxLine(result.dns.mx, result.dns.mxError)}`);
    if (result.dns.ns.length) console.log(`    NS: ${result.dns.ns.join(', ')}`);
    if (result.dns.txt.length) console.log(`    TXT: ${result.dns.txt.join(', ')}`);
    if (result.dns.cname.length) console.log(`    CNAME: ${result.dns.cname.join(', ')}`);
    if (result.dns.caa?.length) console.log(`    ${dnsCaaLine(result.dns.caa, result.dns.caaInheritedFrom)}`);
    else if (!dnsSectionNote(result.domain)) console.log(`    ${c('yellow', '~')} ${dnsCaaLine([])}`);
    const httpsLine = httpsRecordLine(result.dns.https);
    if (httpsLine) console.log(`    ${httpsLine}`);
    const email = emailAuthChecks(result.dns, hasNoRegistrableDomain(result));
    if (email) {
      for (const e of email) {
        const icon =
          e.rating === 'good'
            ? c('green', '+')
            : e.rating === 'info'
              ? c('dim', 'i')
              : e.rating === 'missing' || e.rating === 'bad'
                ? c('red', '-')
                : c('yellow', '~');
        const text = emailAuthText(e);
        const detail = e.rating === 'good' || e.rating === 'info' ? c('dim', text.detail) : c('yellow', text.detail);
        console.log(`    ${icon} ${e.name}: ${text.value === null ? '' : `${text.value} ${c('dim', '—')} `}${detail}`);
      }
      if (email.length) for (const line of emailPolicyLines(result.dns)) console.log(`    ${c('dim', 'i')} ${line}`);
    }
  }

  // HTTP
  if (result.http) {
    console.log(c('bold', '  HTTP'));
    console.log(`    Status: ${httpStatusText(result.http)}`);
    if (result.http.serverHeader) console.log(`    Server: ${result.http.serverHeader}`);
    if (result.http.poweredBy) console.log(`    X-Powered-By: ${result.http.poweredBy}`);
    console.log(`    Timing: ${formatDuration(result.http.timing)}`);
    const redirectsText = httpRedirectsText(result.http);
    if (redirectsText) console.log(`    Redirects: ${redirectsText}`);
    const hopNote = hstsHopNote(result);
    if (hopNote) console.log(`    ${c('yellow', '~')} HSTS: ${hopNote}`);
    console.log(`    Accept-Language: ${result.http.acceptLanguage ?? c('dim', '(none sent)')}`);
    if (result.http.setCookies.length > 0) {
      console.log(`    Cookies: ${result.http.setCookies.length} set-cookie header(s)`);
      for (const cookie of result.http.setCookies) {
        const name = cookie.split('=')[0];
        console.log(`      ${c('dim', name)}`);
      }
    }
  }

  // TLS
  if (result.tls) {
    console.log(c('bold', '  TLS'));
    console.log(`    Issuer: ${result.tls.issuer}`);
    console.log(`    Protocol: ${result.tls.protocol}`);
    console.log(`    Cipher: ${result.tls.cipher}`);
    console.log(
      `    SAN: ${result.tls.san.slice(0, 5).join(', ')}${result.tls.san.length > 5 ? ` (+${result.tls.san.length - 5} more)` : ''}`,
    );
    console.log(`    Fingerprint: ${result.tls.fingerprint}`);
    if (result.tls.daysUntilExpiry !== null) {
      const days = result.tls.daysUntilExpiry;
      let expiryStr: string;
      if (days < 0) expiryStr = c('red', `EXPIRED ${Math.abs(days)} days ago`);
      else if (days <= 14) expiryStr = c('red', `${days} days (critical)`);
      else if (days <= 30) expiryStr = c('yellow', `${days} days (warning)`);
      else expiryStr = c('green', `${days} days`);
      console.log(`    Expires in: ${expiryStr}`);
    }
  } else {
    const line = tlsStatusLine(result, only);
    if (line) console.log(`  ${c('dim', line)}`);
  }

  // WHOIS
  if (result.whois) {
    console.log(c('bold', '  WHOIS'));
    if (result.whois.registrar) console.log(`    Registrar: ${result.whois.registrar}`);
    if (result.whois.createdDate) console.log(`    Created: ${result.whois.createdDate}`);
    if (result.whois.updatedDate) console.log(`    Updated: ${result.whois.updatedDate}`);
    if (result.whois.expiryDate) {
      const { text, level } = whoisExpiryLine(result.whois.expiryDate, result.whois.expiresIn);
      console.log(`    ${level === 'ok' ? text : c(level === 'bad' ? 'red' : 'yellow', `⚠ ${text}`)}`);
    }
    if (result.whois.nameservers.length)
      console.log(`    NS: ${result.whois.nameservers.join(', ')}`);
    if (result.whois.registrantOrg) console.log(`    Organization: ${result.whois.registrantOrg}`);
    const regionLine = whoisRegionLine(result.whois);
    if (regionLine) console.log(`    ${regionLine}`);
    if (result.whois.dnssec) {
      const line = whoisDnssecLine(result.whois.dnssec, [...result.whois.nameservers, ...(result.dns?.ns ?? [])]);
      console.log(line.warn ? `    ${c('yellow', `⚠ ${line.text}`)}` : `    ${line.text}`);
    }
  } else if (!skipWhois) {
    const line = whoisStatusLine(result, only);
    if (line) console.log(`  ${c('yellow', line)}`);
  }

  // HTML metadata
  if (result.html) {
    console.log(c('bold', '  HTML'));
    if (result.html.title) console.log(`    Title: ${result.html.title}`);
    if (result.html.metaDescription)
      console.log(
        `    Description: ${result.html.metaDescription.slice(0, 100)}${result.html.metaDescription.length > 100 ? '...' : ''}`,
      );
    if (result.html.htmlLang) console.log(`    Language: ${result.html.htmlLang}`);
    if (result.html.metaGenerator) console.log(`    Generator: ${result.html.metaGenerator}`);
    if (result.html.canonicalUrl) console.log(`    Canonical: ${result.html.canonicalUrl}`);
    const ogKeys = Object.keys(result.html.ogTags);
    if (ogKeys.length > 0) {
      console.log(`    OG Tags: ${ogKeys.join(', ')}`);
    }
    const twKeys = Object.keys(result.html.twitterCards ?? {});
    if (twKeys.length > 0) {
      console.log(`    Twitter Cards: ${twKeys.join(', ')}`);
    }
    if (result.html.scriptSources.length) {
      console.log(
        `    Scripts (${result.html.scriptSources.length}): ${result.html.scriptSources.map(shortenUrl).join(', ')}`,
      );
    }
    if (result.html.stylesheetSources.length) {
      console.log(
        `    Stylesheets (${result.html.stylesheetSources.length}): ${result.html.stylesheetSources.map(shortenUrl).join(', ')}`,
      );
    }
    if (result.html.comments.length) {
      console.log(`    HTML comments: ${result.html.comments.length}`);
    }
    if (result.html.jsonLd.length) {
      console.log(`    JSON-LD (${result.html.jsonLd.length}):`);
      for (const item of result.html.jsonLd) {
        const parts = [item.type, item.name].filter(Boolean).join(' — ');
        console.log(`      ${parts || '(unknown type)'}`);
        if (item.sameAs.length > 0) {
          for (const url of item.sameAs) {
            console.log(`        sameAs: ${c('dim', url)}`);
          }
        }
      }
    }
    if (result.html.formEndpoints?.length) {
      console.log(
        `    Form endpoints (${result.html.formEndpoints.length}): ${result.html.formEndpoints.map(shortenUrl).join(', ')}`,
      );
    }
  }

  // Analytics
  if (result.analytics) {
    const a = result.analytics;
    const hasAny =
      a.ga4.length ||
      a.gtm.length ||
      a.adsense.length ||
      a.umami.length ||
      a.cloudflare.length ||
      a.facebook.length ||
      a.clarity.length ||
      a.plausible.length ||
      a.other.length;
    if (hasAny) {
      console.log(c('bold', '  Analytics / Tracking'));
      const vendors = analyticsVendors(a);
      if (vendors.length >= 2)
        console.log(
          `    ${c('cyan', `${vendors.length} analytics vendors (${vendors.join(', ')})`)}`,
        );
      if (a.ga4.length) console.log(`    GA4: ${a.ga4.join(', ')}`);
      if (a.gtm.length) console.log(`    GTM: ${a.gtm.join(', ')}`);
      if (a.adsense.length) console.log(`    AdSense: ${a.adsense.join(', ')}`);
      if (a.umami.length) console.log(`    Umami: ${a.umami.map((u) => u.websiteId).join(', ')}`);
      if (a.cloudflare.length)
        console.log(`    Cloudflare Web Analytics: ${a.cloudflare.join(', ')}`);
      if (a.facebook.length) console.log(`    Facebook Pixel: ${a.facebook.join(', ')}`);
      if (a.clarity.length) console.log(`    Clarity: ${a.clarity.join(', ')}`);
      if (a.plausible.length) console.log(`    Plausible: ${a.plausible.join(', ')}`);
      for (const o of a.other) console.log(`    ${o.name}: ${o.id}`);
    } else {
      console.log(c('bold', '  Analytics / Tracking'));
      console.log(`    ${c('dim', '(none detected)')}`);
    }
    const idsNote = dnsIdsNote(result, only);
    if (idsNote) console.log(`    ${c('dim', idsNote)}`);
  }

  // Assets
  if (result.assets) {
    console.log(c('bold', '  Assets'));
    if (result.assets.faviconUrl) {
      const hash = result.assets.faviconHash
        ? `hash: ${result.assets.faviconHash}`
        : c('yellow', 'declared but not fetchable');
      console.log(`    Favicon: ${shortenUrl(result.assets.faviconUrl)} (${hash})`);
    } else {
      console.log(`    Favicon: ${c('dim', 'none')}`);
    }
    console.log(
      `    CSS files: ${result.assets.cssHashes.length}${result.assets.cssHashes.length > 0 ? ` — ${result.assets.cssHashes.map((h) => shortenUrl(h.url)).join(', ')}` : ''}`,
    );
    console.log(`    ${jsFilesLine(result.assets, result.html)}`);
    if (result.assets.fontFamilies.length)
      console.log(`    Fonts: ${result.assets.fontFamilies.join(', ')}`);
    if (result.assets.fontSources.length)
      console.log(`    Font files: ${result.assets.fontSources.map(shortenUrl).join(', ')}`);
    if (!result.security) for (const line of headerDriftLines(result.assets.headerDrift)) console.log(`    ${c('yellow', '~')} ${line}`);
    console.log(`    ${imagesLine(result.assets)}`);
    if (result.assets.ogImages.length > 0) {
      for (const img of result.assets.ogImages) {
        console.log(`      ${c('dim', shortenUrl(img))}`);
      }
    }
  }

  // Robots / well-known files
  if (result.robots) {
    console.log(c('bold', '  Robots & Well-Known'));
    const robots = result.robots;
    const fileState = (path: string, present: boolean, absentColor: 'dim' | 'yellow' = 'dim') => {
      const state = wellKnownState(robots, path, present);
      return c(state === 'present' ? 'green' : state === 'absent' ? absentColor : 'yellow', state);
    };
    console.log(
      `    robots.txt: ${fileState('/robots.txt', !!result.robots.robotsTxt)}${result.robots.robotsTxtHash ? ` (hash: ${result.robots.robotsTxtHash})` : ''}${formatRobotsSummary(result.robots.robotsSummary)}`,
    );
    const sitemapText = sitemapStateText(result.robots);
    // --pages all read its routes from here; said when it is not one of the named URLs (a local scan rebases them).
    const sitemapRead = result.robots.sitemapReadUrl && !result.robots.sitemapUrls.includes(result.robots.sitemapReadUrl)
      ? ` ${c('dim', `(read for --pages all: ${result.robots.sitemapReadUrl})`)}`
      : '';
    console.log(
      `    Sitemap: ${c(sitemapText === 'present' ? 'green' : sitemapText === 'absent' ? 'dim' : 'yellow', sitemapText)}${result.robots.sitemapUrls.length ? ` — ${result.robots.sitemapUrls.join(', ')}` : ''}${sitemapRead}`,
    );
    const adsFacts =
      result.robots.adsTxt && result.robots.adsTxtPubIds.length
        ? ` — ${result.robots.adsTxtPubIds.length} pub-id(s): ${result.robots.adsTxtPubIds.slice(0, 3).join(', ')}`
        : '';
    console.log(
      `    ads.txt: ${fileState('/ads.txt', !!result.robots.adsTxt)}${adsFacts}`,
    );
    console.log(
      `    security.txt: ${fileState('/.well-known/security.txt', !!result.robots.securityTxt, 'yellow')}${formatSecurityTxtSummary(result.robots.securityTxtSummary)}`,
    );
    const h = result.robots.humansTxtSummary;
    const humansFacts = h ? ` — ${h.lines} lines${h.contact ? `, Contact: ${h.contact}` : ''}` : '';
    console.log(
      `    humans.txt: ${fileState('/humans.txt', !!result.robots.humansTxt)}${humansFacts}`,
    );
  }

  // Security headers
  if (result.security) {
    console.log(
      c('bold', '  Security Headers') +
        ` ${c(scoreColor(result.security.score), `(${result.security.score}/100)`)}`,
    );
    const headersFrom = finalUrlNote(result);
    if (headersFrom) console.log(`    ${c('dim', headersFrom)}`);
    for (const h of result.security.headers) {
      const icon =
        h.rating === 'good'
          ? h.info ? c('dim', 'i') : c('green', '+')
          : h.rating === 'warning'
            ? c('yellow', '~')
            : h.rating === 'missing'
              ? c('dim', '-')
              : c('red', '!');
      console.log(`    ${icon} ${h.name}: ${h.detail}`);
    }
    for (const line of headerDriftLines(result.assets?.headerDrift)) console.log(`    ${c('yellow', '~')} ${line}`);
    if (result.security.reportEndpoints?.length) {
      console.log(
        `    ${c('cyan', '◆')} Report collectors (CSP/NEL): ${result.security.reportEndpoints.join(', ')}`,
      );
    }
    if (result.security.formProviders.length) {
      console.log(
        `    ${c('cyan', '◆')} Form/booking providers (CSP): ${result.security.formProviders.join(', ')}`,
      );
    }
    if (result.exposedIdentifiers?.length) {
      console.log(`    ${c('yellow', '◆')} Exposed identifiers: ${formatExposedIdentifiers(result.exposedIdentifiers)}`);
    }
    const rowsNote = pageRowsNote(result, only);
    if (rowsNote) console.log(`    ${c('dim', rowsNote)}`);
    const idSourcesNote = identifiersNote(result, only);
    if (idSourcesNote) console.log(`    ${c('dim', idSourcesNote)}`);
  }

  // SEO
  if (result.seo) {
    const headline = seoHeadline(result.seo);
    const color =
      result.seo.score === null
        ? 'dim'
        : headline.includes('(partial)')
          ? 'yellow'
          : scoreColor(result.seo.score);
    const noindexNote = result.isNoindex && result.seo.skipped?.length
      ? ` ${c('dim', '— noindex: meta description/canonical/hreflang/JSON-LD not scored')}`
      : '';
    console.log(`  ${c(color, headline)}${noindexNote}`);
    const seoFrom = finalUrlNote(result);
    if (seoFrom) console.log(`    ${c('dim', seoFrom)}`);
    const seoMissing = headline.includes('(partial)') ? seoNotEvaluated(result.seo) : [];
    if (seoMissing.length > 0) console.log(`    ${c('dim', `not evaluated: ${seoMissing.join(', ')}`)}`);
    for (const check of result.seo.checks) {
      const icon =
        check.rating === 'good'
          ? c('green', '+')
          : check.rating === 'warning'
            ? c('yellow', '~')
            : check.rating === 'missing'
              ? c('dim', '-')
              : c('red', '!');
      console.log(`    ${icon} ${check.name}: ${check.detail}`);
    }
    for (const [name, why] of Object.entries(result.seo.skipReasons ?? {})) console.log(`    ${c('dim', `i ${name}: ${why}`)}`);
    const soft404 = softNotFoundText(result.seo.soft404);
    if (soft404) console.log(`    ${result.seo.soft404!.intended ? c('dim', `i Soft 404: ${soft404}`) : `${c('yellow', '~')} Soft 404: ${soft404}`}`);
  }

  // Technology detection
  if (result.tech && result.tech.technologies.length > 0) {
    console.log(c('bold', '  Technology'));
    for (const t of result.tech.technologies) {
      const conf = t.confidence >= 90 ? '' : c('dim', ` (${t.confidence}%)`);
      console.log(`    ${t.name}${conf} — ${c('dim', t.evidence)}`);
    }
  }

  // Content classification
  if (result.content) {
    const cls = result.content;
    const label = cls.isAdult ? c('red', 'ADULT') : c('green', 'CLEAN');
    console.log(c('bold', '  Content Classification'));
    console.log(`    Rating: ${label} (score: ${cls.adultScore})`);

    if (cls.signals.length > 0) {
      console.log(`    Signals (${cls.signals.length}):`);
      for (const s of cls.signals.slice(0, 10)) {
        const col = severityColor(s.severity);
        console.log(`      ${c(col, `[${s.severity}]`)} ${s.value} — ${s.location}`);
      }
      if (cls.signals.length > 10) {
        console.log(`      ... and ${cls.signals.length - 10} more`);
      }
    }

    if (cls.affiliateLinks.length > 0) {
      console.log(`    Affiliate links (${cls.affiliateLinks.length}):`);
      for (const a of cls.affiliateLinks.slice(0, 5)) {
        const adultTag = a.isAdult ? c('red', ' [ADULT]') : '';
        console.log(`      ${a.network ?? 'unknown'}: ${a.url.slice(0, 70)}${adultTag}`);
      }
    }

    if (cls.adNetworks.length > 0) {
      const groups = adNetworkGroups(cls.adNetworks);
      console.log(`    Ad networks (${groups.length}):`);
      for (const a of groups) {
        const adultTag = a.isAdult ? c('red', ' [ADULT]') : '';
        console.log(`      ${a.name}${a.count > 1 ? ` ×${a.count}` : ''}${adultTag}`);
      }
    }
  }

  // Per-page audits (explicit --pages routes)
  if (result.pageAudits?.length) {
    console.log(c('bold', '  Page Audits'));
    for (const p of result.pageAudits) {
      if (!p.ok) {
        console.log(
          `    ${c('yellow', p.route)}${pageRedirectNote(p)} — ${c('red', p.statusCode ? `HTTP ${p.statusCode}` : 'unreachable')}`,
        );
        continue;
      }
      if (p.notAudited) {
        console.log(`    ${c('cyan', p.route)}${pageRedirectNote(p)} — ${c('dim', `(${p.notAudited}, not audited)`)}`);
        continue;
      }
      const seoStr = p.seoScore !== null ? c(scoreColor(p.seoScore), pageSeoLabel(p)) : 'SEO n/a';
      const noindexStr = p.isNoindex ? ` ${c('yellow', '[NOINDEX]')}` : '';
      console.log(`    ${c('cyan', p.route)}${pageRedirectNote(p)} — ${seoStr}${noindexStr}`);
      if (p.title) console.log(`      Title: ${p.title.slice(0, 70)}`);
      if (p.htmlLang) console.log(`      Lang: ${p.htmlLang}`);
      if (p.canonicalUrl) console.log(`      Canonical: ${p.canonicalUrl}`);
      const hl = pageHreflangLine(p);
      if (hl) console.log(`      ${p.hreflang.length ? hl : c('dim', hl)}`);
      if (p.formEndpoints.length) {
        console.log(`      Form endpoints: ${p.formEndpoints.map(shortenUrl).join(', ')}`);
      }
      // The failing checks are what makes "SEO 79/100" actionable — same
      // +/~/- list the root scan prints, but only the misses.
      for (const check of p.seoIssues ?? []) {
        const icon =
          check.rating === 'warning'
            ? c('yellow', '~')
            : check.rating === 'missing'
              ? c('dim', '-')
              : c('red', '!');
        console.log(`      ${icon} ${check.name}: ${check.detail}`);
      }
      const soft404 = softNotFoundText(p.soft404);
      if (soft404) console.log(`      ${p.soft404!.intended ? c('dim', `i Soft 404: ${soft404}`) : `${c('yellow', '~')} Soft 404: ${soft404}`}`);
      const ldHint = jsonLdHintLine(p);
      if (ldHint) console.log(`      ${c('dim', `i ${ldHint}`)}`);
    }
    for (const l of jsonLdIdLines(result.jsonLdIds)) console.log(`    ${l.level === 'warn' ? `${c('yellow', '~')} ${l.text}` : c('dim', `i ${l.text}`)}`);
  }

  // Errors
  const realErrs = realErrors(result.errors);
  if (realErrs.length > 0) {
    console.log(c('bold', '  Errors'));
    for (const e of realErrs) {
      console.log(`    ${c('yellow', e.scanner)}: ${e.error}`);
    }
  }
  const skips = result.errors.filter((e) => e.error.startsWith('skipped'));
  if (skips.length > 0) {
    console.log(c('bold', '  Skipped'));
    for (const e of skips) {
      console.log(`    ${c('dim', e.scanner)}: ${e.error}`);
    }
  }

  console.log('');
}

function formatRobotsSummary(sum: RobotsTxtSummary | undefined): string {
  if (!sum) return '';
  const parts: string[] = [];
  if (sum.blocksAll) parts.push(c('yellow', 'Disallow / (User-agent: *)'));
  else if (sum.blockedAgents.length)
    parts.push(
      `blocks: ${sum.blockedAgents.slice(0, 5).join(', ')}${sum.blockedAgents.length > 5 ? ` +${sum.blockedAgents.length - 5}` : ''}`,
    );
  if (sum.disallowPaths.length)
    parts.push(
      `${sum.disallowPaths.length} disallow path(s): ${sum.disallowPaths.slice(0, 4).join(' ')}${sum.disallowPaths.length > 4 ? ' …' : ''}`,
    );
  return parts.length ? ` — ${parts.join('; ')}` : '';
}

function formatSecurityTxtSummary(sum: SecurityTxtSummary | undefined): string {
  if (!sum) return '';
  const parts: string[] = [];
  if (sum.contacts.length) parts.push(`Contact ${sum.contacts.slice(0, 2).join(', ')}`);
  if (sum.expires) {
    const d = sum.expiresInDays;
    let tag = '';
    if (d === null) tag = c('yellow', 'unparseable');
    else if (d < 0) tag = c('red', `expired ${Math.abs(d)}d ago`);
    else if (d > 366) tag = c('yellow', `${d}d — RFC 9116 recommends <1y`);
    else tag = c('green', `${d}d, ok`);
    parts.push(`Expires ${sum.expires.slice(0, 10)} (${tag})`);
  } else {
    parts.push(c('yellow', 'no Expires (required by RFC 9116)'));
  }
  if (sum.hasSignature) parts.push('PGP-signed');
  return ` — ${parts.join(', ')}`;
}

function shortenUrl(url: string): string {
  try {
    const u = new URL(url, 'https://placeholder.test');
    // For same-domain paths, show path only
    if (u.hostname === 'placeholder.test') return u.pathname;
    // For external URLs, show host + path (truncated)
    const full = `${u.host}${u.pathname}`;
    return full.length > 60 ? full.slice(0, 57) + '...' : full;
  } catch {
    return url.length > 60 ? url.slice(0, 57) + '...' : url;
  }
}
