import {
  scanDomain,
  validateScannerNames,
  expandScanners,
  SELECTABLE_SCANNERS,
} from '../scanners/index.js';
import type { PeepConfig, CheckResult, ScanResult, PageAudit, SecurityTxtSummary, SeoResult } from '../types.js';
import { withCheckFindings, isIgnoredHsts, type FindingContext } from '../findings.js';
import {
  c,
  getCluster,
  scoreColor,
  describeHttpStatus,
  isErrorStatus,
  parsePagesFlag,
  emailAuthChecks,
  dmarcFixSuggestion,
  isExplicitHttpTarget,
  hasNoRegistrableDomain,
  routeMatchesGlob,
  isRootAudit,
} from '../utils.js';
import { SEO_CHECK_NAMES } from '../scanners/seo.js';
import { seoHeadline, overrideLines } from './scan.js';
import { indexabilityFailures, noindexSource, robotsDisallows } from '../indexability.js';
import { exitAfterFlush } from '../flush.js';
import { headersFileLines } from '../headers-file.js';
import { UsageError } from '../cli.js';
import { isClusterViolation } from './classify.js';
import { SCORED_SECURITY_ROWS } from '../scanners/security.js';

const DEFAULT_SECURITY_THRESHOLD = 50;

/** SEO checks scanSeo does not evaluate on a noindex page (src/scanners/seo.ts,
 *  the `noindex && htmlScanned` branch) — a `--require-seo` for one of them is
 *  not judged there, and the gate says so. */
const NOINDEX_SKIPPED_SEO_CHECKS = ['Meta Description', 'Canonical URL', 'Hreflang', 'Structured Data'];

export interface CheckGateOptions {
  clusterOverride: string | null;
  securityThreshold: number;
  /** --min-score was typed (the threshold is not the default). */
  minScoreTyped?: boolean;
  requireSecurityTxt: boolean;
  /** --expect noindex / --prelaunch: converts an otherwise-failing noindex into
   *  a PASS annotated in `notes`. Must be threaded in explicitly per call — never
   *  defaulted from config, or a forgotten noindex after launch would go silent. */
  expectNoindex: boolean;
  /** The flag that set it, as typed (`--prelaunch`), for the note on an indexable site. */
  expectNoindexFlag?: string;
  /** Scanner subset the scan was run with (`--only`). Gates that depend on a
   *  scanner that was deliberately not run are skipped and noted, not failed. */
  only?: string[];
  /** Minimum SEO score for the root page and every `--pages` route (null = not gated). */
  minSeoScore?: number | null;
  /** SEO checks (by name, e.g. "Open Graph") that must rate `good` on the root
   *  page and every audited route — the "a page lost its og:image" gate. */
  requiredSeoChecks?: string[];
  /** --require-email-auth: SPF must be published with a -all/~all terminal and
   *  DMARC with p=quarantine|reject — a domain that sends transactional mail
   *  (order confirmations, password resets) is spoofable and lands in spam
   *  without them. */
  requireEmailAuth?: boolean;
  /** --expect-hreflang /blog/*:none — routes matching a glob (prefix match on
   *  a trailing `*`) are expected to have no hreflang (deliberately
   *  untranslated); their "Hreflang" check is dropped from `failing` before
   *  --require-seo / --min-seo evaluation instead of flagging it every run. */
  expectHreflang?: Array<{ glob: string; value: 'none' }>;
  /** --expect-noindex /404*,/blog/toolkit/ — routes expected to be noindex (per route, not site-wide). */
  expectNoindexRoutes?: string[];
  /** --require-indexable: the root page and every --pages route must be indexable. */
  requireIndexable?: boolean;
  /** --host: the site the scanned server stands in for (a canonical may name it). */
  hostOverride?: string;
}

/** `--expect-noindex` covers this route; the root is `/`. */
function expectsNoindex(opts: Pick<CheckGateOptions, 'expectNoindexRoutes'>, route: string): boolean {
  return (opts.expectNoindexRoutes ?? []).some((g) => routeMatchesGlob(route, g));
}

/** What `findings[]` must know of this run (src/findings.ts). */
export function findingContext(domain: string, clusters: Record<string, string[]>, opts: CheckGateOptions): FindingContext {
  return { cluster: opts.clusterOverride ?? getCluster(domain, clusters), noindexExpected: opts.expectNoindex || expectsNoindex(opts, '/') };
}

export interface CheckGateResult {
  clusterName: string | null;
  failures: string[];
  notes: string[];
  /** The `notes` that say a gate the caller asked for was not evaluated, or that what it
   *  declared does not hold — `check --brief` keeps them. */
  unevaluated: string[];
}

/** `Disallow: /` for `*`, while Googlebot follows a group of its own that lets it in (RFC 9309). */
const STAR_ONLY_BLOCK = 'crawlers for * (Googlebot is allowed by its own group)';

/** Whether this scan established that the root can be indexed: it answered 2xx without a noindex, and
 *  robots.txt was read and leaves `/` open to `*` and Googlebot (a 404 is an open one). What was not
 *  read is not known, and that is false here. */
function isSeenIndexable(r: ScanResult): boolean {
  const status = r.http?.statusCode ?? 0;
  if (status < 200 || status > 299 || r.http?.authGate || r.isNoindex) return false;
  if (!r.robots || r.robots.fetchFailed?.includes('/robots.txt')) return false;
  return robotsDisallows(r.robots.robotsTxt ?? '', '/') === null;
}

/** ` over 9 of 12 checks (partial)` when the root's score leaves checks out that apply to it; '' for a full score. */
function seoBase(seo: Pick<SeoResult, 'evaluated' | 'total' | 'skipped'>): string {
  return seo.evaluated + (seo.skipped?.length ?? 0) < seo.total ? ` over ${seo.evaluated} of ${seo.total} checks (partial)` : '';
}

/** The same for a `--pages` route. Its page was read, so only a site-level check can be missing, and then the root's score lacks it too. */
function pageSeoBase(p: Pick<PageAudit, 'seoEvaluated'>, seo: Pick<SeoResult, 'checks' | 'total'> | null): string {
  if (!seo || p.seoEvaluated === undefined) return '';
  const complete = ['robots.txt', 'Sitemap'].every((n) => seo.checks.some((ch) => ch.name === n));
  return complete ? '' : ` over ${p.seoEvaluated} of ${seo.total} checks (partial)`;
}

/** Who a robots.txt closes the whole site to: `all crawlers` (`Disallow: /` under
 *  `User-agent: *`), `crawlers for * (Googlebot is allowed by its own group)`, `Googlebot`,
 *  or null. Null too when the robots scanner did not
 *  run or its result carries no summary (JSON older than 0.2). */
export function robotsBlockedAgent(r: Pick<ScanResult, 'robots'>): string | null {
  const sum = r.robots?.robotsSummary;
  if (!sum) return null;
  if (sum.blocksAll) return robotsDisallows(r.robots?.robotsTxt ?? '', '/')?.googlebotAllowed ? STAR_ONLY_BLOCK : 'all crawlers';
  return sum.blockedAgents.some((a) => a.toLowerCase() === 'googlebot') ? 'Googlebot' : null;
}

/** Why a published security.txt does not satisfy RFC 9116 (`Contact` and `Expires`
 *  are both required), or null when it does. Null too without a summary (JSON
 *  older than 0.2): presence is then all that can be judged. */
export function securityTxtInvalidReason(sum: SecurityTxtSummary | undefined): string | null {
  if (!sum) return null;
  const why: string[] = [];
  if (sum.contacts.length === 0) why.push('no Contact field');
  if (sum.expires === null) why.push('no Expires field');
  else if (sum.expiresInDays === null) why.push(`Expires "${sum.expires}" is not a date`);
  else if (sum.expiresInDays < 0) why.push(`expired ${-sum.expiresInDays} day${sum.expiresInDays === -1 ? '' : 's'} ago`);
  return why.length > 0 ? why.join(', ') : null;
}

/** ` (redirects to /404, 308)` for a route that redirected, '' otherwise. Same-origin
 *  targets print as a path. A suffix, so `classifyCheckFailure` (src/utils.ts) still
 *  reads the route and the rule from the head of the line. */
export function routeHop(p: Pick<PageAudit, 'url' | 'redirectStatus' | 'redirectedTo'>): string {
  if (!p.redirectedTo) return '';
  let to = p.redirectedTo;
  try {
    const u = new URL(p.redirectedTo);
    if (u.origin === new URL(p.url).origin) to = `${u.pathname}${u.search}`;
  } catch { /* keep the raw value */ }
  return ` (redirects to ${to}${p.redirectStatus ? `, ${p.redirectStatus}` : ''})`;
}

/**
 * Evaluate a completed scan against the deploy-gate rules. Pure (no I/O, no
 * process.exit) so it can be unit-tested without a real scan — see buildDiff()
 * in commands/diff.ts for the same pattern.
 */
export function evaluateCheck(
  domain: string,
  scanResult: ScanResult,
  clusters: Record<string, string[]>,
  opts: CheckGateOptions,
): CheckGateResult {
  const failures: string[] = [];
  const notes: string[] = [];
  const unevaluated: string[] = [];
  /** A note on a gate that was asked for and not judged, or on a declaration that does not hold. */
  const notEvaluated = (note: string): void => { notes.push(note); unevaluated.push(note); };
  const noteFor = (typed: boolean | undefined) => typed ? notEvaluated : (note: string): void => { notes.push(note); };

  const clusterName = opts.clusterOverride ?? getCluster(domain, clusters);

  // Check 0: the site actually answers. A 5xx (or a 4xx on the root path) is
  // an outage/misconfig, and every other gate would otherwise be evaluated
  // against the error page — a Cloudflare 526 page can score 27/100 on
  // security and PASS a lenient threshold while the site is down. Listed
  // first because it is the root cause of whatever follows.
  if (isErrorStatus(scanResult.http?.statusCode)) {
    const code = scanResult.http!.statusCode;
    failures.push(`HTTP ${code} — ${describeHttpStatus(code)}`);
  }

  // Check 0b: auth-gated target — the fetched document is an IdP login page
  // (e.g. whole host behind Cloudflare Access), so every content-derived gate
  // below would grade the wrong document. Fail distinctly and skip those
  // gates; DNS-based email auth (check 6b) still runs.
  const authGate = scanResult.http?.authGate;
  if (authGate) {
    failures.push(
      `Target requires authentication (${authGate.provider}) — scanned document is the login challenge, not the site (${authGate.detail})`,
    );
    const typed = opts.requireIndexable || opts.requireSecurityTxt || opts.minScoreTyped || opts.minSeoScore != null || (opts.requiredSeoChecks ?? []).length > 0;
    noteFor(typed)('noindex/security/SEO/content gates not evaluated (auth-gated)');
  }

  // Check 1: no adult signals on a clean-class site — with clusters configured, a site in no
  // cluster is one (the rule of `classify` and `correlate`). `--cluster` alone names a class too.
  const clustersConfigured = clusterName !== null || Object.keys(clusters).length > 0;
  if (!authGate && isClusterViolation(clusterName, scanResult.content?.isAdult === true, clustersConfigured)) {
    const score = `(score: ${scanResult.content!.adultScore})`;
    failures.push(clusterName !== null
      ? `Adult content detected on clean cluster "${clusterName}" ${score}`
      : `Adult content detected on ${domain}, a site in no cluster, judged as clean ${score} — add it to an adult* cluster if that is intended`);
  }

  // Check 2: noindex NOT set (site must be live and indexable) — unless the
  // caller explicitly declared this a pre-launch scan (--expect noindex /
  // --prelaunch), in which case a noindex is the correct, intentional state
  // and converts to a PASS instead of a failure.
  if (!authGate && scanResult.isNoindex) {
    if (opts.expectNoindex) {
      notes.push('noindex (declared pre-launch)');
    } else if (expectsNoindex(opts, '/')) {
      notes.push('/: noindex (expected by --expect-noindex)');
    } else {
      // Under --require-indexable the line names the cause; the wording without it is unchanged.
      const source = opts.requireIndexable ? noindexSource(scanResult.html?.metaRobots, scanResult.http?.xRobotsTag) ?? 'robots meta' : null;
      failures.push(`Site is NOINDEX${source ? ` (${source})` : ''} — remove noindex meta tag / X-Robots-Tag before deploying`);
    }
  }

  // Check 2b: robots.txt must not close the site. `Disallow: /` for every crawler
  // or for Googlebot de-indexes the site as surely as a noindex, and the same
  // pre-launch declaration turns it into a note. Judged when the robots scanner ran.
  const robotsBlock = authGate ? null : robotsBlockedAgent(scanResult);
  // The block is one fact: when it fails here, `--require-seo robots.txt` does not fail on it again.
  const robotsBlockFailed = robotsBlock !== null && !opts.expectNoindex;
  if (robotsBlock) {
    if (opts.expectNoindex) notes.push(`robots.txt blocks ${robotsBlock} (declared pre-launch)`);
    else failures.push(robotsBlock === STAR_ONLY_BLOCK
      ? `robots.txt blocks ${robotsBlock} — remove the "Disallow: /" rule before deploying`
      : `robots.txt blocks ${robotsBlock} (Disallow: /) — remove the rule before deploying`);
  }

  // Declared noindex, and nothing keeps the site out: still a pass, but not a silent one.
  if (opts.expectNoindex && isSeenIndexable(scanResult)) {
    notEvaluated(`${opts.expectNoindexFlag ?? '--expect noindex'}, but ${domain} is indexable (no noindex in the header or a robots meta)`);
  }

  const selected = opts.only ? new Set(expandScanners(opts.only)) : null;
  const ran = (name: string) => !selected || selected.has(name);

  // Check 3: security score >= threshold
  if (!ran('security')) {
    // Threshold 0 is the gate switched off.
    noteFor(opts.minScoreTyped && opts.securityThreshold > 0)('security score not evaluated (excluded by --only)');
  } else if (!authGate) {
    const secScore = scanResult.security?.score ?? 0;
    if (secScore < opts.securityThreshold) {
      failures.push(
        `Security score ${secScore}/100 is below threshold ${opts.securityThreshold} — fix security headers`,
      );
    }
  }

  // Check 4: security.txt required (skipped when auth-gated — the robots
  // fetch was redirected to the login page too)
  if (opts.requireSecurityTxt && !authGate) {
    if (!ran('robots')) {
      notEvaluated('security.txt not checked (robots excluded by --only)');
    } else if (!scanResult.robots?.securityTxt) {
      // Fail closed either way; say so when the miss is a failed fetch, not a 404.
      // The "security.txt not found" prefix is what classifyCheckFailure keys on.
      const fetchFailed = scanResult.robots?.fetchFailed?.includes('/.well-known/security.txt');
      failures.push(
        fetchFailed
          ? `security.txt not found — its fetch failed, so it is not confirmed absent; required by --require-security-txt`
          : `security.txt not found — required by --require-security-txt`,
      );
    } else {
      const why = securityTxtInvalidReason(scanResult.robots.securityTxtSummary);
      if (why) failures.push(`security.txt invalid — ${why}; required by --require-security-txt (RFC 9116)`);
    }
  }

  // Check 5: SEO gates — root page and each --pages route.
  const expectHreflang = opts.expectHreflang ?? [];
  const hreflangExpectedNone = (route: string) =>
    expectHreflang.some((e) => e.value === 'none' && routeMatchesGlob(route, e.glob));
  const minSeo = opts.minSeoScore ?? null;
  const required = (opts.requiredSeoChecks ?? [])
    .map((n) => n.trim().toLowerCase())
    .filter(Boolean);
  if ((minSeo !== null || required.length > 0) && !authGate) {
    const robotsGates = ['robots.txt', 'sitemap'];
    const htmlSide = ran('seo') || ran('html');
    const needsHtmlSide = minSeo !== null || required.some((n) => !robotsGates.includes(n));
    if (!htmlSide && !ran('robots')) {
      notEvaluated('SEO gates not evaluated (html excluded by --only)');
    } else if (!htmlSide) {
      // Only the robots scanner ran: its two checks are the one thing that can
      // be judged; every other SEO gate needs the page.
      if (needsHtmlSide) notEvaluated('SEO gates other than robots.txt/Sitemap not evaluated (html excluded by --only)');
      for (const name of ['robots.txt', 'Sitemap']) {
        if (!required.includes(name.toLowerCase())) continue;
        if (name === 'robots.txt' && robotsBlockFailed) continue;
        const ch = scanResult.seo?.checks.find((x) => x.name === name);
        if (!ch) failures.push(`SEO check "${name}" not passing on / — not evaluated (fetch failed), required by --require-seo`);
        else if (ch.rating !== 'good') failures.push(`SEO check "${name}" not passing on / — ${ch.detail}`);
      }
    } else {
      const targets: Array<{
        base: string;
        label: string;
        score: number | null;
        failing: Array<{ name: string; detail: string }>;
        noindex: boolean;
        hop: string;
      }> = [];
      // robots.txt and Sitemap are facts of the site: one failure, on the first target that shows it.
      const siteLevelFailed = new Set<string>();
      if (scanResult.seo) {
        targets.push({
          base: seoBase(scanResult.seo),
          label: '/',
          score: scanResult.seo.score,
          failing: scanResult.seo.checks.filter((ch) => ch.rating !== 'good'),
          noindex: scanResult.isNoindex,
          hop: '',
        });
      }
      for (const p of scanResult.pageAudits ?? []) {
        // The root page is the first target already: a "/" in --pages is not a second one.
        if (p.ok && !(scanResult.seo && isRootAudit(p, scanResult.url))) targets.push({ base: pageSeoBase(p, scanResult.seo), label: p.route, score: p.seoScore, failing: p.seoIssues ?? [], noindex: p.isNoindex, hop: routeHop(p) });
      }
      // A required check that does not apply to the site is not a pass: say so.
      for (const [name, why] of Object.entries(scanResult.seo?.skipReasons ?? {})) {
        if (required.includes(name.toLowerCase()) && !(name === 'Hreflang' && hreflangExpectedNone('/'))) notEvaluated(`SEO check "${name}" not evaluated on / — ${why}`);
      }
      for (const t of targets) {
        const unjudged = t.noindex ? NOINDEX_SKIPPED_SEO_CHECKS.filter((n) => required.includes(n.toLowerCase())) : [];
        if (unjudged.length > 0) notEvaluated(`${t.label}: ${unjudged.join(', ')} not evaluated (noindex)`);
        const failing = hreflangExpectedNone(t.label)
          ? t.failing.filter((f) => f.name !== 'Hreflang')
          : t.failing;
        if (minSeo !== null && t.score !== null && t.score < minSeo) {
          const why = failing.map((f) => f.name).join(', ');
          failures.push(
            `SEO score ${t.score}/100 on ${t.label}${t.base} is below --min-seo ${minSeo}${t.hop}${why ? ` — failing: ${why}` : ''}`,
          );
        }
        for (const f of failing) {
          if (required.includes(f.name.toLowerCase()) && !(f.name === 'robots.txt' && robotsBlockFailed)) {
            if (robotsGates.includes(f.name.toLowerCase())) {
              if (siteLevelFailed.has(f.name)) continue;
              siteLevelFailed.add(f.name);
            }
            failures.push(`SEO check "${f.name}" not passing on ${t.label} — ${f.detail}${t.hop}`);
          }
        }
      }
      // A required robots.txt / Sitemap check that was not evaluated — the robots
      // scanner ran but the file's fetch failed (timeout, 5xx, 403/429), so scanSeo
      // omitted the check — fails closed, like --require-security-txt.
      if (scanResult.seo && ran('robots')) {
        for (const name of ['robots.txt', 'Sitemap']) {
          if (required.includes(name.toLowerCase()) && !scanResult.seo.checks.some((ch) => ch.name === name)) {
            failures.push(`SEO check "${name}" not passing on / — not evaluated (fetch failed), required by --require-seo`);
          }
        }
      }
      if (!ran('robots')) {
        for (const name of ['robots.txt', 'Sitemap']) {
          if (required.includes(name.toLowerCase())) notEvaluated(`SEO check "${name}" not evaluated (robots excluded by --only)`);
        }
      }
    }
  }
  // Named with or without an SEO gate: the exemption also changes the route's score.
  if (!authGate) {
    for (const p of scanResult.pageAudits ?? []) if (p.ok && p.hreflang.length === 0 && hreflangExpectedNone(p.route)) notes.push(`${p.route}: Hreflang exempt (--expect-hreflang)`);
  }

  // Check 6: every --pages route must answer (2xx) and, unless declared
  // pre-launch, must not be noindex — a route that 404s after a deploy is a
  // broken deploy even when the homepage is fine. Skipped when auth-gated —
  // every route was redirected to the same login page.
  for (const p of authGate ? [] : (scanResult.pageAudits ?? [])) {
    // The root's status and noindex are checks 0 and 2 whenever the root was fetched.
    if (scanResult.http && isRootAudit(p, scanResult.url)) continue;
    if (!p.ok) {
      failures.push(
        `Route ${p.route} ${p.statusCode ? `returned HTTP ${p.statusCode}` : 'unreachable'}${routeHop(p)}`,
      );
    } else if (p.isNoindex && expectsNoindex(opts, isRootAudit(p, scanResult.url) ? '/' : p.route)) {
      notes.push(`${p.route}: noindex (expected by --expect-noindex)`);
    } else if (p.isNoindex && !opts.expectNoindex) {
      failures.push(`Route ${p.route} is NOINDEX${opts.requireIndexable && p.noindexSource ? ` (${p.noindexSource})` : ''}${routeHop(p)} — remove noindex before deploying`);
    } else if (p.isNoindex) {
      notes.push(`${p.route}: noindex (declared pre-launch)`);
    }
  }

  // Check 6a: --require-indexable — opt-in; what checks 0, 2, 2b and 6 do not judge.
  if (opts.requireIndexable && !authGate) {
    const idx = indexabilityFailures(scanResult, {
      ran: (name) => ran(name) || (name === 'html' && ran('seo')),
      exempt: (route) => expectsNoindex(opts, route),
      robotsBlockFailed,
      hostOverride: opts.hostOverride,
      hop: routeHop,
    });
    failures.push(...idx.failures);
    idx.notes.forEach(notEvaluated);
    notes.push(...idx.exempted);
  }

  // Check 6b: email authentication (SPF/DMARC) — opt-in gate.
  if (opts.requireEmailAuth) {
    if (!ran('dns')) {
      notEvaluated('email auth not checked (dns excluded by --only)');
    } else if (hasNoRegistrableDomain(scanResult)) {
      notEvaluated(`email auth not evaluated (${isExplicitHttpTarget(scanResult) ? 'explicit http:// target' : 'IP literal target'} — SPF/DMARC need a real domain)`);
    } else {
      const checks = emailAuthChecks(scanResult.dns, hasNoRegistrableDomain(scanResult));
      if (!checks) {
        notEvaluated('email auth not evaluated (dns scanner produced no result)');
      } else {
        for (const ch of checks) {
          if (ch.name === 'DKIM') continue; // informational only — probed selectors aren't exhaustive
          // info = covered by the org domain's DMARC; a platform host (pages.dev) is info too, and still fails
          if (ch.rating === 'good' || (ch.rating === 'info' && !ch.platform)) continue;
          let line = `${ch.name} ${ch.rating === 'missing' || ch.platform ? 'missing' : 'weak'} — ${ch.detail}`;
          if (ch.name === 'DMARC') {
            const fix = dmarcFixSuggestion(domain, scanResult);
            if (fix) line += ` ${fix}`;
          }
          failures.push(line);
        }
      }
    }
  }

  // Check 7: no critical scan errors — any scanner that actually failed, not
  // just dns/http/tls (a failed `security` scanner used to fail nothing).
  // `pages` is informational, and a deliberate skip (explicit http:// target,
  // --skip-whois) is not a failure.
  const criticalErrors = scanResult.errors.filter(
    (e) => e.scanner !== 'pages' && !e.error.startsWith('skipped'),
  );
  for (const e of criticalErrors) {
    failures.push(`Critical scanner error [${e.scanner}]: ${e.error}`);
  }

  return { clusterName, failures, notes, unevaluated };
}

/**
 * Whether a noindex should PASS as a declared pre-launch state — true for
 * --expect noindex, --prelaunch, --allow-noindex, or --stage pre-launch.
 * --stage only accepts "pre-launch"; any other value is a fatal error rather
 * than a silent no-op (so a typo doesn't quietly disable the gate).
 */
export function resolveExpectNoindex(flags: Record<string, string | boolean>): boolean {
  if (flags.stage !== undefined && flags.stage !== 'pre-launch') {
    throw new UsageError(
      `unknown --stage value: ${String(flags.stage)} (only "pre-launch" is supported)`,
    );
  }
  return (
    flags.prelaunch === true ||
    flags['allow-noindex'] === true ||
    flags.stage === 'pre-launch' ||
    String(flags.expect ?? '').toLowerCase() === 'noindex'
  );
}

/** The flag that declared the noindex, as typed. */
function noindexFlag(flags: Record<string, string | boolean>): string {
  return flags.prelaunch === true ? '--prelaunch'
    : flags['allow-noindex'] === true ? '--allow-noindex'
    : flags.stage === 'pre-launch' ? '--stage pre-launch' : '--expect noindex';
}

/**
 * `--min-score` / `--min-seo`: absent → null. Anything but a number from 0 to
 * 100 is a usage error — 101 is a gate that can never pass, and "abc" or a bare
 * flag used to fall back to the default without a word.
 */
function parseScoreFlag(flags: Record<string, string | boolean>, name: 'min-score' | 'min-seo'): number | null {
  const raw = flags[name];
  if (raw === undefined) return null;
  const n = typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN;
  if (!Number.isFinite(n) || n < 0 || n > 100) {
    throw new UsageError(`invalid --${name}: ${raw === true ? '(no value)' : raw} — expected a number from 0 to 100`);
  }
  return n;
}

/**
 * Parse the --cluster/--min-score/--require-security-txt/--expect(-noindex)/
 * --only/--min-seo/--require-seo/--require-email-auth/--expect-hreflang flags
 * shared by `check` into a `CheckGateOptions`. Pulled out so `fleet` can run
 * the identical gate per domain (for the "same check fails on N/10 domains"
 * rollup) without duplicating this parsing and drifting from `check`.
 */
export function buildCheckGateOptions(flags: Record<string, string | boolean>): CheckGateOptions {
  const clusterOverride = flags.cluster ? String(flags.cluster) : null;
  const minScore = parseScoreFlag(flags, 'min-score');
  const securityThreshold = minScore ?? DEFAULT_SECURITY_THRESHOLD;
  const requireSecurityTxt = flags['require-security-txt'] === true;
  // Explicit, per-invocation escape hatch for the deliberate pre-launch pattern
  // (site public for a payment-provider review but kept noindex until go-live).
  // Deliberately NOT readable from .peeprc — a config default could mask a
  // forgotten noindex after the site actually launches.
  const expectNoindex = resolveExpectNoindex(flags);
  const requireIndexable = flags['require-indexable'] === true;
  if (requireIndexable && expectNoindex) {
    throw new UsageError('--require-indexable contradicts --expect noindex / --prelaunch / --allow-noindex / --stage pre-launch — use one of them (--expect-noindex <routes> exempts single routes)');
  }
  const only = flags.only ? String(flags.only).split(',') : undefined;
  const minSeoScore = parseScoreFlag(flags, 'min-seo');
  const requiredSeoChecks =
    typeof flags['require-seo'] === 'string' ? String(flags['require-seo']).split(',') : [];
  for (const n of requiredSeoChecks) {
    const name = n.trim();
    if (name !== '' && !SEO_CHECK_NAMES.some((k) => k.toLowerCase() === name.toLowerCase())) {
      throw new UsageError(`unknown --require-seo check: ${name} (known: ${SEO_CHECK_NAMES.join(', ')})`);
    }
  }
  const requireEmailAuth = flags['require-email-auth'] === true;
  const expectHreflang =
    typeof flags['expect-hreflang'] === 'string'
      ? String(flags['expect-hreflang'])
          .split(',')
          .filter((entry) => entry.trim() !== '')
          .map((entry) => {
            const [glob, value] = entry.split(':');
            const g = (glob ?? '').trim();
            const v = (value ?? '').trim();
            if (!g || v !== 'none') {
              throw new UsageError(
                `invalid --expect-hreflang entry "${entry.trim()}" — expected <glob>:none, e.g. /blog/*:none`,
              );
            }
            return { glob: g, value: 'none' as const };
          })
      : [];
  if (flags['expect-noindex'] === true) {
    throw new UsageError('--expect-noindex needs a route list, e.g. "/404*" — use --expect noindex for the whole site');
  }
  const expectNoindexRoutes =
    typeof flags['expect-noindex'] === 'string'
      ? String(flags['expect-noindex']).split(',').map((s) => s.trim()).filter(Boolean)
      : [];

  return {
    clusterOverride,
    securityThreshold,
    ...(minScore !== null ? { minScoreTyped: true } : {}),
    requireSecurityTxt,
    expectNoindex,
    ...(expectNoindex ? { expectNoindexFlag: noindexFlag(flags) } : {}),
    only,
    minSeoScore,
    requiredSeoChecks,
    requireEmailAuth,
    expectHreflang,
    expectNoindexRoutes,
    requireIndexable,
    hostOverride: typeof flags.host === 'string' && flags.host !== '' ? flags.host : undefined,
  };
}

/** `--pages 5`: a number of sitemap pages to crawl, not routes to audit. */
export function isPageCount(flags: Record<string, string | boolean>): boolean {
  return typeof flags.pages === 'string' && /^\d+$/.test(flags.pages.trim());
}

/** Flags that decide a gate verdict, in the order a hint prints them. */
const HINT_FLAGS = [
  'cluster', 'min-score', 'require-security-txt', 'expect', 'prelaunch', 'allow-noindex', 'stage',
  'expect-noindex', 'only', 'min-seo', 'require-seo', 'require-email-auth', 'require-indexable', 'expect-hreflang',
  'pages', 'pages-limit', 'host', 'dns', 'headers-file', 'config', 'fleet',
] as const;

/**
 * The gate flags of this run as a command-line fragment, for the `hint` of a
 * `check:` finding: `peep check <target> <these flags>` reproduces the verdict.
 * --host and --dns are carried too: they change which server answers, so a hint
 * without them can pass where the run failed. So are --config, --fleet and --headers-file,
 * with the path as typed: a cluster or a header may exist only there. Output flags are left out. A value with a character outside
 * `A-Za-z0-9_./:@,=-` is double-quoted.
 */
export function gateHintFlags(flags: Record<string, string | boolean>): string {
  const parts: string[] = [];
  for (const name of HINT_FLAGS) {
    const v = flags[name];
    if (v === undefined || v === false) continue;
    // A page count (fleet, for correlation) audits no route, and `check` refuses it.
    if (name === 'pages' && isPageCount(flags)) continue;
    if (v === true) parts.push(`--${name}`);
    else parts.push(`--${name} ${/^[A-Za-z0-9_.\/:@,=-]+$/.test(v) ? v : `"${v.replace(/(["\\$\x60])/g, '\\$1')}"`}`);
  }
  return parts.join(' ');
}

export function securityBreakdownLines(r: ScanResult): string[] {
  return (r.security?.headers ?? []).filter((h) => (h.rating !== 'good' || isIgnoredHsts(h)) && SCORED_SECURITY_ROWS.includes(h.name)).map((h) => `${h.rating === 'warning' ? '~' : '-'} ${h.name}: ${h.detail}`);
}

export async function cmdCheck(
  domain: string,
  config: PeepConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  if (isPageCount(flags)) {
    throw new UsageError('check audits routes — pass --pages /a,/b or --pages all (cap it with --pages-limit N)');
  }
  // `scanning.only` of the config narrows the scan as --only does — the same list `fleet` uses,
  // so the hint of a fleet finding reproduces its verdict.
  const typedGates = buildCheckGateOptions(flags);
  const gateOpts = { ...typedGates, only: typedGates.only ?? config.scanning.only };
  const format = flags.format === 'json' || flags.j === true ? 'json' : 'text';
  // --only narrows the gate's scan the same way it narrows `scan`. WHOIS is
  // skipped by default (slow), but an explicit `--only whois` asks for it.
  const only = gateOpts.only;
  if (only) {
    const unknown = validateScannerNames(only);
    if (unknown.length > 0) {
      console.error(
        `Warning: unknown scanner(s) in ${typedGates.only ? '--only' : 'scanning.only'}: ${unknown.join(', ')}. Known: ${SELECTABLE_SCANNERS.join(', ')}`,
      );
    }
  }
  const skipWhois = !(only?.includes('whois') ?? false);
  const { pageRoutes, allPages, pagesLimit } = parsePagesFlag(flags);

  const brief = flags.brief === true; // implies -q: no "Checking... done" progress line
  if (format === 'text' && !brief) {
    process.stdout.write(`Checking ${c('cyan', domain)}...`);
  }

  const scanResult = await scanDomain(domain, {
    config: config.scanning,
    adultScoreThreshold: config.thresholds.adultScore,
    skipWhois,
    skipAssets: true,
    probeOgImage: true, // assets are skipped for speed; a dead og:image still fails its SEO check
    only,
    // The root page's status is a gate of its own: keep the http result when
    // --only did not select it (no extra request, no score change), or a 503 root
    // would pass under `--only html`.
    retainHttp: true,
    pageRoutes,
    allPages,
    pagesLimit,
    expectHreflang: gateOpts.expectHreflang,
  });

  if (format === 'text' && !brief) {
    console.log(' done');
  }

  const { clusterName, failures, notes, unevaluated } = evaluateCheck(
    domain,
    scanResult,
    config.fleet.clusters,
    gateOpts,
  );
  scanResult.findings = withCheckFindings(scanResult, failures, findingContext(domain, config.fleet.clusters, gateOpts), gateHintFlags(flags));
  const secScore = scanResult.security?.score ?? 0;
  const minSeoScore = gateOpts.minSeoScore;
  const expectNoindex = gateOpts.expectNoindex;
  const securityThreshold = gateOpts.securityThreshold;

  const result: CheckResult = {
    domain,
    passed: failures.length === 0,
    failures,
    notes,
    scanResult,
  };

  if (format === 'json') {
    console.log(JSON.stringify(result, null, 2));
    await exitAfterFlush(result.passed ? 0 : 1);
    return;
  }

  // Text output
  console.log('');
  if (!brief) for (const line of [...overrideLines(config.scanning, domain), ...headersFileLines(scanResult)]) console.log(`  ${line}`);
  if (result.passed) {
    console.log(c('green', `  PASS: ${domain} is ready to deploy`));
  } else {
    console.log(c('red', `  FAIL: ${domain} has ${failures.length} issue(s):`));
    for (const f of failures) {
      console.log(`    ${c('red', '✗')} ${f}`);
    }
  }

  if (brief) {
    // A PASS must not hide a gate that was typed and not judged.
    for (const n of unevaluated) console.log(`  ${c('dim', `note: ${n}`)}`);
    await exitAfterFlush(result.passed ? 0 : 1);
    return;
  }

  // Show key metrics
  console.log('');
  const adultStatus = scanResult.content
    ? scanResult.content.isAdult
      ? c('red', 'ADULT')
      : c('green', 'CLEAN')
    : c('dim', 'n/a');
  const httpStatus = scanResult.http?.statusCode;
  const robotsBlock = robotsBlockedAgent(scanResult);
  const blockedBy = robotsBlock === STAR_ONLY_BLOCK ? 'robots.txt for *, Googlebot allowed' : 'robots.txt';
  const indexStatus = isErrorStatus(httpStatus)
    ? c('red', `DOWN (HTTP ${httpStatus})`)
    : !scanResult.http
      ? c('red', 'UNKNOWN (root not fetched)')
      : scanResult.isNoindex
        ? expectNoindex
          ? c('green', 'NOINDEX (pre-launch, expected)')
          : expectsNoindex(gateOpts, '/')
          ? c('green', 'NOINDEX (expected)')
          : c('yellow', 'NOINDEX')
        : robotsBlock
          ? expectNoindex
            ? c('green', `BLOCKED (${blockedBy}, pre-launch, expected)`)
            : c('yellow', `BLOCKED (${blockedBy})`)
          : c('green', 'LIVE');
  const secStatus = scanResult.security
    ? `${c(scoreColor(secScore, securityThreshold), String(secScore))}/100`
    : c('dim', 'n/a');
  const seoStatus =
    scanResult.seo?.score != null
      ? (() => {
          const headline = seoHeadline(scanResult.seo);
          const partial = headline.includes('(partial)');
          const color = partial ? 'yellow' : scoreColor(scanResult.seo!.score!, minSeoScore ?? 50);
          // A partial headline ("10/12 evaluated") hides the number --min-seo judges.
          return `  |  ${c(color, partial ? `${headline}, score ${scanResult.seo!.score}` : headline)}`;
        })()
      : '';
  console.log(
    `  Content: ${adultStatus}  |  Index: ${indexStatus}  |  Security: ${secStatus}${seoStatus}`,
  );
  if (flags.verbose === true) for (const line of securityBreakdownLines(scanResult)) console.log(`    ${line}`);
  if (scanResult.pageAudits?.length) {
    const routes = scanResult.pageAudits.map((p) => {
      if (!p.ok) return c('red', `${p.route} ✗`);
      const score =
        p.seoScore != null
          ? c(scoreColor(p.seoScore, minSeoScore ?? 50), String(p.seoScore))
          : 'n/a';
      return `${p.route} ${score}${p.seoScore != null ? pageSeoBase(p, scanResult.seo) : ''}${p.isNoindex ? c('yellow', ' [noindex]') : ''}`;
    });
    console.log(`  Routes: ${routes.join('  ')}`);
  }
  if (clusterName) console.log(`  Cluster: ${clusterName}`);
  if (notes.length > 0) {
    for (const n of notes) console.log(`  ${c('dim', `note: ${n}`)}`);
  }
  console.log('');

  await exitAfterFlush(result.passed ? 0 : 1);
}
