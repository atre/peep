import type { ScanResult, Finding } from './types.js';
import { emailAuthChecks, isExplicitHttpTarget, classifyCheckFailure } from './utils.js';

function slug(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/** missing/bad → crit (would fail `peep check`); warning → warn; good → no finding. */
function severityFor(rating: string): 'crit' | 'warn' | null {
  if (rating === 'missing' || rating === 'bad') return 'crit';
  if (rating === 'warning') return 'warn';
  return null;
}

/** Scan target to print in `peep scan …` hints: keeps an explicit http:// scheme. */
export function hintTarget(result: Pick<ScanResult, 'domain' | 'url'>): string {
  return isExplicitHttpTarget(result) ? `http://${result.domain}` : result.domain;
}

/** Deploy-gate failures (`peep check` / `fleet`) as crit `check:<domain>/<rule>` findings. */
export function checkFindings(result: Pick<ScanResult, 'domain' | 'url'>, failures: string[]): Finding[] {
  return failures.map((f) => {
    const { route, name } = classifyCheckFailure(f);
    return {
      id: `check:${result.domain}/${slug(route ? `${name} ${route}` : name)}`,
      scope: 'site' as const,
      severity: 'crit' as const,
      title: f,
      hint: `peep check ${hintTarget(result)}`,
    };
  });
}

/**
 * Convert a scan's non-good checks into pulse-shaped findings — additive to
 * the existing JSON, no existing key changes. Covers security headers, SEO
 * checks, and SPF/DMARC/DKIM; informational/exploratory signals (exposed
 * identifiers, analytics vendors) are deliberately not findings — they have
 * no pass/fail rating to convert.
 */
export function toFindings(result: ScanResult): Finding[] {
  const findings: Finding[] = [];
  const domain = result.domain;
  const target = hintTarget(result);

  // A scanner that could not run at all is a crit finding, first in the list —
  // a total failure must never render as a shorter (greener-looking) findings
  // list. Deliberate skips (explicit http:// target, --skip-whois) and the
  // informational `pages` note are not failures.
  for (const e of result.errors) {
    if (e.scanner === 'pages' || e.error.startsWith('skipped')) continue;
    findings.push({
      id: `scan:${domain}/${e.scanner}`,
      scope: 'site',
      severity: 'crit',
      title: `${e.scanner} scanner failed: ${e.error}`,
      hint: `peep scan ${target} --only ${e.scanner}`,
    });
  }

  // An auth-gated target (e.g. whole host behind Cloudflare Access) means the
  // fetched document is the IdP's login page — its security/SEO checks would
  // be artifacts of the wrong document, so emit one finding saying so instead.
  // Email-auth checks are DNS-based and unaffected by an HTTP gate; they stay
  // (a subdomain without its own _dmarc record is judged against the org
  // domain's record — `dns.dmarcOrg` — so a gated staging host is not "missing").
  const gate = result.http?.authGate;
  if (gate) {
    findings.push({
      id: `sec:${domain}/auth-gated`,
      scope: 'site',
      severity: 'warn',
      title: `Target requires authentication (${gate.provider}) — scanned the login challenge, not the site`,
      detail: gate.detail,
      hint: `peep scan ${target} --only http`,
    });
  }

  for (const h of gate ? [] : (result.security?.headers ?? [])) {
    // Missing hardening headers are warn — a default absent on ten fleet
    // domains is not ten crits; `bad` (an actively wrong value, e.g.
    // Referrer-Policy: unsafe-url) stays crit. Exception: HSTS missing on a
    // host that answers plain HTTP is exploitable (no upgrade path), so it's
    // crit too.
    let severity: 'crit' | 'warn' | null = null;
    if (h.rating === 'bad') severity = 'crit';
    else if (h.rating === 'missing') severity = 'warn';
    else if (h.rating === 'warning') severity = 'warn';
    if (!severity) continue;
    const hstsPlainHttp =
      h.name === 'Strict-Transport-Security' &&
      h.rating === 'missing' &&
      result.http?.finalUrl?.startsWith('http://');
    if (hstsPlainHttp) severity = 'crit';
    const detail = hstsPlainHttp ? `${h.detail} — host answers plain HTTP` : h.detail;
    findings.push({
      id: `sec:${domain}/${slug(h.name)}`,
      scope: 'site',
      severity,
      title: `${h.name}: ${h.detail}`,
      detail,
      hint: `peep scan ${target} --only security`,
    });
  }

  // Certificate expiry — same escalation shape as `check`'s text thresholds
  // (src/commands/scan.ts) but as a finding so fleet tooling sees it too.
  if (result.tls && result.tls.daysUntilExpiry !== null) {
    const d = result.tls.daysUntilExpiry;
    const severity = d <= 14 ? 'crit' : d <= 30 ? 'warn' : null;
    if (severity) {
      findings.push({
        id: `sec:${domain}/tls-expiry`,
        scope: 'site',
        severity,
        title: d < 0 ? `certificate expired ${-d} days ago` : `certificate expires in ${d} days`,
        hint: `peep scan ${target} --only tls`,
      });
    }
  }

  for (const ch of gate ? [] : (result.seo?.checks ?? [])) {
    const severity = severityFor(ch.rating);
    if (!severity) continue;
    findings.push({
      id: `seo:${domain}/${slug(ch.name)}`,
      scope: 'site',
      severity,
      title: `${ch.name}: ${ch.detail}`,
      detail: ch.detail,
      hint: `peep scan ${target} --only seo`,
    });
  }

  for (const p of gate ? [] : (result.pageAudits ?? [])) {
    if (!p.ok) continue;
    for (const ch of p.seoIssues ?? []) {
      const severity = severityFor(ch.rating);
      if (!severity) continue;
      findings.push({
        id: `seo:${domain}/${slug(ch.name)}@${p.route}`,
        scope: 'site',
        severity,
        title: `${p.route} ${ch.name}: ${ch.detail}`,
        detail: ch.detail,
        hint: `peep scan ${target} --pages ${p.route} --only seo`,
      });
    }
  }

  for (const ch of emailAuthChecks(result.dns, isExplicitHttpTarget(result)) ?? []) {
    const severity = severityFor(ch.rating);
    if (!severity) continue;
    findings.push({
      id: `email:${domain}/${slug(ch.name)}`,
      scope: 'site',
      severity,
      title: `${ch.name}: ${ch.detail}`,
      detail: ch.detail,
      hint: `peep scan ${target} --only dns`,
    });
  }

  return findings;
}

/**
 * Fold a `sec:`/`seo:`/`email:`/`scan:` id shared by ≥ 2 domains into one
 * `<prefix>:fleet/<slug>` finding (worst severity, sorted domain list, count)
 * — a fleet's ten identical "CSP missing" findings carry one fact, not ten.
 * Every id whose rollup key (prefix + slug, domain wildcarded) was not
 * shared stays as-is, in input order. Text equivalent: `rollupCheckFailures()`
 * in commands/fleet.ts (that one groups `check` failure strings, not findings).
 */
export function rollupFindings(results: ScanResult[]): Finding[] {
  const totalDomains = results.length;
  const idKey = (id: string): { prefix: string; slug: string } | null => {
    const m = /^([^:]+):[^/]+\/(.+)$/.exec(id);
    return m ? { prefix: m[1], slug: m[2] } : null;
  };

  const groups = new Map<string, { prefix: string; slug: string; members: Array<{ domain: string; finding: Finding }> }>();
  for (const r of results) {
    for (const f of r.findings ?? []) {
      const k = idKey(f.id);
      if (!k) continue;
      const key = `${k.prefix}:*/${k.slug}`;
      let g = groups.get(key);
      if (!g) {
        g = { prefix: k.prefix, slug: k.slug, members: [] };
        groups.set(key, g);
      }
      g.members.push({ domain: r.domain, finding: f });
    }
  }

  const rolledKeys = new Set<string>();
  const rollups: Finding[] = [];
  for (const [key, g] of groups) {
    const domains = [...new Set(g.members.map((m) => m.domain))].sort();
    if (domains.length < 2) continue;
    rolledKeys.add(key);
    const severity = g.members.some((m) => m.finding.severity === 'crit') ? 'crit' : 'warn';
    rollups.push({
      id: `${g.prefix}:fleet/${g.slug}`,
      scope: 'site',
      severity,
      title: `${g.slug} on ${domains.length}/${totalDomains} domains`,
      detail: domains.join(', '),
      count: domains.length,
      domains,
      hint: g.members[0].finding.hint,
    });
  }
  rollups.sort((a, b) => (b.count ?? 0) - (a.count ?? 0) || a.id.localeCompare(b.id));

  const rest: Finding[] = [];
  for (const r of results) {
    for (const f of r.findings ?? []) {
      const k = idKey(f.id);
      const key = k ? `${k.prefix}:*/${k.slug}` : null;
      if (key && rolledKeys.has(key)) continue;
      rest.push(f);
    }
  }

  return [...rollups, ...rest];
}
