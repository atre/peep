import type { ScanResult, Finding } from './types.js';
import { emailAuthChecks, isExplicitHttpTarget } from './utils.js';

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
      hint: `peep scan ${domain} --only http`,
    });
  }

  for (const h of gate ? [] : (result.security?.headers ?? [])) {
    const severity = severityFor(h.rating);
    if (!severity) continue;
    findings.push({
      id: `sec:${domain}/${slug(h.name)}`,
      scope: 'site',
      severity,
      title: `${h.name}: ${h.detail}`,
      detail: h.detail,
      hint: `peep scan ${domain} --only security`,
    });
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
      hint: `peep scan ${domain} --only seo`,
    });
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
      hint: `peep scan ${domain} --only dns`,
    });
  }

  return findings;
}
