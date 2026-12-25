import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { DnsResult, ScanningConfig, ScanResult } from './types.js';
import { DKIM_SELECTORS, dkimKeyBits } from './scanners/dns.js';

export function routeMatchesGlob(route: string, glob: string): boolean { return glob.endsWith('*') ? route.startsWith(glob.slice(0, -1)) : route === glob; }

/** Write `content` to `outFile` (resolved against cwd) and return the absolute path.
 *  Shared by every command that supports --out so the flag isn't a per-command no-op. */
export function writeOutputFile(outFile: string, content: string): string {
  const full = resolve(process.cwd(), outFile);
  writeFileSync(full, content, 'utf-8');
  return full;
}

export function md5(input: string): string {
  return createHash('md5').update(input).digest('hex');
}

export function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}

export function shortHash(input: string): string {
  return md5(input).slice(0, 12);
}

export function normalizeDomain(domain: string): string {
  return domain.replace(/^https?:\/\//i, '').replace(/[/?#].*$/, '').replace(/\/+$/, '').toLowerCase();
}

/**
 * Returns the path/query/fragment that normalizeDomain() discards, or '' when
 * the input is a bare host. A lone trailing slash counts as nothing meaningful,
 * so 'example.com/' → '' but 'example.com/de' → '/de'. Used to warn the user
 * that peep scans the apex and can't audit a specific path.
 */
export function strippedPath(input: string): string {
  const match = input.replace(/^https?:\/\//i, '').match(/[/?#].*$/);
  if (!match) return '';
  const rest = match[0];
  return /^\/+$/.test(rest) ? '' : rest;
}

export function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Origin for scanner fetches — honors an explicit http:// scan target. */
export function origin(domain: string, scheme?: 'https' | 'http'): string {
  return `${scheme ?? 'https'}://${domain}`;
}

export function domainToUrl(domain: string): string {
  if (domain.startsWith('http://') || domain.startsWith('https://')) return domain;
  return `https://${domain}`;
}

export function extractAll(html: string, pattern: RegExp): string[] {
  const results: string[] = [];
  let match: RegExpExecArray | null;
  const re = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : pattern.flags + 'g');
  while ((match = re.exec(html)) !== null) {
    if (match[1]) results.push(match[1]);
    if (match[0].length === 0) re.lastIndex++; // prevent infinite loop on zero-length match
  }
  return results;
}

export function uniqueBy<T>(arr: T[], key: (item: T) => string): T[] {
  const seen = new Set<string>();
  return arr.filter((item) => {
    const k = key(item);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

const COLORS = {
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  reset: '\x1b[0m',
} as const;

export function c(color: keyof typeof COLORS, text: string): string {
  if (!process.stdout.isTTY) return text;
  return `${COLORS[color]}${text}${COLORS.reset}`;
}

export function severityColor(severity: 'critical' | 'high' | 'medium' | 'low'): keyof typeof COLORS {
  const map = { critical: 'red', high: 'yellow', medium: 'cyan', low: 'gray' } as const;
  return map[severity];
}

/** Color for a 0–100 score: green ≥ 80, yellow ≥ `warn` (default 50), red below. */
export function scoreColor(score: number, warn = 50): keyof typeof COLORS {
  if (score >= 80) return 'green';
  if (score >= warn) return 'yellow';
  return 'red';
}

/**
 * Resolve the effective scanning config from CLI flags. `--skip-content-hash` wins
 * over `--hash-content` and the config default; the resolved `hashContent` is always
 * set explicitly so the flag isn't silently dropped when the default is true.
 */
export function resolveScanningConfig(
  flags: Record<string, string | boolean>,
  scanning: ScanningConfig,
): ScanningConfig {
  const skipContentHash = flags['skip-content-hash'] === true;
  const hashContent = skipContentHash
    ? false
    : (flags['hash-content'] === true || scanning.hashContent);
  return { ...scanning, hashContent };
}

/** Default cap on routes for `--pages all` (raise with `--pages-limit <n>`). */
export const DEFAULT_PAGES_LIMIT = 100;

/**
 * Parse the `--pages` flag, which accepts either a count (`--pages 5` → top N
 * sitemap pages, merged form endpoints only) or an explicit comma-separated route
 * list (`--pages /de,/fr/contact` → per-page SEO/hreflang audit of those paths).
 * A bare number is a count; anything else is treated as routes.
 * `--pages all` walks the sitemap (see `scanDomain`) and audits every page, capped by `--pages-limit`.
 */
export function parsePagesFlag(flags: Record<string, string | boolean>): { pages: number; pageRoutes: string[]; allPages: boolean; pagesLimit: number } {
  const rawLimit = typeof flags['pages-limit'] === 'string' ? parseInt(flags['pages-limit'], 10) : NaN;
  const pagesLimit = Number.isFinite(rawLimit) && rawLimit > 0 ? rawLimit : DEFAULT_PAGES_LIMIT;
  const raw = typeof flags.pages === 'string' ? flags.pages.trim() : '';
  if (raw === 'all') return { pages: 0, pageRoutes: [], allPages: true, pagesLimit };
  if (/^\d+$/.test(raw)) return { pages: parseInt(raw, 10), pageRoutes: [], allPages: false, pagesLimit };
  const pageRoutes = raw ? raw.split(',').map((s) => s.trim()).filter(Boolean) : [];
  return { pages: 0, pageRoutes, allPages: false, pagesLimit };
}

/**
 * Map a domain's nameservers to a DNS provider that offers one-click/one-toggle
 * DNSSEC. Used to turn an "unsigned" DNSSEC fact into an actionable finding: if the
 * operator is already on Cloudflare, leaving DNSSEC off is a choice, not a constraint.
 */
const ONE_CLICK_DNSSEC_NS: Array<{ pattern: RegExp; name: string }> = [
  { pattern: /(^|\.)cloudflare\.com$/i, name: 'Cloudflare' },
  { pattern: /(^|\.)dnsimple\.com$/i, name: 'DNSimple' },
];

export function oneClickDnssecProvider(nameservers: string[]): string | null {
  for (const ns of nameservers) {
    const host = ns.trim().toLowerCase().replace(/\.$/, '');
    for (const { pattern, name } of ONE_CLICK_DNSSEC_NS) {
      if (pattern.test(host)) return name;
    }
  }
  return null;
}

export function getCluster(domain: string, clusters: Record<string, string[]>): string | null {
  for (const [name, domains] of Object.entries(clusters)) {
    if (domains.includes(domain)) return name;
  }
  return null;
}

/**
 * A cluster is an adult ("red") cluster when its name starts with "adult".
 * Case-insensitive on purpose: a `.peeprc` cluster named "Adult" used to read
 * as clean, which both failed the deploy gate for correctly-configured adult
 * sites and raised spurious cross-cluster criticals for them.
 */
export function isAdultCluster(cluster: string | null | undefined): boolean {
  return cluster != null && cluster.trim().toLowerCase().startsWith('adult');
}

/**
 * Human meaning of an error status, with the Cloudflare 52x family spelled out —
 * "526" alone sends people to a search engine; "origin certificate invalid"
 * tells them what to fix.
 */
export function describeHttpStatus(status: number): string {
  const known: Record<number, string> = {
    400: 'bad request',
    401: 'authentication required',
    403: 'forbidden — bot protection or access control blocked the request',
    404: 'not found — root path returns 404',
    410: 'gone',
    429: 'rate limited',
    500: 'internal server error',
    502: 'bad gateway — upstream returned an invalid response',
    503: 'service unavailable — maintenance or overloaded',
    504: 'gateway timeout',
    520: 'Cloudflare: origin returned an unknown/empty response',
    521: 'Cloudflare: origin web server is down (connection refused)',
    522: 'Cloudflare: connection to origin timed out',
    523: 'Cloudflare: origin unreachable (DNS/routing)',
    524: 'Cloudflare: origin timed out sending a response',
    525: 'Cloudflare: TLS handshake with origin failed',
    526: 'Cloudflare: origin TLS certificate invalid (Full (strict) mode)',
    530: 'Cloudflare: origin DNS error / tunnel or access blocked',
  };
  return known[status] ?? (status >= 500 ? 'server error' : 'client error');
}

/** True when the response is an error page rather than the site itself. */
export function isErrorStatus(status: number | null | undefined): status is number {
  return typeof status === 'number' && status >= 400;
}

// ── Local-target scan hygiene (explicit http:// targets) ──

/**
 * Status-line reason used for TLS/WHOIS when the scanner is skipped outright
 * because the user passed an explicit `http://` target (e.g. `localhost:9999`
 * LAN/staging) — that target was never expected to have TLS or a registrable
 * WHOIS domain in the first place, so a raw ENOTFOUND/"Invalid domain" error
 * would just be noise. Shared by the scanner gate (src/scanners/index.ts) and
 * the text renderer (src/commands/scan.ts) so the two stay in lockstep.
 */
export const EXPLICIT_HTTP_TARGET_SKIP_REASON = 'skipped (explicit http:// target)';

/**
 * True when a scan's target URL is an explicit `http://` one — set together
 * with `ScanningConfig.scheme` in src/index.ts (only when every domain arg on
 * the command line started with `http://`). Derived from the per-result `url`
 * field rather than threading `ScanningConfig` through every caller (findings,
 * text renderers, check gates) that only has a `ScanResult` in hand.
 */
export function isExplicitHttpTarget(result: Pick<ScanResult, 'url'>): boolean {
  return result.url.startsWith('http://');
}

/** Deliberate-skip reason for WHOIS on an IP-literal target (no registrable domain). */
export const IP_LITERAL_SKIP_REASON = 'skipped (IP literal target)';

/** True when the scan target is a bare IPv4/IPv6 address (with or without a port). */
export function isIpLiteralDomain(domain: string): boolean {
  try { return isIP(new URL(`http://${domain}`).hostname.replace(/^\[|\]$/g, '')) !== 0; } catch { return false; }
}

/**
 * True when the target has no registrable domain, so WHOIS and SPF/DMARC do not
 * apply: an explicit `http://` target or an IP literal. TLS is deliberately NOT
 * covered here — an `https` IP literal is still a TLS target.
 */
export function hasNoRegistrableDomain(result: Pick<ScanResult, 'url' | 'domain'>): boolean {
  return isExplicitHttpTarget(result) || isIpLiteralDomain(result.domain);
}

// ── Email authentication (SPF / DMARC) ──

export interface EmailAuthCheck {
  name: 'SPF' | 'DMARC' | 'DKIM';
  /** `info` = evaluated and acceptable via inheritance (subdomain covered by the org domain's DMARC) — never a finding, never fails `--require-email-auth`. */
  rating: 'good' | 'info' | 'warning' | 'missing' | 'bad';
  /** One-line human summary, e.g. `-all · include: _spf.google.com`. */
  value: string;
  detail: string;
  /** Set when the record is absent because the host sits under a platform suffix
   *  (`pages.dev`) whose DNS the site owner cannot edit: rated `info` (no
   *  finding), yet still not authenticated, so `--require-email-auth` fails on it. */
  platform?: string;
}

/** MX records that name a real exchange — a null MX (RFC 7505, `0 .`) accepts no mail and is left out. */
export function mailExchanges(mx: DnsResult['mx']): DnsResult['mx'] {
  return mx.filter((m) => m.exchange !== '' && m.exchange !== '.');
}

/**
 * No mail exchange and no SPF sender (SPF absent, or exactly `v=spf1 -all`):
 * nothing indicates this host sends mail. Decides the DKIM rating and the
 * DMARC fix advice — it never softens a missing SPF or DMARC record.
 */
export function sendsNoMail(dns: Pick<DnsResult, 'mx' | 'spf' | 'mxError' | 'txtError'>): boolean {
  if (dns.mxError || dns.txtError) return false; // a lookup failed: unknown, not "no MX" or "no SPF"
  if (mailExchanges(dns.mx).length > 0) return false;
  if (!dns.spf) return true;
  const terms = dns.spf.raw.trim().toLowerCase().split(/\s+/).slice(1);
  return terms.length === 1 && terms[0] === '-all';
}

/** Under this size receivers ignore a DKIM key (RFC 8301 §3.2). An unknown size (not RSA, or it does not parse) is not judged. */
const tooWeak = (bits: number | null): boolean => bits !== null && bits < 1024;

/** The host has DKIM keys and receivers ignore every one of them. */
function onlyIgnoredKeys(dns: Pick<DnsResult, 'dkim'>): boolean {
  const keys = dns.dkim ?? [];
  return keys.length > 0 && keys.every((d) => tooWeak(dkimKeyBits(d.raw)));
}

/**
 * `errors[]` text for a scan in which a lookup the email verdicts depend on
 * failed (SERVFAIL, a timeout), all of them in one entry; null when none did.
 */
export function emailLookupError(dns: DnsResult): string | null {
  // A failed DKIM probe is said on the DKIM row only: the selectors are a guess and the row never
  // gates, so one slow selector lookup must not fail `check` through a scan error.
  const failed = ([
    ['MX', dns.mxError], ['SPF', dns.txtError], ['DMARC', dns.dmarcError ?? dns.dmarcOrgError],
  ] as const).flatMap(([name, code]) => (code ? [{ name, code }] : []));
  if (failed.length === 0) return null;
  const names = failed.map((f) => f.name).join(', ');
  return `${names} lookup failed (${[...new Set(failed.map((f) => f.code))].join(', ')}) — ${names} records and the email verdicts that depend on them were not evaluated`;
}

/**
 * Judge a domain's SPF + DMARC posture from the dns scanner output. Returns
 * null when the dns scanner didn't run (or is a pre-0.2 JSON without the
 * fields) — "unknown" must not read as "missing".
 *
 * `explicitHttpTarget` (true for a `localhost:PORT`-shaped explicit http://
 * target) returns `[]` instead — evaluated-and-clean, not "didn't run" — so a
 * bare local target doesn't fire crit SPF/DMARC findings for DNS it was never
 * expected to have. Deliberately not folded into the `!dns` null case above:
 * the DNS scanner may still have run and returned real (empty) data; this is
 * about suppressing the derived judgement, not the scan itself.
 */
export function emailAuthChecks(dns: DnsResult | null | undefined, explicitHttpTarget = false): EmailAuthCheck[] | null {
  if (!dns || dns.spf === undefined || dns.dmarc === undefined) return null;
  if (explicitHttpTarget) return [];
  const out: EmailAuthCheck[] = [];

  // Policy a receiver applies to mail from this host when the host publishes no
  // _dmarc record of its own: the organizational domain's sp= (default p=). A
  // platform suffix (pages.dev) is a public suffix: nothing is inherited from it.
  const inherited =
    !dns.dmarc && dns.dmarcOrg && !dns.platform
      ? { domain: dns.dmarcOrg.domain, policy: dns.dmarcOrg.record.subdomainPolicy ?? dns.dmarcOrg.record.policy }
      : null;
  const inheritedEnforced = inherited !== null && (inherited.policy === 'reject' || inherited.policy === 'quarantine');
  const inheritedVerb = inherited?.policy === 'reject' ? 'rejected' : 'quarantined';

  const platformRow = (name: 'SPF' | 'DMARC', platform: string): EmailAuthCheck => ({
    name, rating: 'info', value: 'none', platform,
    detail: `no ${name} record — ${platform} is a hosting platform's domain, the site owner cannot publish DNS records there; email authentication needs a custom domain`,
  });

  const spf = dns.spf;
  if (!spf) {
    // Without a mail exchange, an enforcing inherited policy makes the missing record acceptable.
    const openPolicy = dns.dmarcOrgError ?? (inheritedEnforced ? dns.dmarcError : undefined);
    // A null MX (`0 .`) names no exchange: the host receives no mail, exactly as with no MX record.
    if (dns.txtError) {
      out.push({ name: 'SPF', rating: 'info', value: 'none', detail: `not evaluated — the TXT lookup failed (${dns.txtError}), so whether this host has an SPF record is unknown` });
    } else if (openPolicy && !dns.platform && mailExchanges(dns.mx).length === 0) {
      out.push({ name: 'SPF', rating: 'info', value: 'none', detail: `not evaluated — the DMARC lookup failed (${openPolicy}), so whether this host needs its own SPF record is unknown` });
    } else if (dns.mxError && inheritedEnforced) {
      out.push({ name: 'SPF', rating: 'info', value: 'none', detail: `not evaluated — the MX lookup failed (${dns.mxError}), so whether this host needs its own SPF record is unknown` });
    } else if (mailExchanges(dns.mx).length === 0 && inheritedEnforced) {
      out.push({ name: 'SPF', rating: 'info', value: 'none', detail: `no MX; covered by ${inherited!.domain} DMARC sp=${inherited!.policy} — this host sends no mail and spoofed mail is ${inheritedVerb} by the organizational policy` });
    } else if (dns.platform) {
      out.push(platformRow('SPF', dns.platform));
    } else {
      out.push({ name: 'SPF', rating: 'missing', value: 'none', detail: 'No SPF record — any server can send mail as this domain (publish `v=spf1 -all` if the domain never sends)' });
    }
  } else {
    const parts: string[] = [];
    if (spf.includes.length) parts.push(`include: ${spf.includes.join(', ')}`);
    if (spf.ip4.length || spf.ip6.length) parts.push(`ip: ${[...spf.ip4, ...spf.ip6].join(', ')}`);
    if (spf.redirect) parts.push(`redirect=${spf.redirect}`);
    const value = [spf.all ?? '(no all)', ...parts].join(' · ');
    if (spf.all === '+all') out.push({ name: 'SPF', rating: 'bad', value, detail: 'SPF ends in +all — every sender passes, record is meaningless' });
    else if (spf.all === '?all' || spf.all === null) out.push({ name: 'SPF', rating: 'warning', value, detail: `SPF has ${spf.all ?? 'no'} terminal — unlisted senders are neutral, not rejected` });
    else if (spf.includes.length + (spf.redirect ? 1 : 0) > 10) out.push({ name: 'SPF', rating: 'warning', value, detail: 'More than 10 include/redirect terms — exceeds the SPF DNS-lookup limit (permerror)' });
    else out.push({ name: 'SPF', rating: 'good', value, detail: spf.all === '-all' ? 'hard fail for unlisted senders' : 'soft fail for unlisted senders' });
  }

  const dkim = dns.dkim ?? [];
  const dmarc = dns.dmarc;
  if (!dmarc) {
    if (dns.dmarcError) {
      out.push({ name: 'DMARC', rating: 'info', value: 'none', detail: `not evaluated — the _dmarc lookup failed (${dns.dmarcError}), so whether this host has a DMARC record is unknown` });
    } else if (dns.platform) {
      out.push(platformRow('DMARC', dns.platform));
    } else if (dns.dmarcOrgError) {
      out.push({ name: 'DMARC', rating: 'info', value: 'none', detail: `not evaluated — this host has no _dmarc record and the lookup at its organizational domain failed (${dns.dmarcOrgError}), so the policy that applies is unknown` });
    } else if (inherited) {
      const value = `inherited from ${inherited.domain} sp=${inherited.policy ?? '?'}`;
      if (inheritedEnforced) out.push({ name: 'DMARC', rating: 'info', value, detail: `no _dmarc record on this host — ${inherited.domain} sp=${inherited.policy} applies (RFC 7489 §6.6.3), spoofed mail is ${inheritedVerb}` });
      else if (inherited.policy === 'none') out.push({ name: 'DMARC', rating: 'warning', value, detail: `no _dmarc record on this host — ${inherited.domain} sp=none applies: monitoring only, spoofed mail is still delivered` });
      else out.push({ name: 'DMARC', rating: 'bad', value, detail: `no _dmarc record on this host — ${inherited.domain} record applies but its policy is ${inherited.policy ? `"${inherited.policy}"` : 'missing'} — malformed` });
    } else {
      out.push({ name: 'DMARC', rating: 'missing', value: 'none', detail: 'No _dmarc record — SPF/DKIM failures are not enforced, spoofed mail is still delivered' });
    }
  } else {
    const parts = [`p=${dmarc.policy ?? '?'}`];
    if (dmarc.subdomainPolicy) parts.push(`sp=${dmarc.subdomainPolicy}`);
    if (dmarc.pct !== null && dmarc.pct !== 100) parts.push(`pct=${dmarc.pct}`);
    if (dmarc.rua.length) parts.push(`rua=${dmarc.rua.join(',')}`);
    if (dmarc.ruf.length) parts.push(`ruf=${dmarc.ruf.join(',')}`);
    const value = parts.join(' ');
    if (dmarc.policy === 'reject' || dmarc.policy === 'quarantine') {
      if (dmarc.pct !== null && dmarc.pct < 100) out.push({ name: 'DMARC', rating: 'warning', value, detail: `p=${dmarc.policy} applies to only ${dmarc.pct}% of mail` });
      else out.push({ name: 'DMARC', rating: 'good', value, detail: `spoofed mail is ${dmarc.policy === 'reject' ? 'rejected' : 'quarantined'}` });
    } else if (dmarc.policy === 'none') {
      const dkimHint = onlyIgnoredKeys(dns) ? ' — every DKIM key is under 1024 bits, replace the key before moving to p=quarantine'
        : dkim.length ? ' — DKIM present, safe to move to p=quarantine' : '';
      out.push({ name: 'DMARC', rating: 'warning', value, detail: `p=none — monitoring only, spoofed mail is still delivered${dkimHint}` });
    } else {
      out.push({ name: 'DMARC', rating: 'bad', value, detail: `DMARC record present but policy is ${dmarc.policy ? `"${dmarc.policy}"` : 'missing'} — malformed` });
    }
  }

  // DKIM is informational — probed only at common selectors, so absence here
  // doesn't prove the domain has none (their selector may not be in the list).
  // Null-sender domain (`v=spf1 -all` authorises nobody + DMARC p=reject):
  // it sends no mail, so no DKIM key is expected — `info`, never a finding.
  const spfTerms = spf ? spf.raw.trim().toLowerCase().split(/\s+/).slice(1) : [];
  const nullSender = spfTerms.length === 1 && spfTerms[0] === '-all'
    && dmarc?.policy === 'reject' && (dmarc.pct === null || dmarc.pct === 100);
  // A key whose size is unknown (not RSA, or it does not parse) is never called weak.
  const dkimKeys = dkim.map((d) => ({ selector: d.selector, bits: dkimKeyBits(d.raw) }));
  const weakKeys = dkimKeys.filter((k) => k.bits !== null && k.bits < 2048);
  if (weakKeys.length) {
    const broken = weakKeys.some((k) => tooWeak(k.bits));
    out.push({
      name: 'DKIM',
      rating: broken ? 'bad' : 'warning',
      value: dkimKeys.map((k) => (weakKeys.includes(k) ? `${k.selector} (${k.bits}-bit)` : k.selector)).join(', '),
      detail: `weak RSA key at selector(s): ${weakKeys.map((k) => `${k.selector} ${k.bits}-bit`).join(', ')} — ${broken ? 'receivers ignore keys under 1024 bits' : 'use a 2048-bit key'}`,
    });
  } else if (dkim.length) {
    out.push({ name: 'DKIM', rating: 'good', value: dkim.map((d) => d.selector).join(', '), detail: `DKIM key found at selector(s): ${dkimKeys.map((k) => (k.bits === null ? k.selector : `${k.selector} (${k.bits}-bit)`)).join(', ')}` });
  } else if (nullSender) {
    out.push({ name: 'DKIM', rating: 'info', value: 'none', detail: 'null-sender domain (SPF -all, DMARC p=reject) — sends no mail, DKIM not expected' });
  } else if (dns.dkimError && !sendsNoMail(dns)) {
    out.push({ name: 'DKIM', rating: 'info', value: 'none', detail: `not evaluated — a DKIM lookup failed (${dns.dkimError}), so whether this host has a key at the common selectors is unknown` });
  } else if (dns.txtError && mailExchanges(dns.mx).length === 0) {
    out.push({ name: 'DKIM', rating: 'info', value: 'none', detail: `not evaluated — the TXT lookup failed (${dns.txtError}), so whether this host sends mail is unknown` });
  } else if (dns.mxError && sendsNoMail({ mx: [], spf: dns.spf })) {
    out.push({ name: 'DKIM', rating: 'info', value: 'none', detail: `not evaluated — the MX lookup failed (${dns.mxError}), so whether this host sends mail is unknown` });
  } else if (sendsNoMail(dns)) {
    out.push({ name: 'DKIM', rating: 'info', value: 'none', detail: 'no MX and no SPF sender — nothing indicates this host sends mail, DKIM not expected' });
  } else {
    out.push({ name: 'DKIM', rating: 'warning', value: 'none', detail: `no DKIM at common selectors (probed: ${DKIM_SELECTORS.join(', ')})` });
  }

  return out;
}

/**
 * Copy-pasteable DMARC remediation for `check`'s ✗ line — the exact record to
 * publish at `_dmarc.<domain>` to clear a non-good DMARC rating. Null when
 * DMARC is already good (p=reject/quarantine at pct=100 — nothing to fix) or
 * the dns scanner didn't run.
 *
 * The rua mailbox prefers a real address already surfaced by the scan (an
 * existing DMARC rua even on the weak record being replaced, then
 * security.txt/CAA contacts) over a guessed `postmaster@<domain>` — still
 * copy-pasteable per-domain, but not fabricated when better data exists.
 */
export function dmarcFixSuggestion(domain: string, r: ScanResult): string | null {
  const dmarc = r.dns?.dmarc;
  if (r.dns === undefined || r.dns === null) return null; // dns scanner didn't run
  if (!dmarc && r.dns.platform) return null; // no record can be published there; the DMARC row says so
  if (!dmarc && (r.dns.dmarcError || r.dns.dmarcOrgError)) return null; // the lookup failed: there may be a record
  // Enforcing while receivers ignore every DKIM key would drop the site's own mail.
  const fix = onlyIgnoredKeys(r.dns) ? '→ fix: replace the DKIM key, then set' : '→ fix: set';

  const identifiers = collectExposedIdentifiers(r);
  const bySource = (source: string) => identifiers.find((i) => i.kind === 'email' && i.source === source)?.value;
  // A guessed postmaster@<domain> is offered only when the domain has a mail exchange to receive it.
  const rua = bySource('DNS DMARC rua') ?? bySource('security.txt Contact') ?? bySource('DNS CAA iodef') ?? bySource('HTML mailto') ?? bySource('HTML text') ?? bySource('HTML page')
    ?? (mailExchanges(r.dns.mx).length > 0 ? `postmaster@${domain}` : null);
  const ruaTag = rua ? `; rua=mailto:${rua}` : '';

  if (!dmarc) {
    if (sendsNoMail(r.dns)) {
      // Name only the records this host does not publish yet. A null MX (`0 .`) is
      // an MX record, so "no MX" is said only when there is none at all.
      const missing = ['_dmarc TXT "v=DMARC1; p=reject;"'];
      if (!r.dns.spf) missing.push('TXT "v=spf1 -all"');
      if (r.dns.mx.length === 0) missing.push('MX "0 ."');
      const lead = r.dns.mx.length === 0 ? 'no MX and no SPF sender' : 'no mail exchange and no SPF sender';
      const what = missing.length === 3 ? 'the null-sender set' : 'the rest of the null-sender set';
      return `→ fix: ${lead} — publish ${what}: ${missing.join(' · ')}`;
    }
    return `${fix} _dmarc TXT "v=DMARC1; p=quarantine${ruaTag}"`;
  }
  if (dmarc.policy === 'reject' || dmarc.policy === 'quarantine') {
    if (dmarc.pct !== null && dmarc.pct < 100) {
      return `${fix} _dmarc TXT "v=DMARC1; p=${dmarc.policy}; pct=100${ruaTag}"`;
    }
    return null; // good — nothing to fix
  }
  // p=none, or malformed/missing p= tag — either way, quarantine is the safe next step
  return `${fix} _dmarc TXT "v=DMARC1; p=quarantine${ruaTag}"`;
}

export interface ExposedIdentifier {
  kind: 'email' | 'profile' | 'handle';
  value: string;
  source: string;
}

/**
 * Every identifier a scan surfaced, with where it came from. `email`: DMARC
 * rua/ruf, CAA iodef, security.txt Contact, and mailto:/body-text on the page
 * itself. `profile`: JSON-LD sameAs URLs and a security.txt Contact URL.
 * `handle`: twitter:site / twitter:creator. Feeds the scan output's "Exposed
 * identifiers" line; only `email` entries feed shared-contact-email
 * correlation (sameAs and twitter:site are correlated from the html result).
 */
export function collectExposedIdentifiers(r: ScanResult): ExposedIdentifier[] {
  const out: ExposedIdentifier[] = [];
  const seen = new Set<string>();
  const push = (kind: ExposedIdentifier['kind'], value: string, source: string) => {
    const key = `${kind}|${value}|${source}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ kind, value, source });
  };
  const add = (value: string, source: string) => push('email', value.toLowerCase(), source);

  const dmarc = r.dns?.dmarc;
  for (const addr of dmarc?.rua ?? []) add(addr, 'DNS DMARC rua');
  for (const addr of dmarc?.ruf ?? []) add(addr, 'DNS DMARC ruf');

  for (const caa of r.dns?.caa ?? []) {
    const m = caa.match(/^iodef\s+(?:mailto:)?(\S+@\S+)$/i);
    if (m?.[1]) add(m[1], 'DNS CAA iodef');
  }

  for (const contact of r.robots?.securityTxtSummary?.contacts ?? []) {
    const email = contact.replace(/^mailto:/i, '');
    if (/^\S+@\S+$/.test(email)) add(email, 'security.txt Contact');
  }

  // `HTML mailto`, `HTML text`, `HTML obfuscated`; JSON written before `emailSources` existed says only `HTML page`.
  for (const email of r.html?.emails ?? []) for (const how of r.html?.emailSources?.[email] ?? ['page']) add(email, `HTML ${how}`);

  // Profile URLs — case kept, URL paths are case-sensitive
  for (const item of r.html?.jsonLd ?? []) {
    for (const url of item.sameAs ?? []) {
      if (/^https?:\/\//i.test(url)) push('profile', url.trim(), 'JSON-LD sameAs');
    }
  }
  for (const contact of r.robots?.securityTxtSummary?.contacts ?? []) {
    if (/^https?:\/\//i.test(contact)) push('profile', contact.trim(), 'security.txt Contact');
  }

  // Social handles from twitter cards
  for (const key of ['twitter:site', 'twitter:creator']) {
    const raw = r.html?.twitterCards?.[key]?.trim();
    if (raw) push('handle', (raw.startsWith('@') ? raw : `@${raw}`).toLowerCase(), key);
  }

  return out;
}

/** `DNS DMARC rua` + `DNS DMARC ruf` → `DNS DMARC rua, ruf`; sources whose leading words differ are listed in full. */
function groupSources(sources: string[]): string {
  const split = sources.map((s) => {
    const i = s.lastIndexOf(' ');
    return i < 0 ? { prefix: '', last: s } : { prefix: s.slice(0, i), last: s.slice(i + 1) };
  });
  const prefix = split[0]?.prefix ?? '';
  if (sources.length > 1 && prefix && split.every((p) => p.prefix === prefix)) {
    return `${prefix} ${split.map((p) => p.last).join(', ')}`;
  }
  return sources.join(', ');
}

/** The text after "Exposed identifiers: " — each value once with its sources grouped; kinds in the order email, profile, handle. */
export function formatExposedIdentifiers(ids: ExposedIdentifier[]): string {
  const groups: string[] = [];
  for (const kind of ['email', 'profile', 'handle']) {
    const byValue = new Map<string, string[]>();
    for (const i of ids) {
      if (i.kind !== kind) continue;
      const sources = byValue.get(i.value) ?? [];
      if (!sources.includes(i.source)) sources.push(i.source);
      byValue.set(i.value, sources);
    }
    if (byValue.size > 0) {
      groups.push(`${kind} ${[...byValue].map(([value, sources]) => `${value} (${groupSources(sources)})`).join(', ')}`);
    }
  }
  return groups.join('; ');
}

/**
 * Reduce one `evaluateCheck()` failure string (see commands/check.ts) down to
 * a stable rollup key: a check `name` plus, for per-route SEO/route checks,
 * the `route` it fired on. Used by `fleet` to group "same check fails on
 * N/10 domains" instead of repeating the identical line per domain.
 *
 * Deliberately pattern-matches the fixed set of failure strings evaluateCheck
 * produces rather than changing its return shape (`failures: string[]`) —
 * that shape is asserted on directly by ~30 check.test.ts cases. A failure
 * shape evaluateCheck doesn't recognize still rolls up fine: it falls back to
 * using the full text as the key, just without route-stripping.
 */
/** True for a gate failure that is a failed fetch (file unknown), not a confirmed miss:
 *  the `security.txt not found — its fetch failed …` and `SEO check "robots.txt"|"Sitemap" …
 *  not evaluated (fetch failed)` wordings of evaluateCheck. Same ids as the real misses —
 *  this only lets a rollup title say "unknown" instead of "missing". */
export function isFetchFailedFailure(failure: string): boolean {
  return /^security\.txt not found — its fetch failed/.test(failure)
    || /^SEO check "[^"]+" not passing on \S+ — not evaluated \(fetch failed\)/.test(failure);
}

export function classifyCheckFailure(failure: string): { route: string | null; name: string } {
  let m = failure.match(/^SEO check "([^"]+)" not passing on (\S+) —/);
  if (m) return { route: m[2], name: m[1] };

  m = failure.match(/^SEO score \d+\/100 on (\S+) is below --min-seo/);
  if (m) return { route: m[1], name: 'SEO score below --min-seo' };

  m = failure.match(/^Route (\S+) (?:returned HTTP \d+|unreachable)(?: \(redirects to .*\))?$/);
  if (m) return { route: m[1], name: 'Route unreachable' };

  m = failure.match(/^Route (\S+) is NOINDEX/);
  if (m) return { route: m[1], name: 'Route NOINDEX' };

  if (/^HTTP \d+ —/.test(failure)) return { route: null, name: 'Site unreachable (HTTP error)' };
  if (failure.startsWith('Adult content detected')) return { route: null, name: 'Adult content on clean cluster' };
  if (failure.startsWith('Site is NOINDEX')) return { route: null, name: 'Site NOINDEX' };
  if (failure.startsWith('Security score')) return { route: null, name: 'Security score below threshold' };
  if (failure.startsWith('security.txt not found')) return { route: null, name: 'security.txt missing' };

  m = failure.match(/^(SPF|DMARC|DKIM) (missing|weak) —/);
  if (m) return { route: null, name: `${m[1]} ${m[2]}` };

  m = failure.match(/^Critical scanner error \[(\w+)\]:/);
  if (m) return { route: null, name: `Critical scanner error [${m[1]}]` };

  return { route: null, name: failure };
}

/** True for targets that are the user's own machine/LAN: explicit http, IP literal, localhost, *.localhost, *.local. */
export function isLocalTarget(domain: string, scheme?: 'http' | 'https'): boolean {
  if (scheme === 'http') return true;
  let h: string;
  try { h = new URL(`http://${domain}`).hostname.replace(/^\[|\]$/g, '').toLowerCase(); } catch { return false; }
  return isIP(h) !== 0 || h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local');
}

/** True for a `--pages` audit of the root page itself, however it was spelled: `/`,
 *  or any route that resolves to `/` (no query) on the scanned origin. The root is
 *  judged from the root scan, so such an audit is not a second target. */
export function isRootAudit(page: { route: string; url: string }, siteUrl: string): boolean {
  if (page.route === '/') return true;
  try {
    const p = new URL(page.url);
    const s = new URL(siteUrl);
    return p.protocol === s.protocol && p.host === s.host && p.pathname === '/' && p.search === '';
  } catch {
    return false;
  }
}

/** Swap scheme and host of a URL for the scan target, keeping path + query. */
export function rebaseToTarget(rawUrl: string, domain: string, scheme: 'http' | 'https'): string {
  try {
    const u = new URL(rawUrl);
    return `${scheme}://${domain}${u.pathname}${u.search}`;
  } catch {
    return rawUrl;
  }
}

/** True when every raw entry is an explicit http:// URL (and there is at least one). */
export function allExplicitHttp(raw: string[]): boolean {
  return raw.length > 0 && raw.every((d) => /^http:\/\//i.test(d));
}

/** Host and port for a TLS connection to `host[:port]`; 443 when no port. */
export function splitHostPort(target: string): { host: string; port: number } {
  const u = new URL(`https://${target}`);
  return { host: u.hostname.replace(/^\[|\]$/g, ''), port: u.port ? Number(u.port) : 443 };
}

/** Errors that are real failures — deliberate skips ("skipped …") are not errors. */
export function realErrors(errors: ScanResult['errors']): ScanResult['errors'] {
  return errors.filter((e) => !e.error.startsWith('skipped'));
}
