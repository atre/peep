import type { MixedContent, SecurityResult, SecurityHeader, SecurityTxtSummary } from '../types.js';
import { mixedContentRow } from './mixed-content.js';
import { commentRow, cookieRow } from './security-rows.js';
import type { ExternalScript, PageScripts } from './security-rows.js';

interface HeaderCheck {
  name: string;
  header: string;
  evaluate: (value: string | null) => { rating: SecurityHeader['rating']; detail: string };
}

const HEADER_CHECKS: HeaderCheck[] = [
  {
    name: 'Strict-Transport-Security',
    header: 'strict-transport-security',
    evaluate: (v) => {
      if (!v) return { rating: 'missing', detail: 'HSTS not set — site can be accessed over plain HTTP' };
      const maxAge = v.match(/max-age=(\d+)/)?.[1];
      const num = maxAge ? parseInt(maxAge, 10) : 0;
      if (num >= 31536000 && /includeSubDomains/i.test(v)) {
        const preload = /preload/i.test(v) ? ' + preload' : '';
        return { rating: 'good', detail: `max-age=${num}, includeSubDomains${preload}` };
      }
      if (num >= 31536000) return { rating: 'warning', detail: `max-age OK but missing includeSubDomains` };
      return { rating: 'warning', detail: `max-age=${num} is below recommended 31536000 (1 year)` };
    },
  },
  {
    name: 'Content-Security-Policy',
    header: 'content-security-policy',
    evaluate: (v) => {
      if (!v) return { rating: 'missing', detail: 'No CSP — vulnerable to XSS and injection attacks' };
      // Parse CSP directives individually — only flag unsafe-inline/unsafe-eval in script-src
      // style-src 'unsafe-inline' is standard practice (Tailwind, utility CSS) and acceptable
      const directives = parseCspDirectives(v);
      const scriptSrc = directives['script-src'] ?? directives['default-src'] ?? [];
      const hasUnsafeInline = scriptSrc.includes("'unsafe-inline'");
      const hasUnsafeEval = scriptSrc.includes("'unsafe-eval'");
      const styleSrc = directives['style-src'];
      const styleNote = styleSrc?.includes("'unsafe-inline'") ? ' (style-src unsafe-inline — acceptable)' : '';
      if (hasUnsafeInline && hasUnsafeEval) return { rating: 'warning', detail: `CSP present but script-src allows unsafe-inline and unsafe-eval${styleNote}` };
      if (hasUnsafeInline) return { rating: 'warning', detail: `CSP present but script-src allows unsafe-inline${styleNote}` };
      if (hasUnsafeEval) return { rating: 'warning', detail: `CSP present but script-src allows unsafe-eval${styleNote}` };
      return { rating: 'good', detail: `CSP configured${styleNote}` };
    },
  },
  {
    name: 'X-Frame-Options',
    header: 'x-frame-options',
    evaluate: (v) => {
      if (!v) return { rating: 'missing', detail: 'No X-Frame-Options — site can be embedded in iframes (clickjacking risk)' };
      if (/^DENY$/i.test(v)) return { rating: 'good', detail: 'DENY — no framing allowed' };
      if (/^SAMEORIGIN$/i.test(v)) return { rating: 'good', detail: 'SAMEORIGIN — same-origin framing only' };
      return { rating: 'warning', detail: `Unexpected value: ${v}` };
    },
  },
  {
    name: 'X-Content-Type-Options',
    header: 'x-content-type-options',
    evaluate: (v) => {
      if (!v) return { rating: 'missing', detail: 'No X-Content-Type-Options — MIME sniffing possible' };
      if (/nosniff/i.test(v)) return { rating: 'good', detail: 'nosniff' };
      return { rating: 'warning', detail: `Unexpected value: ${v}` };
    },
  },
  {
    name: 'Referrer-Policy',
    header: 'referrer-policy',
    evaluate: (v) => {
      if (!v) return { rating: 'missing', detail: 'No Referrer-Policy — full URL may leak in referrer headers' };
      const strict = ['no-referrer', 'strict-origin', 'strict-origin-when-cross-origin', 'same-origin'];
      if (strict.some((s) => v.toLowerCase().includes(s))) return { rating: 'good', detail: v };
      if (v.toLowerCase() === 'unsafe-url') return { rating: 'bad', detail: 'unsafe-url leaks full URL to all origins' };
      return { rating: 'warning', detail: v };
    },
  },
  {
    name: 'Permissions-Policy',
    header: 'permissions-policy',
    evaluate: (v) => {
      if (!v) return { rating: 'missing', detail: 'No Permissions-Policy — browser features unrestricted' };
      return { rating: 'good', detail: v.length > 80 ? v.slice(0, 77) + '...' : v };
    },
  },
  {
    name: 'Cross-Origin-Opener-Policy',
    header: 'cross-origin-opener-policy',
    evaluate: (v) => {
      if (!v) return { rating: 'missing', detail: 'No COOP — cross-origin window access unrestricted' };
      if (/same-origin/i.test(v)) return { rating: 'good', detail: v };
      if (/same-origin-allow-popups/i.test(v)) return { rating: 'good', detail: v };
      return { rating: 'warning', detail: v };
    },
  },
  {
    name: 'Cross-Origin-Embedder-Policy',
    header: 'cross-origin-embedder-policy',
    evaluate: (v) => {
      if (!v) return { rating: 'missing', detail: 'No COEP — cross-origin resources loaded without opt-in' };
      if (/require-corp/i.test(v)) return { rating: 'good', detail: v };
      if (/credentialless/i.test(v)) return { rating: 'good', detail: v };
      return { rating: 'warning', detail: v };
    },
  },
  {
    name: 'Cross-Origin-Resource-Policy',
    header: 'cross-origin-resource-policy',
    evaluate: (v) => {
      if (!v) return { rating: 'missing', detail: 'No CORP — resources can be embedded by any origin' };
      if (/same-origin/i.test(v)) return { rating: 'good', detail: v };
      if (/same-site/i.test(v)) return { rating: 'good', detail: v };
      if (/cross-origin/i.test(v)) return { rating: 'good', detail: `${v} — public resource sharing` };
      return { rating: 'warning', detail: v };
    },
  },
  {
    name: 'Server header',
    header: 'server',
    evaluate: (v) => {
      if (!v) return { rating: 'good', detail: 'Not disclosed' };
      // Check for version disclosure
      if (/\d+\.\d+/.test(v)) return { rating: 'warning', detail: `${v} — version disclosed` };
      return { rating: 'good', detail: v };
    },
  },
  {
    name: 'X-Powered-By',
    header: 'x-powered-by',
    evaluate: (v) => {
      if (!v) return { rating: 'good', detail: 'Not disclosed' };
      return { rating: 'warning', detail: `${v} — technology stack disclosed` };
    },
  },
];

/** Rows that move the score: the header checks above and security.txt. Every other row (CORS, cookies, mixed content, HTML comments, the CSP allowlists) moves no score. */
export const SCORED_SECURITY_ROWS: readonly string[] = [...HEADER_CHECKS.map((check) => check.name), 'security.txt'];

/** What makes a published security.txt invalid under RFC 9116, which requires
 *  `Contact` and `Expires`. Empty = valid. */
export function securityTxtProblems(summary: SecurityTxtSummary): string[] {
  const problems: string[] = [];
  if (summary.contacts.length === 0) problems.push('no Contact field');
  if (!summary.expires) problems.push('no Expires field');
  else if (summary.expiresInDays === null) problems.push('Expires is not a valid date');
  else if (summary.expiresInDays < 0) problems.push(`expired ${-summary.expiresInDays}d ago`);
  return problems;
}

export function scanSecurity(
  headers: Record<string, string>,
  opts?: {
    hasSecurityTxt?: boolean;
    securityTxt?: SecurityTxtSummary | null;
    /** Text of the page's HTML comments (html.comments). */
    comments?: string[];
    scriptSources?: string[];
    domain?: string;
    /** Final URL of the root response: what `'self'` means, and whether it was https. */
    pageUrl?: string | null;
    setCookies?: string[];
    mixedContent?: MixedContent | null;
    pageScripts?: PageScripts | null;
  },
): SecurityResult {
  const results: SecurityHeader[] = [];
  let points = 0;
  let maxPoints = 0;
  const pageUrl = opts?.pageUrl ?? (opts?.domain ? `https://${opts.domain}/` : null);
  const plainHttp = /^http:/i.test(pageUrl ?? '');

  for (const check of HEADER_CHECKS) {
    const value = headers[check.header] ?? null;
    if (plainHttp && value && check.name === 'Strict-Transport-Security') {
      // A header browsers ignore: a fact, and the same score as sending none.
      results.push({ name: check.name, present: true, value, rating: 'good', info: true, detail: 'sent over plain http — browsers ignore it (RFC 6797 §8.1)' });
      maxPoints += 15;
      continue;
    }
    const { rating, detail } = check.evaluate(value);
    results.push({
      name: check.name,
      present: value !== null,
      value,
      rating,
      detail,
    });

    // Score: good=full, warning=half, missing/bad=0
    const weight = check.name === 'X-Powered-By' || check.name === 'Server header' ? 5 : 15;
    maxPoints += weight;
    if (rating === 'good') points += weight;
    else if (rating === 'warning') points += Math.floor(weight / 2);
  }

  // security.txt presence is a best-practice indicator (+5 bonus points)
  // Only scored when the robots scanner ran and the security.txt fetch got a
  // definitive answer (hasSecurityTxt is boolean, not undefined)
  if (opts?.hasSecurityTxt != null) {
    const secTxtWeight = 5;
    maxPoints += secTxtWeight;
    const secTxtProblems = opts.hasSecurityTxt && opts.securityTxt ? securityTxtProblems(opts.securityTxt) : [];
    if (opts.hasSecurityTxt && secTxtProblems.length > 0) {
      points += Math.floor(secTxtWeight / 2);
      results.push({
        name: 'security.txt',
        present: true,
        value: 'invalid',
        rating: 'warning',
        detail: `security.txt published but not valid (RFC 9116): ${secTxtProblems.join('; ')}`,
      });
    } else if (opts.hasSecurityTxt) {
      points += secTxtWeight;
      results.push({
        name: 'security.txt',
        present: true,
        value: 'present',
        rating: 'good',
        detail: 'security.txt published — responsible disclosure contact available',
      });
    } else {
      results.push({
        name: 'security.txt',
        present: false,
        value: null,
        rating: 'missing',
        detail: 'No security.txt — consider adding /.well-known/security.txt',
      });
    }
  }

  // CORS: access-control-allow-origin: * (informational, no score impact)
  const corsHeader = headers['access-control-allow-origin'];
  if (corsHeader === '*') {
    results.push({
      name: 'Access-Control-Allow-Origin',
      present: true,
      value: '*',
      rating: 'warning',
      detail: 'CORS allows all origins (*) — acceptable for public static assets, risky for APIs with auth',
    });
  }

  // Browsers refuse a credentialed response whose ACAO is `*`: the pair never works.
  if (corsHeader?.trim() === '*' && headers['access-control-allow-credentials']?.trim() === 'true') {
    results.push({
      name: 'Access-Control-Allow-Credentials',
      present: true,
      value: 'true',
      rating: 'warning',
      detail: 'true together with Access-Control-Allow-Origin: * — browsers refuse this pair, so the CORS config is broken; name the allowed origin or drop credentials',
    });
  }

  // The rows below come from the page and its cookies; none of them moves the score.
  const pageRows = [
    cookieRow(opts?.setCookies ?? [], /^https:/i.test(pageUrl ?? '')),
    opts?.mixedContent ? mixedContentRow([{ route: '/', found: opts.mixedContent }]) : null,
    commentRow(opts?.comments ?? [], opts?.domain),
    ...(pageUrl ? cspAllowlistRows(headers['content-security-policy'], pageUrl, opts?.scriptSources ?? [], opts?.pageScripts) : []),
  ];
  for (const row of pageRows) if (row) results.push(row);

  const score = maxPoints === 0 ? 100 : Math.round((points / maxPoints) * 100);

  return {
    score,
    headers: results,
    formProviders: extractCspFormProviders(headers),
    reportEndpoints: extractReportEndpoints(headers),
    ...(opts?.mixedContent && opts.mixedContent.active.length + opts.mixedContent.passive.length > 0 ? { mixedContent: opts.mixedContent } : {}),
  };
}

// Cloudflare's NEL collector is injected on every proxied zone — its per-response
// token is not an operator identity, so it never counts as a shared collector.
const COMMODITY_REPORT_HOSTS = ['a.nel.cloudflare.com'];

/**
 * Collect the URLs violation reports are sent to: CSP `report-uri`, the
 * `Report-To` header (JSON groups with `endpoints[].url`, also used by NEL) and
 * the newer `Reporting-Endpoints` header (`name="url", …`). Normalized to
 * `host/path` (lowercased host, query dropped) so the same collector matches
 * across sites even when a per-site query token differs.
 */
/** Hosts whose platform defaults set ACAO: * unless overridden — annotate
 *  instead of reading as an app-level CORS misconfiguration. */
const ACAO_HOST_DEFAULTS: Record<string, string> = {
  'Cloudflare Pages': '_headers',
};

/** Annotate a permissive ACAO finding when it's a known host's platform
 *  default (e.g. Cloudflare Pages) rather than an app-level choice. Mutates
 *  in place — called after tech detection, which runs after security. */
export function annotateHostDefaults(headers: SecurityHeader[], techNames: string[]): void {
  const acao = headers.find((h) => h.name === 'Access-Control-Allow-Origin');
  if (!acao) return;
  const host = techNames.find((n) => ACAO_HOST_DEFAULTS[n]);
  if (!host) return;
  acao.detail += ` (host default; override in ${ACAO_HOST_DEFAULTS[host]})`;
}

export function extractReportEndpoints(headers: Record<string, string>): string[] {
  const urls: string[] = [];

  for (const key of ['content-security-policy', 'content-security-policy-report-only']) {
    const csp = headers[key];
    if (!csp) continue;
    // Not parseCspDirectives(): that lowercases values, and report-uri.com
    // paths / Sentry keys are case-sensitive account identifiers.
    for (const directive of csp.split(';')) {
      const tokens = directive.trim().split(/\s+/).filter(Boolean);
      if (tokens[0]?.toLowerCase() === 'report-uri') urls.push(...tokens.slice(1));
    }
  }

  const reportTo = headers['report-to'];
  if (reportTo) {
    // Header may hold several comma-separated JSON objects; the URL fields are all we need
    const re = /"url"\s*:\s*"([^"]{1,500})"/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(reportTo)) !== null) urls.push(m[1]);
  }

  const reportingEndpoints = headers['reporting-endpoints'];
  if (reportingEndpoints) {
    const re = /=\s*"([^"]{1,500})"/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(reportingEndpoints)) !== null) urls.push(m[1]);
  }

  const out = new Set<string>();
  for (const raw of urls) {
    let parsed: URL;
    try { parsed = new URL(raw); } catch { continue; }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') continue;
    const host = parsed.hostname.toLowerCase();
    if (COMMODITY_REPORT_HOSTS.some((c) => host === c || host.endsWith('.' + c))) continue;
    out.add(`${host}${parsed.pathname.replace(/\/$/, '')}`);
  }
  return [...out].sort();
}

// Third-party form/booking providers worth correlating across a fleet. A shared
// provider host in two sites' CSP suggests a common operator toolkit — and unlike
// formEndpoints (which need the actual /contact/ page) the CSP is on the homepage.
const FORM_BOOKING_PROVIDERS = [
  'calendly.com', 'formspree.io', 'typeform.com', 'tally.so', 'getform.io',
  'formsubmit.co', 'basin.io', 'fabform.io', 'cal.com', 'savvycal.com',
  'acuityscheduling.com', 'hsforms.com', 'hsforms.net', 'jotform.com',
  'wufoo.com', 'formstack.com', 'youcanbook.me', 'simplybook.me',
];

// CSP directives that can name a form/booking provider host
const PROVIDER_DIRECTIVES = new Set([
  'default-src', 'script-src', 'frame-src', 'child-src', 'connect-src', 'form-action',
]);

/**
 * Extract canonical form/booking provider hosts from a Content-Security-Policy.
 * Returns e.g. ['calendly.com', 'formspree.io'] — deduped and canonicalized so a
 * '*.calendly.com' token matches a 'calendly.com' token on another site.
 */
export function extractCspFormProviders(headers: Record<string, string>): string[] {
  const csp = headers['content-security-policy'];
  if (!csp) return [];

  const directives = parseCspDirectives(csp);
  const found = new Set<string>();
  for (const name of PROVIDER_DIRECTIVES) {
    for (const token of directives[name] ?? []) {
      if (token.startsWith("'")) continue; // keywords: 'self', 'unsafe-inline', nonces…
      const host = token
        .replace(/^https?:\/\//, '')
        .replace(/^\*\./, '')
        .replace(/[/:].*$/, '');
      for (const provider of FORM_BOOKING_PROVIDERS) {
        if (host === provider || host.endsWith('.' + provider)) {
          found.add(provider);
          break;
        }
      }
    }
  }
  return [...found].sort();
}

/** Parse a CSP header value into a map of directive name → value tokens (lowercased). */
export function parseCspDirectives(csp: string): Record<string, string[]> {
  return cspDirectives(csp.toLowerCase());
}

/** The same map with values as written: a nonce or a hash is case-sensitive. */
function cspDirectives(csp: string): Record<string, string[]> {
  const map: Record<string, string[]> = {};
  for (const directive of csp.split(';')) {
    const tokens = directive.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0]!.toLowerCase();
    if (!(name in map)) map[name] = tokens.slice(1);
  }
  return map;
}

/** Source list of the first directive in `names` that a policy has; undefined = the policy does not restrict it. */
function cspSources(policy: Record<string, string[]>, names: string[]): string[] | undefined {
  for (const name of names) if (Object.hasOwn(policy, name)) return policy[name];
  return undefined;
}

/** The two rows that compare the page with its own CSP: script origins against
 *  `script-src`, vendor API hosts against `connect-src`. */
function cspAllowlistRows(csp: string | undefined, pageUrl: string, scriptSources: string[], scripts?: PageScripts | null): SecurityHeader[] {
  let self: URL;
  try { self = new URL(pageUrl); } catch { return []; }
  if (!csp) return [];
  // Several CSP headers arrive joined by commas; each one is enforced.
  const policies = csp.split(',').map(parseCspDirectives);
  const rows: SecurityHeader[] = [];

  const scriptLists = csp.split(',').map(cspDirectives).flatMap((p) => {
    const list = cspSources(p, ['script-src-elem', 'script-src', 'default-src']);
    return list ? [{ raw: list, tokens: list.map((t) => t.toLowerCase()) }] : [];
  });
  // 'strict-dynamic' makes the browser ignore hosts: an origin check says nothing.
  if (scriptLists.length > 0 && !scriptLists.some((list) => list.tokens.includes("'strict-dynamic'"))) {
    const origins = new Map<string, { host: string; allowed: boolean }>();
    for (const src of scriptSources) {
      let url: URL;
      try { url = new URL(src, self); } catch { continue; }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
      // The same URL can stand in two tags, one with the nonce and one without.
      const tags = scripts?.external.filter((s) => s.src === src) ?? [];
      const allowed = scriptLists.every((list) => cspAllows(list.tokens, url, self) || (tags.length > 0 && tags.every((t) => cspVouches(list.raw, t))));
      const seen = origins.get(url.origin);
      origins.set(url.origin, { host: url.hostname, allowed: allowed && (seen?.allowed ?? true) });
    }
    const unlisted = [...new Set([...origins.values()].filter((o) => !o.allowed).map((o) => o.host))];
    if (unlisted.length > 0) {
      rows.push({
        name: 'CSP script allowlist',
        present: true,
        value: unlisted.join(', '),
        rating: 'warning',
        detail: `Script(s) loaded from origin(s) not in CSP: ${unlisted.join(', ')}`,
      });
    } else if (origins.size > 0) {
      const count = `${origins.size}/${origins.size}`;
      rows.push({ name: 'CSP script allowlist', present: true, value: count, rating: 'good', detail: `${count} script origins allowed` });
    }
  }

  const blocked = new Map<string, string>();
  for (const { vendor, url: raw } of scripts?.endpoints ?? []) {
    let url: URL;
    try { url = new URL(raw); } catch { continue; }
    for (const policy of policies) {
      const list = cspSources(policy, ['connect-src', 'default-src']);
      if (list && !cspAllows(list, url, self)) {
        blocked.set(`${vendor} → ${url.hostname}`, Object.hasOwn(policy, 'connect-src') ? 'connect-src' : 'default-src, the connect-src fallback');
      }
    }
  }
  if (blocked.size > 0) {
    const hosts = [...blocked.keys()].join(', ');
    rows.push({
      name: 'CSP vendor hosts',
      present: true,
      value: hosts,
      rating: 'warning',
      detail: `CSP blocks the API host of a vendor on this page: ${hosts} (not in ${[...new Set(blocked.values())].join(' / ')})`,
    });
  }
  return rows;
}

/** True when a source list allows a script tag whatever its host: the list holds its
 *  nonce, or every integrity hash of the tag. */
function cspVouches(tokens: string[], script: ExternalScript): boolean {
  // A hash may be written in base64url on either side; a nonce is compared as it stands.
  const same = (kind: string, value: string): string => (kind === 'nonce' ? value : value.replace(/-/g, '+').replace(/_/g, '/'));
  const holds = (kind: string, value: string): boolean => tokens.some((token) => {
    const m = /^'([a-z\d]+)-(.+)'$/i.exec(token);
    return m !== null && m[1]!.toLowerCase() === kind && same(kind, m[2]!) === same(kind, value);
  });
  if (script.nonce && holds('nonce', script.nonce)) return true;
  return script.hashes.length > 0 && script.hashes.every((h) => holds(h.algorithm, h.value));
}

/** True when a source list allows the origin of `url` on a page at `self`. Paths
 *  in a source are not compared: this is an origin check. */
function cspAllows(tokens: string[], url: URL, self: URL): boolean {
  const schemeOk = (wanted: string): boolean =>
    url.protocol === wanted || (wanted === 'http:' && url.protocol === 'https:');
  const portOf = (u: URL): string => u.port || (u.protocol === 'https:' ? '443' : '80');
  return tokens.some((token) => {
    if (token === '*') return true;
    if (token === "'self'") {
      return url.hostname === self.hostname && schemeOk(self.protocol) && (url.port === self.port || (!url.port && !self.port));
    }
    if (token.startsWith("'")) return false;
    if (/^[a-z][a-z\d+.-]*:$/.test(token)) return schemeOk(token);
    const m = /^(?:([a-z][a-z\d+.-]*:)\/\/)?(\*|\[[^\]]+\]|(?:\*\.)?[^:/*[\]]+)(?::(\d+|\*))?(?:\/.*)?$/.exec(token);
    if (!m) return false;
    const [, scheme, host, port] = m as unknown as [string, string | undefined, string, string | undefined];
    if (!schemeOk(scheme ?? self.protocol)) return false;
    if (host !== '*' && !(host.startsWith('*.') ? url.hostname.endsWith(host.slice(1)) : url.hostname === host)) return false;
    if (port === '*') return true;
    return port ? portOf(url) === port || (port === '80' && portOf(url) === '443') : !url.port;
  });
}
