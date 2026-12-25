import { promises as dns } from 'node:dns';
import type { DnsResult, SpfRecord, DmarcRecord } from '../types.js';

/** The subset of `dns.promises` the scanner uses — a parameter so tests can
 *  pass a fake without mocking `node:dns`. */
export type DnsClient = Pick<typeof dns, 'resolve4' | 'resolve6' | 'resolveMx' | 'resolveTxt' | 'resolveNs' | 'resolveCname' | 'resolveCaa'>;

/**
 * Record-type resolver client: the module-level dns.promises functions (system
 * default nameservers) unless --dns pinned a specific server, in which case a
 * one-off Resolver instance targets exactly that server. Same method names on
 * both, so callers below don't need to branch.
 */
function resolverFor(dnsServer?: string): DnsClient {
  if (!dnsServer) return dns;
  const resolver = new dns.Resolver();
  resolver.setServers([dnsServer]);
  return resolver as unknown as DnsClient;
}

/** True when a TXT record found at `<selector>._domainkey.*` is a live DKIM
 *  key. p= must carry an actual key — a wildcard/parked-domain TXT record
 *  (some registrars answer any `*._domainkey` query) or a revoked key both
 *  present as `p=` with nothing after it, and must not read as "DKIM
 *  configured". The v= tag itself is OPTIONAL (RFC 6376 §3.6.1, recommended,
 *  defaults to DKIM1) — Resend et al. publish bare `p=MIG…` records; when a
 *  v= tag IS present it must be DKIM1. */
export function isDkimRecord(txt: string): boolean {
  return (
    /(^|;)\s*p\s*=\s*[a-z0-9+/]/i.test(txt) &&
    (!/(^|;)\s*v\s*=/i.test(txt) || /(^|;)\s*v\s*=\s*dkim1\b/i.test(txt))
  );
}

/** Common DKIM selectors worth probing — most senders use one of these rather
 *  than a domain-specific value, so a positive hit is cheap to find. */
export const DKIM_SELECTORS = [
  'default',
  'google',
  'resend',
  'zoho',
  'k1',
  'selector1',
  'selector2',
  'mail',
  'dkim',
  's1',
  's2',
  'mandrill',
  'mailjet',
  'protonmail',
  'zmail',
];

/** Multi-part public suffixes treated as one label when deriving the org
 *  domain. Deliberately a short explicit list, not the PSL — covers the
 *  fleet's TLDs; extend here if a scan target needs another. */
export const MULTI_PART_SUFFIXES = ['co.uk', 'org.uk', 'com.au', 'co.jp', 'com.br', 'co.nz'];

/** Organizational (registrable) domain of a subdomain — `staging.example.com`
 *  → `example.com`, `a.example.co.uk` → `example.co.uk`. Null when the host
 *  already is the org domain, or is not a DNS name (IP literal, `host:port`,
 *  single label, empty). Drives the RFC 7489 §6.6.3 DMARC fallback. */
export function orgDomain(host: string): string | null {
  const h = host.trim().toLowerCase().replace(/\.$/, '');
  if (!h || h.includes(':') || /^\d+(\.\d+){3}$/.test(h)) return null;
  const labels = h.split('.');
  if (labels.some((l) => l.length === 0)) return null;
  const suffixLabels = MULTI_PART_SUFFIXES.includes(labels.slice(-2).join('.')) ? 2 : 1;
  const orgLabels = suffixLabels + 1;
  if (labels.length <= orgLabels) return null;
  return labels.slice(-orgLabels).join('.');
}

/** Names to ask for CAA, in order: the host itself, then each parent up to and
 *  including the organisational domain (RFC 8659 §3 climbs the tree; a public
 *  suffix is not asked). A host that is its own organisational domain, or is not
 *  a DNS name, is asked alone. */
export function caaLookupNames(host: string): string[] {
  const org = orgDomain(host);
  if (!org) return [host];
  const labels = host.trim().toLowerCase().replace(/\.$/, '').split('.');
  const names = [host];
  for (let i = 1; i < labels.length; i++) {
    const parent = labels.slice(i).join('.');
    names.push(parent);
    if (parent === org) break;
  }
  return names;
}

/** True for a host the record queries can speak for: a dotted DNS name, not an
 *  IP literal, not `host:port`, not a single label such as `localhost`. */
function isDnsName(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/\.$/, '');
  return h.includes('.') && !h.includes(':') && !/^\d+(\.\d+){3}$/.test(h);
}

/** True when the OS resolver (hosts file, mDNS, split DNS) knows a name the
 *  record queries all answered NXDOMAIN for. A client without `lookup` — a
 *  resolver pinned with --dns, a test fake — is taken at its word. */
async function resolvesLocally(host: string, client: DnsClient): Promise<boolean> {
  const lookup = (client as unknown as { lookup?: (name: string) => Promise<unknown> }).lookup;
  if (typeof lookup !== 'function') return false;
  try {
    await lookup.call(client, host);
    return true;
  } catch {
    return false;
  }
}

/** Error text of the dns scanner when the name does not exist. */
export const DNS_LOOKUP_FAILED_PREFIX = 'DNS lookup failed';
export const DNS_NXDOMAIN_ERROR = 'name does not resolve (NXDOMAIN) — DNS records and email authentication were not evaluated';

export async function scanDns(domain: string, dnsServer?: string, client: DnsClient = resolverFor(dnsServer)): Promise<DnsResult> {
  const result: DnsResult = {
    a: [],
    aaaa: [],
    mx: [],
    txt: [],
    ns: [],
    cname: [],
    googleVerification: null,
    microsoftVerification: null,
    facebookVerification: null,
    spf: null,
    dmarc: null,
    caa: [],
    dkim: [],
  };

  // RFC 7489 §6.6.3: a subdomain without its own _dmarc record is governed by
  // the organizational domain's record (its sp=, default p=). Looked up in
  // parallel; kept only when the host's own record is absent (see below).
  const org = orgDomain(domain);
  const orgDmarcJob: Promise<DmarcRecord | null> = org
    ? client
        .resolveTxt(`_dmarc.${org}`)
        .then((r) => {
          const rec = r.map((t) => t.join('')).find((t) => /^v=dmarc1\b/i.test(t.trim()));
          return rec ? parseDmarc(rec) : null;
        })
        .catch(() => null)
    : Promise.resolve(null);

  // Error codes of the six record queries on the host itself. All six answering
  // ENOTFOUND means the name does not exist — see the check after Promise.all.
  const baseFailures: Array<string | undefined> = [];
  const baseFailed = (e: unknown): void => {
    baseFailures.push((e as NodeJS.ErrnoException | undefined)?.code);
  };

  const jobs = [
    client
      .resolve4(domain)
      .then((r) => {
        result.a = r;
      })
      .catch(baseFailed),
    client
      .resolve6(domain)
      .then((r) => {
        result.aaaa = r;
      })
      .catch(baseFailed),
    client
      .resolveMx(domain)
      .then((r) => {
        result.mx = r.map((m) => ({ exchange: m.exchange, priority: m.priority }));
      })
      .catch(baseFailed),
    client
      .resolveTxt(domain)
      .then((r) => {
        result.txt = r.map((t) => t.join(''));
      })
      .catch(baseFailed),
    client
      .resolveNs(domain)
      .then((r) => {
        result.ns = r;
      })
      .catch(baseFailed),
    client
      .resolveCname(domain)
      .then((r) => {
        result.cname = r;
      })
      .catch(baseFailed),
    // DMARC lives on its own label; a missing record is the common case, not an error.
    client
      .resolveTxt(`_dmarc.${domain}`)
      .then((r) => {
        const rec = r.map((t) => t.join('')).find((t) => /^v=dmarc1\b/i.test(t.trim()));
        if (rec) result.dmarc = parseDmarc(rec);
      })
      .catch(() => {}),
    // CAA is inherited: a name without its own record set is governed by the
    // closest parent that has one (RFC 8659 §3).
    (async () => {
      for (const name of caaLookupNames(domain)) {
        try {
          const found = (await client.resolveCaa(name)).map(formatCaa).filter((s): s is string => s !== null);
          if (found.length === 0) continue;
          result.caa = found;
          if (name !== domain) result.caaInheritedFrom = name;
          return;
        } catch {
          // no CAA at this name — ask the parent
        }
      }
    })(),
    orgDmarcJob,
    ...DKIM_SELECTORS.map((selector) =>
      client
        .resolveTxt(`${selector}._domainkey.${domain}`)
        .then((r) => {
          const raw = r.map((t) => t.join('')).find((t) => isDkimRecord(t));
          if (raw) result.dkim!.push({ selector, raw });
        })
        .catch(() => {}),
    ),
  ];

  await Promise.all(jobs);

  // A name that does not exist has no records to judge: "SPF missing" would be a
  // verdict about nothing. Throwing lands in the scan's errors[] as a dns scanner
  // error (finding `scan:<domain>/dns`) and leaves `dns` null, which every
  // consumer already reads as "not evaluated".
  if (
    baseFailures.length === 6 &&
    baseFailures.every((code) => code === 'ENOTFOUND') &&
    isDnsName(domain) &&
    !(await resolvesLocally(domain, client))
  ) {
    throw new Error(DNS_NXDOMAIN_ERROR);
  }
  // Every query failed for a reason other than "no such name" / "no such record"
  // (resolver unreachable, timeout, SERVFAIL): nothing was looked at, so no record is "missing".
  const transport = baseFailures.filter((code) => code !== 'ENOTFOUND' && code !== 'ENODATA');
  if (baseFailures.length === 6 && transport.length === 6 && isDnsName(domain)) {
    throw new Error(`${DNS_LOOKUP_FAILED_PREFIX} (${[...new Set(transport.map((c) => c ?? 'no answer'))].join(', ')}) — DNS records and email authentication were not evaluated`);
  }

  if (org && !result.dmarc) {
    const orgDmarc = await orgDmarcJob;
    result.dmarcOrg = orgDmarc ? { domain: org, record: orgDmarc } : null;
  }

  // Extract specific verification tokens from TXT records
  for (const txt of result.txt) {
    if (!result.googleVerification) {
      const m = txt.match(/^google-site-verification=([A-Za-z0-9_-]+)/i);
      if (m?.[1]) result.googleVerification = m[1];
    }
    if (!result.microsoftVerification) {
      const m = txt.match(/^ms=([A-Za-z0-9_-]+)/i);
      if (m?.[1]) result.microsoftVerification = m[1];
    }
    if (!result.facebookVerification) {
      const m = txt.match(/^facebook-domain-verification=([a-z0-9]+)/i);
      if (m?.[1]) result.facebookVerification = m[1];
    }
  }

  const spfTxt = result.txt.find((t) => /^v=spf1\b/i.test(t.trim()));
  if (spfTxt) result.spf = parseSpf(spfTxt);

  return result;
}

/** Parse a `v=spf1 …` TXT record into its mechanisms. Exported for tests. */
export function parseSpf(raw: string): SpfRecord {
  const rec: SpfRecord = { raw, includes: [], ip4: [], ip6: [], redirect: null, all: null };
  for (const term of raw.trim().split(/\s+/).slice(1)) {
    const lower = term.toLowerCase();
    // Strip an optional qualifier (+ - ~ ?) for mechanism matching
    const bare = lower.replace(/^[+\-~?]/, '');
    if (bare.startsWith('include:')) rec.includes.push(bare.slice(8));
    else if (bare.startsWith('ip4:')) rec.ip4.push(bare.slice(4));
    else if (bare.startsWith('ip6:')) rec.ip6.push(bare.slice(4));
    else if (bare.startsWith('redirect=')) rec.redirect = bare.slice(9);
    else if (bare === 'all') {
      const q = lower[0];
      rec.all = q === '-' ? '-all' : q === '~' ? '~all' : q === '?' ? '?all' : '+all';
    }
  }
  return rec;
}

/** Parse a `v=DMARC1; p=…; rua=…` record. Exported for tests. */
export function parseDmarc(raw: string): DmarcRecord {
  const rec: DmarcRecord = {
    raw,
    policy: null,
    subdomainPolicy: null,
    rua: [],
    ruf: [],
    pct: null,
  };
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    const value = part.slice(eq + 1).trim();
    if (!value) continue;
    switch (key) {
      case 'p':
        rec.policy = value.toLowerCase();
        break;
      case 'sp':
        rec.subdomainPolicy = value.toLowerCase();
        break;
      case 'pct': {
        const n = parseInt(value, 10);
        if (!Number.isNaN(n)) rec.pct = n;
        break;
      }
      case 'rua':
        rec.rua = parseReportUris(value);
        break;
      case 'ruf':
        rec.ruf = parseReportUris(value);
        break;
    }
  }
  return rec;
}

/** `mailto:a@x.com!10m,mailto:b@y.com` → ['a@x.com', 'b@y.com'] (lowercased). */
function parseReportUris(value: string): string[] {
  const out: string[] = [];
  for (const uri of value.split(',')) {
    const addr = uri
      .trim()
      .replace(/^mailto:/i, '')
      .replace(/![^,]*$/, '')
      .toLowerCase();
    if (addr && !out.includes(addr)) out.push(addr);
  }
  return out;
}

function formatCaa(rec: {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
  contactemail?: string;
  contactphone?: string;
}): string | null {
  for (const tag of ['issue', 'issuewild', 'iodef', 'contactemail', 'contactphone'] as const) {
    const value = (rec as Record<string, unknown>)[tag];
    if (typeof value === 'string' && value) return `${tag} ${value}`;
  }
  return null;
}
