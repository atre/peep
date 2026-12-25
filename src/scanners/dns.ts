import { promises as dns } from 'node:dns';
import { createPublicKey } from 'node:crypto';
import type { DnsResult, SpfRecord, DmarcRecord } from '../types.js';
import { queryHttps, type HttpsLookup } from './svcb.js';
import { platformSuffix } from '../platform-hosts.js';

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

/** RSA modulus size in bits of a DKIM record's `p=` key. Null when there is no
 *  RSA size to judge: an ed25519 key, or a key that does not parse. */
export function dkimKeyBits(raw: string): number | null {
  const tag = (name: string): string | undefined =>
    new RegExp(`(?:^|;)\\s*${name}\\s*=([^;]*)`, 'i').exec(raw)?.[1].replace(/\s+/g, '');
  if ((tag('k') || 'rsa').toLowerCase() !== 'rsa') return null;
  const key = Buffer.from(tag('p') ?? '', 'base64');
  // SubjectPublicKeyInfo is what senders publish; RFC 6376 names the bare RSAPublicKey.
  for (const type of ['spki', 'pkcs1'] as const) {
    try {
      return createPublicKey({ key, format: 'der', type }).asymmetricKeyDetails?.modulusLength ?? null;
    } catch {
      // not this encoding
    }
  }
  return null;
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

/** The host's TXT record that starts with `version`. Null = the resolver
 *  answered and there is none; undefined = the query failed. */
async function versionedTxt(client: DnsClient, name: string, version: RegExp): Promise<string | null | undefined> {
  try {
    return (await client.resolveTxt(name)).map((t) => t.join('')).find((t) => version.test(t.trim())) ?? null;
  } catch (e) {
    return isNoRecord((e as NodeJS.ErrnoException | undefined)?.code) ? null : undefined;
  }
}

/** Code of a query that failed for another reason than "no such record"; undefined
 *  when the resolver answered. */
function lookupFailure(e: unknown): string | undefined {
  const code = (e as NodeJS.ErrnoException | undefined)?.code;
  return isNoRecord(code) ? undefined : code ?? 'no answer';
}

/** The resolver answered: no such name, or no such record. */
function isNoRecord(code: string | undefined): boolean {
  return code === 'ENOTFOUND' || code === 'ENODATA';
}

/** `httpsLookup` defaults to a real UDP query, except with an injected
 *  `givenClient`: a caller that replaced the resolver gets no other traffic. */
export async function scanDns(domain: string, dnsServer?: string, givenClient?: DnsClient, httpsLookup?: HttpsLookup): Promise<DnsResult> {
  const client = givenClient ?? resolverFor(dnsServer);
  const lookupHttps = httpsLookup ?? (givenClient ? null : (name: string) => queryHttps(name, dnsServer));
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
  const platform = platformSuffix(domain);
  if (platform) result.platform = platform;

  // RFC 7489 §6.6.3: a subdomain without its own _dmarc record is governed by
  // the organizational domain's record (its sp=, default p=). Looked up in
  // parallel; kept only when the host's own record is absent (see below). A
  // platform suffix is a public suffix: its record is not the site's policy.
  const org = platform ? null : orgDomain(domain);
  let orgDmarcError: string | undefined;
  const orgDmarcJob: Promise<DmarcRecord | null> = org
    ? client
        .resolveTxt(`_dmarc.${org}`)
        .then((r) => {
          const rec = r.map((t) => t.join('')).find((t) => /^v=dmarc1\b/i.test(t.trim()));
          return rec ? parseDmarc(rec) : null;
        })
        .catch((e: unknown) => {
          orgDmarcError = lookupFailure(e);
          return null;
        })
    : Promise.resolve(null);

  // Error codes of the six record queries on the host itself. All six answering
  // ENOTFOUND means the name does not exist — see the check after Promise.all.
  const baseFailures: Array<string | undefined> = [];
  // An IP literal, `host:port` or a single label has no records to ask for, so its error says nothing.
  const recordable = isDnsName(domain);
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
      .catch((e: unknown) => {
        baseFailed(e);
        // SERVFAIL or a timeout is not "no MX".
        const failed = lookupFailure(e);
        if (failed && recordable) result.mxError = failed;
      }),
    client
      .resolveTxt(domain)
      .then((r) => {
        result.txt = r.map((t) => t.join(''));
      })
      .catch((e: unknown) => {
        baseFailed(e);
        const failed = lookupFailure(e);
        if (failed && recordable) result.txtError = failed;
      }),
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
      .catch((e: unknown) => {
        const failed = lookupFailure(e);
        if (failed && recordable) result.dmarcError = failed;
      }),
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
    ...(isDnsName(domain)
      ? [
          versionedTxt(client, `_mta-sts.${domain}`, /^v=STSv1\b/i).then((r) => { if (r !== undefined) result.mtaSts = r; }),
          versionedTxt(client, `_smtp._tls.${domain}`, /^v=TLSRPTv1\b/i).then((r) => { if (r !== undefined) result.tlsRpt = r; }),
          versionedTxt(client, `default._bimi.${domain}`, /^v=BIMI1\b/i).then((r) => { if (r !== undefined) result.bimi = r; }),
          ...(lookupHttps ? [lookupHttps(domain).then((r) => { if (r) result.https = r; }).catch(() => {})] : []),
        ]
      : []),
    ...DKIM_SELECTORS.map((selector) =>
      client
        .resolveTxt(`${selector}._domainkey.${domain}`)
        .then((r) => {
          const raw = r.map((t) => t.join('')).find((t) => isDkimRecord(t));
          if (raw) result.dkim!.push({ selector, raw, keyBits: dkimKeyBits(raw) });
        })
        .catch((e: unknown) => {
          const failed = lookupFailure(e);
          if (failed && recordable) result.dkimError = failed;
        }),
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
  const transport = baseFailures.filter((code) => !isNoRecord(code));
  if (baseFailures.length === 6 && transport.length === 6 && isDnsName(domain)) {
    throw new Error(`${DNS_LOOKUP_FAILED_PREFIX} (${[...new Set(transport.map((c) => c ?? 'no answer'))].join(', ')}) — DNS records and email authentication were not evaluated`);
  }

  if (org && !result.dmarc) {
    const orgDmarc = await orgDmarcJob;
    if (orgDmarcError) result.dmarcOrgError = orgDmarcError;
    else result.dmarcOrg = orgDmarc ? { domain: org, record: orgDmarc } : null;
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

/**
 * MTA-STS, TLS-RPT and BIMI lines of the email block, one per record. "not
 * published" is said only for a host with a mail exchange, and a failed lookup
 * is silent. Info only: never a finding, never a score.
 */
export function emailPolicyLines(dns: DnsResult): string[] {
  const receivesMail = dns.mx.some((m) => m.exchange !== '' && m.exchange !== '.');
  const rows: Array<[string, string | null | undefined]> = [['MTA-STS', dns.mtaSts], ['TLS-RPT', dns.tlsRpt], ['BIMI', dns.bimi]];
  return rows.flatMap(([name, record]) =>
    record ? [`${name}: ${record}`] : record === null && receivesMail ? [`${name}: not published`] : []);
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
