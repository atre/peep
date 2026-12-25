import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { WhoisResult } from '../types.js';
import { orgDomain } from './dns.js';

const execFileAsync = promisify(execFile);

// TLD → WHOIS server fallback for registries that don't set a refer: field in IANA
const WHOIS_SERVERS: Record<string, string> = {
  io: 'whois.nic.io',
  me: 'whois.nic.me',
  co: 'whois.nic.co',
  ai: 'whois.nic.ai',
  sh: 'whois.nic.sh',
  to: 'whois.tonic.to',
  cc: 'ccwhois.verisign-grs.com',
  tv: 'tvwhois.verisign-grs.com',
};

// TLDs that use RDAP instead of WHOIS — bootstrap via rdap.org redirects to the right server
const RDAP_BOOTSTRAP = 'https://rdap.org/domain/';

// rdap.org answers 403 to a request without a recognisable User-Agent (Node's
// fetch sends a bare "node"), which silently killed the whole RDAP fallback —
// every RDAP-only TLD and every domain whose WHOIS answer carries no registrar.
// Generic on purpose: the header is forwarded to the registry's own RDAP server
// after the bootstrap redirect, so it must not name this tool, a repo or an owner.
export const RDAP_USER_AGENT = 'rdap-client/1.0';

// TLDs known to have no WHOIS server (RDAP-only)
const RDAP_ONLY_TLDS = new Set([
  'dev', 'app', 'page', 'new', 'day', 'how', 'soy', 'foo', 'zip', 'mov', 'nexus',
]);

export function whoisTarget(domain: string): string {
  return orgDomain(domain) ?? domain;
}

export function extractReferServer(raw: string): string | null {
  return /^refer:[ \t]*(\S+)[ \t]*$/im.exec(raw)?.[1] ?? null;
}

/** Ceiling of one whois query: `scanning.timeout` is meant for a slow web
 *  origin, and a dead registry server must not hold a fleet scan that long. */
const WHOIS_TIMEOUT_CAP_MS = 30_000;
const RDAP_TIMEOUT_CAP_MS = 10_000;

/** I/O seams, so the suite needs neither the whois binary nor the network. */
export interface WhoisDeps {
  execWhois: (args: string[], timeoutMs: number) => Promise<string>;
  fetchImpl: typeof fetch;
}

const REAL_DEPS: WhoisDeps = {
  execWhois: async (args, timeoutMs) =>
    (await execFileAsync('whois', args, { encoding: 'utf-8', timeout: timeoutMs, maxBuffer: 1024 * 1024 })).stdout,
  fetchImpl: (input, init) => fetch(input, init),
};

/** One lookup per registrable domain per process: `www.example.com` and
 *  `example.com` share it. Holds the promise, so parallel scans share a lookup
 *  that is still running, and a failure is not retried for every host. */
const lookups = new Map<string, Promise<WhoisResult>>();

/** Test-only: a CLI process never needs to forget a lookup. */
export function resetWhoisCacheForTests(): void {
  lookups.clear();
}

/** @param timeoutMs `scanning.timeout`; capped per query. */
export async function scanWhois(domain: string, timeoutMs = WHOIS_TIMEOUT_CAP_MS, deps: WhoisDeps = REAL_DEPS): Promise<WhoisResult> {
  const target = whoisTarget(domain).trim().toLowerCase().replace(/\.$/, '');
  let lookup = lookups.get(target);
  if (!lookup) {
    lookup = lookupWhois(target, timeoutMs, deps);
    lookups.set(target, lookup);
  }
  const shared = await lookup;
  return { ...shared, nameservers: [...shared.nameservers] };
}

async function lookupWhois(target: string, timeoutMs: number, deps: WhoisDeps): Promise<WhoisResult> {
  // execFile takes whole milliseconds, and reads 0 as "no timeout".
  const whoisTimeout = Math.max(1, Math.round(Math.min(timeoutMs, WHOIS_TIMEOUT_CAP_MS)));
  const rdapTimeout = Math.min(whoisTimeout, RDAP_TIMEOUT_CAP_MS);
  const tld = target.split('.').pop()?.toLowerCase() ?? '';
  const reasons: string[] = [];

  // Try traditional WHOIS first
  let raw: string;
  try {
    raw = await queryWhois(target, whoisTimeout, deps);
  } catch (e) {
    raw = '';
    reasons.push(whoisFailureReason(e, whoisTimeout));
  }

  let parsed = parseWhois(raw);

  // If we only got TLD-level data, try fallback approaches
  if (!parsed.registrar && !parsed.createdDate) {
    // Try refer: field
    const refer = extractReferServer(raw);
    const server = refer || WHOIS_SERVERS[tld];

    if (server) {
      try {
        const followUp = await queryWhois(target, whoisTimeout, deps, server);
        const followParsed = parseWhois(followUp);
        if (followParsed.registrar || followParsed.createdDate) {
          raw = followUp;
          return withExpiresIn({ ...followParsed, raw });
        }
        reasons.push(`refer follow-up to ${server} returned no registrar/created date`);
      } catch (e) {
        reasons.push(`refer follow-up to ${server} failed: ${whoisFailureReason(e, whoisTimeout)}`);
      }
    }

    // Try RDAP for TLDs that don't have WHOIS (e.g. .dev, .app)
    if (RDAP_ONLY_TLDS.has(tld) || !parsed.registrar) {
      try {
        const rdapResult = await queryRdap(RDAP_BOOTSTRAP, target, deps.fetchImpl, sleepMs, rdapTimeout);
        if (rdapResult.registrar || rdapResult.createdDate) {
          return withExpiresIn({ ...rdapResult, raw: rdapResult.raw || raw });
        }
        reasons.push('RDAP returned no registrar/created date');
      } catch (e) {
        reasons.push((e as Error).message);
      }
    }
  }

  if (!parsed.registrar && !parsed.createdDate) {
    throw new Error(`unavailable: ${reasons.length ? reasons.join('; ') : 'no registrar/created date found'}`);
  }

  return withExpiresIn({ ...parsed, raw });
}

/** Attach `expiresIn` (days until `expiryDate`, negative = expired) — computed
 *  once here rather than left to every consumer to parse the date string.
 *  Exported for tests; scanWhois itself does real I/O and isn't unit-testable. */
export function withExpiresIn(result: WhoisResult): WhoisResult {
  if (!result.expiryDate) return { ...result, expiresIn: null };
  const t = Date.parse(result.expiryDate);
  return { ...result, expiresIn: Number.isNaN(t) ? null : Math.floor((t - Date.now()) / 86_400_000) };
}

function whoisFailureReason(e: unknown, timeoutMs: number): string {
  // execFile reports its own timeout as `killed`, with "Command failed" as the message.
  const err = e as NodeJS.ErrnoException & { killed?: boolean };
  if (err?.killed) return `whois query timed out after ${timeoutMs / 1000}s`;
  if (err?.code === 'ENOENT') return 'whois binary not found';
  if (err?.name === 'AbortError' || /timed?\s*out/i.test(err?.message ?? '')) return 'whois query timed out';
  return `whois query failed: ${err?.message ?? 'unknown error'}`;
}

// Strict domain validation — prevents flag injection and malformed input
const VALID_DOMAIN_RE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$/i;
const VALID_HOSTNAME_RE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i;

async function queryWhois(domain: string, timeoutMs: number, deps: WhoisDeps, server?: string): Promise<string> {
  if (!VALID_DOMAIN_RE.test(domain)) throw new Error(`Invalid domain for WHOIS: ${domain}`);
  if (server && !VALID_HOSTNAME_RE.test(server)) throw new Error(`Invalid WHOIS server: ${server}`);
  const args = server ? ['-h', server, domain] : [domain];
  return deps.execWhois(args, timeoutMs);
}

const sleepMs = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/** Wait before the single RDAP retry after a 429: the server's `Retry-After`
 *  in whole seconds, capped at 5 s; 2 s when the header is absent or not a
 *  whole number (an HTTP-date is not parsed). */
export function rdapRetryDelayMs(retryAfter: string | null): number {
  const v = retryAfter?.trim() ?? '';
  return Math.min(/^\d+$/.test(v) ? Number(v) : 2, 5) * 1000;
}

/** Exported for tests (`fetchImpl` and `sleepImpl` are the seams — no network and no waiting in the suite). */
export async function queryRdap(baseUrl: string, domain: string, fetchImpl: typeof fetch = fetch, sleepImpl: (ms: number) => Promise<void> = sleepMs, timeoutMs = RDAP_TIMEOUT_CAP_MS): Promise<WhoisResult> {
  if (!VALID_DOMAIN_RE.test(domain)) throw new Error(`Invalid domain for RDAP: ${domain}`);
  const url = `${baseUrl}${encodeURIComponent(domain)}`;
  const request = (): Promise<Response> => fetchImpl(url, {
    headers: { Accept: 'application/rdap+json', 'User-Agent': RDAP_USER_AGENT },
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
  });
  let resp = await request();
  // Rate-limited: one retry after the server's Retry-After (capped), never a loop.
  if (resp.status === 429) {
    await sleepImpl(rdapRetryDelayMs(resp.headers.get('retry-after')));
    resp = await request();
  }

  if (!resp.ok) {
    throw new Error(`RDAP query failed: ${resp.status}`);
  }

  const data = await resp.json() as RdapResponse;
  const raw = JSON.stringify(data, null, 2);

  // Extract registrar from entities
  let registrar: string | null = null;
  if (data.entities) {
    const registrarEntity = data.entities.find((e) =>
      e.roles?.includes('registrar'));
    if (registrarEntity) {
      registrar = registrarEntity.vcardArray?.[1]
        ?.find((v: unknown[]) => v[0] === 'fn')?.[3] as string
        ?? registrarEntity.handle
        ?? null;
    }
  }

  // Extract dates from events
  let createdDate: string | null = null;
  let updatedDate: string | null = null;
  let expiryDate: string | null = null;
  if (data.events) {
    for (const event of data.events) {
      if (event.eventAction === 'registration') createdDate = event.eventDate;
      else if (event.eventAction === 'last changed') updatedDate = event.eventDate;
      else if (event.eventAction === 'expiration') expiryDate = event.eventDate;
    }
  }

  // Extract nameservers — dedupe: some RDAP responses list the same host under
  // more than one nameserver object (e.g. glue + delegation records).
  const nameservers: string[] = [];
  const seenNs = new Set<string>();
  if (data.nameservers) {
    for (const ns of data.nameservers) {
      const host = ns.ldhName?.toLowerCase();
      if (host && !seenNs.has(host)) {
        seenNs.add(host);
        nameservers.push(host);
      }
    }
  }

  // Extract DNSSEC status
  let dnssec: string | null = null;
  if (data.secureDNS) {
    dnssec = data.secureDNS.delegationSigned ? 'signed' : 'unsigned';
  }

  // Extract registrant from entities
  let registrantOrg: string | null = null;
  let registrantState: string | null = null;
  let registrantCountry: string | null = null;
  if (data.entities) {
    const registrantEntity = data.entities.find((e) =>
      e.roles?.includes('registrant'));
    if (registrantEntity) {
      const vcard = registrantEntity.vcardArray?.[1];
      if (vcard) {
        registrantOrg = (vcard.find((v: unknown[]) => v[0] === 'org')?.[3] as string)
          ?? (vcard.find((v: unknown[]) => v[0] === 'fn')?.[3] as string)
          ?? null;
        // Country from adr field: adr value is [pobox, ext, street, city, region, postalCode, country]
        const adr = vcard.find((v: unknown[]) => v[0] === 'adr');
        if (adr) {
          const adrValue = adr[3];
          if (Array.isArray(adrValue) && adrValue.length >= 7) {
            registrantState = (adrValue[4] as string) || null;
            registrantCountry = (adrValue[6] as string) || null;
          }
        }
      }
    }
  }

  return {
    registrar,
    createdDate,
    updatedDate,
    expiryDate,
    nameservers,
    registrantOrg,
    registrantState,
    registrantCountry,
    dnssec,
    raw,
  };
}

interface RdapResponse {
  handle?: string;
  ldhName?: string;
  entities?: Array<{
    handle?: string;
    roles?: string[];
    vcardArray?: [string, unknown[][]];
  }>;
  events?: Array<{
    eventAction: string;
    eventDate: string;
  }>;
  nameservers?: Array<{
    ldhName?: string;
  }>;
  secureDNS?: {
    delegationSigned?: boolean;
  };
}

/** Exported for tests. Every value is read from its own line: `[ \t]*` never
 *  crosses the line end, so an empty field is null, not the next line's text. */
export function parseWhois(raw: string): Omit<WhoisResult, 'raw'> {
  return {
    registrar: extract(raw, /Registrar:[ \t]*(\S[^\r\n]*)/i) ?? extract(raw, /Sponsoring Registrar:[ \t]*(\S[^\r\n]*)/i),
    createdDate: extract(raw, /Creation Date:[ \t]*(\S[^\r\n]*)/i) ?? extract(raw, /Created Date:[ \t]*(\S[^\r\n]*)/i) ?? extract(raw, /Registration Date:[ \t]*(\S[^\r\n]*)/i),
    updatedDate: extract(raw, /Updated Date:[ \t]*(\S[^\r\n]*)/i) ?? extract(raw, /Last Updated:[ \t]*(\S[^\r\n]*)/i),
    expiryDate: extract(raw, /Expir(?:y|ation) Date:[ \t]*(\S[^\r\n]*)/i) ?? extract(raw, /Registry Expiry Date:[ \t]*(\S[^\r\n]*)/i),
    // Some registries repeat Name Server lines across registry/registrar sections
    // of the same response — dedupe so downstream output doesn't show doubles.
    nameservers: [...new Set(extractAll(raw, /Name Server:[ \t]*(\S[^\r\n]*)/gi).map((s) => s.trim().toLowerCase()))],
    registrantOrg: extract(raw, /Registrant Organization:[ \t]*(\S[^\r\n]*)/i),
    registrantState: extract(raw, /Registrant State\/Province:[ \t]*(\S[^\r\n]*)/i),
    registrantCountry: extract(raw, /Registrant Country:[ \t]*(\S[^\r\n]*)/i),
    dnssec: extract(raw, /DNSSEC:[ \t]*(\S[^\r\n]*)/i),
  };
}

/** The WHOIS block's `Expires` line: the date with the days left, `warn` from 30
 *  days, `bad` from 14 days and once expired. */
export function whoisExpiryLine(expiryDate: string, expiresIn: number | null | undefined): { text: string; level: 'ok' | 'warn' | 'bad' } {
  if (expiresIn == null) return { text: `Expires: ${expiryDate}`, level: 'ok' };
  const n = Math.abs(expiresIn);
  const days = `${n} day${n === 1 ? '' : 's'}`;
  return {
    text: `Expires: ${expiryDate} (${expiresIn < 0 ? `expired ${days} ago` : days})`,
    level: expiresIn <= 14 ? 'bad' : expiresIn <= 30 ? 'warn' : 'ok',
  };
}

/** `Country: DE · State/Province: Berlin`, either part alone, or null. */
export function whoisRegionLine(whois: Pick<WhoisResult, 'registrantCountry' | 'registrantState'>): string | null {
  const parts: string[] = [];
  if (whois.registrantCountry) parts.push(`Country: ${whois.registrantCountry}`);
  if (whois.registrantState) parts.push(`State/Province: ${whois.registrantState}`);
  return parts.length ? parts.join(' · ') : null;
}

function extract(text: string, pattern: RegExp): string | null {
  const match = text.match(pattern);
  return match?.[1]?.trim() ?? null;
}

function extractAll(text: string, pattern: RegExp): string[] {
  const results: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text)) !== null) {
    if (match[1]) results.push(match[1]);
    if (match[0].length === 0) pattern.lastIndex++;
  }
  return results;
}
