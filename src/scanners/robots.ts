import { origin, shortHash } from '../utils.js';
import type { RobotsResult, ScanningConfig, RobotsTxtSummary, SecurityTxtSummary, HumansTxtSummary } from '../types.js';
import { readCapped } from '../fetch-guard.js';
import { asHttpTimeout, httpFallbackCap } from './http.js';

const AFFILIATE_REDIRECT_PATHS = ['/go/', '/out/', '/redirect/', '/aff/', '/refer/'];

/** What a robots/sitemap/security.txt probe established: `found`, `absent` (the site
 *  answered 404/410, or 2xx with an HTML page instead of the file), or `unknown`
 *  (network error, timeout, abort, 5xx, or any other non-2xx such as 403/429). Only `absent` may be
 *  reported as missing — an unreachable site proves nothing about its files. */
export type ProbeState = 'found' | 'absent' | 'unknown';

/** Most distinct same-host sitemaps named in robots.txt that are fetched. */
export const MAX_NAMED_SITEMAPS = 5;

export interface RobotsScan {
  result: RobotsResult;
  robotsTxt: ProbeState;
  /** `unverified`: robots.txt names a sitemap only on another host/scheme — never contacted. */
  sitemap: ProbeState | 'unverified';
  /** /.well-known/security.txt — `unknown` means the security scanner must not judge it. */
  securityTxt: ProbeState;
}

export async function scanRobots(domain: string, config: ScanningConfig): Promise<RobotsResult> {
  return (await scanRobotsDetailed(domain, config)).result;
}

/** scanRobots plus whether each file was really absent or just not reachable.
 *  The states stay out of RobotsResult; it only gains the optional `fetchFailed`
 *  path list, so the scan JSON of a reachable site is unchanged. */
export async function scanRobotsDetailed(domain: string, config: ScanningConfig): Promise<RobotsScan> {
  const result: RobotsResult = {
    robotsTxt: null,
    robotsTxtHash: null,
    sitemapUrls: [],
    sitemapHash: null,
    affiliateRedirectPaths: [],
    adsTxt: null,
    adsTxtHash: null,
    adsTxtPubIds: [],
    securityTxt: null,
    humansTxt: null,
  };

  // Paths whose fetch failed (vs answered-without-the-file) — see ProbeState.
  const failed = new Set<string>();
  // Subset of `failed` that hung until the timeout (vs refused / 5xx …).
  const timedOut = new Set<string>();
  // One probe: the body when the file is there, and what the answer established.
  // 2xx with an HTML page is `absent` (a catch-all, not the file); only a
  // 404/410 is otherwise definitive, every other non-2xx or error is `unknown`.
  const probeFile = async (path: string, timeoutMs = config.timeout): Promise<{ text: string | null; state: ProbeState }> => {
    try {
      const resp = await fetch(`${origin(domain, config.scheme)}${path}`, {
        signal: AbortSignal.timeout(timeoutMs),
        headers: { 'User-Agent': config.userAgent },
      });
      // Only 404/410 say "no such file"; 401/403/429/5xx … say nothing about it.
      if (!resp.ok) {
        if (resp.status === 404 || resp.status === 410) return { text: null, state: 'absent' };
        failed.add(path);
        return { text: null, state: 'unknown' };
      }
      const text = await readCapped(resp);
      // Guard against HTML error pages
      if (text.trimStart().startsWith('<!') || text.trimStart().startsWith('<html')) return { text: null, state: 'absent' };
      return { text, state: 'found' };
    } catch (e) {
      failed.add(path);
      if (asHttpTimeout(e, path, timeoutMs)) timedOut.add(path);
      return { text: null, state: 'unknown' };
    }
  };
  const fetchFile = async (path: string, timeoutMs = config.timeout): Promise<string | null> => (await probeFile(path, timeoutMs)).text;

  const [robots, ads, security, humans] = await Promise.all([
    fetchFile('/robots.txt'),
    fetchFile('/ads.txt'),
    fetchFile('/.well-known/security.txt'),
    fetchFile('/humans.txt'),
  ]);

  if (robots) {
    result.robotsTxt = robots;
    result.robotsTxtHash = shortHash(normalizeWhitespace(robots));
    result.robotsSummary = summarizeRobotsTxt(robots);
    // Extract sitemap URLs
    const sitemapRe = /Sitemap:\s*(\S+)/gi;
    let match: RegExpExecArray | null;
    while ((match = sitemapRe.exec(robots)) !== null) {
      if (match[1]) result.sitemapUrls.push(match[1]);
    }
    // Extract affiliate redirect paths from Disallow lines
    const disallowRe = /^Disallow:\s*(\S+)/gim;
    let dm: RegExpExecArray | null;
    while ((dm = disallowRe.exec(robots)) !== null) {
      const path = dm[1];
      if (path && AFFILIATE_REDIRECT_PATHS.some((p) => path.startsWith(p) || path === p.replace(/\/$/, ''))) {
        if (!result.affiliateRedirectPaths.includes(path)) {
          result.affiliateRedirectPaths.push(path);
        }
      }
    }
  }

  // Sitemap: every sitemap robots.txt names on the scanned host (http/https, same
  // host ignoring a leading www. and the port) is fetched, path AND query, from the
  // target — at most 5 distinct ones; the first that answers is hashed. An entry on
  // another host, another scheme or unparsable is never contacted: it is "named, not
  // verified". State: present if any verifiable one answers with a sitemap; else
  // unknown if any fetch failed; else unverified if any entry was not verifiable
  // (rated as a named sitemap was in 0.6.0); else absent (404/410 or an HTML page).
  const bareHost = (h: string) => h.replace(/^\[|\]$/g, '').toLowerCase().replace(/^www\./, '');
  let targetHost = '';
  try { targetHost = bareHost(new URL(`http://${domain}`).hostname); } catch { /* unparsable target: nothing is verifiable */ }
  const normalizeSitemap = (content: string): string => normalizeWhitespace(
    content
      // Normalize: strip domain-specific URLs but keep XML structure/tags
      .replace(/<loc>[^<]*<\/loc>/g, '<loc>URL</loc>')
      .replace(/<lastmod>[^<]*<\/lastmod>/g, '<lastmod>DATE</lastmod>'),
  );
  let sitemap: ProbeState | 'unverified';
  if (result.sitemapUrls.length > 0) {
    const targets: string[] = [];
    let unverifiable = 0;
    for (const u of result.sitemapUrls) {
      try {
        const url = new URL(u);
        if ((url.protocol === 'http:' || url.protocol === 'https:') && targetHost !== '' && bareHost(url.hostname) === targetHost) {
          const t = `${url.pathname}${url.search}`;
          if (!targets.includes(t)) targets.push(t);
        } else unverifiable++;
      } catch { unverifiable++; }
    }
    // Sitemaps beyond the cap are never checked: that is "not verified" too, never "absent".
    if (targets.length > MAX_NAMED_SITEMAPS) unverifiable += targets.length - MAX_NAMED_SITEMAPS;
    const probes = await Promise.all(targets.slice(0, MAX_NAMED_SITEMAPS).map((t) => probeFile(t)));
    const firstFound = probes.find((p) => p.state === 'found');
    if (firstFound?.text) result.sitemapHash = shortHash(normalizeSitemap(firstFound.text));
    sitemap = firstFound ? 'found'
      : probes.some((p) => p.state === 'unknown') ? 'unknown'
      : unverifiable > 0 ? 'unverified' : 'absent';
  } else {
    // No sitemap in robots.txt — try default /sitemap.xml. When robots.txt hung,
    // this second, sequential wait is capped like the http fallback.
    const sitemapTimeout = timedOut.has('/robots.txt') ? Math.min(httpFallbackCap.ms, config.timeout) : config.timeout;
    const sitemapContent = await fetchFile('/sitemap.xml', sitemapTimeout);
    if (sitemapContent) {
      result.sitemapUrls.push(`${origin(domain, config.scheme)}/sitemap.xml`);
      result.sitemapHash = shortHash(normalizeSitemap(sitemapContent));
    }
    // Found at /sitemap.xml → found. Otherwise absent only when both answers were
    // definitive: an unreachable robots.txt may well have named a sitemap.
    sitemap = result.sitemapUrls.length > 0 ? 'found'
      : failed.has('/robots.txt') || failed.has('/sitemap.xml') ? 'unknown' : 'absent';
  }
  result.sitemapState = sitemap === 'found' ? 'present' : sitemap;
  const robotsTxt: ProbeState = robots ? 'found' : failed.has('/robots.txt') ? 'unknown' : 'absent';

  if (ads) {
    result.adsTxt = ads;
    result.adsTxtHash = shortHash(normalizeWhitespace(ads));
    // Parse IAB ads.txt format: domain, pub-id, relationship[, cert-auth-id]
    const pubIds: string[] = [];
    for (const line of ads.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const parts = trimmed.split(',');
      if (parts.length >= 2) {
        const pubId = parts[1]?.trim();
        if (pubId && !pubIds.includes(pubId)) {
          pubIds.push(pubId);
        }
      }
    }
    result.adsTxtPubIds = pubIds;
  }

  result.securityTxt = security;
  result.humansTxt = humans;
  if (security) result.securityTxtSummary = summarizeSecurityTxt(security);
  if (humans) result.humansTxtSummary = summarizeHumansTxt(humans);

  const securityTxt: ProbeState = security ? 'found' : failed.has('/.well-known/security.txt') ? 'unknown' : 'absent';

  // The one probe fact RobotsResult carries: which fetches failed, so the text
  // report and JSON readers can tell "unknown" from "absent".
  if (failed.size > 0) result.fetchFailed = [...failed].sort();

  return { result, robotsTxt, sitemap, securityTxt };
}

/** Key facts of a robots.txt: which agents are fully blocked, what paths are disallowed. */
export function summarizeRobotsTxt(text: string): RobotsTxtSummary {
  const blockedAgents: string[] = [];
  const disallowPaths = new Set<string>();
  let agentCount = 0;
  let currentAgents: string[] = [];
  let sawDirective = false;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const value = m[2].trim();
    if (key === 'user-agent') {
      // Consecutive User-agent lines share one group; a new one after
      // directives starts a fresh group.
      if (sawDirective) { currentAgents = []; sawDirective = false; }
      currentAgents.push(value);
      agentCount++;
    } else if (key === 'disallow') {
      sawDirective = true;
      // `/*`, `*` and `*$` match every path, as `/` does.
      if (value === '/' || /^\/?\*+\$?$/.test(value)) {
        for (const a of currentAgents) if (!blockedAgents.includes(a)) blockedAgents.push(a);
      } else if (value) {
        disallowPaths.add(value);
      }
    } else if (key === 'allow' || key === 'crawl-delay') {
      sawDirective = true;
    }
  }

  return {
    blockedAgents,
    blocksAll: blockedAgents.includes('*'),
    disallowPaths: [...disallowPaths],
    agentCount,
  };
}

/** Key facts of a security.txt (RFC 9116): contacts, expiry, policy, signature. */
export function summarizeSecurityTxt(text: string): SecurityTxtSummary {
  const contacts: string[] = [];
  let expires: string | null = null;
  let policy: string | null = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([A-Za-z-]+)\s*:\s*(.+)$/.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const value = m[2].trim();
    if (key === 'contact') contacts.push(value);
    else if (key === 'expires' && !expires) expires = value;
    else if (key === 'policy' && !policy) policy = value;
  }
  let expiresInDays: number | null = null;
  if (expires) {
    const t = parseRfc3339(expires);
    if (!Number.isNaN(t)) expiresInDays = Math.floor((t - Date.now()) / 86_400_000);
  }
  return {
    contacts,
    expires,
    expiresInDays,
    policy,
    hasSignature: /-----BEGIN PGP SIGNED MESSAGE-----/.test(text),
  };
}

/** Epoch ms of an RFC 3339 date-time (what RFC 9116 requires of `Expires`);
 *  NaN for anything else: a bare year or date, no zone, a day that does not exist. */
function parseRfc3339(value: string): number {
  const m = /^(\d{4})-(\d\d)-(\d\d)T\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/i.exec(value);
  if (!m || Number(m[3]) > new Date(Date.UTC(Number(m[1]), Number(m[2]), 0)).getUTCDate()) return NaN;
  return Date.parse(value.toUpperCase());
}

/** Key facts of a humans.txt: line count plus the first Contact:/team-lead value. */
export function summarizeHumansTxt(text: string): HumansTxtSummary {
  const rawLines = text.split(/\r?\n/);
  const lines = rawLines.filter((l) => l.trim().length > 0).length;
  let contact: string | null = null;
  let team: string | null = null;
  for (const rawLine of rawLines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (!contact) {
      const m = /^Contact\s*:\s*(.+)$/i.exec(line);
      if (m) contact = m[1].trim();
    }
    if (!team) {
      const m = /^(?:Chef|Developer|Team)\s*:\s*(.+)$/i.exec(line);
      if (m) team = m[1].trim();
    }
  }
  return { lines, contact, team };
}

function normalizeWhitespace(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(/\s+/g, ' ').trim();
}
