import type { AlsoCounted, ScanResult, CorrelationFinding, Severity } from '../types.js';
import { isAdultCluster, shortHash } from '../utils.js';

/** The structure hash of a page with no tags to hash (an empty or placeholder page): two such pages share nothing. */
const EMPTY_STRUCTURE_HASH = shortHash('');
import { parseCspDirectives } from '../scanners/security.js';
import { jsonLdShapeKey, securityTxtContacts, securityTxtShape } from './shapes.js';

// WHOIS privacy placeholders — these appear on every privacy-protected domain
// and must not be treated as a shared registrant signal
const WHOIS_PRIVACY_PLACEHOLDERS = [
  'data redacted',
  'redacted for privacy',
  'contact privacy',
  'identity protection',
  'privacy protect',
  'whoisguard',
  'domains by proxy',
  'domain privacy',
  'withheld for privacy',
  'statutory masking enabled',
  'not disclosed',
  'private registration',
  'privacy service',
  'redacted by central nic',
  'redacted | eu tied',
];

// Known CDN/third-party script domains — shared scripts from these are expected
// and should not be treated as strong correlation signals
const KNOWN_CDN_PATTERNS = [
  /cloudflareinsights\.com/i,
  /cdnjs\.cloudflare\.com/i,
  /cdn\.jsdelivr\.net/i,
  /unpkg\.com/i,
  /ajax\.googleapis\.com/i,
  /fonts\.googleapis\.com/i,
  /cdn\.tailwindcss\.com/i,
  /polyfill\.io/i,
  /googletagmanager\.com/i,
  /google-analytics\.com/i,
  /connect\.facebook\.net/i,
  /platform\.twitter\.com/i,
  /cdn\.segment\.com/i,
  /js\.stripe\.com/i,
  /cdn\.plyr\.io/i,
  /cdn\.ampproject\.org/i,
];

// Third-party IDs from analytics.other that are account/project-level and thus
// definitive ownership links when shared. Everything else in `other` (workspace
// keys, widget IDs, site keys) is 'high' — same vendor account is very likely
// but the ID could in theory be copied. Names listed in OTHER_ID_IGNORE are
// site-local counters (Matomo idsite "1") or already correlated elsewhere.
const OTHER_ID_CRITICAL = new Set([
  'Google Ads Conversion', 'Google Site Verification', 'Stripe Publishable Key',
  'PayPal Client ID', 'Mailchimp Account', 'Shopify Store', 'Sentry DSN',
  'TikTok Pixel', 'LinkedIn Insight', 'Pinterest Tag', 'Snap Pixel',
  'X/Twitter Pixel', 'Reddit Pixel', 'Bing UET Tag', 'Yandex Metrika',
  'Hotjar', 'Klaviyo Company', 'Segment Write Key', 'Mixpanel Token',
  'Amplitude API Key', 'PostHog Key',
]);
const OTHER_ID_IGNORE = new Set(['Matomo Site ID', 'Umami Script Source']);

function otherIdSeverity(name: string): Severity | null {
  if (name.startsWith('DNS:')) return null; // DNS TXT records are correlated as shared-dns-txt
  if (OTHER_ID_IGNORE.has(name)) return null;
  return OTHER_ID_CRITICAL.has(name) ? 'critical' : 'high';
}

// SPF includes that name a bulk mail provider — shared by millions of domains,
// no more of a link than a shared MX. Anything else (a custom `include:` or a
// fleet member's own domain) is worth a finding.
const COMMODITY_SPF_INCLUDES = [
  // matched by apex: `_netblocks2.google.com` and `_spf.google.com` are both Google
  'google.com', 'googlemail.com', 'outlook.com', 'sendgrid.net', 'mailgun.org', 'amazonses.com',
  'mandrillapp.com', 'mcsv.net', 'mailchimp.com', 'zoho.com', 'zohomail.com', 'salesforce.com',
  'mktomail.com', 'mailjet.com', 'sparkpostmail.com', 'brevo.com', 'sendinblue.com',
  'mtasv.net', 'postmarkapp.com', 'protonmail.ch', 'messagingengine.com', 'icloud.com',
  'yandex.net', 'mail.ru', 'ovh.com', 'ionos.com', 'secureserver.net', 'mx.cloudflare.net',
  'improvmx.com', 'hostinger.com', 'mailerlite.com', 'constantcontact.com', 'klaviyo.com',
  'zendesk.com', 'freshdesk.com', 'hubspot.com', 'intercom.io', 'helpscoutemail.com',
  'mailersend.net', 'resend.com', 'loops.so', 'firebasemail.com', 'customer.io', 'mailtrap.io',
  'stripe.com', 'mimecast.com', 'smtp2go.com', 'emailsrvr.com', 'elasticemail.com',
  'aliyun.com', 'qq.com', 'web.de', 'gmx.net', 'websitewelcome.com', 'exclaimer.net',
  'sendpulse.com', 'omnisend.com', 'atlassian.net', 'shopify.com', 'docusign.net', 'slack.com',
];

function isCommoditySpfInclude(inc: string): boolean {
  return COMMODITY_SPF_INCLUDES.some((c) => underDomain(inc, c));
}

/** True when `host` is `domain` or a subdomain of it. */
function underDomain(host: string, domain: string): boolean {
  const h = host.toLowerCase();
  const d = domain.toLowerCase();
  return h === d || h.endsWith('.' + d);
}

/** Domain part of a mailbox (`a@b.com` → `b.com`); null when not an address. */
function mailboxDomain(addr: string): string | null {
  const at = addr.lastIndexOf('@');
  return at > 0 ? addr.slice(at + 1).toLowerCase() : null;
}

// Report collectors where the account lives in the hostname (any two URLs on
// the same host = same account, whatever the path).
const ACCOUNT_HOST_COLLECTORS = ['report-uri.com', 'uriports.com', 'ingest.sentry.io', 'ingest.us.sentry.io', 'ingest.de.sentry.io'];

function reportEndpointKeys(endpoints: string[]): Set<string> {
  const keys = new Set<string>();
  for (const ep of endpoints) {
    keys.add(ep);
    const host = ep.split('/')[0];
    if (ACCOUNT_HOST_COLLECTORS.some((c) => underDomain(host, c))) keys.add(host);
  }
  return keys;
}

function isWhoisPrivacyPlaceholder(org: string): boolean {
  const lower = org.toLowerCase().trim();
  return WHOIS_PRIVACY_PLACEHOLDERS.some((p) => lower.includes(p));
}

type AssetEntry = { url: string; hash: string; hashOf?: 'url' };

/** Pathname of an asset the scanned site serves itself (a relative href, or an
 *  absolute URL on the site's own host); null for an off-site URL. Query and
 *  fragment are dropped — cache-busters differ per deploy. */
function sameSiteAssetPath(url: string, domain: string): string | null {
  let u: URL;
  try { u = new URL(url.startsWith('//') ? `https:${url}` : url, `https://${domain}/`); } catch { return null; }
  const host = u.host.toLowerCase();
  const d = domain.toLowerCase();
  if (host !== d && !host.endsWith('.' + d) && !d.endsWith('.' + host)) return null;
  return u.pathname;
}

/** A hash can be compared across sites when it is a content hash, or the hash of
 *  an off-site URL (the same absolute URL is the same file). The hash of a
 *  same-site URL only says that both sites use that path. */
function isComparableHash(e: AssetEntry, domain: string): boolean {
  return e.hashOf !== 'url' || sameSiteAssetPath(e.url, domain) === null;
}

/** Same-site paths present on both sites whose content is not known to be equal
 *  (different content hash, or not hashed). Equal content is a shared-hash
 *  finding already — one fact, one finding. */
function sharedAssetPaths(aEntries: AssetEntry[], aDomain: string, bEntries: AssetEntry[], bDomain: string): SharedPath[] {
  const index = (entries: AssetEntry[], domain: string) => {
    const m = new Map<string, AssetEntry>();
    for (const e of entries) {
      const p = sameSiteAssetPath(e.url, domain);
      if (p && !m.has(p) && !isHostInjectedPath(e.url)) m.set(p, e);
    }
    return m;
  };
  const aMap = index(aEntries, aDomain);
  const bMap = index(bEntries, bDomain);
  const out: SharedPath[] = [];
  for (const [p, ea] of aMap) {
    const eb = bMap.get(p);
    if (!eb) continue;
    const compared = ea.hashOf !== 'url' && eb.hashOf !== 'url';
    if (!(compared && ea.hash === eb.hash)) out.push({ path: p, bytes: compared ? `${ea.hash} ≠ ${eb.hash}` : BYTES_NOT_COMPARED });
  }
  return out.sort((x, y) => (x.path < y.path ? -1 : 1));
}

/** Paths the hosting platform serves on every site it fronts (Cloudflare challenge / email-decode /
 *  Rocket Loader scripts, Vercel and Netlify analytics): the same bytes on two sites say "same host",
 *  which the NS / server-header signals already count — not "same build". */
const HOST_INJECTED_PATH = /^\/(?:cdn-cgi|_vercel\/(?:insights|speed-insights)|\.netlify)\//i;
function isHostInjectedPath(url: string): boolean {
  try { return HOST_INJECTED_PATH.test(new URL(url, 'https://x.invalid').pathname); } catch { return false; }
}

/** `bytes`: both content hashes, or that there was nothing to compare. */
type SharedPath = { path: string; bytes: string };
const BYTES_NOT_COMPARED = 'bytes not compared';

/** The first three paths of a path finding; under `-v` each with its two content hashes. */
function pathList(paths: SharedPath[], verbose: boolean): string {
  return paths.slice(0, 3).map((p) => (verbose ? `${p.path} (${p.bytes})` : p.path)).join(', ');
}

const MIN_PERMISSIONS_DIRECTIVES = 5;
const MIN_CSP_DIRECTIVES = 4;
// The directive-set part ignores every host and keyword, so it needs a longer
// policy to mean anything: default/script/style/img-src alone is everyone's CSP.
const MIN_CSP_SET_DIRECTIVES = 8;
// A fleet-wide rollup of one shared value needs three sites. On two sites the
// pairwise finding already states the fact, and a second finding doubles its penalty.
const FLEET_ROLLUP_MIN_SITES = 3;

/** The three hand-set policy headers of one site, each normalised so that
 *  per-request and per-site noise (nonces, hashes, the site's own host, order,
 *  spacing, case) does not hide the same template. A part that is absent or
 *  below its minimum is left out — a short common preset is not a fingerprint. */
function headerPolicyParts(headers: Record<string, string>, domain: string): Array<{ label: string; key: string }> {
  const parts: Array<{ label: string; key: string }> = [];

  const pp = [...new Set((headers['permissions-policy'] ?? '').toLowerCase().split(',').map((s) => s.replace(/\s+/g, '')).filter(Boolean))].sort();
  if (pp.length >= MIN_PERMISSIONS_DIRECTIVES) {
    parts.push({ label: `Permissions-Policy (${pp.length} directives)`, key: `pp:${pp.join(',')}` });
  }

  const directives = parseCspDirectives(headers['content-security-policy'] ?? '');
  const names = Object.keys(directives).sort();
  if (names.length >= MIN_CSP_DIRECTIVES) {
    const d = domain.toLowerCase();
    const skeleton = names.map((name) => {
      if (name === 'report-uri' || name === 'report-to') return name; // the collector is per account — shared-report-endpoint covers it
      const tokens = directives[name].map((t) => {
        if (t.startsWith("'nonce-")) return "'nonce'";
        if (/^'sha(256|384|512)-/.test(t)) return "'sha'";
        const host = t.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split('/')[0];
        return host === d || host.endsWith('.' + d) ? 'site' : t;
      });
      return [name, ...[...new Set(tokens)].sort()].join(' ');
    }).join('; ');
    parts.push({ label: `CSP policy (${names.length} directives)`, key: `csp:${skeleton}` });
  }
  // The weaker CSP part: the same directive names, and the same directives closed with
  // 'none', whatever hosts each site allows. The caller drops it when the full policy matched.
  if (names.length >= MIN_CSP_SET_DIRECTIVES) {
    const set = names.map((name) => (directives[name].length === 1 && directives[name][0] === "'none'" ? `${name}='none'` : name)).join(';');
    parts.push({ label: `CSP directive set (${names.length} directives)`, key: `cspset:${set}` });
  }

  const trio = ['cross-origin-opener-policy', 'cross-origin-embedder-policy', 'cross-origin-resource-policy']
    .map((h) => (headers[h] ?? '').split(';')[0].trim().toLowerCase());
  if (trio.every(Boolean)) {
    parts.push({ label: `COOP/COEP/CORP (${trio.join(' / ')})`, key: `iso:${trio.join('|')}` });
  }
  return parts;
}

// Computes pairwise similarity between all scanned domains
// Returns findings (problems) and a similarity matrix

export interface CorrelationOptions {
  verbose?: boolean;
}

export function computeCorrelation(
  results: ScanResult[],
  clusters?: Record<string, string[]>,
  options?: CorrelationOptions,
): { findings: CorrelationFinding[]; matrix: Record<string, Record<string, number>>; alsoCounted: AlsoCounted[] } {
  const verbose = options?.verbose ?? false;
  const findings: CorrelationFinding[] = [];
  const matrix: Record<string, Record<string, number>> = {};
  const alsoCounted: AlsoCounted[] = [];

  // Initialize matrix
  for (const r of results) {
    matrix[r.domain] = {};
    for (const r2 of results) {
      matrix[r.domain][r2.domain] = r.domain === r2.domain ? 100 : 0;
    }
  }

  // Pre-compute fleet-wide analytics IDs (appearing on 3+ sites)
  // so we can suppress pairwise findings for these and avoid double-counting
  const fleetWideIds = new Set<string>();
  {
    const idSiteCounts: Record<string, number> = {};
    for (const r of results) {
      if (!r.analytics) continue;
      for (const id of trackingIdsOf(r.analytics)) {
        idSiteCounts[id] = (idSiteCounts[id] || 0) + 1;
      }
    }
    for (const [id, count] of Object.entries(idSiteCounts)) {
      if (count >= 3) fleetWideIds.add(id);
    }
  }

  // Pre-compute report-collector keys per domain (used in the pairwise loop)
  const reportKeys = new Map<string, Set<string>>();
  for (const r of results) {
    if (r.security?.reportEndpoints?.length) reportKeys.set(r.domain, reportEndpointKeys(r.security.reportEndpoints));
  }

  // Pre-compute cluster map for O(1) lookups instead of repeated linear scans
  const clusterMap = clusters ? buildClusterMap(clusters) : new Map<string, string>();
  const sameCluster = (da: string, db: string): boolean => {
    const ca = clusterMap.get(da);
    return ca != null && ca === clusterMap.get(db);
  };

  // Pairwise comparison
  for (let i = 0; i < results.length; i++) {
    for (let j = i + 1; j < results.length; j++) {
      const a = results[i];
      const b = results[j];
      const pair = [a.domain, b.domain];
      let similarity = 0;
      // Every increment without a finding goes through here, so `-v` and JSON can name it.
      const unlisted: AlsoCounted['signals'] = [];
      const countOnly = (signal: string, points: number) => {
        similarity += points;
        unlisted.push({ signal, points });
      };

      // ── IP address (same IP = obvious link) ──
      if (a.dns?.a?.length && b.dns?.a?.length) {
        const shared = a.dns.a.filter((ip) => b.dns!.a.includes(ip));
        if (shared.length > 0) {
          similarity += 15;
          const inSameCluster = sameCluster(a.domain, b.domain);
          if (!inSameCluster) {
            findings.push(finding('shared-ip', 'high', pair,
              `Shared IP address across clusters: ${shared.join(', ')}`,
              `${a.domain} and ${b.domain} resolve to same IP`));
          } else {
            // Same cluster sharing IP is expected but still a signal
            findings.push(finding('shared-ip-same-cluster', 'low', pair,
              `Shared IP (same cluster): ${shared.join(', ')}`,
              `Expected for same-cluster sites but visible to outsiders`));
          }
        }
      }

      // ── Nameservers ──
      if (a.dns?.ns?.length && b.dns?.ns?.length) {
        const sharedNs = a.dns.ns.filter((ns) => b.dns!.ns.includes(ns));
        if (sharedNs.length > 0) {
          // Commodity (+2): Cloudflare/Route53 NS shared by millions. Only flag if different clusters
          if (sameCluster(a.domain, b.domain)) {
            countOnly(`nameservers ${sharedNs.join(', ')}`, 2);
          } else {
            similarity += 2;
            findings.push(finding('shared-nameservers', 'low', pair,
              `Shared nameservers: ${sharedNs.join(', ')}`,
              `Common with Cloudflare — low signal alone`));
          }
        }
      }

      // ── MX records ──
      if (a.dns?.mx?.length && b.dns?.mx?.length) {
        const aMx = a.dns.mx.map((m) => m.exchange.toLowerCase());
        const bMx = b.dns.mx.map((m) => m.exchange.toLowerCase());
        const sharedMx = aMx.filter((m) => bMx.includes(m));
        if (sharedMx.length > 0) {
          similarity += 4; // Commodity: Google/Microsoft MX shared by millions
          const mxSameCluster = sameCluster(a.domain, b.domain);
          findings.push(finding('shared-mx', mxSameCluster ? 'low' : 'medium', pair,
            `Shared MX records: ${sharedMx.join(', ')}`,
            mxSameCluster ? `Expected for same-cluster sites` : `Email infrastructure correlation`));
        }
      }

      // ── TXT records (verification IDs) ──
      if (a.dns?.txt?.length && b.dns?.txt?.length) {
        // Filter out common infrastructure TXT records that aren't unique signals
        const isTxtInfra = (t: string) => /^v=(spf|dmarc|dkim|tlsrptv)/i.test(t);
        const aTxtSet = new Set(a.dns.txt.filter((t) => !isTxtInfra(t)));
        for (const bTxt of b.dns.txt) {
          if (!isTxtInfra(bTxt) && aTxtSet.has(bTxt)) {
            similarity += 20;
            findings.push(finding('shared-dns-txt', 'high', pair,
              `Identical DNS TXT record: ${bTxt.slice(0, 80)}`,
              `Verification IDs link domains to same account`));
          }
        }
      }

      // ── Email infrastructure: SPF ──
      if (a.dns?.spf && b.dns?.spf) {
        const spfSameCluster = sameCluster(a.domain, b.domain);
        const sharedIps = [...a.dns.spf.ip4, ...a.dns.spf.ip6]
          .filter((ip) => b.dns!.spf!.ip4.includes(ip) || b.dns!.spf!.ip6.includes(ip));
        if (sharedIps.length > 0) {
          similarity += spfSameCluster ? 4 : 15;
          findings.push(finding('shared-spf-ip', spfSameCluster ? 'low' : 'high', pair,
            `Shared SPF sender IP(s): ${sharedIps.slice(0, 3).join(', ')}`,
            spfSameCluster ? `Expected for same-cluster sites` : `Both domains authorize the same mail server — same outbound mail infrastructure`));
        }
        const sharedIncludes = a.dns.spf.includes
          .filter((inc) => b.dns!.spf!.includes.includes(inc) && !isCommoditySpfInclude(inc));
        if (sharedIncludes.length > 0) {
          similarity += 12;
          findings.push(finding('shared-spf-include', spfSameCluster ? 'low' : 'medium', pair,
            `Shared non-commodity SPF include: ${sharedIncludes.join(', ')}`,
            `Same custom SPF include = same mail relay/operator`));
        }
      }

      // ── Violation-report collectors (CSP report-uri / Report-To / NEL) ──
      const aKeys = reportKeys.get(a.domain);
      const bKeys = reportKeys.get(b.domain);
      if (aKeys && bKeys) {
        const shared = [...bKeys].filter((k) => aKeys.has(k));
        if (shared.length > 0) {
          similarity += 20;
          findings.push(finding('shared-report-endpoint', 'high', pair,
            `Shared report collector: ${shared[0]}`,
            `Same CSP/NEL reporting endpoint — same monitoring account`));
        }
      }

      // ── Analytics IDs (CRITICAL — same GA4/AdSense = game over) ──
      // Skip pairwise findings for IDs already covered by fleet-wide findings to avoid double-counting
      if (a.analytics && b.analytics) {
        for (const gaId of a.analytics.ga4) {
          if (b.analytics.ga4.includes(gaId)) {
            similarity += 40;
            if (!fleetWideIds.has(gaId)) {
              findings.push(finding('shared-ga4', 'critical', pair,
                `SHARED GA4 ID: ${gaId}`,
                `Same Google Analytics property = definitive link`));
            }
          }
        }
        for (const adsId of a.analytics.adsense) {
          if (b.analytics.adsense.includes(adsId)) {
            similarity += 40;
            if (!fleetWideIds.has(adsId)) {
              findings.push(finding('shared-adsense', 'critical', pair,
                `SHARED ADSENSE PUB ID: ${adsId}`,
                `Same AdSense publisher = definitive link`));
            }
          }
        }
        for (const gtmId of a.analytics.gtm) {
          if (b.analytics.gtm.includes(gtmId)) {
            similarity += 30;
            if (!fleetWideIds.has(gtmId)) {
              findings.push(finding('shared-gtm', 'critical', pair,
                `SHARED GTM CONTAINER: ${gtmId}`,
                `Same GTM container = definitive link`));
            }
          }
        }
        for (const umamiA of a.analytics.umami) {
          for (const umamiB of b.analytics.umami) {
            if (umamiA.src === umamiB.src && umamiA.src) {
              similarity += 25;
              findings.push(finding('shared-umami-src', 'high', pair,
                `Same Umami script source: ${umamiA.src}`,
                `Shared self-hosted analytics instance`));
            }
          }
        }
        for (const cfId of a.analytics.cloudflare) {
          if (b.analytics.cloudflare.includes(cfId) && cfId.length >= 20) {
            similarity += 20;
            if (!fleetWideIds.has(cfId)) {
              findings.push(finding('shared-cloudflare-analytics', 'high', pair,
                `Shared Cloudflare Web Analytics token: ${cfId.slice(0, 12)}...`,
                `Same Cloudflare analytics property`));
            }
          }
        }
        for (const pixel of a.analytics.facebook) {
          if (b.analytics.facebook.includes(pixel)) {
            similarity += 40;
            if (!fleetWideIds.has(pixel)) {
              findings.push(finding('shared-facebook-pixel', 'critical', pair,
                `SHARED FACEBOOK PIXEL: ${pixel}`,
                `Same Meta pixel = same ad account`));
            }
          }
        }
        for (const clarityId of a.analytics.clarity) {
          if (b.analytics.clarity.includes(clarityId)) {
            similarity += 25;
            if (!fleetWideIds.has(clarityId)) {
              findings.push(finding('shared-clarity', 'high', pair,
                `Shared Microsoft Clarity project: ${clarityId}`,
                `Same Clarity project across sites`));
            }
          }
        }
        // Plausible: a shared data-domain means site B reports into site A's
        // property; a shared self-hosted script host is a shared instance.
        for (const pl of a.analytics.plausible) {
          if (!b.analytics.plausible.includes(pl)) continue;
          const isScript = /\.js(\?|$)/.test(pl) || pl.includes('/');
          if (isScript) {
            if (/plausible\.io\//.test(pl)) continue; // the hosted script URL is commodity
            similarity += 25;
            findings.push(finding('shared-plausible-src', 'high', pair,
              `Same self-hosted Plausible script: ${pl}`,
              `Shared self-hosted analytics instance`));
          } else {
            similarity += 40;
            if (!fleetWideIds.has(pl)) {
              findings.push(finding('shared-plausible-domain', 'critical', pair,
                `SHARED PLAUSIBLE data-domain: ${pl}`,
                `Both sites report into the same Plausible property`));
            }
          }
        }
        // Everything else: Stripe keys, pixels, chat widgets, site keys…
        for (const o of a.analytics.other) {
          const severity = otherIdSeverity(o.name);
          if (!severity) continue;
          if (!b.analytics.other.some((p) => p.name === o.name && p.id === o.id)) continue;
          similarity += severity === 'critical' ? 35 : 20;
          if (fleetWideIds.has(`${o.name}\t${o.id}`)) continue;
          findings.push(finding('shared-third-party-id', severity, pair,
            `Shared ${o.name}: ${o.id}`,
            severity === 'critical'
              ? `Same ${o.name} = same vendor account — definitive link`
              : `Same ${o.name} across sites — same vendor workspace/project`));
        }
      }

      // ── TLS certificate ──
      if (a.tls && b.tls) {
        if (a.tls.issuer === b.tls.issuer) {
          countOnly(`TLS issuer ${a.tls.issuer || '(empty)'}`, 1); // Very common (Let's Encrypt), negligible signal
        }
        // Check if cert covers both domains (SAN overlap)
        const sharedSan = a.tls.san.filter((s) => b.tls!.san.includes(s));
        if (sharedSan.length > 0) {
          similarity += 35; // Genuine: a multi-domain cert binds the domains together
          findings.push(finding('shared-tls-san', 'critical', pair,
            `TLS cert SAN covers both domains: ${sharedSan.join(', ')}`,
            `Multi-domain cert = definitive link`));
        }
      }

      // ── WHOIS ──
      if (a.whois && b.whois) {
        if (a.whois.registrar && a.whois.registrar === b.whois.registrar) {
          countOnly(`registrar ${a.whois.registrar}`, 3);
        }
        if (a.whois.registrantOrg && a.whois.registrantOrg === b.whois.registrantOrg
          && !isWhoisPrivacyPlaceholder(a.whois.registrantOrg)) {
          similarity += 25;
          findings.push(finding('shared-registrant', 'high', pair,
            `Same registrant org: ${a.whois.registrantOrg}`,
            `WHOIS registrant organization matches`));
        }
        // Registration date proximity (within 7 days)
        if (a.whois.createdDate && b.whois.createdDate) {
          const daysDiff = Math.abs(
            new Date(a.whois.createdDate).getTime() - new Date(b.whois.createdDate).getTime(),
          ) / (1000 * 60 * 60 * 24);
          if (daysDiff < 7) {
            similarity += 10;
            findings.push(finding('registration-proximity', 'medium', pair,
              `Registered ${daysDiff.toFixed(0)} days apart`,
              `Bulk registration pattern`));
          }
        }
      }

      // ── HTML structure ──
      if (a.html && b.html) {
        const sameClusterHtml = sameCluster(a.domain, b.domain);
        if (a.html.headStructureHash === b.html.headStructureHash && a.html.headStructureHash !== EMPTY_STRUCTURE_HASH) {
          // Template-driven (Astro/Next) — modest signal.
          // Same-cluster head structure sharing is expected for template sites — don't emit a finding
          if (sameClusterHtml) {
            countOnly(`<head> structure ${a.html.headStructureHash}`, 1);
          } else {
            similarity += 5;
            const hashSuffix = verbose ? ` (hash: ${a.html.headStructureHash})` : '';
            findings.push(finding('shared-head-structure', 'medium', pair,
              `Identical <head> structure${hashSuffix}`,
              `Same tag order in head = same template`));
          }
        }
        if (a.html.bodyStructureHash === b.html.bodyStructureHash && a.html.bodyStructureHash !== EMPTY_STRUCTURE_HASH) {
          similarity += 15;
          const hashSuffix = verbose ? ` (hash: ${a.html.bodyStructureHash})` : '';
          findings.push(finding('shared-body-structure', sameClusterHtml ? 'medium' : 'high', pair,
            `Identical <body> structure${hashSuffix}`,
            sameClusterHtml ? `Expected for same-cluster/template sites` : `Same DOM structure = same template/generator`));
        }
        if (a.html.metaGenerator && a.html.metaGenerator === b.html.metaGenerator) {
          similarity += 3; // Commodity: "Astro"/"WordPress" generator shared widely
          findings.push(finding('shared-generator', sameClusterHtml ? 'low' : 'medium', pair,
            `Same meta generator: ${a.html.metaGenerator}`,
            sameClusterHtml ? `Expected for same-cluster sites` : `Generator meta tag fingerprint`));
        }
        // Shared inline script hashes
        if (a.html.inlineScriptHashes.length && b.html.inlineScriptHashes.length) {
          const sharedScripts = a.html.inlineScriptHashes.filter((h) =>
            b.html!.inlineScriptHashes.includes(h));
          if (sharedScripts.length > 0) {
            similarity += 8;
            const hashSuffix = verbose ? `: ${sharedScripts.slice(0, 3).join(', ')}` : '';
            findings.push(finding('shared-inline-scripts', sameClusterHtml ? 'low' : 'medium', pair,
              `${sharedScripts.length} shared inline script hash(es)${hashSuffix}`,
              sameClusterHtml ? `Expected for same-cluster sites` : `Identical inline JavaScript across sites`));
          }
        }
        // Shared JSON-LD sameAs URLs (cross-site ownership signal)
        if (a.html.jsonLd?.length && b.html.jsonLd?.length) {
          const aSameAs = new Set(a.html.jsonLd.flatMap((j) => j.sameAs));
          const bSameAs = new Set(b.html.jsonLd.flatMap((j) => j.sameAs));
          const shared = [...aSameAs].filter((url) => bSameAs.has(url));
          if (shared.length > 0) {
            similarity += 25;
            findings.push(finding('shared-jsonld-sameas', 'high', pair,
              `${shared.length} shared JSON-LD sameAs URL(s): ${shared.slice(0, 3).join(', ')}`,
              `Same social profiles / sameAs links = same entity`));
          }
        }
        // Shared HTML comments
        if (a.html.comments.length && b.html.comments.length) {
          const sharedComments = a.html.comments.filter((c) => b.html!.comments.includes(c));
          if (sharedComments.length > 0) {
            similarity += 5;
            findings.push(finding('shared-comments', 'low', pair,
              `${sharedComments.length} shared HTML comment(s)`,
              `Matching HTML comments across sites`));
          }
        }
      }

      // ── Assets ──
      if (a.assets && b.assets) {
        const sameClusterAssets = sameCluster(a.domain, b.domain);
        if (a.assets.faviconHash && a.assets.faviconHash === b.assets.faviconHash) {
          similarity += 22; // Genuine: identical favicon = same operator
          const hashSuffix = verbose ? ` (hash: ${a.assets.faviconHash})` : '';
          findings.push(finding('shared-favicon', sameClusterAssets ? 'medium' : 'high', pair,
            `Identical favicon${hashSuffix}`,
            sameClusterAssets ? `Expected for same-cluster/brand sites` : `Same favicon file = same operator`));
        }
        // Shared CSS content hashes
        const aCss = new Set(a.assets.cssHashes.filter((e) => isComparableHash(e, a.domain)).map((c) => c.hash));
        const bCss = new Set(b.assets.cssHashes.filter((e) => isComparableHash(e, b.domain)).map((c) => c.hash));
        const sharedCss = [...aCss].filter((h) => bCss.has(h));
        if (sharedCss.length > 0) {
          similarity += 6; // Often a shared CSS framework bundle — moderate signal
          const hashSuffix = verbose ? `: ${sharedCss.slice(0, 3).join(', ')}` : '';
          findings.push(finding('shared-css-hash', sameClusterAssets ? 'low' : 'medium', pair,
            `${sharedCss.length} shared CSS file hash(es)${hashSuffix}`,
            sameClusterAssets ? `Expected for same-cluster sites` : `Identical CSS content across sites`));
        }
        // Same-site CSS path on both sites, content different or not hashed
        const sharedCssPaths = sharedAssetPaths(a.assets.cssHashes, a.domain, b.assets.cssHashes, b.domain);
        if (sharedCssPaths.length > 0) {
          similarity += 2; // Commodity: a path alone is a template hint
          findings.push(finding('shared-css-path', sameClusterAssets ? 'low' : 'medium', pair,
            `${sharedCssPaths.length} shared first-party CSS path(s): ${pathList(sharedCssPaths, verbose)}`,
            sameClusterAssets ? `Expected for same-cluster sites` : `Same stylesheet path on both sites, content differs or was not hashed — same template or build layout`));
        }
        // Shared JS content hashes — split first-party vs third-party CDN scripts
        if (a.assets.jsHashes.length && b.assets.jsHashes.length) {
          const isThirdParty = (url: string) => KNOWN_CDN_PATTERNS.some((p) => p.test(url)) || isHostInjectedPath(url);
          const aFirst = new Set(a.assets.jsHashes.filter((j) => !isThirdParty(j.url) && isComparableHash(j, a.domain)).map((j) => j.hash));
          const bFirst = new Set(b.assets.jsHashes.filter((j) => !isThirdParty(j.url) && isComparableHash(j, b.domain)).map((j) => j.hash));
          const aThird = new Set(a.assets.jsHashes.filter((j) => isThirdParty(j.url) && isComparableHash(j, a.domain)).map((j) => j.hash));
          const bThird = new Set(b.assets.jsHashes.filter((j) => isThirdParty(j.url) && isComparableHash(j, b.domain)).map((j) => j.hash));
          const sharedFirst = [...aFirst].filter((h) => bFirst.has(h));
          const sharedThird = [...aThird].filter((h) => bThird.has(h));
          if (sharedFirst.length > 0) {
            similarity += 18; // Genuine: identical first-party JS = same build/operator
            const hashSuffix = verbose ? `: ${sharedFirst.slice(0, 3).join(', ')}` : '';
            findings.push(finding('shared-js-hash', sameClusterAssets ? 'medium' : 'high', pair,
              `${sharedFirst.length} shared first-party JS hash(es)${hashSuffix}`,
              sameClusterAssets ? `Expected for same-cluster sites` : `Identical JavaScript content across sites`));
          }
          if (sharedThird.length > 0) {
            similarity += 2; // Commodity: same CDN library across the web
            const hashSuffix = verbose ? `: ${sharedThird.slice(0, 3).join(', ')}` : '';
            findings.push(finding('shared-js-hash-cdn', sameClusterAssets ? 'low' : 'medium', pair,
              `${sharedThird.length} shared third-party CDN JS hash(es)${hashSuffix}`,
              sameClusterAssets ? `Expected — common CDN scripts` : `Same CDN scripts loaded`));
          }
          // Same-site JS path on both sites, content different or not hashed
          const sharedJsPaths = sharedAssetPaths(a.assets.jsHashes, a.domain, b.assets.jsHashes, b.domain);
          if (sharedJsPaths.length > 0) {
            similarity += 3; // Commodity: a path alone is a template hint
            findings.push(finding('shared-js-path', sameClusterAssets ? 'low' : 'medium', pair,
              `${sharedJsPaths.length} shared first-party JS path(s): ${pathList(sharedJsPaths, verbose)}`,
              sameClusterAssets ? `Expected for same-cluster sites` : `Same script path on both sites, content differs or was not hashed — same template or build layout`));
          }
        }
        // Shared font sources — compare by filename (last path segment) to catch
        // same fonts served from different CDN origins
        if (a.assets.fontSources.length && b.assets.fontSources.length) {
          const fontFile = (url: string) => url.split('/').pop()?.split('?')[0] ?? url;
          const aFontFiles = new Set(a.assets.fontSources.map(fontFile));
          const bFontFiles = new Set(b.assets.fontSources.map(fontFile));
          const sharedFonts = [...aFontFiles].filter((f) => bFontFiles.has(f));
          if (sharedFonts.length > 0) {
            similarity += 3; // Commodity: Inter/Roboto and other popular webfonts
            findings.push(finding('shared-fonts', sameClusterAssets ? 'low' : 'medium', pair,
              `${sharedFonts.length} shared font file(s): ${sharedFonts.slice(0, 3).join(', ')}`,
              sameClusterAssets ? `Expected for same-cluster sites` : `Same font files loaded across sites`));
          }
        }
      }

      // ── Shared form/booking endpoints ──
      if (a.html?.formEndpoints?.length && b.html?.formEndpoints?.length) {
        const shared = a.html.formEndpoints.filter((e) => b.html!.formEndpoints.includes(e));
        if (shared.length > 0) {
          similarity += 28; // Genuine: same Formspree/Calendly handle = same operator
          findings.push(finding('shared-form-endpoint', 'high', pair,
            `Shared form endpoint(s): ${shared.slice(0, 3).join(', ')}`,
            `Same third-party form/booking service URL across sites`));
        }
      }

      // ── Shared form/booking provider declared in CSP (homepage-level, no crawl) ──
      if (a.security?.formProviders?.length && b.security?.formProviders?.length) {
        const sharedProviders = a.security.formProviders.filter((p) => b.security!.formProviders.includes(p));
        if (sharedProviders.length > 0) {
          similarity += Math.min(20, 4 + sharedProviders.length * 8);
          findings.push(finding('shared-form-provider', 'medium', pair,
            `Shared form/booking provider(s) in CSP: ${sharedProviders.join(', ')}`,
            `Both declare ${sharedProviders.join(', ')} in Content-Security-Policy — common operator toolkit`));
        }
      }

      // ── Shared twitter:site handle ──
      if (a.html?.twitterCards?.['twitter:site'] && b.html?.twitterCards?.['twitter:site']) {
        if (a.html.twitterCards['twitter:site'] === b.html.twitterCards['twitter:site']) {
          const handle = a.html.twitterCards['twitter:site'];
          similarity += 15;
          findings.push(finding('shared-twitter-site', 'medium', pair,
            `Same twitter:site handle: ${handle}`,
            `Shared Twitter/X account across domains`));
        }
      }

      // ── Robots/ads.txt ──
      if (a.robots && b.robots) {
        if (a.robots.robotsTxtHash && a.robots.robotsTxtHash === b.robots.robotsTxtHash) {
          similarity += 2; // Commodity: default framework robots.txt
          findings.push(finding('shared-robots', 'low', pair,
            `Identical robots.txt`,
            `Same robots.txt content`));
        }
        if (a.robots.adsTxtHash && a.robots.adsTxtHash === b.robots.adsTxtHash) {
          similarity += 15;
          findings.push(finding('shared-ads-txt', 'high', pair,
            `Identical ads.txt`,
            `Same ad publisher declarations`));
        }
        // Shared sitemap URL patterns (same structure = same template)
        if (a.robots.sitemapUrls?.length && b.robots.sitemapUrls?.length) {
          // Compare paths only (strip domain) since domains differ
          const pathOf = (url: string) => { try { return new URL(url).pathname; } catch { return url; } };
          const aPaths = a.robots.sitemapUrls.map(pathOf);
          const bPaths = b.robots.sitemapUrls.map(pathOf);
          const sharedPaths = aPaths.filter((p) => bPaths.includes(p));
          if (sharedPaths.length > 0 && sharedPaths[0] !== '/sitemap.xml') {
            // Only flag non-default sitemap paths as interesting
            similarity += 1; // Commodity: shared sitemap template path
            findings.push(finding('shared-sitemap-structure', 'low', pair,
              `Shared sitemap path(s): ${sharedPaths.join(', ')}`,
              `Same sitemap URL pattern suggests same template/generator`));
          }
        }
        // Shared sitemap content structure
        if (a.robots.sitemapHash && a.robots.sitemapHash === b.robots.sitemapHash) {
          similarity += 2; // Commodity: same sitemap generator (Astro/Next) template
          const hashSuffix = verbose ? ` (hash: ${a.robots.sitemapHash})` : '';
          findings.push(finding('shared-sitemap-hash', 'low', pair,
            `Identical sitemap structure${hashSuffix}`,
            `Same sitemap XML format/template`));
        }
        // Shared ads.txt pub-ids (cross-cluster)
        if (a.robots.adsTxtPubIds?.length && b.robots.adsTxtPubIds?.length) {
          const bPubIdSet = new Set(b.robots.adsTxtPubIds);
          const sharedPubIds = a.robots.adsTxtPubIds.filter((id) => bPubIdSet.has(id));
          if (sharedPubIds.length > 0 && !sameCluster(a.domain, b.domain)) {
            similarity += 20;
            findings.push(finding('shared-ads-txt-pubid-pair', 'high', pair,
              `Shared ads.txt publisher ID(s): ${sharedPubIds.slice(0, 3).join(', ')}`,
              `Same ad publisher IDs in ads.txt across clusters`));
          }
        }
      }

      // ── HTTP headers ──
      if (a.http && b.http) {
        if (a.http.serverHeader && a.http.serverHeader === b.http.serverHeader) {
          countOnly(`server header ${a.http.serverHeader}`, 2); // Commodity: "cloudflare"/"Vercel" server header
        }
        // Shared set-cookie names
        const aCookies = a.http.setCookies.map((c) => c.split('=')[0]);
        const bCookies = b.http.setCookies.map((c) => c.split('=')[0]);
        const sharedCookies = aCookies.filter((c) => bCookies.includes(c));
        if (sharedCookies.length > 0 && sharedCookies[0] !== '') {
          similarity += 3; // Commodity: framework default cookie names
          findings.push(finding('shared-cookies', 'low', pair,
            `Shared cookie names: ${sharedCookies.join(', ')}`,
            `Same cookie names suggest same framework`));
        }
        // Shared security-header policy — at least two of the three hand-set
        // parts identical; one common preset alone is not a fingerprint.
        const bPartKeys = new Set(headerPolicyParts(b.http.headers ?? {}, b.domain).map((p) => p.key));
        const matchedParts = headerPolicyParts(a.http.headers ?? {}, a.domain).filter((p) => bPartKeys.has(p.key));
        // The directive set is the fallback of the full CSP policy, never a second part beside it.
        const sharedParts = matchedParts.some((p) => p.key.startsWith('csp:'))
          ? matchedParts.filter((p) => !p.key.startsWith('cspset:'))
          : matchedParts;
        if (sharedParts.length >= 2) {
          const sameClusterHeaders = sameCluster(a.domain, b.domain);
          similarity += 4 * sharedParts.length;
          findings.push(finding('shared-header-policy', sameClusterHeaders ? 'low' : 'medium', pair,
            `Same security-header policy: ${sharedParts.map((p) => p.label).join(', ')}`,
            sameClusterHeaders ? `Expected for same-cluster sites` : `Identical hand-set header values on both sites — same header template or deploy config`));
        }
      }

      if (unlisted.length > 0) alsoCounted.push({ domains: pair, signals: unlisted });

      // Cap at 100
      matrix[a.domain][b.domain] = Math.min(100, similarity);
      matrix[b.domain][a.domain] = Math.min(100, similarity);
    }
  }

  // ── Cross-cluster content leak detection ──
  if (clusters) {
    const clusterMap = buildClusterMap(clusters);
    for (const r of results) {
      // An unclustered domain is treated as clean rather than skipped: a site
      // that's in the fleet but not yet assigned to a cluster is exactly the
      // half-configured case where an adult leak is most likely to go unseen.
      const cluster = clusterMap.get(r.domain) ?? '(unclustered)';

      // Check for adult content on clean cluster sites
      if (!isAdultCluster(cluster) && r.content?.isAdult) {
        findings.push(finding('cross-cluster-adult', 'critical', [r.domain],
          `Adult content detected on clean-cluster site (score: ${r.content.adultScore})`,
          `${r.domain} is in cluster "${cluster}" but has adult signals`));
      }

      // Check for adult ad networks on clean sites
      if (!isAdultCluster(cluster) && r.content?.adNetworks.some((a) => a.isAdult)) {
        const adultAds = r.content!.adNetworks.filter((a) => a.isAdult);
        findings.push(finding('cross-cluster-adult-ads', 'critical', [r.domain],
          `Adult ad network on clean site: ${adultAds.map((a) => a.name).join(', ')}`,
          `${r.domain} is in cluster "${cluster}" but loads adult ad scripts`));
      }

      // Check for adult affiliates on clean sites
      if (!isAdultCluster(cluster) && r.content?.affiliateLinks.some((a) => a.isAdult)) {
        const adultAff = r.content!.affiliateLinks.filter((a) => a.isAdult);
        findings.push(finding('cross-cluster-adult-affiliate', 'critical', [r.domain],
          `Adult affiliate on clean site: ${adultAff.map((a) => a.network).join(', ')}`,
          `${r.domain} is in cluster "${cluster}" but links to adult affiliate networks`));
      }
    }
  }

  // ── Fleet-wide shared analytics (any ID appearing on 3+ sites) ──
  const idCounts: Record<string, string[]> = {};
  for (const r of results) {
    if (!r.analytics) continue;
    for (const id of trackingIdsOf(r.analytics)) {
      if (!idCounts[id]) idCounts[id] = [];
      if (!idCounts[id].includes(r.domain)) idCounts[id].push(r.domain);
    }
  }
  for (const [id, domains] of Object.entries(idCounts)) {
    if (domains.length >= 3) {
      // "<name>\t<id>" keys come from analytics.other and carry their own class
      const eq = id.indexOf('\t');
      const name = eq > 0 ? id.slice(0, eq) : null;
      const severity = name ? (otherIdSeverity(name) ?? 'high') : 'critical';
      const label = name ? `${name} ${id.slice(eq + 1)}` : `Tracking ID ${id}`;
      findings.push(finding('fleet-wide-tracking-id', severity, domains,
        `${label} found on ${domains.length} sites`,
        `Fleet-wide shared tracking ID: ${domains.join(', ')}`));
    }
  }

  // ── Fleet-wide JSON-LD sameAs (same social profile on 2+ sites) ──
  const sameAsMap: Record<string, string[]> = {};
  for (const r of results) {
    if (!r.html?.jsonLd?.length) continue;
    for (const item of r.html.jsonLd) {
      for (const url of item.sameAs) {
        if (!sameAsMap[url]) sameAsMap[url] = [];
        if (!sameAsMap[url].includes(r.domain)) sameAsMap[url].push(r.domain);
      }
    }
  }
  for (const [url, domains] of Object.entries(sameAsMap)) {
    if (domains.length >= FLEET_ROLLUP_MIN_SITES) {
      findings.push(finding('fleet-wide-jsonld-sameas', 'high', domains,
        `JSON-LD sameAs URL shared across ${domains.length} sites: ${url}`,
        `Same social profile / identity link: ${domains.join(', ')}`));
    }
  }

  // ── Fleet-wide shared form endpoints (same Formspree/Calendly on 2+ sites) ──
  const formEndpointMap: Record<string, string[]> = {};
  for (const r of results) {
    if (!r.html?.formEndpoints?.length) continue;
    for (const ep of r.html.formEndpoints) {
      if (!formEndpointMap[ep]) formEndpointMap[ep] = [];
      if (!formEndpointMap[ep].includes(r.domain)) formEndpointMap[ep].push(r.domain);
    }
  }
  for (const [ep, domains] of Object.entries(formEndpointMap)) {
    if (domains.length >= FLEET_ROLLUP_MIN_SITES) {
      findings.push(finding('fleet-wide-form-endpoint', 'high', domains,
        `Form endpoint shared across ${domains.length} sites: ${ep.slice(0, 60)}`,
        `Same form/booking service: ${domains.join(', ')}`));
    }
  }

  // ── Fleet-wide shared form/booking provider (CSP-declared on 2+ sites) ──
  const formProviderMap: Record<string, string[]> = {};
  for (const r of results) {
    for (const provider of r.security?.formProviders ?? []) {
      if (!formProviderMap[provider]) formProviderMap[provider] = [];
      if (!formProviderMap[provider].includes(r.domain)) formProviderMap[provider].push(r.domain);
    }
  }
  for (const [provider, domains] of Object.entries(formProviderMap)) {
    if (domains.length >= FLEET_ROLLUP_MIN_SITES) {
      findings.push(finding('fleet-wide-form-provider', 'medium', domains,
        `Form/booking provider ${provider} declared in CSP on ${domains.length} sites`,
        `Shared ${provider} integration across: ${domains.join(', ')}`));
    }
  }

  // ── Fleet-wide shared twitter:site handle ──
  const twitterSiteMap: Record<string, string[]> = {};
  for (const r of results) {
    const handle = r.html?.twitterCards?.['twitter:site'];
    if (!handle) continue;
    if (!twitterSiteMap[handle]) twitterSiteMap[handle] = [];
    if (!twitterSiteMap[handle].includes(r.domain)) twitterSiteMap[handle].push(r.domain);
  }
  for (const [handle, domains] of Object.entries(twitterSiteMap)) {
    if (domains.length >= FLEET_ROLLUP_MIN_SITES) {
      findings.push(finding('fleet-wide-twitter-site', 'medium', domains,
        `twitter:site ${handle} shared across ${domains.length} sites`,
        `Same Twitter/X account: ${domains.join(', ')}`));
    }
  }

  // ── Email OPSEC: DMARC/CAA report mailboxes and SPF cross-references ──
  {
    const fleetDomains = results.map((r) => r.domain);
    // Another fleet domain that `host` sits under — excluding self and any
    // fleet entry that is a parent/child of self (shop.example.com referring
    // to example.com is the same apex, not a cross-brand link).
    const otherFleetDomain = (host: string, self: string): string | null =>
      fleetDomains.find((d) => d !== self && !underDomain(d, self) && !underDomain(self, d)
        && underDomain(host, d) && !underDomain(host, self)) ?? null;
    // addr → domain pairs already covered by a critical explicit-link finding, so
    // the aggregate "shared mailbox" pass doesn't restate the same pair; a third
    // site sharing that mailbox is still reported.
    const explicitlyLinked = new Map<string, Set<string>>();
    const pairOf = (x: string, y: string) => [x, y].sort().join('|');
    const markLinked = (key: string, pair = '') => {
      const set = explicitlyLinked.get(key) ?? new Set<string>();
      set.add(pair);
      explicitlyLinked.set(key, set);
    };

    const reportAddrMap: Record<string, string[]> = {};
    const accountUriMap: Record<string, string[]> = {};
    for (const r of results) {
      const dmarc = r.dns?.dmarc;
      const addrs = new Set<string>([...(dmarc?.rua ?? []), ...(dmarc?.ruf ?? [])].map((x) => x.toLowerCase()));
      for (const caa of r.dns?.caa ?? []) {
        const m = caa.match(/^(?:iodef|contactemail)\s+(?:mailto:)?(\S+@\S+)$/i);
        if (m?.[1]) addrs.add(m[1].toLowerCase());
      }
      for (const addr of addrs) {
        (reportAddrMap[addr] ??= []).push(r.domain);
        // Reports for this domain are delivered to a mailbox on another fleet domain
        const mailDomain = mailboxDomain(addr);
        const target = mailDomain ? otherFleetDomain(mailDomain, r.domain) : null;
        if (target) {
          markLinked(addr, pairOf(r.domain, target));
          findings.push(finding('report-address-on-fleet-domain', 'critical', [r.domain, target],
            `${r.domain} sends DMARC/CAA reports to ${addr} — a mailbox on fleet domain ${target}`,
            `A DNS record on one domain names another fleet domain — explicit ownership link`));
        }
      }

      // SPF include: / redirect= pointing at another fleet domain
      const spf = r.dns?.spf;
      if (spf) {
        for (const ref of [...spf.includes, ...(spf.redirect ? [spf.redirect] : [])]) {
          const target = otherFleetDomain(ref, r.domain);
          // A mutual include (A→B and B→A) is one relationship, one finding
          const pairKey = `spf:${[r.domain, target].sort().join('|')}`;
          if (target && !explicitlyLinked.has(pairKey)) {
            markLinked(pairKey);
            findings.push(finding('spf-references-fleet-domain', 'critical', [r.domain, target],
              `${r.domain} SPF includes ${ref} — a fleet domain`,
              `Domain authorizes another fleet domain's mail servers — explicit ownership link`));
          }
        }
      }

      // CAA accounturi= (ACME account binding) shared across domains is the same ACME account
      for (const caa of r.dns?.caa ?? []) {
        const m = caa.match(/accounturi=([^;\s]+)/i);
        if (m?.[1]) (accountUriMap[m[1]] ??= []).push(r.domain);
      }
    }
    for (const [addr, domains] of Object.entries(reportAddrMap)) {
      const unique = [...new Set(domains)];
      if (unique.length < 2) continue;
      if (unique.length === 2 && explicitlyLinked.get(addr)?.has(pairOf(unique[0], unique[1]))) continue; // already a critical finding
      findings.push(finding('shared-report-mailbox', 'high', unique,
        `DMARC/CAA reports for ${unique.length} sites go to ${addr}`,
        `Same reporting mailbox = same mail administrator: ${unique.join(', ')}`));
    }
    for (const [uri, domains] of Object.entries(accountUriMap)) {
      const unique = [...new Set(domains)];
      if (unique.length < 2) continue;
      findings.push(finding('shared-caa-account', 'critical', unique,
        `Shared CAA accounturi ${uri} across ${unique.length} sites`,
        `Same ACME/CA account issues certificates for all: ${unique.join(', ')}`));
    }

    // Any exposed contact email (security.txt, mailto:/body text) shared across
    // sites — same signal as shared-report-mailbox but from a broader source set.
    // Addresses already covered there (DMARC/CAA) aren't restated here.
    const contactEmailMap: Record<string, string[]> = {};
    for (const r of results) {
      for (const id of r.exposedIdentifiers ?? []) {
        if (id.kind !== 'email') continue;
        (contactEmailMap[id.value] ??= []).push(r.domain);
      }
    }
    for (const [addr, domains] of Object.entries(contactEmailMap)) {
      const unique = [...new Set(domains)];
      if (unique.length < 2 || reportAddrMap[addr]) continue;
      findings.push(finding('shared-contact-email', 'high', unique,
        `${unique.length} sites expose contact email ${addr}`,
        `Same contact email = same operator/admin: ${unique.join(', ')}`));
    }

    // A profile URL or social handle exposed by 2+ sites (security.txt Contact URL,
    // JSON-LD sameAs, twitter:site / twitter:creator). Not restated when every exposing
    // site already gets the pairwise finding for the same value: sameAs on all of them
    // (shared-jsonld-sameas), or one identical twitter:site on all of them (shared-twitter-site).
    const profileMap = new Map<string, { kind: 'profile' | 'handle'; value: string; sites: Map<string, Set<string>> }>();
    for (const r of results) {
      for (const id of r.exposedIdentifiers ?? []) {
        if (id.kind !== 'profile' && id.kind !== 'handle') continue;
        const key = `${id.kind}\t${id.value}`;
        const entry = profileMap.get(key) ?? profileMap.set(key, { kind: id.kind, value: id.value, sites: new Map() }).get(key)!;
        (entry.sites.get(r.domain) ?? entry.sites.set(r.domain, new Set()).get(r.domain)!).add(id.source);
      }
    }
    const resultOf = new Map(results.map((r) => [r.domain, r]));
    for (const { kind, value, sites } of profileMap.values()) {
      if (sites.size < 2) continue;
      const domains = [...sites.keys()];
      const rawSite = domains.map((d) => resultOf.get(d)?.html?.twitterCards?.['twitter:site']);
      const covered = kind === 'profile'
        ? domains.every((d) => sites.get(d)!.has('JSON-LD sameAs'))
        : domains.every((d) => sites.get(d)!.has('twitter:site')) && rawSite.every((v) => v === rawSite[0]);
      if (covered) continue;
      const sources = [...new Set(domains.flatMap((d) => [...sites.get(d)!]))].sort();
      findings.push(finding('shared-profile', 'high', domains,
        `${domains.length} sites expose ${kind} ${value}`,
        `Same ${kind === 'profile' ? 'profile URL' : 'social handle'} = same person or operator: ${domains.join(', ')} (${sources.join(', ')})`));
    }
  }

  // ── Template shapes: security.txt, JSON-LD (after the stronger identity findings they yield to) ──
  {
    const secTxt = results.map((r) => securityTxtShape(r.robots?.securityTxt, r.domain));
    const ldShapes = results.map((r) => new Map((r.html?.jsonLdShapes ?? []).flatMap((s) => {
      const k = jsonLdShapeKey(s);
      return k ? [[k.key, k.label] as const] : [];
    })));
    const linkedByIdentity = (x: string, y: string) => findings.some((f) =>
      (f.type === 'shared-profile' || f.type === 'shared-contact-email') && f.domains.includes(x) && f.domains.includes(y));
    const contacts = results.map((r) => securityTxtContacts(r.robots?.securityTxt));
    // A finding of this pair that names the contact value itself.
    const contactNamed = (x: string, y: string, value: string) => findings.some((f) =>
      ['shared-profile', 'shared-contact-email', 'shared-report-mailbox', 'report-address-on-fleet-domain'].includes(f.type)
      && f.domains.includes(x) && f.domains.includes(y) && f.detail.toLowerCase().includes(value));
    const addSimilarity = (x: string, y: string, points: number) => {
      matrix[x][y] = matrix[y][x] = Math.min(100, matrix[x][y] + points);
    };
    for (let i = 0; i < results.length; i++) {
      for (let j = i + 1; j < results.length; j++) {
        const [x, y] = [results[i].domain, results[j].domain];
        const [sx, sy] = [secTxt[i], secTxt[j]];
        // The same contact value: a mailbox or a profile URL has its finding above, a phone number or plain text has none.
        const sameContacts = [...contacts[i]].filter(([key]) => contacts[j].has(key));
        const unnamed = sameContacts.filter(([key]) => !contactNamed(x, y, key)).map(([, value]) => value);
        if (unnamed.length > 0) {
          addSimilarity(x, y, 10);
          findings.push(finding('shared-securitytxt-contact', sameCluster(x, y) ? 'low' : 'medium', [x, y],
            `Same security.txt contact: ${unnamed.slice(0, 3).join(', ')}`,
            sameCluster(x, y) ? `Expected for same-cluster sites` : `Both security.txt files name the same contact — same person or operator`));
        }
        if (sx && sy && sx.key === sy.key && sameContacts.length === 0 && !linkedByIdentity(x, y)) {
          addSimilarity(x, y, 2);
          findings.push(finding('shared-securitytxt-shape', 'low', [x, y],
            `Same security.txt shape: ${sx.label}`,
            sameCluster(x, y) ? `Expected for same-cluster sites` : `Same fields in the same order, same kind of contact — the files may come from one template`));
        }
        const shared = [...ldShapes[i]].filter(([key]) => ldShapes[j].has(key)).map(([, label]) => label).sort();
        if (shared.length > 0) {
          addSimilarity(x, y, 2);
          findings.push(finding('shared-jsonld-shape', 'low', [x, y],
            `Same JSON-LD shape: ${shared.slice(0, 3).join(', ')}${shared.length > 3 ? ` +${shared.length - 3} more` : ''}`,
            sameCluster(x, y) ? `Expected for same-cluster sites` : `Same keys and @id fragments, whatever the values — the markup may come from one template`));
        }
      }
    }

    // One finding per address, naming every site that publishes it. A street, PO box or postal
    // code is a place (medium); a city and country alone is shared by many unrelated sites (low).
    for (const precise of [true, false]) {
      const addressMap = new Map<string, { line: string; domains: string[] }>();
      for (const r of results) {
        for (const line of (r.html?.jsonLdShapes ?? []).flatMap((s) => (precise ? s.addresses : s.coarseAddresses) ?? [])) {
          const entry = addressMap.get(line.toLowerCase()) ?? { line, domains: [] };
          if (!entry.domains.includes(r.domain)) entry.domains.push(r.domain);
          addressMap.set(line.toLowerCase(), entry);
        }
      }
      for (const { line, domains } of addressMap.values()) {
        if (domains.length < 2) continue;
        const oneCluster = domains.every((d) => sameCluster(domains[0], d));
        domains.forEach((x, i) => domains.slice(i + 1).forEach((y) => addSimilarity(x, y, precise ? 10 : 2)));
        findings.push(finding('shared-postal-address', oneCluster || !precise ? 'low' : 'medium', domains,
          precise ? `Shared postal address in JSON-LD: ${line}` : `Shared city and country in JSON-LD: ${line}`,
          oneCluster ? `Expected for same-cluster sites`
            : precise ? `${domains.length} sites publish the same address: ${domains.join(', ')}`
            : `${domains.length} sites name the same city, no street or postal code: ${domains.join(', ')}`));
      }
    }
  }

  // ── Shared DNS verification tokens (proves same owner) ──
  const googleVerifMap: Record<string, string[]> = {};
  const msVerifMap: Record<string, string[]> = {};
  const fbVerifMap: Record<string, string[]> = {};
  for (const r of results) {
    if (!r.dns) continue;
    if (r.dns.googleVerification) {
      if (!googleVerifMap[r.dns.googleVerification]) googleVerifMap[r.dns.googleVerification] = [];
      googleVerifMap[r.dns.googleVerification].push(r.domain);
    }
    if (r.dns.microsoftVerification) {
      if (!msVerifMap[r.dns.microsoftVerification]) msVerifMap[r.dns.microsoftVerification] = [];
      msVerifMap[r.dns.microsoftVerification].push(r.domain);
    }
    if (r.dns.facebookVerification) {
      if (!fbVerifMap[r.dns.facebookVerification]) fbVerifMap[r.dns.facebookVerification] = [];
      fbVerifMap[r.dns.facebookVerification].push(r.domain);
    }
  }
  for (const [token, domains] of Object.entries(googleVerifMap)) {
    if (domains.length >= 2) {
      findings.push(finding('shared-google-verification', 'critical', domains,
        `Shared Google site verification token: ${token.slice(0, 20)}...`,
        `Same Google Search Console / Workspace account`));
    }
  }
  for (const [token, domains] of Object.entries(msVerifMap)) {
    if (domains.length >= 2) {
      findings.push(finding('shared-ms-verification', 'critical', domains,
        `Shared Microsoft/Bing verification token: ${token.slice(0, 20)}...`,
        `Same Bing Webmaster / Microsoft 365 account`));
    }
  }
  for (const [token, domains] of Object.entries(fbVerifMap)) {
    if (domains.length >= 2) {
      findings.push(finding('shared-facebook-verification', 'critical', domains,
        `Shared Facebook domain verification token: ${token.slice(0, 20)}...`,
        `Same Facebook Business account`));
    }
  }

  // ── Shared ads.txt publisher IDs across clusters ──
  const adsPubIdMap: Record<string, string[]> = {};
  for (const r of results) {
    if (!r.robots?.adsTxtPubIds?.length) continue;
    for (const pubId of r.robots.adsTxtPubIds) {
      if (!adsPubIdMap[pubId]) adsPubIdMap[pubId] = [];
      adsPubIdMap[pubId].push(r.domain);
    }
  }
  for (const [pubId, domains] of Object.entries(adsPubIdMap)) {
    if (domains.length >= 2) {
      // Check if any are cross-cluster
      const crossCluster = hasCrossClusterDomains(domains, clusters);
      if (crossCluster) {
        findings.push(finding('shared-ads-txt-pubid', 'high', domains,
          `Shared ads.txt publisher ID across clusters: ${pubId}`,
          `Same ad publisher ID in ads.txt links domains to same account`));
      }
    }
  }

  // ── Shared affiliate redirect paths across clusters ──
  const affPathMap: Record<string, string[]> = {};
  for (const r of results) {
    if (!r.robots?.affiliateRedirectPaths?.length) continue;
    for (const path of r.robots.affiliateRedirectPaths) {
      if (!affPathMap[path]) affPathMap[path] = [];
      affPathMap[path].push(r.domain);
    }
  }
  for (const [path, domains] of Object.entries(affPathMap)) {
    if (domains.length >= 2 && hasCrossClusterDomains(domains, clusters)) {
      findings.push(finding('shared-affiliate-redirect-path', 'medium', domains,
        `Shared affiliate redirect path across clusters: ${path}`,
        `Same redirect path pattern in robots.txt Disallow`));
    }
  }

  return { findings: findings.map((f) => raiseCleanAdult(f, clusterMap)), matrix, alsoCounted };
}

const NEXT_SEVERITY: Record<Severity, Severity> = { low: 'medium', medium: 'high', high: 'critical', critical: 'critical' };

/** One severity step up for a finding that links a site of an adult* cluster with a site outside
 *  one — the link grey-red separation exists to prevent. A site in no cluster counts as clean, as
 *  in the content-leak check above. A finding that is critical already is only marked. */
function raiseCleanAdult(f: CorrelationFinding, clusterMap: Map<string, string>): CorrelationFinding {
  const adultDomains = f.domains.filter((d) => isAdultCluster(clusterMap.get(d)));
  if (adultDomains.length === 0 || adultDomains.length === f.domains.length) return f;
  const severity = NEXT_SEVERITY[f.severity];
  return {
    ...f, severity, cleanAdult: true, ...(severity !== f.severity ? { raisedFrom: f.severity } : {}),
    adultDomains, clusterOf: Object.fromEntries(f.domains.map((d) => [d, clusterMap.get(d) ?? null])),
  };
}

/**
 * Every ID on a site that is a fleet-wide correlation candidate. Plain IDs for the
 * dedicated arrays; `<name>\t<id>` for analytics.other so a Stripe key and a GA4
 * property can never collide and the finding can name the vendor.
 */
function trackingIdsOf(a: NonNullable<ScanResult['analytics']>): string[] {
  const ids = [
    ...a.ga4, ...a.adsense, ...a.gtm, ...a.cloudflare,
    ...a.facebook, ...a.clarity,
    ...a.umami.map((u) => u.websiteId).filter(Boolean),
    // plausible data-domain values (not script URLs)
    ...a.plausible.filter((p) => !(/\.js(\?|$)/.test(p) || p.includes('/'))),
  ];
  for (const o of a.other) {
    if (otherIdSeverity(o.name)) ids.push(`${o.name}\t${o.id}`);
  }
  return ids;
}

function finding(type: string, severity: Severity, domains: string[], detail: string, evidence: string): CorrelationFinding {
  return { type, severity, domains, detail, evidence };
}

function hasCrossClusterDomains(domains: string[], clusters?: Record<string, string[]>): boolean {
  if (!clusters || domains.length < 2) return false;
  const clusterNames = new Set<string>();
  for (const domain of domains) {
    for (const [name, clusterDomains] of Object.entries(clusters)) {
      if (clusterDomains.includes(domain)) {
        clusterNames.add(name);
        break;
      }
    }
  }
  return clusterNames.size >= 2;
}

function buildClusterMap(clusters: Record<string, string[]>): Map<string, string> {
  const map = new Map<string, string>();
  for (const [name, domains] of Object.entries(clusters)) {
    for (const d of domains) map.set(d, name);
  }
  return map;
}
