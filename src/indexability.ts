import type { PageAudit, ScanResult } from './types.js';
import { containsNoindex } from './scanners/index.js';
import { robotsDisallows } from './robots-rules.js';
import { isErrorStatus, isLocalTarget, isExplicitHttpTarget, isRootAudit } from './utils.js';

export { robotsDisallows, robotsPatternMatches } from './robots-rules.js';

/** Which source carries the noindex: `X-Robots-Tag "noindex"`, `robots meta "noindex, follow"`, or both. Null when neither does. */
export function noindexSource(meta: string | null | undefined, header: string | null | undefined): string | null {
  const parts: string[] = [];
  if (containsNoindex(meta)) parts.push(`robots meta "${meta}"`);
  if (containsNoindex(header)) parts.push(`X-Robots-Tag "${header}"`);
  return parts.length > 0 ? parts.join(', ') : null;
}

// ── the gate ─────────────────────────────────────────────────────────

const REQUIRED_BY = 'required by --require-indexable';

function parse(url: string | null | undefined, base?: string): URL | null {
  if (!url) return null;
  try { return new URL(url, base); } catch { return null; }
}

/** Host for comparison: no port, no leading `www.`. */
function bareHost(host: string): string {
  return (parse(`http://${host}`)?.hostname ?? host).toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
}

/** Every canonical of an audited page. */
function canonicalsOf(p: PageAudit): string[] {
  return p.canonicalUrls ?? (p.canonicalUrl ? [p.canonicalUrl] : []);
}

/** The host a canonical names itself; null for a relative one (it stays on its page's host) and for anything but http(s). */
function namedHost(canonical: string): string | null {
  const to = parse(canonical, 'https://relative.invalid/');
  return to && /^https?:$/.test(to.protocol) && to.host !== 'relative.invalid' ? to.host : null;
}

export interface IndexabilityOptions {
  /** Whether a scanner was selected for this run (`--only`). */
  ran: (scanner: string) => boolean;
  /** Routes exempt from the gate (`--expect-noindex`). */
  exempt: (route: string) => boolean;
  /** The site-wide robots.txt block already failed the gate: do not repeat it per route. */
  robotsBlockFailed: boolean;
  /** `--host`: the site the scanned server stands in for; its canonicals may name that host. */
  hostOverride?: string;
  /** Suffix naming a route's redirect. */
  hop: (p: PageAudit) => string;
}

/**
 * `--require-indexable` beyond what the base gate judges (noindex, a site-wide robots.txt block,
 * error statuses): a robots.txt rule covering the route, a canonical on another host, and — fail
 * closed, since the gate was asked for — every source that was not evaluated.
 * `notes` say what was not judged; `exempted` say what `--expect-noindex` excused.
 */
export function indexabilityFailures(r: ScanResult, o: IndexabilityOptions): { failures: string[]; notes: string[]; exempted: string[] } {
  const failures: string[] = [];
  const notes: string[] = [];
  const exempted: string[] = [];
  const audits = r.pageAudits ?? [];
  const rootAudit = audits.find((p) => p.ok && isRootAudit(p, r.url));
  const failed = (scanner: string): boolean => r.errors.some((e) => e.scanner === scanner && !e.error.startsWith('skipped'));
  const rootDown = isErrorStatus(r.http?.statusCode);

  // Sources with no verdict. A failed scanner and an error status fail the gate on their own line.
  const unevaluated: string[] = [];
  const robotsTxt = r.robots?.robotsTxt ?? null;
  if (!o.ran('robots')) unevaluated.push('robots.txt (robots excluded by --only)');
  else if (r.robots?.fetchFailed?.includes('/robots.txt')) unevaluated.push('robots.txt (fetch failed)');
  else if (!r.robots && !failed('robots')) unevaluated.push('robots.txt (no result)');
  if (!r.http && !rootAudit && !failed('http') && !o.exempt('/')) unevaluated.push('noindex of / (root page not fetched)');
  if (!r.html && !rootAudit && !rootDown && !failed('http') && !failed('html') && !o.exempt('/')) {
    unevaluated.push(o.ran('html') || o.ran('seo') ? 'canonical of / (the page has no HTML)' : 'canonical of / (html excluded by --only)');
  }
  if (unevaluated.length > 0) failures.push(`Indexability not evaluated — ${unevaluated.join(', ')}; ${REQUIRED_BY}`);

  const site = parse(r.url)!;
  const rootCanonicals = r.html
    ? (r.html.canonicalUrls ?? (r.html.canonicalUrl ? [r.html.canonicalUrl] : []))
    : rootAudit ? canonicalsOf(rootAudit) : [];
  // A local or preview build on this machine names the production host in its canonicals by design:
  // --host says which one, else the root's canonical is taken as the site's host. With neither, the
  // pages are compared with each other.
  const local = isLocalTarget(r.domain, isExplicitHttpTarget(r) ? 'http' : 'https');
  const localHost = local ? rootCanonicals.map(namedHost).find((h) => h !== null) ?? undefined : undefined;
  if (local && !o.hostOverride && localHost && bareHost(localHost) !== bareHost(site.host)) {
    notes.push(`canonical host of / not compared on a local target (taken as ${localHost})`);
  }
  const hostUnknown = local && !o.hostOverride && !localHost;
  /** Without a known host: each host the canonicals name, and the routes that name it. */
  const seenHosts = new Map<string, string[]>();

  /** `crawled`: the URLs this host's robots.txt speaks for. `page`: where the document finally came from. */
  const judge = (route: string, crawled: URL[], page: URL, canonicals: string[], hop: string): void => {
    const exempt = o.exempt(route);
    const causes: string[] = [];
    if (robotsTxt && !o.robotsBlockFailed) {
      const blocks = crawled.map((u) => robotsDisallows(robotsTxt, `${u.pathname}${u.search}`)).filter((b) => b !== null);
      // Of two blocked hops, the one that stops Googlebot too is the one to name.
      const block = blocks.find((b) => !b.googlebotAllowed) ?? blocks[0];
      if (block) {
        causes.push(block.googlebotAllowed
          ? `blocked by robots.txt for * (Googlebot is allowed by its own group), rule "Disallow: ${block.rule}"`
          : `robots.txt "Disallow: ${block.rule}" (User-agent: ${block.agent}) covers it`);
      }
    }
    if (hostUnknown) {
      for (const host of exempt ? [] : new Set(canonicals.map(namedHost).filter((h) => h !== null).map(bareHost))) {
        seenHosts.set(host, [...(seenHosts.get(host) ?? []), route]);
      }
    } else {
      const own = [localHost && !o.hostOverride ? localHost : page.host, o.hostOverride].filter((h): h is string => !!h).map(bareHost);
      const other = canonicals.find((c) => {
        const host = namedHost(c);
        return host !== null && !own.includes(bareHost(host));
      });
      if (other) causes.push(`canonical points to another host (${other})`);
    }
    for (const cause of causes) {
      if (exempt) exempted.push(`${route}: ${cause} (expected by --expect-noindex)`);
      else failures.push(`Route ${route} is not indexable — ${cause}; ${REQUIRED_BY}${hop}`);
    }
  };

  if ((r.http || rootAudit) && !rootDown) {
    // The root is judged as `/` of the scanned host; robots.txt was read through that host too.
    const landed = parse(r.http?.finalUrl ?? rootAudit?.redirectedTo) ?? site;
    judge('/', [parse('/', r.url)!, landed], landed, rootCanonicals, '');
  }

  for (const p of audits) {
    if (!p.ok || p === rootAudit || isRootAudit(p, r.url)) continue;
    const first = parse(p.url);
    if (!first) continue;
    const last = parse(p.redirectedTo) ?? first;
    // robots.txt was read for the scanned host only: a route elsewhere has no verdict.
    const foreign = [first, last].find((u) => bareHost(u.host) !== bareHost(site.host));
    if (o.exempt(p.route)) {
      // Nothing is required of it: only what it is excused from is named, below.
    } else if (foreign) {
      failures.push(`Route ${p.route} indexability not evaluated — it is served by ${foreign.host}, whose robots.txt was not read; ${REQUIRED_BY}${o.hop(p)}`);
    } else if (p.notAudited) {
      failures.push(`Route ${p.route} indexability not evaluated — ${p.notAudited} is not an HTML page; ${REQUIRED_BY}${o.hop(p)}`);
    }
    judge(p.route, [first, last].filter((u) => bareHost(u.host) === bareHost(site.host)), last, canonicalsOf(p), o.hop(p));
  }

  if (seenHosts.size > 1) {
    const list = [...seenHosts].map(([host, routes]) => `${host} (${routes.slice(0, 3).join(', ')}${routes.length > 3 ? `, +${routes.length - 3} more` : ''})`);
    failures.push(`Canonicals name different hosts — ${list.join(', ')}; pass --host <production host> to say which one is the site; ${REQUIRED_BY}`);
  } else if (seenHosts.size === 1) {
    notes.push('canonical host not compared (local target — pass --host <production host>)');
  }

  for (const e of r.errors) if (e.scanner === 'pages') notes.push(e.error);
  return { failures, notes, exempted };
}
