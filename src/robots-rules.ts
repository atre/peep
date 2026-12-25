// ── robots.txt rule matching (RFC 9309) ──────────────────────────────

interface RobotsRule { allow: boolean; path: string; raw: string }

/** One spelling for a path or a pattern: non-ASCII percent-encoded, escapes upper-case, unreserved characters decoded. */
function normalizePath(s: string): string {
  let out = s;
  try { out = s.replace(/[^\x00-\x7f]+/g, (m) => encodeURIComponent(m)); } catch { /* lone surrogate: keep the raw text */ }
  return out.replace(/%[0-9a-f]{2}/gi, (m) => {
    const ch = String.fromCharCode(parseInt(m.slice(1), 16));
    return /[A-Za-z0-9._~-]/.test(ch) ? ch : m.toUpperCase();
  });
}

/** Robots pattern match: prefix match, `*` = any run of characters, a final `$` = end of the path. No regex, so a hostile pattern cannot backtrack. */
export function robotsPatternMatches(pattern: string, path: string): boolean {
  const anchored = pattern.endsWith('$');
  const parts = (anchored ? pattern.slice(0, -1) : pattern).split('*');
  if (!path.startsWith(parts[0])) return false;
  let pos = parts[0].length;
  if (parts.length === 1) return !anchored || pos === path.length;
  for (let i = 1; i < parts.length; i++) {
    if (anchored && i === parts.length - 1) return path.length - pos >= parts[i].length && path.endsWith(parts[i]);
    const at = path.indexOf(parts[i], pos);
    if (at < 0) return false;
    pos = at + parts[i].length;
  }
  return true;
}

interface RobotsGroup { agents: string[]; rules: RobotsRule[] }

/** The groups of a robots.txt, in file order. `agents` as written, without a `/version`. */
function parseGroups(text: string): RobotsGroup[] {
  const groups: RobotsGroup[] = [];
  let group: RobotsGroup | null = null;
  let sawDirective = false;
  for (const rawLine of text.replace(/^\uFEFF/, '').split(/\r\n|\r|\n/)) {
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(rawLine.replace(/#.*$/, '').trim());
    if (!m) continue;
    const key = m[1].toLowerCase();
    const value = m[2].trim();
    if (key === 'user-agent') {
      // Consecutive User-agent lines share one group; one after a rule starts the next.
      if (!group || sawDirective) { group = { agents: [], rules: [] }; groups.push(group); sawDirective = false; }
      group.agents.push(value.replace(/\/.*$/, '').trim());
    } else if (key === 'allow' || key === 'disallow') {
      sawDirective = true;
      if (group && value !== '') group.rules.push({ allow: key === 'allow', path: normalizePath(value), raw: value });
    } else if (key === 'crawl-delay') {
      sawDirective = true;
    }
  }
  return groups;
}

/** The Allow/Disallow rules of the groups naming `agent` (lower case; `*` for the default group), or null when no group names it. */
function rulesFor(text: string, agent: string): RobotsRule[] | null {
  const groups = parseGroups(text).filter((g) => g.agents.some((a) => a.toLowerCase() === agent));
  return groups.length > 0 ? groups.flatMap((g) => g.rules) : null;
}

/** The rule that decides `path`: the longest match, and Allow wins a tie. Null when none matches. */
function winningRule(rules: RobotsRule[], path: string): RobotsRule | null {
  let best: RobotsRule | null = null;
  for (const r of rules) {
    if (!robotsPatternMatches(r.path, path)) continue;
    if (!best || r.path.length > best.path.length || (r.path.length === best.path.length && r.allow)) best = r;
  }
  return best;
}

/** The Disallow rule that closes `path`, or null. */
function blockingRule(rules: RobotsRule[], path: string): string | null {
  const best = winningRule(rules, path);
  return best && !best.allow ? best.raw : null;
}

/** Stands for "any page of the site": no real rule names it. */
const ANY_PATH = '/%00';

/**
 * The agents a robots.txt closes the whole site to: neither `/` nor an unnamed page may be
 * fetched. `Disallow: /$` closes the root page only, `Disallow: /` + `Allow: /$` all but the
 * root: neither closes the site. `mostlyClosed`: some agent is in that last case.
 */
export function robotsClosedAgents(text: string): { agents: string[]; mostlyClosed: boolean } {
  const byAgent = new Map<string, { name: string; root: RobotsRule[]; any: RobotsRule[] }>();
  for (const g of parseGroups(text)) {
    // One winner per group and path, then per agent: a file with many agents stays linear.
    const root = winningRule(g.rules, '/');
    const any = winningRule(g.rules, ANY_PATH);
    for (const name of g.agents) {
      const seen = byAgent.get(name.toLowerCase()) ?? { name, root: [], any: [] };
      if (root) seen.root.push(root);
      if (any) seen.any.push(any);
      byAgent.set(name.toLowerCase(), seen);
    }
  }
  const agents: string[] = [];
  let mostlyClosed = false;
  for (const a of byAgent.values()) {
    if (blockingRule(a.any, ANY_PATH) === null) continue;
    if (blockingRule(a.root, '/') !== null) agents.push(a.name);
    else mostlyClosed = true;
  }
  return { agents, mostlyClosed };
}

/** `googlebotAllowed`: the rule is of the `*` group, and Googlebot has a group of its own that lets it in (RFC 9309: it follows that group only). */
export interface RobotsBlock { agent: '*' | 'Googlebot'; rule: string; googlebotAllowed?: true }

/** The robots.txt rule that closes a path (`/a?x=1`) to every crawler (`*`) or to Googlebot; null when both may fetch it. */
export function robotsDisallows(text: string, path: string): RobotsBlock | null {
  const p = normalizePath(path);
  const star = rulesFor(text, '*');
  const forAll = star && blockingRule(star, p);
  const googlebot = rulesFor(text, 'googlebot');
  const forGoogle = googlebot && blockingRule(googlebot, p);
  if (forAll) return { agent: '*', rule: forAll, ...(googlebot && !forGoogle ? { googlebotAllowed: true as const } : {}) };
  return forGoogle ? { agent: 'Googlebot', rule: forGoogle } : null;
}
