import { readFileSync } from 'node:fs';
import { UsageError } from './cli.js';
import type { HeadersFileOverlay } from './types.js';
import { escapeRegex, isLocalTarget } from './utils.js';

/** One path block of a `_headers` file. */
export interface HeaderRule {
  /** The pattern as written: a path, or `https://host/path`. */
  pattern: string;
  absolute: boolean;
  regex: RegExp;
  /** Names removed with `! Name`, lower-cased. */
  unset: string[];
  set: Array<{ name: string; value: string }>;
}

export interface ParsedHeadersFile {
  rules: HeaderRule[];
  /** One sentence per line, rule or tail of the file that is dropped because the host ignores it. */
  problems: string[];
}

/** Cloudflare Pages drops a longer line of `_headers`. */
const MAX_LINE_LENGTH = 2000;
/** Cloudflare Pages reads at most this many rules (developers.cloudflare.com/pages/configuration/headers, read 2026-12-25). */
const MAX_RULES = 100;
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

/** `*` is a splat, `:name` one path segment (one label inside a host). */
function compilePattern(pattern: string, absolute: boolean): RegExp {
  const hostEnd = absolute ? pattern.indexOf('/', pattern.indexOf('//') + 2) : 0;
  const seen = new Set<string>();
  const source = pattern
    .split(/(\*|:[A-Za-z]\w*)/)
    .reduce<{ at: number; out: string }>((acc, part) => {
      const inHost = absolute && (hostEnd === -1 || acc.at < hostEnd);
      let re = escapeRegex(part);
      if (part === '*' || /^:[A-Za-z]/.test(part)) {
        const name = part === '*' ? 'splat' : part.slice(1);
        const body = part === '*' ? '.*' : inHost ? '[^/.]+' : '[^/]+';
        re = seen.has(name) ? body : `(?<${name}>${body})`;
        seen.add(name);
      }
      return { at: acc.at + part.length, out: acc.out + re };
    }, { at: 0, out: '' }).out;
  return new RegExp(`^${source}$`);
}

/**
 * Parse a Cloudflare Pages / Netlify `_headers` file: a path (or absolute URL)
 * line opens a block, `Name: value` lines set headers for it, `! Name` removes
 * one, `#` starts a comment line. What Cloudflare Pages ignores is dropped here
 * too and named in `problems`: a line that is none of these or is too long, a
 * rule it does not support (with its headers), and the rules past its limit.
 */
export function parseHeadersFile(text: string): ParsedHeadersFile {
  const rules: HeaderRule[] = [];
  const problems: string[] = [];
  let rule: HeaderRule | 'dropped' | null = null;
  text.replace(/^\uFEFF/, '').split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const at = `line ${i + 1}`;
    const absolute = /^https?:\/\//i.test(line);
    const opensRule = absolute || line.startsWith('/');
    if (rule === 'dropped' && !opensRule) return; // a header of a rule already named
    const tooLong = line.length > MAX_LINE_LENGTH ? `over ${MAX_LINE_LENGTH} characters, the most Cloudflare Pages reads in a line` : null;
    if (opensRule) {
      const unsupported = tooLong
        ?? (/^http:\/\//i.test(line) ? 'Cloudflare Pages needs an absolute rule to begin with https://'
          : /^https:\/\/[^/]*:\d/i.test(line) ? 'Cloudflare Pages does not support a port in a rule'
            : (line.match(/\*/g) ?? []).length > 1 ? 'more than one splat (*), Cloudflare Pages allows one per rule'
              : null);
      if (unsupported) {
        problems.push(`${at} ignored with the headers under it: ${unsupported}`);
        rule = 'dropped';
        return;
      }
      // A host name has no case: `HTTPS://A.example/*` is the rule `https://a.example/*` (placeholders keep theirs).
      const pattern = absolute
        ? line.replace(/^https:\/\/[^/]*/i, (origin) => origin.replace(/(:[A-Za-z]\w*)|[^:]+|:/g, (part, placeholder?: string) => placeholder ?? part.toLowerCase()))
        : line;
      rule = { pattern, absolute, regex: compilePattern(pattern, absolute), unset: [], set: [] };
      rules.push(rule);
      return;
    }
    if (tooLong) {
      problems.push(`${at} ignored: ${tooLong}`);
      return;
    }
    // `! Name` with a space: Cloudflare Pages does not read `!Name` as a removal.
    const unset = /^!\s+(\S+)$/.exec(line)?.[1];
    const colon = line.indexOf(':');
    const name = unset ?? line.slice(0, Math.max(colon, 0)).trim();
    const value = line.slice(colon + 1).trim();
    if (!HEADER_NAME_RE.test(name) || (!unset && !value)) {
      problems.push(`${at} ignored: not a path, "Name: value" or "! Name"`);
    } else if (!rule || rule === 'dropped') {
      problems.push(`${at} ignored: ${name} stands before any path`);
    } else if (unset) {
      rule.unset.push(name.toLowerCase());
    } else {
      rule.set.push({ name, value });
    }
  });
  const usable = rules.filter((r) => r.set.length > 0 || r.unset.length > 0);
  const extra = usable.splice(MAX_RULES);
  if (extra.length > 0) {
    problems.push(`${extra.length} rule(s) ignored, from ${extra[0]!.pattern} on: Cloudflare Pages reads at most ${MAX_RULES} rules`);
  }
  return { rules: usable, problems };
}

/** The first few `problems` on one line. */
function ignoredSummary(problems: string[]): string {
  const more = problems.length - 5;
  return problems.slice(0, 5).join('; ') + (more > 0 ? `; … and ${more} more` : '');
}

/** Read and parse `--headers-file`; a UsageError when it is missing, unreadable or holds no rule. */
export function loadHeadersFile(path: string | boolean): ParsedHeadersFile {
  if (typeof path !== 'string' || path === '') throw new UsageError('--headers-file needs a path');
  let text: string;
  try {
    text = readFileSync(path, 'utf-8');
  } catch (e) {
    const err = e as NodeJS.ErrnoException;
    throw new UsageError(err.code === 'ENOENT' ? `--headers-file: no such file: ${path}` : `--headers-file: cannot read ${path}: ${err.message}`);
  }
  const parsed = parseHeadersFile(text);
  if (parsed.rules.length === 0) {
    const why = /\.toml$/i.test(path) ? ' (netlify.toml is not read, only the _headers format)'
      : parsed.problems.length > 0 ? ` (${ignoredSummary(parsed.problems)})` : '';
    throw new UsageError(`--headers-file: ${path} has no header rules${why}`);
  }
  return parsed;
}

/** Validate `--headers-file` before any scan; returns the stderr notes for the run. */
export function headersFileNotes(path: string | boolean): string[] {
  const { rules, problems } = loadHeadersFile(path);
  return [
    `Note: --headers-file ${path}: ${rules.length} rule(s) overlaid on the response headers the server sends.`,
    ...problems.map((p) => `Note: --headers-file ${path}: ${p}.`),
  ];
}

const bareHost = (host: string) => host.toLowerCase().replace(/^www\./, '');

export interface OverlayTarget {
  /** The scanned host (`host[:port]`). */
  domain: string;
  /** URL the response came from. */
  url: string;
  scheme?: 'https' | 'http';
  /** `--host`: the name an absolute-URL rule is matched against. */
  hostOverride?: string;
}

/**
 * Overlay the rules that match `target.url` onto lower-cased `headers`, the way
 * Cloudflare Pages does: rules apply in file order, the first value replaces what
 * the server sent, a later one for the same name is appended with a comma.
 * A response from a host other than the scanned one is left alone.
 */
export function overlayHeaders(
  file: string,
  rules: HeaderRule[],
  headers: Record<string, string>,
  target: OverlayTarget,
): { headers: Record<string, string>; overlay: HeadersFileOverlay } {
  const overlay: HeadersFileOverlay = { file, url: target.url, applied: [], overridden: [], removed: [] };
  const url = new URL(target.url);
  const sameHost = bareHost(url.host) === bareHost(target.domain)
    || (isLocalTarget(target.domain, target.scheme) && isLocalTarget(url.host));
  if (!sameHost) return { headers, overlay: { ...overlay, otherHost: true } };

  const out = { ...headers };
  const fromFile = new Map<string, string>(); // lower-cased name → name as written
  // Cloudflare Pages: "rules ignore the incoming request's port and protocol when matching".
  const host = target.hostOverride?.toLowerCase().replace(/:\d+$/, '') ?? url.hostname;
  for (const rule of rules) {
    const match = rule.regex.exec(rule.absolute ? `https://${host}${url.pathname}` : url.pathname);
    if (!match) continue;
    for (const name of rule.unset) {
      delete out[name];
      fromFile.delete(name);
    }
    for (const { name, value } of rule.set) {
      const key = name.toLowerCase();
      const filled = value.replace(/:([A-Za-z]\w*)/g, (all, id: string) => match.groups?.[id] ?? all);
      out[key] = fromFile.has(key) && out[key] !== undefined ? `${out[key]}, ${filled}` : filled;
      if (!fromFile.has(key)) fromFile.set(key, name);
    }
  }
  overlay.applied = [...fromFile.values()];
  overlay.overridden = [...fromFile].filter(([key]) => headers[key] !== undefined && headers[key] !== out[key]).map(([, name]) => name);
  overlay.removed = Object.keys(headers).filter((key) => out[key] === undefined);
  return { headers: out, overlay };
}

/** Text lines naming the file and the headers it supplied, for the root and for each page that differs from it. */
export function headersFileLines(result: {
  headersFile?: HeadersFileOverlay;
  pageAudits?: Array<{ route: string; headersFromFile?: string[] }>;
}): string[] {
  const o = result.headersFile;
  if (!o) return [];
  const parts = [o.applied.length > 0 ? o.applied.join(', ') : 'none'];
  if (o.otherHost) parts[0] = `not applied, ${o.url} is another host`;
  else if (o.applied.length === 0 && o.removed.length === 0) parts[0] = `no rule matches ${new URL(o.url).pathname}`;
  if (o.overridden.length > 0) parts.push(`replaces the server's ${o.overridden.join(', ')}`);
  if (o.removed.length > 0) parts.push(`removes ${o.removed.join(', ')}`);
  const lines = [`Headers from ${o.file}: ${parts.join('; ')}`];
  if (o.ignored?.length) lines.push(`  Not applied: ${ignoredSummary(o.ignored)}`);
  const root = o.applied.join(', ');
  const pages = (result.pageAudits ?? []).filter((p) => p.headersFromFile && p.headersFromFile.join(', ') !== root);
  for (const p of pages.slice(0, 5)) lines.push(`  ${p.route}: ${p.headersFromFile!.join(', ') || 'none'}`);
  if (pages.length > 5) lines.push(`  … and ${pages.length - 5} more page(s) with other headers`);
  return lines;
}
