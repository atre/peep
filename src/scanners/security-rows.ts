import type { SecurityHeader } from '../types.js';
import { clip, isRunnableScript, listTags, oneLine } from './page-tags.js';

// ── Cookies ──

/** Cookies a CDN, bot filter or load balancer sets at the edge: the site cannot change their flags. */
const EDGE_COOKIE = /^(?:__cf_bm|_cfuvid|__cflb|__cfruid|__cfduid|__cfwaitingroom|cf_clearance|cf_ob_info|cf_use_ob|AWSALB(?:TG)?(?:CORS)?|AWSELB(?:CORS)?|GCLB|ak_bmsc|bm_(?:sv|sz|mi|so|s)|_abck|incap_ses_.+|visid_incap_.+|nlbi_.+|datadome)$/;
const SESSION_WORDS = new Set(['sid', 'sess', 'session', 'sessionid', 'sessid', 'auth', 'token', 'jwt', 'phpsessid', 'jsessionid']);
const MAX_COOKIES_SHOWN = 5;

/** A name that says session or login. A CSRF token is not one: page script must be able to read it. */
function isSessionCookie(name: string): boolean {
  if (/csrf|xsrf/i.test(name)) return false;
  return name.replace(/([a-z\d])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z\d]+/).some((word) => SESSION_WORDS.has(word));
}

/** One row over all `Set-Cookie` values of the root response, null without any.
 *  `https` false = plain-http response, where `Secure` is not evaluated. */
export function cookieRow(setCookies: string[], https: boolean): SecurityHeader | null {
  const offenders = new Map<string, string[]>();
  const edge = new Set<string>();
  const judged = new Set<string>();
  for (const raw of setCookies) {
    const [pair = '', ...attrParts] = raw.split(';');
    const name = pair.split('=')[0]!.trim();
    if (!name || !pair.includes('=')) continue;
    if (EDGE_COOKIE.test(name)) { edge.add(name); continue; }
    const attrs = new Map(attrParts.map((part) => {
      const [key = '', ...value] = part.split('=');
      return [key.trim().toLowerCase(), value.join('=').trim()] as const;
    }));
    if (isDeletion(attrs)) continue;
    judged.add(name);
    const secure = attrs.has('secure');
    const sameSite = attrs.get('samesite')?.toLowerCase();
    const problems: string[] = [];
    if (https && !secure) problems.push(sameSite === 'none' ? 'SameSite=None without Secure (browsers reject it)' : 'no Secure');
    if (!attrs.has('httponly') && isSessionCookie(name)) problems.push('no HttpOnly');
    if (!sameSite) problems.push('no SameSite');
    if (problems.length > 0) offenders.set(name, [...new Set([...(offenders.get(name) ?? []), ...problems])]);
  }

  const notes: string[] = [];
  if (judged.size > 0 && !https) notes.push('Secure not evaluated on plain http');
  if (edge.size > 0) notes.push(`set by the CDN edge, not judged: ${[...edge].join(', ')}`);
  const note = notes.length > 0 ? ` (${notes.join('; ')})` : '';
  if (judged.size === 0) {
    if (edge.size === 0) return null;
    return { name: 'Cookies', present: true, value: `${edge.size} edge cookie(s)`, rating: 'good', info: true, detail: `none set by the site${note}` };
  }
  const value = `${judged.size} cookie(s)`;
  if (offenders.size === 0) {
    return { name: 'Cookies', present: true, value, rating: 'good', detail: `${value}, flags OK${note}` };
  }
  const shown = [...offenders].slice(0, MAX_COOKIES_SHOWN).map(([name, problems]) => `${clip(oneLine(name), 60)}: ${problems.join(', ')}`);
  if (offenders.size > MAX_COOKIES_SHOWN) shown.push(`+${offenders.size - MAX_COOKIES_SHOWN} more`);
  // A missing SameSite alone is what most sites send, and browsers then apply Lax: said, not warned.
  const onlySameSite = [...offenders.values()].every((problems) => problems.every((p) => p === 'no SameSite'));
  if (onlySameSite) {
    return { name: 'Cookies', present: true, value, rating: 'good', info: true, detail: `${shown.join('; ')} — browsers default to Lax${note}` };
  }
  return { name: 'Cookies', present: true, value, rating: 'warning', detail: `${shown.join('; ')}${note}` };
}

/** A `Set-Cookie` that removes the cookie protects nothing. */
function isDeletion(attrs: Map<string, string>): boolean {
  const maxAge = attrs.get('max-age');
  if (maxAge !== undefined && /^-?\d+$/.test(maxAge)) return Number(maxAge) <= 0;
  const expires = Date.parse(attrs.get('expires') ?? '');
  return !Number.isNaN(expires) && expires <= Date.now();
}

// ── HTML comments ──

const MAX_COMMENTS_SHOWN = 3;
const COMMENT_CHARS = 80;
const CONDITIONAL_COMMENT = /^\[if\s[^\]]*\]|^<!\[endif\]|^\[endif\]/i;
const LICENCE_BANNER = /@licen[cs]e|@preserve|copyright|©|\blicen[cs]ed under\b|\b(?:MIT|BSD|Apache|GPL|MPL|ISC)[\s\d.-]*licen[cs]e|all rights reserved/i;

const EMAIL = /(?<![\w.+-])[\w.+-]+@[a-z\d-]+(?:\.[a-z\d-]+)*\.[a-z]{2,}/i;
/** Not part of a longer dotted number, not a version (`v1.2.3.4`, `version 1.2.3.4`). */
const IPV4 = /(?<![\w.-])(?=\d)(?<!\b(?:v|version|ver\.?|release|rev|revision|build|section|chapter|jquery)\s{0,3}:?\s{0,3})(\d{1,3}(?:\.\d{1,3}){3})(?![\w-]|\.\d)/gi;
/** What makes a public address a host for certain: a URL, a user or a labelled word
 *  for a machine before it, a port or such a word after it. */
const HOST_WORD = '(?:ip|host(?:name)?|server|addr(?:ess)?|admin|staging|origin)s?';
const HOST_BEFORE = new RegExp(`(?::\\/\\/|@|(?<![a-z])${HOST_WORD}["']?\\s?[:=][\\s"']{0,3})$`, 'i');
const HOST_AFTER = new RegExp(`^(?::\\d|[ \\t("']{1,3}${HOST_WORD}(?![a-z]))`, 'i');
/** A dotted number after one of these is a version: a library in lower case, or a
 *  product-like name (`Server 2.4.1.0`, `iOS 1.2.3.4`). */
const VERSIONED = /^(?:nginx|apache|openssl|php|node|react|angular|vue|webpack|bootstrap|chrome|firefox|wordpress|plugin|theme|lib|library|package|update|patch)$/i;
const PRODUCT_LIKE = /^[A-Z][a-z]|[a-z][A-Z]/;
const UPGRADE = /\b(?:upgrad|updat|bump|downgrad)[a-z]*\b[^.;\n]{0,40}\b(?:to|from)\s$/i;
const HOST = /(?<![\w.@$-])(?:[a-z\d](?:[a-z\d-]*[a-z\d])?\.)+[a-z][a-z\d-]+(?![\w-]|\.\w)/gi;
const LOCALHOST = /(?<![\w.-])localhost(?![\w-]|\.\w)/i;
const INTERNAL_TLD = /\.(?:internal|local|lan|corp|intra|intranet|localdomain|localhost)$/;
/** Labels that name a non-public environment on any domain … */
const INTERNAL_LABEL = new Set(['staging', 'stage', 'stg', 'preprod', 'uat', 'qa', 'internal', 'intranet', 'vpn', 'jenkins']);
/** … and labels that do so only on the scanned site's own domain (dev.w3.org is public documentation). */
const OWN_INTERNAL_LABEL = new Set(['dev', 'test', 'admin', 'preview', 'git', 'gitlab', 'jira']);
/** A credential word, the rest of its identifier (`SECRET_ACCESS_KEY`), an optional
 *  separator and what follows on the line. Judged by `isCredential`. */
const CREDENTIAL = /(?<![a-z])(?<!design[\s_-])(passwords?|passwd|secrets?|tokens?|api[\s_-]?keys?|creds?|credentials?)(?![a-z])((?:[_-][\w-]{0,60})?)["']?([ \t]{0,3}(?::=|=>|[:=](?![:=]))[ \t]{0,3}|[ \t]{1,3})(["'`]?)([^\s"'`<>]{1,200})/gi;
/** Not a secret: empty values, algorithms, numbered form parts. */
const NO_SECRET = /^(?:null|undefined|true|false|none|nil|https?:.*|v?\d+(?:\.\d+)+|sha-?\d+|md5|oauth-?\d|base64|utf-?8|(?:field|form|input|step|section|page|part|level|row|col)[-_]?\d+)$/i;
/** More prose after the value, not a delimiter or the next `key=`. */
const PROSE_AFTER = /^["'`]?[ \t]+(?![\p{L}\w-]{0,60}["']?\s{0,3}[:=])\p{L}/u;
/** Upper case, or with a colon: `todo` alone is an ordinary word (Spanish "all"). */
const TODO = /(?<![A-Za-z])(?:TODO|FIXME)(?![A-Za-z])|(?<![A-Za-z])[Tt]odo:|(?<![A-Za-z])[Ff]ixme(?![A-Za-z])/;
const STAGING = /(?<![a-z])staging(?![a-z])/i;

interface CommentHit { reasons: string[]; at: number }

/** Why a comment leaks something, and where its first hit is. Null = a framework
 *  marker or licence banner, no reasons = an ordinary comment. */
export function classifyComment(text: string, domain?: string): CommentHit | null {
  if (CONDITIONAL_COMMENT.test(text.trim())) return null;
  const hits: Array<{ reason: string; at: number }> = [];
  const hit = (reason: string, at: number | undefined): void => {
    if (at !== undefined && at >= 0 && !hits.some((h) => h.reason === reason)) hits.push({ reason, at });
  };
  hit('internal hostname', LOCALHOST.exec(text)?.index);
  for (const m of text.matchAll(HOST)) {
    // One slash before it is a path (`config/app.local`), a parenthesis after it a call.
    const inCode = /(?:^|[^/])\/$/.test(text.slice(Math.max(0, m.index - 2), m.index)) || text[m.index + m[0].length] === '(' || /^(?:this|self|window)\./.test(m[0]);
    if (!inCode && isInternalHost(m[0], domain)) hit('internal hostname', m.index);
  }
  for (const m of text.matchAll(IPV4)) {
    const octets = m[1]!.split('.').map(Number);
    if (octets.some((o) => o > 255) || octets[0] === 0 || octets[0]! >= 224) continue;
    const [a, b] = octets as [number, number];
    const isPrivate = a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
    if (isPrivate || isHostAddress(text, m.index, m[0].length)) hit(isPrivate ? 'private IP' : 'IP address', m.index);
  }
  for (const m of text.matchAll(CREDENTIAL)) if (isCredential(m, text)) { hit('credential word', m.index); break; }
  hit('TODO/FIXME', TODO.exec(text)?.index);
  // An author address, a year or a project host is what a licence banner is made of.
  const banner = LICENCE_BANNER.test(text);
  if (banner && hits.length === 0) return null;
  if (!banner) hit('email address', EMAIL.exec(text)?.index);
  hit('staging', STAGING.exec(text)?.index);
  return { reasons: hits.map((h) => h.reason), at: hits.length > 0 ? Math.min(...hits.map((h) => h.at)) : 0 };
}

/** True when a CREDENTIAL match holds a value: `password: hunter2`, `api_key=abc`,
 *  `password hunter2`. `password: required` and `Tokens: colors and spacing` do not. */
function isCredential(m: RegExpMatchArray, text: string): boolean {
  const [whole, word, suffix, separator, quote, raw] = m as unknown as [string, string, string, string, string, string];
  const value = raw.replace(/[.,;)\]}]+$/, '');
  if (!/[a-z\d]/i.test(value) || value.includes('(') || NO_SECRET.test(value)) return false;
  const isNumber = /^\d+$/.test(value);
  // `max_tokens=4096` is an amount.
  if (isNumber && /^tokens?$/i.test(word)) return false;
  const end = m.index! + whole.length;
  const prose = value === raw && PROSE_AFTER.test(text.slice(end, end + 80));
  const looksRandom = value.length >= 5 && /\d/.test(value) && /[a-z]/i.test(value);
  const sign = separator.trim();
  if (!sign) return looksRandom && !prose && !value.includes('/');
  if (looksRandom || separator === '=') return true;
  if (prose) return false;
  if (sign !== ':' || quote) return true;
  const isIdentifier = suffix !== '' || /[_-]/.test(word) || /[\w-]/.test(text[m.index! - 1] ?? '') || /^[A-Z]{2,}$/.test(word);
  return isIdentifier || !/^[A-Z]?[a-z]+$/.test(value);
}

/** True when the public address at `at` names a host, not a version. */
function isHostAddress(text: string, at: number, length: number): boolean {
  const before = text.slice(Math.max(0, at - 80), at);
  if (HOST_BEFORE.test(before) || HOST_AFTER.test(text.slice(at + length, at + length + 16))) return true;
  if (UPGRADE.test(before)) return false;
  const m = /([\w.+#-]{1,60})([ \t/:=("',]{0,4})$/.exec(before);
  if (!m || /[a-z]\.$/i.test(m[1]!)) return true;
  if (VERSIONED.test(m[1]!)) return false;
  // `Production: 203.0.113.7` labels a machine, `Chrome 1.2.3.4` does not.
  return !PRODUCT_LIKE.test(m[1]!) || (/:/.test(m[2]!) && /^[A-Z][a-z]+$/.test(m[1]!));
}

function isInternalHost(name: string, domain: string | undefined): boolean {
  const host = name.toLowerCase();
  const site = (domain ?? '').toLowerCase().replace(/:\d+$/, '');
  if (host === site) return false;
  // One case throughout: `Header.local` is a name in code.
  if (INTERNAL_TLD.test(host) && (name === host || name === name.toUpperCase())) return true;
  const labels = host.split('.');
  const sub = labels.slice(0, -2);
  if (sub.some((label) => INTERNAL_LABEL.has(label))) return true;
  const own = labels.slice(-2).join('.') === site.split('.').slice(-2).join('.');
  return own && sub.some((label) => OWN_INTERNAL_LABEL.has(label));
}

/** About 80 characters of a comment, moved so that its first hit is inside. */
function excerpt(text: string, at: number): string {
  const before = oneLine(text.slice(0, at));
  const whole = oneLine(text);
  if (whole.length <= COMMENT_CHARS) return whole;
  if (before.length < COMMENT_CHARS / 2) return clip(whole, COMMENT_CHARS);
  return `…${clip(whole.slice(before.length - 20), COMMENT_CHARS - 1)}`;
}

/** One row over the page's comments; null when there is none to speak of. */
export function commentRow(comments: string[], domain?: string): SecurityHeader | null {
  const read = comments.flatMap((text) => {
    const found = classifyComment(text, domain);
    return found ? [{ text, ...found }] : [];
  });
  if (read.length === 0) return null;
  // The count is that of the HTML block, so what was not judged is named.
  const banners = comments.length - read.length;
  const note = banners > 0 ? `; ${banners} licence banner(s) or conditional comment(s) not judged` : '';
  const row = { name: 'HTML comments', present: true, value: `${comments.length} comment(s)` };
  const leaks = read.filter((r) => r.reasons.length > 0);
  if (leaks.length === 0) {
    return { ...row, rating: 'good', info: true, detail: `${comments.length} HTML comment(s), none with an internal hostname, IP address, email, credential value or TODO${note}` };
  }
  const shown = leaks.slice(0, MAX_COMMENTS_SHOWN).map((r) => `"${excerpt(r.text, r.at)}" (${r.reasons.join(', ')})`);
  if (leaks.length > MAX_COMMENTS_SHOWN) shown.push(`+${leaks.length - MAX_COMMENTS_SHOWN} more`);
  return { ...row, rating: 'warning', detail: `${leaks.length} of ${comments.length} HTML comment(s) may leak internals: ${shown.join('; ')}${note}` };
}

// ── Facts about scripts, for the CSP rows ──

export interface VendorEndpoint { vendor: string; url: string }

/** A `<script src>` and what a CSP can allow it by without its host. */
export interface ExternalScript {
  src: string;
  nonce?: string;
  /** The `integrity` hashes, values as written. */
  hashes: Array<{ algorithm: string; value: string }>;
}

export interface PageScripts {
  /** Every script a browser loads by URL, one entry per tag. */
  external: ExternalScript[];
  /** Hosts the page itself tells a vendor script to send data to. */
  endpoints: VendorEndpoint[];
}

/** Vendor API hosts, read only where the page spells them out: a Sentry DSN, an
 *  `api_host` / `serverUrl` init option, a `data-api` / `data-host-url` attribute.
 *  A vendor on its default host is not listed: that host is not in the page. */
export function readPageScripts(html: string): PageScripts {
  const external: ExternalScript[] = [];
  const endpoints: VendorEndpoint[] = [];
  const add = (vendor: string, raw: string | undefined): void => {
    if (raw && /^https?:\/\//i.test(raw) && !endpoints.some((e) => e.vendor === vendor && e.url === raw)) endpoints.push({ vendor, url: raw });
  };
  for (const tag of listTags(html)) {
    if (tag.name !== 'script' || !isRunnableScript(tag)) continue;
    const src = tag.attrs.get('src');
    if (src) {
      const nonce = tag.attrs.get('nonce');
      const hashes = [...(tag.attrs.get('integrity') ?? '').matchAll(/(?<!\S)(sha(?:256|384|512))-([^\s?]+)/gi)]
        .map((m) => ({ algorithm: m[1]!.toLowerCase(), value: m[2]! }));
      external.push({ src, ...(nonce ? { nonce } : {}), hashes });
      if (tag.attrs.has('data-website-id')) add('Umami', tag.attrs.get('data-host-url'));
      if (tag.attrs.has('data-domain') && /plausible/i.test(src)) add('Plausible', tag.attrs.get('data-api'));
      continue;
    }
    const body = tag.body ?? '';
    // With `tunnel` set, Sentry sends to the site itself, not to the DSN host.
    if (!/\btunnel["']?\s*:/.test(body)) {
      for (const m of body.matchAll(/https:\/\/[a-f0-9]{16,40}@([a-z0-9.-]*sentry\.io)\/\d+/g)) add('Sentry', `https://${m[1]}/`);
    }
    add('PostHog', /posthog\.init\(\s*['"]phc_[A-Za-z0-9]{20,60}['"][^<>]{0,500}?\bapi_host["']?\s*:\s*['"]([^'"]{1,200})['"]/.exec(body)?.[1]);
    add('Mixpanel', /mixpanel\.init\(\s*['"][a-f0-9]{32}['"][^<>]{0,500}?\bapi_host["']?\s*:\s*['"]([^'"]{1,200})['"]/.exec(body)?.[1]);
    add('Amplitude', /amplitude\.(?:getInstance\(\)\.)?init\(\s*['"][a-f0-9]{32}['"][^<>]{0,500}?\bserverUrl["']?\s*:\s*['"]([^'"]{1,200})['"]/.exec(body)?.[1]);
  }
  return { external, endpoints };
}
