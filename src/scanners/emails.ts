import { decodeHtmlEntities, extractTags } from './markup.js';

/** How an address is written on the page: a `mailto:` link, plain visible text,
 *  or a form that hides it from a plain search (`[at]`, HTML entities). */
export type EmailSource = 'mailto' | 'text' | 'obfuscated';

export interface PageEmails {
  /** Every distinct address, lower-cased, capped at MAX_EMAILS. */
  emails: string[];
  /** Where each of `emails` was seen. */
  sources: Record<string, EmailSource[]>;
}

const EMAIL_RE = /[\w.+-]+@[\w-]+\.[\w.-]+/g;
const MAX_EMAILS = 20;

const LABEL = '[a-z0-9][a-z0-9-]*';
const AT = '\\s{0,2}[\\[({]\\s?(?:at|@)\\s?[\\])}]\\s{0,2}';
const DOT = '(?:\\s{0,2}[\\[({]\\s?(?:dot|\\.)\\s?[\\])}]\\s{0,2}|\\.)';
/** `jane [at] example [dot] org`, `jane(at)example.org`. */
const BRACKETED_RE = new RegExp(`(?<![\\w.+-])([a-z0-9_+-]+(?:${DOT}[a-z0-9_+-]+)*)${AT}(${LABEL}(?:${DOT}${LABEL})+)`, 'gi');
/** A contact word and its colon (`Email:`, `Contact us:`). */
const CONTACT = '(?<!\\w)(?:e-?mail|mail|contact|write|reach|kontakt)(?: (?:me|us|is|to|address))?\\s?:\\s?';
/** In front of a bracketed form the colon may be missing: `E-Mail info (at) firma.de`. */
const CONTACT_BEFORE = new RegExp(`(?:${CONTACT}|(?<!\\w)(?:e-?mail|mail|contact|kontakt)(?: (?:me|us|is|to|address))?\\s)$`, 'i');
/** `jane at example dot org`, only right after a contact word with a colon: the
 *  same words are ordinary prose anywhere else (`Email marketing at Acme dot io`). */
const SPOKEN_RE = new RegExp(
  CONTACT
  + `([a-z0-9_+-]+(?: dot [a-z0-9_+-]+)*) at (${LABEL}(?: dot ${LABEL})+)(?![\\w-])`, 'gi');

/** Words that stand before "at" in a sentence and are not a mailbox. */
const NOT_A_MAILBOX = new Set([
  'a', 'an', 'and', 'are', 'available', 'be', 'found', 'going', 'her', 'here', 'him', 'is', 'it', 'live', 'look',
  'breakfast', 'closed', 'code', 'daily', 'dinner', 'lunch', 'me', 'meet', 'open', 'today', 'tomorrow', 'tonight', 'now', 'or', 'page', 'site', 'that', 'the', 'them', 'there', 'this', 'us', 'visit', 'was', 'website', 'work', 'you',
]);
/** `Contact us: Monday at Acme dot io` names a day; a capitalised word is a word too. */
const SPOKEN_WORD = /^(?:(?:mon|tues|wednes|thurs|fri|satur|sun)days?|january|february|march|april|may|june|july|august|september|october|november|december)$/i;
/** `foo(at)node.js` is a file name, not a domain. */
const FILE_EXTENSION = /\.(?:css|gif|html?|jpe?g|js|json|jsx|php|png|svg|tsx?|webp|xml)$/;

/** The address an obfuscated match stands for, or null when it is not a plausible one. */
function plausible(local: string, domain: string): string | null {
  const mailbox = local.toLowerCase();
  const host = domain.toLowerCase();
  if (NOT_A_MAILBOX.has(mailbox)) return null;
  if (!/\.[a-z]{2,24}$/.test(host) || FILE_EXTENSION.test(host)) return null;
  return `${mailbox}@${host}`;
}

/** Email addresses exposed anywhere on the page — mailto: links, addresses in
 *  body text (nav/footer contact info) and the common ways to hide one. */
export function extractEmails(html: string): PageEmails {
  const found = new Map<string, Set<EmailSource>>();
  const add = (address: string, source: EmailSource) => {
    const key = address.toLowerCase().replace(/[.-]+$/, '');
    if (key) found.set(key, (found.get(key) ?? new Set()).add(source));
  };

  // `\\` excluded: a mailto inside an escaped JSON string (Next.js flight
  // data, double-encoded JSON-LD) reads `\"mailto:x@y\"` — without it the
  // trailing backslash lands in the captured address.
  for (const m of html.matchAll(/mailto:([^"'?\s\\<>]+)/gi)) {
    const address = decodeHtmlEntities(m[1]!).replace(/%40/g, '@');
    add(address, m[1]!.includes('@') || !address.includes('@') || /%40/.test(m[1]!) ? 'mailto' : 'obfuscated');
  }
  // The scheme itself can be entity-encoded (`&#109;ailto:`): only the decoded href shows it.
  for (const attrs of extractTags(html, 'a')) {
    const address = /^mailto:([^?\s]+@[^?\s]+)/i.exec(attrs.get('href') ?? '')?.[1];
    if (address && !found.has(address.toLowerCase().replace(/[.-]+$/, ''))) add(address, 'obfuscated');
  }

  // Bare addresses in VISIBLE text only — script/style bodies are code, not
  // contact info (a Sentry DSN's key@host shape would otherwise read as an
  // exposed email), and a URL's userinfo (https://key@host/…) isn't one either.
  const text = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ');
  for (const [token] of text.matchAll(/\S+/g)) {
    if (!token.includes('@') && !token.includes('&')) continue;
    const decoded = decodeHtmlEntities(token);
    for (const m of decoded.matchAll(EMAIL_RE)) {
      if (decoded.slice(Math.max(0, m.index - 2), m.index) === '//') continue;
      add(m[0], token.includes(m[0]) ? 'text' : 'obfuscated');
    }
  }

  const prose = decodeHtmlEntities(text).replace(/\s+/g, ' ');
  if (/[[({]\s?(?:at|@)\s?[\])}]/i.test(prose)) {
    const dots = new RegExp(DOT, 'gi');
    for (const m of prose.matchAll(BRACKETED_RE)) {
      // With a plain dot, `Lunch (at) cafe.berlin` has the shape of an address: it needs a
      // contact word, no space around the bracket, or a mailbox no word looks like.
      // `cls(@)foo.bar` is code as often as an address.
      const hidden = /[[({]\s?(?:dot|\.)\s?[\])}]/i.test(m[2]!);
      const at = /[[({]\s?@\s?[\])}]/.test(m[0]);
      const glued = !/\s/.test(m[0]);
      if (!hidden && (at || (!glued && !/[._+]/.test(m[1]!))) && !CONTACT_BEFORE.test(prose.slice(Math.max(0, m.index - 40), m.index))) continue;
      const address = plausible(m[1]!.replace(dots, '.'), m[2]!.replace(dots, '.'));
      if (address) add(address, 'obfuscated');
    }
  }
  for (const m of prose.matchAll(SPOKEN_RE)) {
    if (SPOKEN_WORD.test(m[1]!) || /^[A-Z][a-z]+$/.test(m[1]!)) continue;
    const address = plausible(m[1]!.replace(/ dot /gi, '.'), m[2]!.replace(/ dot /gi, '.'));
    if (address) add(address, 'obfuscated');
  }

  const kept = [...found].slice(0, MAX_EMAILS);
  return { emails: kept.map(([e]) => e), sources: Object.fromEntries(kept.map(([e, s]) => [e, [...s]])) };
}
