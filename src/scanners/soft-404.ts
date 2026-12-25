import type { ErrorPageText, Finding, ScanResult, SoftNotFound } from '../types.js';
import { hintTarget } from '../findings.js';
import { isRootAudit } from '../utils.js';
import { decodeHtmlEntities } from './markup.js';

/** Accents and apostrophes go, so `Page non trouvée` and `can’t` match one spelling. */
const fold = (s: string): string => s
  .replace(/&([a-z])(?:acute|grave|circ|cedil);/gi, '$1')
  .replace(/&(?:rsquo|lsquo|apos|#0?39|#8217);|['’‘ʼ`´]/gi, '')
  .normalize('NFD').replace(/[\u0300-\u036f]/g, '');

/** The whole text of a title or heading that an error page carries. Matched
 *  against a complete segment, never inside a longer one ("404 Media"). */
const LEAD = '(?:http|error|fehler|erreur|ошибка|помилка|404|oops|ups|whoops|sorry)';
const ERROR_PHRASE = new RegExp(`^(?:${[
  `(?:${LEAD} )*(?:${[
    '(?:the |this |that )?(?:requested )?(?:(?:page|url) (?:(?:was |is |could |can )?not|cannot|cant|couldnt|wasnt) |not )(?:be )?found',
    '(?:(?:die )?(?:angeforderte )?seite (?:wurde )?)?nicht gefunden',
    '(?:cette |la )?page (?:est )?(?:introuvable|non trouvée)',
    'página no encontrada', 'страница не найдена', 'сторінку не знайдено',
  ].join('|')})(?: (?:error )?404)?`,
  `(?:${LEAD} )+404`, '404 (?:error|page|error page)',
].map(fold).join('|')})$`, 'iu');

/** Words that make a neighbouring title segment a topic ("Page Not Found: how to
 *  design one"), not a site name. */
const TOPIC_WORD = /(?<![\p{L}\p{N}])(?:404|errors?|how|why|what|fix|fixing|guide|design|designs|examples?|tips|best)(?![\p{L}\p{N}])/iu;
/** A bare "Not Found" is also a name: next to one of these words it is a work's title. */
const BARE_PHRASE = /^(?:not found|nicht gefunden)$/i;
const WORK_WORD = /(?<![\p{L}\p{N}])(?:album|song|single|lyrics|film|movie|book|novel|story|poem|episode|series|podcast|game|trailer|review|soundtrack|band|exhibition)(?![\p{L}\p{N}])/iu;

/** Lower noise before the comparison: punctuation and repeated spaces go. */
const plain = (s: string): string => fold(s).replace(/!!1+$/, '').replace(/[^\p{L}\p{N}]+/gu, ' ').trim();

const isErrorText = (s: string): boolean => { const p = plain(s); return p === '404' || ERROR_PHRASE.test(p); };

/** True when a `<title>` is an error page's: the whole title is an error phrase, or all
 *  of it but the site name (one segment after a bare "Not Found", up to two after a full
 *  phrase: "Page not found | Docs | Acme"). A colon does not separate a site name
 *  ("Not found: Finding Nemo"). */
export function isErrorTitle(title: string): boolean {
  if (isErrorText(title)) return true;
  const segments = title.split(/\s+[·•»«–—-]+\s+|\s*\|\s*/).map(plain).filter(Boolean);
  // A bare "404" next to other words may be a name; only the full phrase counts there.
  const phrases = segments.filter((s) => ERROR_PHRASE.test(s));
  const names = segments.filter((s) => s !== '404' && !ERROR_PHRASE.test(s));
  if (phrases.length === 0) return false;
  const bare = !segments.includes('404') && phrases.every((p) => BARE_PHRASE.test(p));
  if (names.length > (bare ? 1 : 2)) return false;
  return !names.some((n) => n.split(' ').length > 5 || TOPIC_WORD.test(n) || (bare && WORK_WORD.test(n)));
}

/** The first live `<h1>` as text, or null. */
export function firstHeading(html: string): string | null {
  const live = html
    .replace(/<!--[\s\S]*?(?:-->|$)/g, ' ')
    .replace(/<(script|style|template)\b[\s\S]*?<\/\1\s*>/gi, ' ');
  const open = /<h1(?=[\s>])[^>]*>/i.exec(live);
  if (!open) return null;
  const rest = live.slice(open.index + open[0].length);
  const end = rest.search(/<\/h1\s*>/i);
  if (end < 0) return null;
  const inner = rest.slice(0, end);
  return decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim() || null;
}

/** Which part of a page reads as an error page; undefined when none does. */
export function errorPageText(html: string, title: string | null): ErrorPageText | undefined {
  if (title && isErrorTitle(title)) return { in: 'title', text: title };
  const h1 = firstHeading(html);
  return h1 && isErrorText(h1) ? { in: 'h1', text: h1 } : undefined;
}

/** A 2xx answer that reads as an error page. `intended`: the page is noindex,
 *  so it is the site's own error page. Undefined for any other status or page. */
export function softNotFound(text: ErrorPageText | undefined, status: number | undefined, noindex: boolean): SoftNotFound | undefined {
  if (!text || status === undefined || status < 200 || status > 299) return undefined;
  return { ...text, statusCode: status, intended: noindex };
}

/** The one-line wording for the text report and the finding; null when there is nothing to say. */
export function softNotFoundText(s: SoftNotFound | undefined): string | null {
  if (!s) return null;
  const what = `answers ${s.statusCode} but its ${s.in} reads as an error page ("${s.text.slice(0, 80)}")`;
  return s.intended ? `${what} — noindex, so taken as the site's own error page` : `${what} — answer 404, or noindex the page`;
}

/** `seo:<domain>/soft-404` for the root and `…/soft-404@<route>` per audited page. */
export function softNotFoundFindings(result: ScanResult): Finding[] {
  if (result.http?.authGate) return [];
  const pages: Array<{ route: string | null; soft: SoftNotFound | undefined }> = [{ route: null, soft: result.seo?.soft404 }];
  for (const p of result.pageAudits ?? []) {
    if (p.ok && !(result.seo && isRootAudit(p, result.url))) pages.push({ route: p.route, soft: p.soft404 });
  }
  return pages.flatMap(({ route, soft }) => {
    const text = softNotFoundText(soft);
    if (!text || soft!.intended) return [];
    return [{
      id: `seo:${result.domain}/soft-404${route ? `@${route}` : ''}`,
      scope: 'site' as const,
      severity: 'warn' as const,
      title: `${route ?? '/'} ${text}`,
      detail: text,
      hint: `peep scan ${hintTarget(result)}${route ? ` --pages ${route}` : ''} --only seo`,
    }];
  });
}
