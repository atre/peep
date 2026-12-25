import type { JsonLdShape } from '../types.js';
import { listTags } from '../scanners/page-tags.js';

// Template shapes: two files that say different things in the same form. Weak on their
// own (LOW), so each shape has a commodity floor below which nothing is reported.

// ── security.txt ──

/** Third-party Contact URLs as `host/first-segment`; a mailbox, a phone number and the site's own page by kind only. */
function contactShape(value: string, domain: string): string {
  if (/^mailto:/i.test(value) || /^[^\s/:]+@\S+$/.test(value)) return 'mailbox';
  let url: URL;
  try { url = new URL(value); } catch { return 'text'; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return url.protocol;
  const host = url.host.toLowerCase().replace(/^www\./, '');
  if (host === domain.toLowerCase().replace(/^www\./, '')) return 'own page';
  const first = url.pathname.split('/')[1];
  return first ? `${host}/${first.toLowerCase()}` : host;
}

export interface SecurityTxtShape {
  key: string;
  label: string;
}

/** `[name in lower case, value]` of every field, in file order; the PGP armor of a signed file is left out. */
function securityTxtFields(text: string): Array<[string, string]> {
  const signed = text.includes('-----BEGIN PGP SIGNED MESSAGE-----');
  const out: Array<[string, string]> = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('-----BEGIN PGP SIGNATURE')) break;
    const m = /^([A-Za-z-]+)\s*:\s*(.+)$/.exec(line);
    if (!m) continue;
    const name = m[1].toLowerCase();
    if (signed && name === 'hash') continue; // the armor header, not a field
    out.push([name, m[2].trim()]);
  }
  return out;
}

/** The Contact values of a security.txt, normalised key → value as written. A mailbox loses its
 *  `mailto:`, a phone number its separators. Text too short to name anybody (`N/A`) is left out. */
export function securityTxtContacts(text: string | null | undefined): Map<string, string> {
  const out = new Map<string, string>();
  for (const [name, value] of securityTxtFields(text ?? '')) {
    if (name !== 'contact') continue;
    const plain = value.replace(/\s+/g, ' ').toLowerCase();
    const key = plain.startsWith('tel:') ? plain.replace(/[\s().-]/g, '') : plain.replace(/^mailto:/, '');
    if (key.replace(/[^\p{L}\p{N}]/gu, '').length >= 5 && !out.has(key)) out.set(key, value);
  }
  return out;
}

/** The form of a security.txt: field names in file order, where each Contact points, Preferred-Languages.
 *  Null for a commodity file: one field, or only the two fields RFC 9116 requires with no third-party contact. */
export function securityTxtShape(text: string | null | undefined, domain: string): SecurityTxtShape | null {
  if (!text) return null;
  const fields: string[] = [];
  const contactShapes: string[] = [];
  let languages = '';
  for (const [name, value] of securityTxtFields(text)) {
    fields.push(name);
    if (name === 'contact') contactShapes.push(contactShape(value, domain));
    else if (name === 'preferred-languages') languages = value.toLowerCase().replace(/\s+/g, '');
  }
  const thirdParty = contactShapes.filter((s) => s.includes('.'));
  const distinct = new Set(fields);
  if (distinct.size < 2) return null;
  if (thirdParty.length === 0 && [...distinct].every((f) => f === 'contact' || f === 'expires')) return null;
  return {
    key: JSON.stringify([fields, contactShapes, languages]),
    label: [
      `fields ${fields.join(', ')}`,
      ...(contactShapes.length > 0 ? [`Contact ${contactShapes.join(', ')}`] : []),
      ...(languages ? [`Preferred-Languages ${languages}`] : []),
    ].join('; '),
  };
}

// ── JSON-LD ──

const MAX_DEPTH = 8;
const MAX_PATHS = 300;
const MAX_ITEMS = 50;
/** Blocks an SEO plugin writes: the same shape on millions of sites. */
const PLUGIN_BLOCK = /yoast|rank-math|aioseo/i;
/** An address under these keys is a venue or a workplace, not the site's own. */
const FOREIGN_PLACE_KEYS = new Set(['location', 'jobLocation', 'itemReviewed', 'review']);
const ADDRESS_FIELDS = ['streetAddress', 'postOfficeBoxNumber', 'postalCode', 'addressLocality', 'addressRegion', 'addressCountry'];

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);

const PRECISE_ADDRESS_FIELDS = ['streetAddress', 'postOfficeBoxNumber', 'postalCode'];

/** An address written as text: long enough, and with a house number or a postal code. */
const isTextAddress = (s: string): boolean => s.length >= 15 && /\d/.test(s) && !/^https?:/i.test(s);

/** One line per PostalAddress. `precise`: it names more than the city, and then needs no country — but
 *  a single field (a postal code alone) is a place only when it reads as a whole address. A city needs
 *  its country. Null when it names neither. */
function addressLine(value: Record<string, unknown>): { line: string; precise: boolean } | null {
  const read = (key: string): string => {
    const v = isObject(value[key]) ? (value[key] as Record<string, unknown>).name : value[key];
    return typeof v === 'string' ? v.replace(/\s+/g, ' ').trim() : typeof v === 'number' ? String(v) : '';
  };
  const parts = ADDRESS_FIELDS.map(read).filter(Boolean);
  const line = parts.join(', ');
  if (PRECISE_ADDRESS_FIELDS.some((f) => read(f) !== '')) return parts.length > 1 || isTextAddress(line) ? { line, precise: true } : null;
  return read('addressLocality') && read('addressCountry') ? { line, precise: false } : null;
}

function itemShape(item: Record<string, unknown>, plugin: boolean): JsonLdShape {
  const paths = new Set<string>();
  const ids = new Set<string>();
  const addresses = new Set<string>();
  const coarse = new Set<string>();
  const walk = (value: unknown, path: string, depth: number, own: boolean): void => {
    if (depth > MAX_DEPTH) return;
    if (Array.isArray(value)) { for (const v of value) walk(v, path, depth + 1, own); return; }
    if (!isObject(value)) return;
    for (const [key, v] of Object.entries(value)) {
      if (key === '@context') continue;
      if (paths.size < MAX_PATHS) paths.add(path ? `${path}.${key}` : key);
      if (key === '@id' && typeof v === 'string' && v.includes('#')) ids.add(v.slice(v.indexOf('#')));
      if (key === 'address' && own) {
        for (const a of Array.isArray(v) ? v : [v]) {
          const text = typeof a === 'string' ? a.replace(/\s+/g, ' ').trim() : '';
          const found = isObject(a) ? addressLine(a) : isTextAddress(text) ? { line: text, precise: true } : null;
          if (found) (found.precise ? addresses : coarse).add(found.line);
        }
      }
      walk(v, path ? `${path}.${key}` : key, depth + 1, own && !FOREIGN_PLACE_KEYS.has(key));
    }
  };
  walk(item, '', 0, true);
  const type = item['@type'];
  return {
    type: typeof type === 'string' ? type : Array.isArray(type) ? type.filter((t) => typeof t === 'string').join('+') : null,
    keyPaths: [...paths].sort(),
    idFragments: [...ids].sort(),
    ...(addresses.size > 0 ? { addresses: [...addresses] } : {}),
    ...(coarse.size > 0 ? { coarseAddresses: [...coarse] } : {}),
    ...(plugin ? { plugin: true as const } : {}),
  };
}

/** The shape of every top-level JSON-LD item of a page (`@graph` entries one by one). A block that does not parse, or stands in an HTML comment, is left out. */
export function extractJsonLdShapes(html: string): JsonLdShape[] {
  const out: JsonLdShape[] = [];
  for (const { name, attrs, body } of listTags(html)) {
    if (name !== 'script' || !/^application\/ld\+json\s*(?:;|$)/i.test(attrs.get('type') ?? '')) continue;
    let data: unknown;
    try { data = JSON.parse((body ?? '').trim()); } catch { continue; }
    const plugin = PLUGIN_BLOCK.test([...attrs].flat().join(' '));
    for (const root of Array.isArray(data) ? data : [data]) {
      if (!isObject(root)) continue;
      const items = Array.isArray(root['@graph']) ? root['@graph'] : [root];
      for (const item of items) {
        if (isObject(item) && out.length < MAX_ITEMS) out.push(itemShape(item, plugin));
      }
    }
  }
  return out;
}

/** Types whose shape schema.org's own examples dictate. */
const COMMODITY_TYPES = new Set(['WebSite', 'BreadcrumbList']);
const PLAIN_KEYS = new Set(['@type', '@id', 'name', 'url']);
const MIN_DISTINCT_PATHS = 3;

/** Comparable key and label of one item; null when its shape is commodity (a common type with little more than @type / name / url). */
export function jsonLdShapeKey(shape: JsonLdShape): { key: string; label: string } | null {
  if (shape.plugin || !shape.type || COMMODITY_TYPES.has(shape.type)) return null;
  const distinct = shape.keyPaths.filter((p) => !PLAIN_KEYS.has(p.slice(p.lastIndexOf('.') + 1)));
  if (distinct.length < MIN_DISTINCT_PATHS) return null;
  return {
    key: JSON.stringify([shape.type, shape.keyPaths, shape.idFragments]),
    label: `${shape.type} (${[...shape.idFragments, `${shape.keyPaths.length} key paths`].join(', ')})`,
  };
}
