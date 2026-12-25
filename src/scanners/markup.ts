/** Tag and entity parsing shared by the HTML-reading modules. */

const NAMED_ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", commat: '@', period: '.', nbsp: '\u00a0' };

/** One pass, so an escaped entity (`&amp;#64;`, text that shows `&#64;`) is decoded once, not twice. */
export function decodeHtmlEntities(str: string): string {
  return str.replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|(amp|lt|gt|quot|apos|commat|period|nbsp));/gi, (raw, dec?: string, hex?: string, name?: string) => {
    if (name) return NAMED_ENTITIES[name.toLowerCase()] ?? raw;
    const code = dec ? parseInt(dec, 10) : parseInt(hex!, 16);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : raw;
  });
}

/** One token of a document: a comment (closed or running to the end), a
 *  script/style element with its body, or any other tag. Quoted attribute values
 *  may hold `>`; matching every tag keeps a `<!--` inside one from opening a comment. */
const TOKEN_RE = /<!--(?:-?>|[\s\S]*?(?:--!?>|$))|<(script|style)(?![^\s/>])[^>]*>[\s\S]*?(?:<\/\1(?![^\s/>])[^>]*>|$)|<([a-z][^\s/<>]*)((?:=\s*(?:"[^"]*"|'[^']*')|=(?!\s*["'])|[^=<>])*)>/gi;
const ATTR_RE = /([^\s"'=<>/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;

/** Attributes of every live `<name …>` tag in document order: any attribute
 *  order, quoted or unquoted values, names lower-cased, entities decoded, the
 *  first of a repeated attribute wins. Markup inside an HTML comment or a
 *  script/style body is not a tag. */
export function extractTags(html: string, name: 'html' | 'link' | 'meta' | 'a' | 'option'): Array<Map<string, string>> {
  const out: Array<Map<string, string>> = [];
  for (const token of html.matchAll(TOKEN_RE)) {
    if (token[2]?.toLowerCase() !== name) continue;
    const attrs = new Map<string, string>();
    for (const a of (token[3] ?? '').matchAll(ATTR_RE)) {
      const key = a[1]!.toLowerCase();
      if (!attrs.has(key)) attrs.set(key, decodeHtmlEntities((a[2] ?? a[3] ?? a[4] ?? '').trim()));
    }
    out.push(attrs);
  }
  return out;
}
