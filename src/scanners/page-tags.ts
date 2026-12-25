import { decodeHtmlEntities } from './markup.js';

/** One live start tag. Attribute names are lower-cased, the first of a repeated
 *  attribute wins. Entities in values are
 *  decoded. `body` is set for `<script>` and `<style>` only: the raw text. */
export interface PageTag {
  name: string;
  attrs: Map<string, string>;
  body?: string;
}

/** Elements whose content is text, or is inert in a browser that runs scripts:
 *  markup inside them loads nothing. */
const OPAQUE_ELEMENTS = new Set(['script', 'style', 'textarea', 'title', 'template', 'noscript', 'iframe', 'xmp', 'noembed', 'noframes']);

/** Start tags of a document in order, in one linear pass. Markup inside a
 *  comment, a script/style body, `<template>` or `<noscript>` is not a tag. */
export function listTags(html: string): PageTag[] {
  const out: PageTag[] = [];
  let i = 0;
  while ((i = html.indexOf('<', i)) !== -1) {
    if (html.startsWith('<!--', i)) {
      if (html.startsWith('<!-->', i) || html.startsWith('<!--->', i)) { i = html.indexOf('>', i) + 1; continue; }
      const closeRe = /--!?>/g;
      closeRe.lastIndex = i + 4;
      if (!closeRe.exec(html)) break;
      i = closeRe.lastIndex;
      continue;
    }
    const nameRe = /<([a-z][^\s/>]*)/iy;
    nameRe.lastIndex = i;
    const m = nameRe.exec(html);
    if (!m) { i++; continue; }
    const name = m[1]!.toLowerCase();
    const parsed = readAttributes(html, nameRe.lastIndex);
    if (!parsed) break; // the tag never closes
    i = parsed.end;
    const tag: PageTag = { name, attrs: parsed.attrs };
    out.push(tag);
    if (OPAQUE_ELEMENTS.has(name)) {
      const closeRe = new RegExp(`</${name}(?=[\\s/>])`, 'gi');
      closeRe.lastIndex = i;
      const close = closeRe.exec(html);
      if (name === 'script' || name === 'style') tag.body = html.slice(i, close ? close.index : html.length);
      if (!close) break;
      i = close.index + 2;
    }
  }
  return out;
}

function readAttributes(html: string, from: number): { attrs: Map<string, string>; end: number } | null {
  const attrs = new Map<string, string>();
  let i = from;
  for (;;) {
    while (i < html.length && /[\s/]/.test(html[i]!)) i++;
    if (i >= html.length) return null;
    if (html[i] === '>') return { attrs, end: i + 1 };
    const nameStart = i++;
    while (i < html.length && !/[\s/>=]/.test(html[i]!)) i++;
    const key = html.slice(nameStart, i).toLowerCase();
    let j = i;
    while (j < html.length && /\s/.test(html[j]!)) j++;
    let value = '';
    if (html[j] === '=') {
      j++;
      while (j < html.length && /\s/.test(html[j]!)) j++;
      const quote = html[j];
      if (quote === '"' || quote === "'") {
        const close = html.indexOf(quote, j + 1);
        if (close === -1) return null;
        value = html.slice(j + 1, close);
        i = close + 1;
      } else {
        i = j;
        while (i < html.length && !/[\s>]/.test(html[i]!)) i++;
        value = html.slice(j, i);
      }
    }
    if (!attrs.has(key)) attrs.set(key, decodeHtmlEntities(value).trim());
  }
}

/** True when a browser runs this `<script>`, Partytown's (in a worker) included: a consent-blocked `text/plain`
 *  script or a JSON data block is not JavaScript. */
export function isRunnableScript(tag: PageTag): boolean {
  const type = (tag.attrs.get('type') ?? '').split(';')[0]!.trim().toLowerCase();
  return type === '' || type === 'module' || type === 'text/partytown' || /(?:java|ecma)script$/.test(type);
}

/** `src` of every script a browser loads, in document order: not one in a comment,
 *  a `data-src`, a consent-blocked `text/plain` script or a data block. */
export function loadedScriptSources(html: string): string[] {
  return listTags(html).flatMap((tag) => {
    const src = tag.name === 'script' && isRunnableScript(tag) ? tag.attrs.get('src') : undefined;
    return src ? [src] : [];
  });
}

/** Text of a scanned page, safe for one terminal line: control characters are
 *  dropped, whitespace is collapsed. */
export function oneLine(text: string): string {
  return text.replace(/\s+/g, ' ').replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '').trim();
}

export function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}
