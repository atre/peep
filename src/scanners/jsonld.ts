import type { Finding, JsonLdIdMap, PageAudit, ScanResult } from '../types.js';
import { hintTarget } from '../findings.js';
import { listTags } from './page-tags.js';

type Node = Record<string, unknown>;

/** Raw bodies of the page's live JSON-LD blocks, empty ones left out. A block inside
 *  an HTML comment is not one. */
export function jsonLdBlocks(html: string): string[] {
  return listTags(html)
    .filter((t) => t.name === 'script' && /^application\/ld\+json\s*(?:;|$)/i.test(t.attrs.get('type') ?? ''))
    .map((t) => (t.body ?? '').trim())
    .filter(Boolean);
}

/** One property, or alternatives of which one is enough. */
type Prop = string | string[];
interface TypeRule {
  /** Needed wherever the node stands. */
  required?: Prop[];
  /** Needed on a node that is an entity of the page, not a value inside another one. */
  requiredEntity?: Prop[];
  /** Needed only at the root of a block or in `@graph`. */
  requiredTopLevel?: Prop[];
  /** Recommended on an entity of the page: said, never scored. */
  recommended?: Prop[];
  /** Recommended wherever the node stands. */
  recommendedAnywhere?: Prop[];
}

const ARTICLE: TypeRule = { recommended: ['headline', 'image', 'author', 'datePublished', 'dateModified'] };
const LOCAL_BUSINESS: TypeRule = { required: ['name'], requiredEntity: ['address'], recommended: ['url', 'telephone', ['openingHoursSpecification', 'openingHours']] };

/** Common subtypes of LocalBusiness, judged like it. Not the whole schema.org tree. */
const LOCAL_BUSINESS_TYPES = [
  'LocalBusiness', 'Restaurant', 'CafeOrCoffeeShop', 'BarOrPub', 'Bakery', 'FastFoodRestaurant', 'FoodEstablishment',
  'Store', 'ClothingStore', 'GroceryStore', 'Hotel', 'LodgingBusiness', 'Dentist', 'MedicalClinic', 'Pharmacy',
  'BeautySalon', 'HairSalon', 'HealthClub', 'AutoRepair', 'AutoDealer', 'ProfessionalService', 'LegalService', 'Attorney',
  'AccountingService', 'FinancialService', 'RealEstateAgent', 'HomeAndConstructionBusiness', 'Plumber', 'Electrician', 'TravelAgency',
];

/** Required = Google Search Central calls it required for the type. Everything softer
 *  is recommended. Article types and Organization have no required property there.
 *  Read 2026-12-25:
 *  https://developers.google.com/search/docs/appearance/structured-data/profile-page
 *  https://developers.google.com/search/docs/appearance/site-names
 *  https://developers.google.com/search/docs/appearance/structured-data/local-business */
const TYPE_RULES: Record<string, TypeRule> = {
  Person: { recommended: ['image', 'url'], recommendedAnywhere: ['name'] },
  Organization: { recommended: ['name', 'url', 'logo'] },
  WebSite: { requiredEntity: ['name', 'url'] },
  ProfilePage: { requiredEntity: ['mainEntity'] },
  Article: ARTICLE,
  BlogPosting: ARTICLE,
  NewsArticle: ARTICLE,
  Product: { requiredTopLevel: ['name', ['offers', 'review', 'aggregateRating']], recommended: ['image', 'description'] },
  BreadcrumbList: { required: ['itemListElement'] },
  FAQPage: { requiredEntity: ['mainEntity'] },
  ...Object.fromEntries(LOCAL_BUSINESS_TYPES.map((t) => [t, LOCAL_BUSINESS])),
};

const MAX_NODES = 500;
const MAX_DEPTH = 12;

const isNode = (v: unknown): v is Node => v !== null && typeof v === 'object' && !Array.isArray(v);
const listOf = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]);
const filled = (v: unknown): boolean =>
  (Array.isArray(v) ? v.some(filled) : isNode(v) ? Object.keys(v).length > 0 : typeof v === 'string' ? v.trim() !== '' : v !== undefined && v !== null);
const idOf = (n: Node): string | null => (typeof n['@id'] === 'string' && n['@id'].trim() ? n['@id'].trim() : null);

/** `@type` values without a schema.org prefix. */
function typesOf(n: Node): string[] {
  return listOf(n['@type'])
    .filter((t): t is string => typeof t === 'string')
    .map((t) => t.replace(/^(?:https?:\/\/schema\.org\/|schema:)/i, ''));
}

/** A pointer at a node described elsewhere: an `@id` and nothing but its type. */
const isReference = (n: Node): boolean =>
  idOf(n) !== null && Object.keys(n).every((k) => ['@id', '@type', '@context'].includes(k));
/** Inside another node a pointer may also carry a label. */
const isLabelledReference = (n: Node): boolean =>
  idOf(n) !== null && Object.keys(n).every((k) => ['@id', '@type', '@context', 'name', 'url'].includes(k));

/** `topLevel`: at the root of a block or in `@graph`. `entity`: that, or the
 *  `mainEntity` of such a node. */
interface Visited { node: Node; key: string | null; topLevel: boolean; entity: boolean }

/** Every object of the page's parsable blocks. */
function pageNodes(html: string): Visited[] {
  const out: Visited[] = [];
  const visit = (v: unknown, key: string | null, topLevel: boolean, entity: boolean, depth: number): void => {
    if (depth > MAX_DEPTH || out.length >= MAX_NODES) return;
    if (Array.isArray(v)) { for (const x of v) visit(x, key, topLevel, entity, depth + 1); return; }
    if (!isNode(v)) return;
    out.push({ node: v, key, topLevel, entity });
    for (const [k, child] of Object.entries(v)) {
      if (k === '@context') continue;
      visit(child, k, topLevel && k === '@graph', entity && (k === '@graph' || k === 'mainEntity'), depth + 1);
    }
  };
  for (const raw of jsonLdBlocks(html)) {
    let data: unknown;
    try { data = JSON.parse(raw); } catch { continue; } // counted as jsonLdErrors by scanHtml
    // Another vocabulary has other rules.
    if (isNode(data) && typeof data['@context'] === 'string' && !/schema\.org/i.test(data['@context'])) continue;
    visit(data, null, true, true, 0);
  }
  return out;
}

/** Missing properties of the known types on one page: `issues` for required ones
 *  (`Person missing name`), `hints` for recommended ones. Unknown types are not judged. */
export function jsonLdProperties(html: string): { issues: string[]; hints: string[] } {
  const nodes = pageNodes(html);
  // One entity can be spread over several nodes that share an `@id`.
  const byId = new Map<string, Node>();
  for (const { node } of nodes) {
    const id = idOf(node);
    if (id) byId.set(id, { ...byId.get(id), ...node });
  }
  const issues = new Set<string>();
  const hints = new Set<string>();
  const has = (n: Node, p: Prop): boolean => listOf(p).some((k) => filled(n[k as string]));
  const label = (p: Prop): string => (Array.isArray(p) ? p.join(' / ') : p);

  /** The node with what other nodes of the page say under its `@id`. */
  const wholeOf = (n: Node): Node => byId.get(idOf(n) ?? '') ?? n;

  for (const { node, topLevel, entity } of nodes) {
    if (entity ? isReference(node) : isLabelledReference(node)) continue;
    const whole = wholeOf(node);
    // `["Restaurant", "LocalBusiness"]` is one business: a rule speaks once per node.
    const types = typesOf(node).sort((a, b) => Number(b === 'LocalBusiness') - Number(a === 'LocalBusiness'));
    const applied = new Set<TypeRule>();
    for (const type of types) {
      const rule = Object.hasOwn(TYPE_RULES, type) ? TYPE_RULES[type]! : null;
      if (!rule || applied.has(rule)) continue;
      applied.add(rule);
      const required = [...(rule.required ?? []), ...(entity ? rule.requiredEntity ?? [] : []), ...(topLevel ? rule.requiredTopLevel ?? [] : [])];
      const recommended = [...(rule.recommendedAnywhere ?? []), ...(entity ? rule.recommended ?? [] : [])];
      for (const p of required) if (!has(whole, p)) issues.add(`${type} missing ${label(p)}`);
      for (const p of recommended) if (!has(whole, p)) hints.add(`${type} missing ${label(p)}`);
      if (type === 'BreadcrumbList') breadcrumbIssues(whole, wholeOf).forEach((i) => issues.add(i));
      if (type === 'FAQPage' && entity) faqIssues(whole, wholeOf).forEach((i) => issues.add(i));
      if (type === 'ProfilePage' && entity) {
        // The docs take `alternateName` when there is no `name`; a given or family name is no substitute.
        const subjects = listOf(whole.mainEntity).filter(isNode).map(wholeOf).filter((n) => !isReference(n));
        if (subjects.some((n) => filled(n) && !has(n, ['name', 'alternateName']))) issues.add('ProfilePage missing mainEntity.name');
      }
    }
  }
  return { issues: [...issues], hints: [...hints] };
}

function breadcrumbIssues(list: Node, wholeOf: (n: Node) => Node): string[] {
  const out: string[] = [];
  const crumbs = listOf(list.itemListElement).filter(isNode).map(wholeOf);
  crumbs.forEach((crumb, i) => {
    if (isReference(crumb)) return;
    const item = isNode(crumb.item) ? crumb.item : null;
    if (!filled(crumb.position)) out.push(`BreadcrumbList entry ${i + 1} missing position`);
    if (!filled(crumb.name) && !(item && filled(item.name))) out.push(`BreadcrumbList entry ${i + 1} missing name`);
    // The last entry is the page itself and may leave its URL out.
    if (i < crumbs.length - 1 && !filled(crumb.item)) out.push(`BreadcrumbList entry ${i + 1} missing item`);
  });
  return out;
}

function faqIssues(page: Node, wholeOf: (n: Node) => Node): string[] {
  const out: string[] = [];
  listOf(page.mainEntity).filter(isNode).map(wholeOf).forEach((q, i) => {
    if (isReference(q)) return;
    if (!filled(q.name)) out.push(`FAQPage question ${i + 1} missing name`);
    const answers = listOf(q.acceptedAnswer).map((a) => (isNode(a) ? wholeOf(a) : a));
    if (!answers.some(filled)) out.push(`FAQPage question ${i + 1} missing acceptedAnswer`);
    else if (answers.filter(isNode).some((a) => !isReference(a) && !filled(a.text))) out.push(`FAQPage question ${i + 1} missing acceptedAnswer.text`);
  });
  return out;
}

// ── @id across pages ─────────────────────────────────────────────────

/** Types that describe the same kind of thing: a node may be `Organization` on one
 *  page and `LocalBusiness` on another. Two types conflict only when both are listed
 *  here under different kinds. */
const KIND_OF: Record<string, string> = {
  Person: 'person',
  Organization: 'organization', LocalBusiness: 'organization', Corporation: 'organization', NewsMediaOrganization: 'organization', OnlineStore: 'organization', OnlineBusiness: 'organization',
  WebSite: 'website',
  WebPage: 'page', AboutPage: 'page', CollectionPage: 'page', ContactPage: 'page', FAQPage: 'page', ItemPage: 'page', ProfilePage: 'page', QAPage: 'page', SearchResultsPage: 'page', CheckoutPage: 'page',
  Article: 'article', BlogPosting: 'article', NewsArticle: 'article', TechArticle: 'article', Report: 'article',
  Product: 'product', ProductGroup: 'product',
  BreadcrumbList: 'breadcrumb',
  ImageObject: 'image',
};

/** Keys whose bare `@id` value names a page by its URL, not a node of a graph. */
const PAGE_POINTERS = new Set(['mainEntityOfPage', 'item']);

export interface PageIds { route: string; url: string; described: Map<string, Set<string>>; referenced: Set<string> }

/** The `@id`s of one page, resolved against its URL. */
export function pageIds(html: string, route: string, url: string): PageIds {
  const page: PageIds = { route, url, described: new Map(), referenced: new Set() };
  for (const { node, key } of pageNodes(html)) {
    const raw = idOf(node);
    if (!raw) continue;
    let id: string;
    try { id = new URL(raw, url).href; } catch { continue; }
    if (Object.keys(node).every((k) => k === '@id')) {
      if (!key || !PAGE_POINTERS.has(key)) page.referenced.add(id);
      continue;
    }
    const types = page.described.get(id) ?? page.described.set(id, new Set()).get(id)!;
    for (const t of typesOf(node)) types.add(t);
  }
  return page;
}

/** Compare the `@id`s of the audited pages. `siteHosts`: only ids on these hosts can
 *  be expected on an audited page. Undefined when there is nothing to say. */
export function jsonLdIdMap(pages: PageIds[], siteHosts: Array<string | undefined>): JsonLdIdMap | undefined {
  const bare = (h: string): string => h.toLowerCase().replace(/^www\./, '');
  const hosts = new Set([...siteHosts.filter((h): h is string => !!h), ...pages.map((p) => new URL(p.url).hostname)].map(bare));
  const pageUrls = new Set(pages.map((p) => p.url));

  const undefinedIds: JsonLdIdMap['undefined'] = [];
  for (const id of new Set(pages.flatMap((p) => [...p.referenced]))) {
    if (pageUrls.has(id) || !hosts.has(bare(new URL(id).hostname)) || pages.some((p) => p.described.has(id))) continue;
    undefinedIds.push({ id, routes: pages.filter((p) => p.referenced.has(id)).map((p) => p.route) });
  }

  const conflicts: JsonLdIdMap['conflicts'] = [];
  for (const id of new Set(pages.flatMap((p) => [...p.described.keys()]))) {
    const seen = pages
      .map((p) => ({ route: p.route, types: [...(p.described.get(id) ?? [])] }))
      .filter((s) => s.types.length > 0);
    const kinds = (types: string[]): Array<string | undefined> => types.map((t) => (Object.hasOwn(KIND_OF, t) ? KIND_OF[t] : undefined));
    const clash = seen.some((a, i) => seen.slice(i + 1).some((b) => {
      const ka = kinds(a.types);
      const kb = kinds(b.types);
      return !ka.includes(undefined) && !kb.includes(undefined) && !ka.some((k) => kb.includes(k));
    }));
    if (clash) conflicts.push({ id, seen });
  }
  return undefinedIds.length || conflicts.length ? { undefined: undefinedIds, conflicts } : undefined;
}

const conflictText = (c: JsonLdIdMap['conflicts'][number]): string =>
  `${c.id} is ${c.seen.map((s) => `${s.types.join(' + ')} on ${s.route}`).join(', ')}`;

/** Lines for the Page Audits section of the text report. */
export function jsonLdIdLines(map: JsonLdIdMap | undefined): Array<{ level: 'warn' | 'info'; text: string }> {
  return [
    ...(map?.conflicts ?? []).map((c) => ({ level: 'warn' as const, text: `JSON-LD @id: ${conflictText(c)}` })),
    ...(map?.undefined ?? []).map((u) => ({ level: 'info' as const, text: `JSON-LD @id: ${u.id} is referenced on ${u.routes.join(', ')} and defined on no audited page` })),
  ];
}

/** One finding for all conflicts: its id must not carry an `@id` URL. */
export function jsonLdIdFindings(result: ScanResult): Finding[] {
  const conflicts = result.http?.authGate ? [] : result.jsonLdIds?.conflicts ?? [];
  if (conflicts.length === 0) return [];
  const detail = conflicts.map(conflictText).join('; ');
  const routes = [...new Set(conflicts.flatMap((c) => c.seen.map((s) => s.route)))];
  return [{
    id: `seo:${result.domain}/jsonld-id-conflict`,
    scope: 'site',
    severity: 'warn',
    title: `JSON-LD @id with different types across pages: ${detail}`,
    detail,
    hint: `peep scan ${hintTarget(result)} --pages ${routes.join(',')} --only seo`,
  }];
}

/** `JSON-LD info` line of one page audit, or null. */
export function jsonLdHintLine(p: Pick<PageAudit, 'jsonLdHints'>): string | null {
  return p.jsonLdHints?.length ? `JSON-LD recommended: ${p.jsonLdHints.join(', ')}` : null;
}
