// Acceptance tests for plans/2026-11-23-diff-opsec-fields.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Casts keep the build green until the `opsec_change` type and `compared.skipped` exist; tests then fail at runtime.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildDiff, cmdDiff } from '../src/commands/diff.js';
import type { AssetResult, DiffReport, DnsResult, HtmlResult, PageAudit, ScanResult, TlsResult, WhoisResult } from '../src/types.js';

// ── fixtures ─────────────────────────────────────────────────────────

const D = 'a.example';

function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain: D, url: `https://${D}`, timestamp: '2026-01-01T00:00:00.000Z', duration: 1, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: null, seo: null, tech: null, errors: [],
    ...over,
  };
}
const html = (over: Record<string, unknown> = {}): HtmlResult => ({
  title: 'Home', metaGenerator: null, metaViewport: null, metaRating: null, metaDescription: null, metaRobots: null,
  ogTags: {}, twitterCards: {}, canonicalUrl: `https://${D}/`, scriptSources: [], stylesheetSources: [], htmlLang: 'en',
  headStructureHash: 'h', bodyStructureHash: 'b', inlineScriptHashes: [], inlineStyleHashes: [], comments: [],
  jsonLd: [], formEndpoints: [], emails: [],
  ...over,
} as unknown as HtmlResult);
// No `spf` / `dmarc` keys by default: email auth is then not compared, so field counts stay exact.
const dns = (over: Record<string, unknown> = {}): DnsResult => ({
  a: [], aaaa: [], mx: [], txt: [], ns: [], cname: [],
  googleVerification: null, microsoftVerification: null, facebookVerification: null, caa: [],
  ...over,
} as unknown as DnsResult);
const tls = (over: Record<string, unknown> = {}): TlsResult => ({
  issuer: 'CN=CA One', subject: `CN=${D}`, validFrom: '', validTo: '', serialNumber: '01', san: [D],
  protocol: 'TLSv1.3', cipher: 'x', fingerprint: 'f', daysUntilExpiry: 80,
  ...over,
} as unknown as TlsResult);
const whois = (over: Record<string, unknown> = {}): WhoisResult => ({
  registrar: 'Registrar One', createdDate: null, updatedDate: null, expiryDate: null, nameservers: [],
  registrantOrg: null, registrantCountry: null, dnssec: 'signed', raw: '',
  ...over,
} as unknown as WhoisResult);
const assets = (over: Record<string, unknown> = {}): AssetResult => ({
  faviconHash: 'aaaaaaaaaaaa', faviconUrl: `https://${D}/favicon.svg`, cssHashes: [], jsHashes: [],
  fontFamilies: [], fontSources: [], imageCount: 0, ogImages: [],
  ...over,
} as unknown as AssetResult);
const page = (route: string, over: Partial<PageAudit> = {}): PageAudit => ({
  route, url: `https://${D}${route}`, statusCode: 200, ok: true, title: 't', htmlLang: 'en',
  canonicalUrl: null, isNoindex: false, hreflang: [], seoScore: 90, seoIssues: [], formEndpoints: [], ...over,
});
const person = (sameAs: string[], type: string | null = 'Person') => ({ type, name: null, url: null, sameAs });
const dmarcRecord = { raw: 'v=DMARC1; p=none', policy: 'none', subdomainPolicy: null, rua: [], ruf: [], pct: null };

const diff = (a: ScanResult, b: ScanResult): DiffReport => buildDiff({ scans: [a] }, { scans: [b] }, 'a.json', 'b.json');
const details = (r: DiffReport): string[] => r.changes.map((ch) => ch.detail);
const typeOf = (r: DiffReport, detail: string): string | undefined => r.changes.find((ch) => ch.detail === detail)?.type as string | undefined;
const skippedOf = (r: DiffReport): string[] | undefined => (r.compared as { skipped?: string[] } | undefined)?.skipped;

// ── harness for the text / JSON output of `peep diff` ────────────────

class ExitSignal extends Error { constructor(readonly code: number) { super(`exit ${code}`); } }

/** Write the two snapshots to a temp dir, run cmdDiff in-process, return its stdout without colour codes. */
async function runDiff(a: unknown, b: unknown, flags: Record<string, string | boolean> = {}): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'peep-diff-'));
  const fileA = join(dir, 'a.json');
  const fileB = join(dir, 'b.json');
  writeFileSync(fileA, JSON.stringify(a));
  writeFileSync(fileB, JSON.stringify(b));
  const origExit = process.exit;
  const origLog = console.log;
  const origErr = console.error;
  let out = '';
  process.exit = ((code?: number) => { throw new ExitSignal(code ?? 0); }) as typeof process.exit;
  console.log = (...args: unknown[]) => { out += `${args.join(' ')}\n`; };
  console.error = () => {};
  try { await cmdDiff(fileA, fileB, flags); }
  finally { process.exit = origExit; console.log = origLog; console.error = origErr; rmSync(dir, { recursive: true, force: true }); }
  return out.replace(/\x1b\[[0-9;]*m/g, '');
}

// ── (1) the OPSEC fields are compared ────────────────────────────────

test('JSON-LD sameAs: a profile URL dropped and one added are both reported', () => {
  const before = scan({ html: html({ jsonLd: [person([]), person(['https://social.example/u1', 'https://social.example/u2', 'https://code.example/u'])] }) });
  const after = scan({ html: html({ jsonLd: [person([]), person(['https://social.example/u1', 'https://video.example/u'])] }) });
  const r = diff(before, after);
  const d = details(r);
  assert.ok(d.includes('a.example: new JSON-LD sameAs: https://video.example/u'), JSON.stringify(d));
  assert.ok(d.includes('a.example: removed JSON-LD sameAs: https://social.example/u2'), JSON.stringify(d));
  assert.ok(d.includes('a.example: removed JSON-LD sameAs: https://code.example/u'), JSON.stringify(d));
  assert.equal(d.filter((x) => x.includes('JSON-LD')).length, 3, 'the unchanged profile and the unchanged type are not listed');
  assert.equal(typeOf(r, 'a.example: new JSON-LD sameAs: https://video.example/u'), 'opsec_change');
  assert.deepEqual(r.summary, { added: 1, removed: 2, changed: 0 });
});

test('JSON-LD type: a changed @type is one new and one removed type', () => {
  const before = scan({ html: html({ jsonLd: [person([], 'ProfilePage'), person([])] }) });
  const after = scan({ html: html({ jsonLd: [person([], 'WebPage'), person([])] }) });
  const d = details(diff(before, after));
  assert.deepEqual([...d].sort(), ['a.example: new JSON-LD type: WebPage', 'a.example: removed JSON-LD type: ProfilePage']);
});

test('a newly exposed email address and a removed form endpoint are reported', () => {
  const before = scan({ html: html({ emails: [], formEndpoints: ['https://forms.example/f/abc'] }) });
  const after = scan({ html: html({ emails: ['info@a.example'], formEndpoints: [] }) });
  const r = diff(before, after);
  assert.deepEqual([...details(r)].sort(), ['a.example: new exposed email: info@a.example', 'a.example: removed form endpoint: https://forms.example/f/abc']);
  assert.ok(r.changes.every((ch) => (ch.type as string) === 'opsec_change' && ch.domain === D));
});

test('exposedIdentifiers: compared by kind and value — a new source for the same value is not a change', () => {
  const before = scan({ exposedIdentifiers: [{ kind: 'email', value: 'x@a.example', source: 'DNS DMARC rua' }] });
  const after = scan({ exposedIdentifiers: [{ kind: 'email', value: 'x@a.example', source: 'page' }, { kind: 'email', value: 'y@a.example', source: 'page' }] });
  assert.deepEqual(details(diff(before, after)), ['a.example: new exposed identifier: email y@a.example']);
  assert.deepEqual(details(diff(before, scan({ exposedIdentifiers: [] }))), ['a.example: removed exposed identifier: email x@a.example']);
});

test('root canonical URL change is a page change, in the per-route wording', () => {
  const r = diff(scan({ html: html() }), scan({ html: html({ canonicalUrl: 'https://b.example/' }) }));
  assert.deepEqual(details(r), ['a.example: canonical https://a.example/ → https://b.example/']);
  assert.equal(r.changes[0].type, 'page_change');
  assert.deepEqual(details(diff(scan({ html: html() }), scan({ html: html({ canonicalUrl: null }) }))), ['a.example: canonical https://a.example/ → (none)']);
});

test('favicon hash change is reported, null reads as (none)', () => {
  assert.deepEqual(details(diff(scan({ assets: assets() }), scan({ assets: assets({ faviconHash: 'bbbbbbbbbbbb' }) }))), ['a.example: favicon hash aaaaaaaaaaaa → bbbbbbbbbbbb']);
  assert.deepEqual(details(diff(scan({ assets: assets({ faviconHash: null }) }), scan({ assets: assets() }))), ['a.example: favicon hash (none) → aaaaaaaaaaaa']);
});

test('DNS: a new CAA record and a DNSSEC state change are reported; signedDelegation and signed are one state', () => {
  const r = diff(
    scan({ dns: dns(), whois: whois({ dnssec: 'signedDelegation' }) }),
    scan({ dns: dns({ caa: ['issue ca.example'] }), whois: whois({ dnssec: 'unsigned' }) }),
  );
  assert.deepEqual([...details(r)].sort(), ['a.example: DNSSEC signed → unsigned', 'a.example: new CAA record: issue ca.example']);
  assert.deepEqual(details(diff(scan({ whois: whois({ dnssec: 'signedDelegation' }) }), scan({ whois: whois({ dnssec: 'signed' }) }))), []);
});

test('WHOIS registrant, TLS issuer and TLS SAN changes are reported', () => {
  const r = diff(
    scan({ whois: whois(), tls: tls() }),
    scan({ whois: whois({ registrantOrg: 'Example Org' }), tls: tls({ issuer: 'CN=CA Two', san: [D, 'www.a.example'] }) }),
  );
  assert.deepEqual([...details(r)].sort(), [
    'a.example: TLS issuer CN=CA One → CN=CA Two',
    'a.example: WHOIS registrant (none) → Example Org',
    'a.example: new TLS SAN: www.a.example',
  ]);
});

test('a field one snapshot does not carry is not compared; an empty one is', () => {
  // Absent: a baseline written before the keys existed, and whole scanner sections missing.
  const old = scan({ html: html({ emails: undefined, formEndpoints: undefined, jsonLd: undefined }), dns: dns({ caa: undefined }) });
  const now = scan({
    html: html({ emails: ['info@a.example'], formEndpoints: ['https://forms.example/f/1'], jsonLd: [person(['https://social.example/u1'])] }),
    dns: dns({ caa: ['issue ca.example'] }), tls: tls(), whois: whois(), assets: assets(),
    exposedIdentifiers: [{ kind: 'email', value: 'info@a.example', source: 'page' }],
  });
  assert.deepEqual(details(diff(old, now)), [], 'absent before must not read as added');
  assert.deepEqual(details(diff(now, old)), [], 'absent after must not read as removed');
  // Empty: both snapshots carry the key, one side is empty → compared.
  const empty = scan({ html: html(), dns: dns(), exposedIdentifiers: [] });
  assert.deepEqual([...details(diff(empty, now))].sort(), [
    'a.example: new CAA record: issue ca.example',
    'a.example: new JSON-LD sameAs: https://social.example/u1',
    'a.example: new JSON-LD type: Person',
    'a.example: new exposed email: info@a.example',
    'a.example: new exposed identifier: email info@a.example',
    'a.example: new form endpoint: https://forms.example/f/1',
  ]);
});

test('identical snapshots diff clean, and compared.fields counts each new field once', () => {
  const full = () => scan({ html: html({ jsonLd: [person(['https://social.example/u1'])] }), dns: dns(), tls: tls(), whois: whois(), assets: assets(), exposedIdentifiers: [] });
  const r = diff(full(), full());
  assert.deepEqual(details(r), []);
  const bare = diff(scan(), scan());
  // The root title (compared since 0.6.1) plus twelve new fields: canonical, JSON-LD type, JSON-LD sameAs,
  // exposed email, form endpoint, exposed identifier, favicon hash, CAA, DNSSEC, WHOIS registrant, TLS issuer, TLS SAN.
  // 0.8.0 compares 18 more fields of these sections (html 6, dns 5, whois 3, assets 4): 13 + 18 = 31.
  // 0.9.0 adds the WHOIS registrant country: 32.
  assert.equal(r.compared!.fields - bare.compared!.fields, 32);
  assert.deepEqual(skippedOf(r), []);
});

// ── (2) an unexpected shape is skipped with a note ───────────────────

test('dns.dmarc as a string is skipped with a note instead of crashing; the other fields are still compared', () => {
  const before = scan({ dns: dns({ spf: null, dmarc: dmarcRecord }), html: html() });
  const after = scan({ dns: dns({ spf: null, dmarc: 'v=DMARC1; p=none' }), html: html({ title: 'Changed' }) });
  let r: DiffReport | undefined;
  assert.doesNotThrow(() => { r = diff(before, after); });
  assert.deepEqual(skippedOf(r!), ['a.example: dns.dmarc']);
  assert.deepEqual(details(r!), ['a.example: title "Home" → "Changed"']);
});

test('a list field that is not a list is skipped with a note naming it', () => {
  const before = scan({ html: html({ emails: ['info@a.example'], formEndpoints: ['https://forms.example/f/1'] }) });
  const after = scan({ html: html({ emails: 'info@a.example', formEndpoints: [], jsonLd: { type: 'Person' } }) });
  const r = diff(before, after);
  assert.deepEqual([...(skippedOf(r) ?? [])].sort(), ['a.example: html.emails', 'a.example: html.jsonLd']);
  assert.deepEqual(details(r), ['a.example: removed form endpoint: https://forms.example/f/1']);
});

// ── (3) the summary counts routes as added / removed ─────────────────

test('summary: a removed route counts as removed, an added route as added; both stay page_change entries', () => {
  const two = scan({ pageAudits: [page('/'), page('/cv/')] });
  const one = scan({ pageAudits: [page('/')] });
  const dropped = diff(two, one);
  assert.deepEqual(details(dropped), ['a.example/cv/: route removed']);
  assert.deepEqual(dropped.summary, { added: 0, removed: 1, changed: 0 });
  const grown = diff(one, scan({ pageAudits: [page('/', { title: 'New' }), page('/cv/')] }));
  assert.deepEqual(grown.summary, { added: 1, removed: 0, changed: 1 });
  assert.ok([...dropped.changes, ...grown.changes].every((ch) => ch.type === 'page_change'));
});

// ── text and JSON output, across the envelope shapes ─────────────────

test('peep diff text (single report vs { results, findings }): summary line counts the removed route, the skipped field is named', async () => {
  const a = scan({ dns: dns({ spf: null, dmarc: dmarcRecord }), pageAudits: [page('/'), page('/cv/')] });
  const b = { results: [scan({ dns: dns({ spf: null, dmarc: 'v=DMARC1; p=none' }), pageAudits: [page('/')] })], findings: [] };
  const out = await runDiff(a, b);
  assert.match(out, /1 change\(s\): \+0 added, -1 removed, ~0 changed/);
  assert.ok(out.includes('a.example/cv/: route removed'), out);
  assert.ok(out.includes('skipped: a.example: dns.dmarc (unexpected shape)'), out);
  assert.doesNotMatch(out, /No differences/);
});

test('peep diff text (fleet envelope vs report file): an OPSEC change is listed under Other Changes', async () => {
  const a = { results: [scan({ html: html({ jsonLd: [person(['https://social.example/u1', 'https://social.example/u2'])] }) })], check: { results: [], rollup: [] }, findings: [] };
  const b = {
    scans: [scan({ html: html({ jsonLd: [person(['https://social.example/u1'])] }) })],
    correlation: { timestamp: 't', domains: [D], findings: [], score: 100, matrix: {}, summary: { critical: 0, high: 0, medium: 0, low: 0 } },
  };
  const out = await runDiff(a, b);
  assert.match(out, /1 change\(s\): \+0 added, -1 removed, ~0 changed/);
  assert.match(out, /Other Changes \(1\)/);
  assert.ok(out.includes('a.example: removed JSON-LD sameAs: https://social.example/u2'), out);
});

test('peep diff: a clean diff with a skipped field does not say "No differences found."; -j carries compared.skipped', async () => {
  const a = scan({ dns: dns({ spf: null, dmarc: dmarcRecord }) });
  const b = scan({ dns: dns({ spf: null, dmarc: 'v=DMARC1; p=none' }) });
  const out = await runDiff(a, b);
  assert.ok(out.includes('skipped: a.example: dns.dmarc (unexpected shape)'), out);
  assert.ok(out.includes('No differences in the compared fields — 1 field(s) skipped.'), out);
  assert.doesNotMatch(out, /No differences found\./);
  const json = JSON.parse(await runDiff(a, b, { format: 'json' })) as DiffReport;
  assert.deepEqual(skippedOf(json), ['a.example: dns.dmarc']);
  assert.equal(json.changes.length, 0);
  // Guard: nothing skipped → the old line stays.
  assert.match(await runDiff(a, a), /No differences found\./);
});
