// Acceptance tests for plans/2026-11-22-scanner-accuracy.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports exist; tests then fail at runtime.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanHtml } from '../src/scanners/html.js';
import { DKIM_SELECTORS } from '../src/scanners/dns.js';
import { DNS_VERIFICATION_PATTERNS } from '../src/patterns/analytics-ids.js';
import * as whoisMod from '../src/scanners/whois.js';
import * as scanMod from '../src/commands/scan.js';
import * as cliMod from '../src/cli.js';
import type { PageAudit, SeoCheck } from '../src/types.js';

const whoisTarget = (whoisMod as unknown as { whoisTarget?: (d: string) => string }).whoisTarget;
const extractReferServer = (whoisMod as unknown as { extractReferServer?: (raw: string) => string | null }).extractReferServer;
const dnsCaaLine = (scanMod as unknown as { dnsCaaLine?: (caa: string[]) => string }).dnsCaaLine;
const pageHreflangLine = (scanMod as unknown as { pageHreflangLine?: (p: PageAudit) => string | null }).pageHreflangLine;
const commandHelp = (cliMod as unknown as { commandHelp?: (cmd: string) => string | null }).commandHelp;

const page = (over: Partial<PageAudit> = {}): PageAudit => ({
  route: '/blog/', url: 'https://example.com/blog/', statusCode: 200, ok: true, title: 't', htmlLang: 'en',
  canonicalUrl: null, isNoindex: false, hreflang: [], seoScore: 90, seoIssues: [], formEndpoints: [], ...over,
});
const hreflangWarn: SeoCheck = { name: 'Hreflang', present: false, value: null, rating: 'warning', detail: 'site is i18n (root: en, de) — this page has none' };

// ── (1) nested JSON-LD nodes ──

test('scanHtml: a Person nested under ProfilePage.mainEntity (and an author array) is its own jsonLd entry with sameAs', () => {
  const ld = {
    '@context': 'https://schema.org', '@type': 'ProfilePage', name: 'Profile',
    mainEntity: { '@type': 'Person', name: 'Jane Example', sameAs: ['https://github.example/fixture-nested', 'https://social.example/jane'] },
    author: [{ '@type': 'Person', name: 'Other Example', sameAs: 'https://social.example/other' }],
  };
  const html = `<html><head><script type="application/ld+json">${JSON.stringify(ld)}</script></head><body></body></html>`;
  const items = scanHtml(html).jsonLd;
  assert.equal(items[0].type, 'ProfilePage', 'the top-level node stays first');
  const jane = items.find((i) => i.name === 'Jane Example');
  assert.ok(jane, JSON.stringify(items));
  assert.equal(jane!.type, 'Person');
  assert.deepEqual(jane!.sameAs, ['https://github.example/fixture-nested', 'https://social.example/jane']);
  assert.deepEqual(items.find((i) => i.name === 'Other Example')?.sameAs, ['https://social.example/other']);
});

test('scanHtml: @graph documents still yield one entry per graph node', () => {
  const ld = { '@context': 'https://schema.org', '@graph': [{ '@type': 'WebSite', name: 'Site' }, { '@type': 'Organization', name: 'Org', sameAs: ['https://social.example/org'] }] };
  const items = scanHtml(`<script type="application/ld+json">${JSON.stringify(ld)}</script>`).jsonLd;
  assert.deepEqual(items.map((i) => i.type), ['WebSite', 'Organization']);
});

// ── (2) DKIM probes Zoho's zmail selector ──

test('DKIM_SELECTORS probes zmail (Zoho default) next to zoho', () => {
  assert.ok(DKIM_SELECTORS.includes('zmail'));
  assert.ok(DKIM_SELECTORS.includes('zoho'));
});

// ── (3) google-site-verification is Search Console ──

test('google-site-verification DNS token is labelled Google Search Console, not Google Workspace', () => {
  const p = DNS_VERIFICATION_PATTERNS.find((x) => x.pattern.test('google-site-verification=AAAA0000'));
  assert.equal(p?.name, 'Google Search Console');
});

// ── (4) CAA line when no CAA record exists ──

test('dnsCaaLine: records are listed; none says any CA may issue', () => {
  assert.equal(typeof dnsCaaLine, 'function', 'dnsCaaLine must be exported from src/commands/scan.ts');
  assert.equal(dnsCaaLine!(['0 issue "ca.example"']), 'CAA: 0 issue "ca.example"');
  assert.equal(dnsCaaLine!([]), 'CAA: none — any CA may issue certificates for this domain');
});

// ── (5) WHOIS on the registrable domain; refer: read from its own line ──

test('whoisTarget: subdomains query the registrable domain; an apex stays as is', () => {
  assert.equal(typeof whoisTarget, 'function', 'whoisTarget must be exported from src/scanners/whois.ts');
  assert.equal(whoisTarget!('www.example.dev'), 'example.dev');
  assert.equal(whoisTarget!('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(whoisTarget!('example.com'), 'example.com');
});

test('extractReferServer: value on the refer: line only — never the next line', () => {
  assert.equal(typeof extractReferServer, 'function', 'extractReferServer must be exported from src/scanners/whois.ts');
  assert.equal(extractReferServer!('domain: EXAMPLE\nrefer:        whois.nic.example\n\ncreated: 2000'), 'whois.nic.example');
  assert.equal(extractReferServer!('% IANA WHOIS\nrefer:\ndomain:       EXAMPLE\n'), null);
  assert.equal(extractReferServer!('refer:   \n'), null);
  assert.equal(extractReferServer!('no refer field here'), null);
});

// ── (6) --pages route block prints the hreflang hint once ──

test('pageHreflangLine: lists alternates; null when the Hreflang issue line will say it; "none" otherwise', () => {
  assert.equal(typeof pageHreflangLine, 'function', 'pageHreflangLine must be exported from src/commands/scan.ts');
  assert.equal(pageHreflangLine!(page({ hreflang: [{ lang: 'en', href: 'https://example.com/' }, { lang: 'de', href: 'https://example.com/de/' }] })), 'hreflang (2): en, de');
  assert.equal(pageHreflangLine!(page({ seoIssues: [hreflangWarn] })), null);
  assert.equal(pageHreflangLine!(page()), 'hreflang: none');
});

// ── (7) peep <command> --help ──

test('commandHelp: per-command usage + the flags block; unknown command → null', () => {
  assert.equal(typeof commandHelp, 'function', 'commandHelp must be exported from src/cli.ts');
  const check = commandHelp!('check')!;
  assert.match(check, /^Usage: peep check <domain> \[flags\]/);
  for (const flag of ['--require-seo', '--expect-hreflang', '--min-seo', '--require-email-auth', '--min-score']) assert.ok(check.includes(flag), `check help lacks ${flag}`);
  assert.match(commandHelp!('fleet')!, /^Usage: peep fleet \[domain\.\.\.\] \[flags\]/);
  assert.equal(commandHelp!('nope'), null);
});

test('parseArgs: --help is boolean and never swallows the following domain', () => {
  const r = cliMod.parseArgs(['node', 'peep', 'check', '--help', 'example.com']);
  assert.equal(r.flags.help, true);
  assert.deepEqual(r.domains, ['example.com']);
});
