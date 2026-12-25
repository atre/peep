// Acceptance tests for plans/2026-11-23-whois-email-auth.md — failing at authoring time by design.
// Do not edit these while executing the plan; the plan is done when they pass unmodified.
// Forward-compat casts keep the build green until the exports exist; tests then fail at runtime.
// No network: WHOIS text is inline, RDAP goes through the fetch + sleep seams.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as whoisMod from '../src/scanners/whois.js';
import * as utilsMod from '../src/utils.js';
import * as scanMod from '../src/commands/scan.js';
import { parseSpf, parseDmarc } from '../src/scanners/dns.js';
import { emailAuthChecks } from '../src/utils.js';
import { evaluateCheck } from '../src/commands/check.js';
import { toFindings } from '../src/findings.js';
import type { DnsResult, ScanResult, WhoisResult } from '../src/types.js';

type Mx = DnsResult['mx'];
type Sleep = (ms: number) => Promise<void>;

const parseWhois = (whoisMod as unknown as { parseWhois?: (raw: string) => Omit<WhoisResult, 'raw'> }).parseWhois;
const rdapRetryDelayMs = (whoisMod as unknown as { rdapRetryDelayMs?: (retryAfter: string | null) => number }).rdapRetryDelayMs;
// queryRdap gains a 4th parameter (the sleep seam); the cast keeps this file compiling before it exists.
const queryRdap = whoisMod.queryRdap as unknown as (baseUrl: string, domain: string, fetchImpl: typeof fetch, sleepImpl: Sleep) => Promise<WhoisResult>;
const sendsNoMail = (utilsMod as unknown as { sendsNoMail?: (dns: Pick<DnsResult, 'mx' | 'spf'>) => boolean }).sendsNoMail;
const dmarcFixSuggestion = utilsMod.dmarcFixSuggestion;
const dnsMxLine = (scanMod as unknown as { dnsMxLine?: (mx: Mx) => string }).dnsMxLine;
const whoisDnssecLine = (scanMod as unknown as { whoisDnssecLine?: (dnssec: string, nameservers: string[]) => { text: string; warn: boolean } }).whoisDnssecLine;

function dns(over: Partial<DnsResult> = {}): DnsResult {
  return {
    a: [], aaaa: [], mx: [], txt: [], ns: [], cname: [],
    googleVerification: null, microsoftVerification: null, facebookVerification: null,
    spf: null, dmarc: null, caa: [], dkim: [],
    ...over,
  };
}
function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain: 'example.com', url: 'https://example.com', timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: { score: 80, headers: [], formProviders: [] }, seo: null, tech: null, errors: [],
    ...over,
  };
}
const MX: Mx = [{ exchange: 'mx1.a.example', priority: 10 }];
const gate = { clusterOverride: null, securityThreshold: 50, requireSecurityTxt: false, expectNoindex: false, requireEmailAuth: true };
const ratings = (d: DnsResult) => emailAuthChecks(d)!.map((ch) => [ch.name, ch.rating]);

// ── (1) WHOIS fields are read from their own line ──

test('parseWhois: an empty Registrant Organization is null, never the next line', () => {
  assert.equal(typeof parseWhois, 'function', 'parseWhois must be exported from src/scanners/whois.ts');
  const raw = [
    'Domain Name: EXAMPLE.COM',
    'Registrar: Example Registrar, Inc.',
    'Creation Date: 2026-11-21T10:00:00Z',
    'Registrant Organization: ',
    'Registrant Street: DATA REDACTED',
    'Registrant Country: US',
    'DNSSEC: unsigned',
    '',
  ].join('\n');
  const r = parseWhois!(raw);
  assert.equal(r.registrantOrg, null);
  assert.equal(r.registrantCountry, 'US');
  assert.equal(r.registrar, 'Example Registrar, Inc.');
  assert.equal(r.dnssec, 'unsigned');
});

test('parseWhois: every empty field yields null / [] — LF and CRLF, with and without a trailing space', () => {
  assert.equal(typeof parseWhois, 'function', 'parseWhois must be exported from src/scanners/whois.ts');
  const labels = [
    'Registrar:', 'Creation Date:', 'Updated Date:', 'Registry Expiry Date:',
    'Name Server:', 'Registrant Organization:', 'Registrant Country:', 'DNSSEC:',
  ];
  for (const eol of ['\n', '\r\n']) {
    for (const pad of ['', ' ', ' \t']) {
      // Each empty label is followed by a filler line that must never be captured.
      const raw = labels.map((l) => `${l}${pad}${eol}Registry Domain ID: FILLER-1${eol}`).join('');
      const r = parseWhois!(raw);
      const where = `eol=${JSON.stringify(eol)} pad=${JSON.stringify(pad)}`;
      assert.equal(r.registrar, null, `registrar ${where}`);
      assert.equal(r.createdDate, null, `createdDate ${where}`);
      assert.equal(r.updatedDate, null, `updatedDate ${where}`);
      assert.equal(r.expiryDate, null, `expiryDate ${where}`);
      assert.deepEqual(r.nameservers, [], `nameservers ${where}`);
      assert.equal(r.registrantOrg, null, `registrantOrg ${where}`);
      assert.equal(r.registrantCountry, null, `registrantCountry ${where}`);
      assert.equal(r.dnssec, null, `dnssec ${where}`);
    }
  }
});

test('parseWhois: a filled answer parses as before — indented labels, CRLF, prefixed labels, deduped name servers', () => {
  assert.equal(typeof parseWhois, 'function', 'parseWhois must be exported from src/scanners/whois.ts');
  const raw = [
    '   Domain Name: EXAMPLE.COM',
    '   Updated Date: 2026-11-22T08:00:00Z',
    '   Creation Date: 2026-11-21T10:00:00Z',
    '   Registry Expiry Date: 2027-11-21T10:00:00Z',
    '   Registrar: Example Registrar, Inc.  ',
    '   Name Server: NS1.A.EXAMPLE',
    '   Name Server: NS2.A.EXAMPLE',
    '   Name Server: ns1.a.example',
    '   Registrant Organization: Example Org',
    '   Registrant Country: UA',
    '   DNSSEC: signedDelegation',
    '',
  ].join('\r\n');
  assert.deepEqual(parseWhois!(raw), {
    registrar: 'Example Registrar, Inc.',
    createdDate: '2026-11-21T10:00:00Z',
    updatedDate: '2026-11-22T08:00:00Z',
    expiryDate: '2027-11-21T10:00:00Z',
    nameservers: ['ns1.a.example', 'ns2.a.example'],
    registrantOrg: 'Example Org',
    registrantState: null,
    registrantCountry: 'UA',
    dnssec: 'signedDelegation',
  });
  // Labels that only exist with a prefix keep matching, and an empty first occurrence does not hide a later filled one.
  const prefixed = parseWhois!('Registrar: \nSponsoring Registrar: Example Sponsor\nRegistrar Registration Expiration Date: 2027-01-02T00:00:00Z\n');
  assert.equal(prefixed.registrar, 'Example Sponsor');
  assert.equal(prefixed.expiryDate, '2027-01-02T00:00:00Z');
});

// ── (2) RDAP 429 gets one retry ──

const rdapRecord = JSON.stringify({
  entities: [{ roles: ['registrar'], handle: '376', vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar']]] }],
  events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }],
});
/** Answers each call with the next queued response; the last one repeats. */
function rdapSeams(responses: Array<() => Response>): { calls: number; sleeps: number[]; fetchImpl: typeof fetch; sleepImpl: Sleep } {
  const state = {
    calls: 0,
    sleeps: [] as number[],
    fetchImpl: (async () => responses[Math.min(state.calls++, responses.length - 1)]()) as typeof fetch,
    sleepImpl: (async (ms: number) => { state.sleeps.push(ms); }) as Sleep,
  };
  return state;
}
const ok = () => new Response(rdapRecord, { status: 200, headers: { 'content-type': 'application/rdap+json' } });
const tooMany = (retryAfter?: string) => () => new Response('rate limited', { status: 429, headers: retryAfter === undefined ? {} : { 'retry-after': retryAfter } });

test('rdapRetryDelayMs: Retry-After in seconds, capped at 5 s; 2 s when absent or not a whole number', () => {
  assert.equal(typeof rdapRetryDelayMs, 'function', 'rdapRetryDelayMs must be exported from src/scanners/whois.ts');
  assert.equal(rdapRetryDelayMs!('3'), 3000);
  assert.equal(rdapRetryDelayMs!(' 4 '), 4000);
  assert.equal(rdapRetryDelayMs!('0'), 0);
  assert.equal(rdapRetryDelayMs!('120'), 5000);
  assert.equal(rdapRetryDelayMs!(null), 2000);
  assert.equal(rdapRetryDelayMs!(''), 2000);
  assert.equal(rdapRetryDelayMs!('Wed, 21 Oct 2026 07:28:00 GMT'), 2000);
  assert.equal(rdapRetryDelayMs!('1.5'), 2000);
});

test('queryRdap: a 429 is retried once after the Retry-After wait, and the second answer is used', async () => {
  const s = rdapSeams([tooMany('3'), ok]);
  const r = await queryRdap('https://rdap.invalid/domain/', 'example.com', s.fetchImpl, s.sleepImpl);
  assert.equal(r.registrar, 'Example Registrar');
  assert.equal(s.calls, 2);
  assert.deepEqual(s.sleeps, [3000]);
});

test('queryRdap: a second 429 fails with the status after exactly one retry', async () => {
  const s = rdapSeams([tooMany()]);
  await assert.rejects(queryRdap('https://rdap.invalid/domain/', 'example.com', s.fetchImpl, s.sleepImpl), /RDAP query failed: 429/);
  assert.equal(s.calls, 2, 'one retry, not zero and not two');
  assert.deepEqual(s.sleeps, [2000]);
});

test('queryRdap regression guard: a 403 is not retried and nothing sleeps (passes at HEAD)', async () => {
  const s = rdapSeams([() => new Response('forbidden', { status: 403 })]);
  await assert.rejects(queryRdap('https://rdap.invalid/domain/', 'example.com', s.fetchImpl, s.sleepImpl), /RDAP query failed: 403/);
  assert.equal(s.calls, 1);
  assert.deepEqual(s.sleeps, []);
});

// ── (3) a domain with no MX gets no-mail advice, and no DKIM warn ──

test('sendsNoMail: true with no mail exchange and no SPF sender; a null MX counts as no exchange', () => {
  assert.equal(typeof sendsNoMail, 'function', 'sendsNoMail must be exported from src/utils.ts');
  assert.equal(sendsNoMail!(dns()), true);
  assert.equal(sendsNoMail!(dns({ spf: parseSpf('v=spf1 -all') })), true);
  assert.equal(sendsNoMail!(dns({ mx: [{ exchange: '', priority: 0 }] })), true, 'null MX as node:dns returns it');
  assert.equal(sendsNoMail!(dns({ mx: [{ exchange: '.', priority: 0 }] })), true, 'null MX written with the root dot');
  assert.equal(sendsNoMail!(dns({ mx: MX })), false);
  assert.equal(sendsNoMail!(dns({ spf: parseSpf('v=spf1 include:_spf.a.example -all') })), false);
  assert.equal(sendsNoMail!(dns({ spf: parseSpf('v=spf1 mx -all') })), false);
  assert.equal(sendsNoMail!(dns({ spf: parseSpf('v=spf1 ~all') })), false);
});

test('emailAuthChecks: no MX, no SPF, no DMARC → SPF and DMARC stay missing (crit), DKIM is info and no finding', () => {
  const d = dns();
  assert.deepEqual(ratings(d), [['SPF', 'missing'], ['DMARC', 'missing'], ['DKIM', 'info']]);
  const dkim = emailAuthChecks(d)!.find((ch) => ch.name === 'DKIM')!;
  assert.equal(dkim.detail, 'no MX and no SPF sender — nothing indicates this host sends mail, DKIM not expected');
  const email = toFindings(scan({ dns: d })).filter((f) => f.id.startsWith('email:'));
  assert.deepEqual(email.map((f) => [f.id, f.severity]), [['email:example.com/spf', 'crit'], ['email:example.com/dmarc', 'crit']]);
  // SPF "-all" with a DMARC weaker than reject is not the null-sender rule, but with no MX it is still a no-mail host.
  assert.deepEqual(ratings(dns({ spf: parseSpf('v=spf1 -all'), dmarc: parseDmarc('v=DMARC1; p=quarantine') })), [['SPF', 'good'], ['DMARC', 'good'], ['DKIM', 'info']]);
});

const ORG = { domain: 'a.example', record: parseDmarc('v=DMARC1; p=reject; sp=quarantine') };

test('emailAuthChecks: no-MX subdomain with no records of its own under an enforcing org DMARC → DKIM info, no email finding', () => {
  // The field case: `www.` publishes nothing, the org policy quarantines spoofed mail — nothing to list as "spoofable".
  const bare = dns({ dmarcOrg: ORG });
  assert.deepEqual(ratings(bare), [['SPF', 'info'], ['DMARC', 'info'], ['DKIM', 'info']]);
  assert.deepEqual(toFindings(scan({ domain: 'www.a.example', url: 'https://www.a.example', dns: bare })).filter((f) => f.id.startsWith('email:')), []);
});

test('emailAuthChecks regression guard: a host with an MX, or one that lists SPF senders, keeps the DKIM warning (passes at HEAD)', () => {
  assert.deepEqual(ratings(dns({ mx: MX })), [['SPF', 'missing'], ['DMARC', 'missing'], ['DKIM', 'warning']]);
  assert.deepEqual(ratings(dns({ mx: MX, spf: parseSpf('v=spf1 -all'), dmarc: parseDmarc('v=DMARC1; p=quarantine') })), [['SPF', 'good'], ['DMARC', 'good'], ['DKIM', 'warning']]);
  assert.deepEqual(ratings(dns({ spf: parseSpf('v=spf1 include:_spf.a.example -all'), dmarc: parseDmarc('v=DMARC1; p=reject') })), [['SPF', 'good'], ['DMARC', 'good'], ['DKIM', 'warning']]);
  // A no-MX subdomain that lists SPF senders does send mail: same verdict as the apex in the line above.
  assert.deepEqual(ratings(dns({ spf: parseSpf('v=spf1 include:_spf.a.example -all'), dmarcOrg: ORG })), [['SPF', 'good'], ['DMARC', 'info'], ['DKIM', 'warning']]);
});

const NULL_SENDER_FIX = '→ fix: no MX and no SPF sender — publish the null-sender set: _dmarc TXT "v=DMARC1; p=reject;" · TXT "v=spf1 -all" · MX "0 ."';

test('dmarcFixSuggestion: no MX and no SPF sender → the null-sender set, with no rua mailbox', () => {
  const s = scan({ dns: dns() });
  assert.equal(dmarcFixSuggestion('example.com', s), NULL_SENDER_FIX);
  const r = evaluateCheck('example.com', s, {}, gate);
  assert.equal(r.failures.length, 2, 'SPF missing and DMARC missing both still fail the gate');
  assert.match(r.failures[0], /^SPF missing/);
  assert.equal(r.failures[1].startsWith('DMARC missing'), true);
  assert.equal(r.failures[1].endsWith(NULL_SENDER_FIX), true, r.failures[1]);
  assert.doesNotMatch(r.failures[1], /rua=|postmaster/);
});

test('dmarcFixSuggestion: no guessed postmaster@ without an MX; a known address and an MX-backed guess stay', () => {
  // No MX, but the host lists SPF senders: it does send, so the record to set is the usual one — without a made-up mailbox.
  const sender = parseSpf('v=spf1 include:_spf.a.example ~all');
  assert.equal(dmarcFixSuggestion('example.com', scan({ dns: dns({ spf: sender }) })), '→ fix: set _dmarc TXT "v=DMARC1; p=quarantine"');
  // No MX, weak record with a real report address: the address is kept.
  assert.equal(
    dmarcFixSuggestion('example.com', scan({ dns: dns({ spf: sender, dmarc: parseDmarc('v=DMARC1; p=none; rua=mailto:ops@b.example') }) })),
    '→ fix: set _dmarc TXT "v=DMARC1; p=quarantine; rua=mailto:ops@b.example"',
  );
  // No MX, weak record, no address known anywhere: no rua tag.
  assert.equal(
    dmarcFixSuggestion('example.com', scan({ dns: dns({ spf: sender, dmarc: parseDmarc('v=DMARC1; p=reject; pct=50') }) })),
    '→ fix: set _dmarc TXT "v=DMARC1; p=reject; pct=100"',
  );
  // With an MX the per-domain placeholder is unchanged.
  assert.equal(
    dmarcFixSuggestion('example.com', scan({ dns: dns({ mx: MX }) })),
    '→ fix: set _dmarc TXT "v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com"',
  );
});

test('dnsMxLine: exchanges with priority; no record and a null MX are said in words', () => {
  assert.equal(typeof dnsMxLine, 'function', 'dnsMxLine must be exported from src/commands/scan.ts');
  assert.equal(dnsMxLine!([{ exchange: 'mx1.a.example', priority: 10 }, { exchange: 'mx2.a.example', priority: 20 }]), 'MX: mx1.a.example (10), mx2.a.example (20)');
  assert.equal(dnsMxLine!([]), 'MX: none');
  assert.equal(dnsMxLine!([{ exchange: '', priority: 0 }]), 'MX: null MX (0 .) — accepts no mail');
  assert.equal(dnsMxLine!([{ exchange: '.', priority: 0 }]), 'MX: null MX (0 .) — accepts no mail');
});

// ── (4) DNSSEC line states what the registry says ──

test('whoisDnssecLine: unsigned on a one-click DNS host names the registry state and both causes', () => {
  assert.equal(typeof whoisDnssecLine, 'function', 'whoisDnssecLine must be exported from src/commands/scan.ts');
  const line = whoisDnssecLine!('unsigned', ['ns1.ns.cloudflare.com', 'ns2.ns.cloudflare.com']);
  assert.deepEqual(line, {
    text: 'DNSSEC: unsigned at the registry — if DNSSEC is already on at Cloudflare, the DS record has not reached the registry; if it is off, Cloudflare enables it in one click',
    warn: true,
  });
  assert.doesNotMatch(line.text, /supports one-click DNSSEC; enabling it/);
  // No known one-click host: the same warning without the provider hint. A signed zone: the plain fact.
  assert.deepEqual(whoisDnssecLine!('unsigned', ['ns-1.awsdns-01.org']), {
    text: 'DNSSEC: unsigned at the registry — either DNSSEC is off at the DNS host, or its DS record has not reached the registry',
    warn: true,
  });
  assert.deepEqual(whoisDnssecLine!('signedDelegation', ['ns1.ns.cloudflare.com']), { text: 'DNSSEC: signedDelegation', warn: false });
});
