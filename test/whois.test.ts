import { test } from 'node:test';
import assert from 'node:assert/strict';
import { whoisStatusLine } from '../src/commands/scan.js';
import { queryRdap, withExpiresIn } from '../src/scanners/whois.js';
import type { ScanResult, WhoisResult } from '../src/types.js';

function whois(over: Partial<WhoisResult> = {}): WhoisResult {
  return { registrar: null, createdDate: null, updatedDate: null, expiryDate: null, nameservers: [], registrantOrg: null, registrantCountry: null, dnssec: null, raw: '', ...over };
}

function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    domain: 'example.com',
    url: 'https://example.com',
    timestamp: new Date().toISOString(),
    duration: 100,
    isNoindex: false,
    dns: null,
    http: null,
    tls: null,
    whois: null,
    html: null,
    analytics: null,
    assets: null,
    robots: null,
    content: null,
    security: null,
    seo: null,
    tech: null,
    errors: [],
    ...over,
  };
}

test('whois scanner failed and was explicitly selected → status line with reason', () => {
  const line = whoisStatusLine(
    scan({ whois: null, errors: [{ scanner: 'whois', error: 'unavailable: whois binary not found; RDAP 404' }] }),
    ['whois'],
  );
  assert.equal(line, 'WHOIS: unavailable (unavailable: whois binary not found; RDAP 404)');
});

test('whois not selected via --only → no status line', () => {
  const line = whoisStatusLine(scan({ whois: null }), ['dns']);
  assert.equal(line, null);
});

test('whois populated with real data → no status line', () => {
  const line = whoisStatusLine(scan({
    whois: { registrar: 'Example Registrar', createdDate: '2020-01-01', updatedDate: null, expiryDate: null, nameservers: [], registrantOrg: null, registrantCountry: null, dnssec: null, raw: '' },
  }));
  assert.equal(line, null);
});

// ── withExpiresIn ──

test('withExpiresIn: no expiryDate → expiresIn null', () => {
  assert.equal(withExpiresIn(whois()).expiresIn, null);
});

test('withExpiresIn: unparseable expiryDate → expiresIn null', () => {
  assert.equal(withExpiresIn(whois({ expiryDate: 'not-a-date' })).expiresIn, null);
});

test('withExpiresIn: future date → positive day count', () => {
  const future = new Date(Date.now() + 10 * 86_400_000).toISOString();
  const r = withExpiresIn(whois({ expiryDate: future }));
  assert.ok(r.expiresIn != null && r.expiresIn >= 9 && r.expiresIn <= 10, `expected ~10, got ${r.expiresIn}`);
});

test('withExpiresIn: past date → negative day count (expired)', () => {
  const past = new Date(Date.now() - 5 * 86_400_000).toISOString();
  const r = withExpiresIn(whois({ expiryDate: past }));
  assert.ok(r.expiresIn != null && r.expiresIn < 0, `expected negative, got ${r.expiresIn}`);
});

// ── RDAP fallback ──

/** Stands in for the RDAP bootstrap: 403 without a User-Agent (what the real
 *  one does to a bare Node fetch), an RDAP record with one. */
function rdapFetch(expiry: string): { calls: number; impl: typeof fetch } {
  const state = { calls: 0, impl: (async (_url: unknown, init?: RequestInit) => {
    state.calls++;
    const ua = new Headers(init?.headers).get('user-agent');
    if (!ua) return new Response('forbidden', { status: 403 });
    return new Response(JSON.stringify({
      entities: [{ roles: ['registrar'], handle: '376', vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar']]] }],
      events: [
        { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
        { eventAction: 'expiration', eventDate: expiry },
      ],
    }), { status: 200, headers: { 'content-type': 'application/rdap+json' } });
  }) as typeof fetch };
  return state;
}

test('queryRdap sends a User-Agent, so the bootstrap answers and expiresIn is a number', async () => {
  const expiry = new Date(Date.now() + 30 * 86_400_000 + 3_600_000).toISOString();
  const f = rdapFetch(expiry);
  const r = withExpiresIn(await queryRdap('https://rdap.invalid/domain/', 'example.com', f.impl));
  assert.equal(f.calls, 1);
  assert.equal(r.registrar, 'Example Registrar');
  assert.equal(r.expiryDate, expiry);
  assert.equal(r.expiresIn, 30);
});

test('queryRdap: a non-2xx answer throws with the status', async () => {
  const impl = (async () => new Response('', { status: 403 })) as typeof fetch;
  await assert.rejects(queryRdap('https://rdap.invalid/domain/', 'example.com', impl), /RDAP query failed: 403/);
});
