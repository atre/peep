import { test } from 'node:test';
import assert from 'node:assert/strict';
import { orgDomain, scanDns, parseDmarc, parseSpf } from '../src/scanners/dns.js';
import type { DnsClient } from '../src/scanners/dns.js';
import { emailAuthChecks } from '../src/utils.js';
import { toFindings } from '../src/findings.js';
import { evaluateCheck } from '../src/commands/check.js';
import type { DnsResult, ScanResult } from '../src/types.js';

// Acceptance tests for plans/2026-08-30-feedback-round.md — organizational-domain
// DMARC/SPF coverage on subdomains (RFC 7489 §6.6.3). Field case 2026-08-30: a
// Cloudflare-Access-gated `staging.` subdomain reported SPF+DMARC missing
// (crit ×2) only because it has no records of its own.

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
    domain: 'staging.example.com', url: 'https://staging.example.com', timestamp: '', duration: 0, isNoindex: false,
    dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null,
    robots: null, content: null, security: { score: 80, headers: [], formProviders: [] }, seo: null, tech: null, errors: [],
    ...over,
  };
}

/** Fake resolver: the host has an A record (it exists); every other lookup NXDOMAINs except TXT names listed in `txt` (and MX when given). Records every TXT name queried. */
function fakeClient(txt: Record<string, string[]>, mx: Array<{ exchange: string; priority: number }> = []): DnsClient & { txtQueried: string[] } {
  const nx = () => Promise.reject(Object.assign(new Error('queryTxt ENOTFOUND'), { code: 'ENOTFOUND' }));
  const txtQueried: string[] = [];
  const client = {
    txtQueried,
    resolve4: () => Promise.resolve(['192.0.2.10']), resolve6: nx, resolveNs: nx, resolveCname: nx, resolveCaa: nx,
    resolveMx: () => (mx.length ? Promise.resolve(mx) : nx()),
    resolveTxt: (host: string) => {
      txtQueried.push(host);
      return host in txt ? Promise.resolve(txt[host].map((t) => [t])) : nx();
    },
  };
  return client as unknown as DnsClient & { txtQueried: string[] };
}

const enforcingOrg = { domain: 'example.com', record: parseDmarc('v=DMARC1; p=reject; rua=mailto:d@example.com') };

// ── orgDomain ──

test('orgDomain: subdomain → organizational domain (two labels, or three under a listed multi-part suffix)', () => {
  assert.equal(orgDomain('www.example.com'), 'example.com');
  assert.equal(orgDomain('staging.shop.example'), 'shop.example');
  assert.equal(orgDomain('a.b.example.com'), 'example.com');
  assert.equal(orgDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(orgDomain('WWW.Example.COM.'), 'example.com', 'lowercased, trailing dot stripped');
});

test('orgDomain: null when the host already is the org domain, or is not a DNS name', () => {
  assert.equal(orgDomain('example.com'), null);
  assert.equal(orgDomain('example.co.uk'), null);
  assert.equal(orgDomain('localhost'), null);
  assert.equal(orgDomain('localhost:9999'), null);
  assert.equal(orgDomain('10.0.0.1'), null);
  assert.equal(orgDomain(''), null);
});

// ── scanDns fallback lookup ──

test('scanDns: subdomain with no _dmarc of its own queries _dmarc.<org> and records it as dmarcOrg', async () => {
  const client = fakeClient({ '_dmarc.example.com': ['v=DMARC1; p=reject; sp=quarantine'] });
  const r = await scanDns('staging.example.com', undefined, client);
  assert.equal(r.dmarc, null);
  assert.deepEqual(r.dmarcOrg, { domain: 'example.com', record: parseDmarc('v=DMARC1; p=reject; sp=quarantine') });
  assert.ok(client.txtQueried.includes('_dmarc.staging.example.com'), 'own record still probed first');
  assert.ok(client.txtQueried.includes('_dmarc.example.com'), 'org record probed at the exact _dmarc.<org> name');
});

test('scanDns: subdomain with no org record → dmarcOrg null (looked up, nothing there)', async () => {
  const r = await scanDns('staging.example.com', undefined, fakeClient({}));
  assert.equal(r.dmarc, null);
  assert.equal(r.dmarcOrg, null);
});

test('scanDns: host with its own _dmarc record does not expose dmarcOrg; apex never queries an org record', async () => {
  const own = fakeClient({
    '_dmarc.staging.example.com': ['v=DMARC1; p=none'],
    '_dmarc.example.com': ['v=DMARC1; p=reject'],
  });
  const r1 = await scanDns('staging.example.com', undefined, own);
  assert.equal(r1.dmarc?.policy, 'none');
  assert.equal('dmarcOrg' in r1, false, 'own record wins — no fallback field');

  const apex = fakeClient({ '_dmarc.example.com': ['v=DMARC1; p=reject'] });
  const r2 = await scanDns('example.com', undefined, apex);
  assert.equal(r2.dmarc?.policy, 'reject');
  assert.equal('dmarcOrg' in r2, false);
  assert.equal(apex.txtQueried.filter((h) => h === '_dmarc.example.com').length, 1, 'apex queries its own _dmarc exactly once');
});

// ── emailAuthChecks judgement ──

test('emailAuthChecks: no MX + enforcing inherited DMARC → SPF info, DMARC info (never missing)', () => {
  const checks = emailAuthChecks(dns({ mx: [], dmarcOrg: enforcingOrg }))!;
  assert.deepEqual(checks.map((c) => [c.name, c.rating]), [['SPF', 'info'], ['DMARC', 'info'], ['DKIM', 'info']]);
  assert.equal(checks[0].value, 'none');
  assert.match(checks[0].detail, /^no MX; covered by example\.com DMARC sp=reject/);
  assert.equal(checks[1].value, 'inherited from example.com sp=reject');
  assert.match(checks[1].detail, /RFC 7489/);
});

test('emailAuthChecks: sp= overrides p= — inherited sp=none is a warning and leaves SPF missing', () => {
  const checks = emailAuthChecks(dns({ dmarcOrg: { domain: 'example.com', record: parseDmarc('v=DMARC1; p=reject; sp=none') } }))!;
  assert.equal(checks[0].rating, 'missing', 'org policy does not enforce → SPF absence is still a real gap');
  assert.equal(checks[1].rating, 'warning');
  assert.equal(checks[1].value, 'inherited from example.com sp=none');
  assert.match(checks[1].detail, /monitoring only/);
});

test('emailAuthChecks: MX present → SPF stays missing even under an enforcing inherited policy (the host sends mail)', () => {
  const checks = emailAuthChecks(dns({ mx: [{ exchange: 'mx.example.com', priority: 10 }], dmarcOrg: enforcingOrg }))!;
  assert.equal(checks[0].rating, 'missing');
  assert.equal(checks[1].rating, 'info');
});

test('emailAuthChecks: dmarcOrg null (subdomain, no org record) and absent (apex / old JSON) → unchanged: both missing', () => {
  assert.deepEqual(emailAuthChecks(dns({ dmarcOrg: null }))!.map((c) => c.rating), ['missing', 'missing', 'info']);
  assert.deepEqual(emailAuthChecks(dns())!.map((c) => c.rating), ['missing', 'missing', 'info']);
});

test('emailAuthChecks: own SPF + own DMARC unaffected by a stray dmarcOrg', () => {
  const checks = emailAuthChecks(dns({ spf: parseSpf('v=spf1 -all'), dmarc: parseDmarc('v=DMARC1; p=quarantine'), dmarcOrg: enforcingOrg }))!;
  assert.deepEqual(checks.map((c) => c.rating), ['good', 'good', 'info']);
  assert.equal(checks[1].value, 'p=quarantine');
});

// ── findings + check on the gated-subdomain shape ──

const gatedHttp: NonNullable<ScanResult['http']> = {
  statusCode: 200, headers: {}, serverHeader: null, poweredBy: null,
  contentType: 'text/html', timing: 10, redirectChain: [], setCookies: [],
  xRobotsTag: null, finalUrl: 'https://team.cloudflareaccess.com/cdn-cgi/access/login/x',
  acceptLanguage: null,
  authGate: { provider: 'cloudflare-access', detail: 'final URL is the Access login page (team.cloudflareaccess.com)' },
};

test('toFindings: gated subdomain covered by the org DMARC → auth-gated finding, no SPF/DMARC findings (DKIM informational warn unchanged)', () => {
  const findings = toFindings(scan({ dns: dns({ spf: parseSpf('v=spf1 include:_spf.example.net -all'), dmarcOrg: enforcingOrg }), http: gatedHttp }));
  const ids = findings.map((f) => f.id);
  assert.ok(ids.includes('sec:staging.example.com/auth-gated'));
  assert.ok(!ids.some((id) => id.endsWith('/spf') || id.endsWith('/dmarc')), `inherited coverage must not fire SPF/DMARC findings, got ${ids.join(', ')}`);
  assert.deepEqual(ids.filter((id) => id.startsWith('email:')), ['email:staging.example.com/dkim']);
});

test('toFindings: inherited sp=none still produces the SPF crit + DMARC warn findings', () => {
  const findings = toFindings(scan({ dns: dns({ dmarcOrg: { domain: 'example.com', record: parseDmarc('v=DMARC1; p=none') } }) }));
  assert.ok(findings.some((f) => f.id === 'email:staging.example.com/spf' && f.severity === 'crit'));
  assert.ok(findings.some((f) => f.id === 'email:staging.example.com/dmarc' && f.severity === 'warn'));
});

const gate = { clusterOverride: null, securityThreshold: 50, requireSecurityTxt: false, expectNoindex: false, requireEmailAuth: true };

test('check --require-email-auth: passes on a no-MX subdomain covered by an enforcing org DMARC', () => {
  const r = evaluateCheck('staging.example.com', scan({ dns: dns({ dmarcOrg: enforcingOrg }) }), {}, gate);
  assert.deepEqual(r.failures, []);
});

test('check --require-email-auth: inherited sp=none fails as weak, with the fix record', () => {
  const r = evaluateCheck('staging.example.com', scan({ dns: dns({ mx: [{ exchange: 'mx.example.com', priority: 10 }], dmarcOrg: { domain: 'example.com', record: parseDmarc('v=DMARC1; p=none') } }) }), {}, gate);
  assert.equal(r.failures.length, 2);
  assert.match(r.failures[0], /^SPF missing/);
  assert.match(r.failures[1], /^DMARC weak/);
  assert.match(r.failures[1], /v=DMARC1; p=quarantine/);
});
