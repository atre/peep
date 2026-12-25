// Fix round of 2026-12-25b: six defects an independent verifier found on the built CLI
// (--headers-file limits, platform DMARC, weak DKIM hint, failed TXT lookups, repeated
// scripts, repeated wording). Loopback servers and injected DNS clients only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { createSocket } from 'node:dgram';
import { generateKeyPairSync } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { UsageError } from '../src/cli.js';
import { loadConfig } from '../src/config.js';
import { headersFileLines, headersFileNotes, loadHeadersFile, overlayHeaders, parseHeadersFile } from '../src/headers-file.js';
import { scanDomain } from '../src/scanners/index.js';
import { scanDns, parseDmarc, parseSpf, type DnsClient } from '../src/scanners/dns.js';
import { extractScriptSrcs, scanAssets } from '../src/scanners/assets.js';
import { dmarcFixSuggestion, emailAuthChecks, emailLookupError, sendsNoMail } from '../src/utils.js';
import { evaluateCheck } from '../src/commands/check.js';
import { buildDiff } from '../src/commands/diff.js';
import { emailAuthText, printScanResult } from '../src/commands/scan.js';
import { toFindings } from '../src/findings.js';
import type { DnsResult, PeepConfig, ScanResult, ScanningConfig } from '../src/types.js';

const dir = mkdtempSync(join(tmpdir(), 'peep-fix-cd-'));
const file = (name: string, text: string): string => {
  const p = join(dir, name);
  writeFileSync(p, text);
  return p;
};
const cfg = (extra: Partial<ScanningConfig> = {}): ScanningConfig =>
  ({ ...loadConfig('/nonexistent/peeprc.json').scanning, timeout: 1500, scheme: 'http', whoisEnabled: false, hashContent: true, ...extra });

async function site(handler: http.RequestListener): Promise<{ target: string; close: () => void }> {
  const srv = http.createServer(handler);
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  return { target: `127.0.0.1:${(srv.address() as AddressInfo).port}`, close: () => { srv.closeAllConnections(); srv.close(); } };
}

const dns = (over: Partial<DnsResult> = {}): DnsResult => ({
  a: ['192.0.2.1'], aaaa: [], mx: [], txt: [], ns: [], cname: [],
  googleVerification: null, microsoftVerification: null, facebookVerification: null,
  spf: null, dmarc: null, caa: [], dkim: [], ...over,
});
const scan = (d: DnsResult, domain = 'shop.example'): ScanResult => ({
  domain, url: `https://${domain}`, timestamp: '2026-12-25T00:00:00.000Z', duration: 1, isNoindex: false,
  dns: d, http: null, tls: null, whois: null, html: null, analytics: null, assets: null, robots: null,
  content: null, security: null, seo: null, tech: null, errors: [],
});
const MX = [{ exchange: 'mx.shop.example', priority: 10 }];
const row = (d: DnsResult, name: string) => emailAuthChecks(d)!.find((ch) => ch.name === name)!;
const ratings = (d: DnsResult) => emailAuthChecks(d)!.map((ch) => ch.rating);
const emailFindings = (d: DnsResult) => toFindings(scan(d)).filter((f) => f.id.startsWith('email:'));

/** A resolver with one A record. `txt` answers by name: a string is a record, `!CODE` an error; `other` is the code for the rest. */
function client(txt: Record<string, string> = {}, other = 'ENODATA', mx: typeof MX = []): DnsClient & { asked: string[] } {
  const asked: string[] = [];
  const fail = (code: string) => Promise.reject(Object.assign(new Error(code), { code }));
  const none = () => fail('ENODATA');
  return {
    asked,
    resolve4: () => Promise.resolve(['192.0.2.10']), resolve6: none, resolveNs: none, resolveCname: none, resolveCaa: none,
    resolveMx: () => (mx.length > 0 ? Promise.resolve(mx) : none()),
    resolveTxt: (name: string) => {
      asked.push(name);
      const v = txt[name] ?? `!${other}`;
      return v.startsWith('!') ? fail(v.slice(1)) : Promise.resolve([[v]]);
    },
  } as unknown as DnsClient & { asked: string[] };
}

const key = (bits: number): string => {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: bits });
  return `v=DKIM1; k=rsa; p=${publicKey.export({ type: 'spki', format: 'der' }).toString('base64')}`;
};

// ── 1. --headers-file ──

test('1: an over-long line is dropped and named, the rest of its rule stays', () => {
  const long = `Content-Security-Policy: default-src 'self' ${'https://cdn.example '.repeat(110)}`;
  const { rules, problems } = parseHeadersFile(`/*\n  X-Frame-Options: DENY\n  ${long}\n  X-A: 1`);
  assert.deepEqual(rules.map((r) => r.set.map((h) => h.name)), [['X-Frame-Options', 'X-A']]);
  assert.equal(problems.length, 1);
  assert.match(problems[0]!, /^line 3 ignored: over 2000 characters/);
  const exact = `X-Long: ${'a'.repeat(1992)}`;
  assert.equal(parseHeadersFile(`/*\n${exact}`).rules.length, 1, '2000 characters are still read');
});

test('1: http://, port, two-splat and over-long path rules are dropped with their headers', () => {
  const bad = ['http://a.example/*', 'https://a.example:8443/*', '/a/*/b/*', `/${'x'.repeat(2000)}`];
  const { rules, problems } = parseHeadersFile([...bad.map((p) => `${p}\n  X-Bad: 1\n  ! Server`), '/*\n  X-Good: 1'].join('\n'));
  assert.deepEqual(rules.map((r) => r.pattern), ['/*']);
  assert.deepEqual([rules[0]!.set.length, rules[0]!.unset.length], [1, 0]);
  assert.equal(problems.length, 4);
  for (const p of problems) assert.match(p, /^line \d+ ignored with the headers under it: /);
});

test('1: rules after the 100th are dropped', () => {
  const text = (n: number) => Array.from({ length: n }, (_, i) => `/p${i}\n  X-N: ${i}`).join('\n');
  const many = parseHeadersFile(text(103));
  assert.equal(many.rules.length, 100);
  assert.equal(many.rules.at(-1)!.pattern, '/p99');
  assert.match(many.problems.join(), /^3 rule\(s\) ignored, from \/p100 on: /);
  assert.deepEqual(parseHeadersFile(text(100)).problems, []);
});

test('1: an https:// rule matches the scanned host over any protocol and port, an http:// one never', () => {
  const over = (text: string, url: string, hostOverride?: string) =>
    overlayHeaders('_headers', parseHeadersFile(text).rules, {}, { domain: new URL(url).host, url, hostOverride }).headers;
  const https = 'https://example.com/*\n  X-A: 1';
  assert.deepEqual(over(https, 'http://127.0.0.1:4321/', 'example.com'), { 'x-a': '1' });
  assert.deepEqual(over(https, 'http://127.0.0.1:4321/', 'Example.com:8443'), { 'x-a': '1' });
  assert.deepEqual(over(https, 'http://example.com:8080/x'), { 'x-a': '1' });
  assert.deepEqual(over(https, 'http://127.0.0.1:4321/'), {});
  assert.deepEqual(over('http://example.com/*\n  X-A: 1', 'http://example.com/'), {});
});

test('1: a file whose every rule is dropped is the "no header rules" usage error', () => {
  const p = file('all-dropped', 'http://a.example/*\n  X-Frame-Options: DENY\n');
  assert.throws(() => loadHeadersFile(p), (e: Error) => e instanceof UsageError && /has no header rules \(line 1 ignored/.test(e.message));
});

test('1: a scan does not grade the dropped CSP, and names it in the JSON, the text and on stderr', async () => {
  const s = await site((_q, res) => { res.writeHead(200, { 'content-type': 'text/html' }).end('<html><head><title>x</title></head></html>'); });
  const headersFile = file('_headers', `/*\n  X-Frame-Options: DENY\n  Content-Security-Policy: default-src 'self' ${'x'.repeat(2000)}\n`);
  try {
    const r = await scanDomain(s.target, { config: cfg({ headersFile }), only: ['http', 'security'] });
    assert.equal(r.security?.headers.find((h) => h.name === 'Content-Security-Policy')?.rating, 'missing');
    assert.equal(r.headersFile?.ignored?.length, 1);
    assert.match(headersFileLines(r)[1]!, /line 3 ignored/);
    assert.ok(headersFileNotes(headersFile).some((n) => n.includes(r.headersFile!.ignored![0]!)));
    const clean = await scanDomain(s.target, { config: cfg({ headersFile: file('ok', '/*\n  X-A: 1\n') }), only: ['http'] });
    assert.equal('ignored' in clean.headersFile!, false);
  } finally { s.close(); }
});

// ── 2. Platform hosts ──

test('2: the DMARC record of a platform suffix covers nothing; --require-email-auth fails naming the platform', async () => {
  const c = client({ '_dmarc.pages.dev': 'v=DMARC1; p=reject; sp=reject' });
  const d = await scanDns('shop.pages.dev', undefined, c);
  assert.equal('dmarcOrg' in d, false);
  assert.ok(!c.asked.includes('_dmarc.pages.dev'));
  // JSON that still carries the platform's record is judged the same way.
  for (const x of [d, dns({ platform: 'pages.dev', dmarcOrg: { domain: 'pages.dev', record: parseDmarc('v=DMARC1; p=reject; sp=reject') } })]) {
    for (const name of ['SPF', 'DMARC']) {
      assert.equal(row(x, name).platform, 'pages.dev');
      assert.doesNotMatch(row(x, name).detail, /covered by|applies/);
    }
    const { failures } = evaluateCheck('shop.pages.dev', scan(x, 'shop.pages.dev'), {}, { minScore: 0, requireEmailAuth: true } as never);
    assert.equal(failures.filter((f) => /^(SPF|DMARC) missing — .*pages\.dev/.test(f)).length, 2, failures.join(' | '));
  }
});

test('2: a record the platform host publishes itself is still judged', async () => {
  const own = await scanDns('shop.pages.dev', undefined, client({ 'shop.pages.dev': 'v=spf1 +all', '_dmarc.shop.pages.dev': 'v=DMARC1; p=reject' }));
  assert.deepEqual([row(own, 'SPF').rating, row(own, 'DMARC').rating], ['bad', 'good']);
});

// ── 3. DKIM under 1024 bits ──

test('3: "safe to move" needs a DKIM key receivers accept', () => {
  const none = parseDmarc('v=DMARC1; p=none');
  const spf = parseSpf('v=spf1 include:a.example -all');
  const weak = { selector: 'google', raw: key(512) };
  const only = dns({ spf, dmarc: none, dkim: [weak] });
  assert.doesNotMatch(row(only, 'DMARC').detail, /safe to move/);
  assert.match(row(only, 'DMARC').detail, /replace the key/);
  assert.match(dmarcFixSuggestion('shop.example', scan(only))!, /^→ fix: replace the DKIM key, then set _dmarc TXT/);
  for (const good of [key(1024), 'v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=']) {
    const d = dns({ spf, dmarc: none, dkim: [weak, { selector: 's1', raw: good }] });
    assert.match(row(d, 'DMARC').detail, /safe to move to p=quarantine/);
    assert.match(dmarcFixSuggestion('shop.example', scan(d))!, /^→ fix: set _dmarc/);
  }
});

// ── 4. Failed TXT lookups ──

test('4: every TXT query failing is unknown, never "missing"', async () => {
  for (const code of ['ESERVFAIL', 'ETIMEOUT']) {
    for (const mx of [[], MX]) {
      const d = await scanDns('shop.example', undefined, client({}, code, mx));
      assert.deepEqual([d.txtError, d.dmarcError, d.dkimError], [code, code, code]);
      assert.deepEqual(ratings(d), ['info', 'info', 'info']);
      for (const ch of emailAuthChecks(d)!) assert.match(ch.detail, new RegExp(`^not evaluated — .*${code}`));
      assert.deepEqual(emailFindings(d), []);
      assert.equal(sendsNoMail(d), false);
      assert.equal(dmarcFixSuggestion('shop.example', scan(d)), null);
      assert.equal(emailLookupError(d), `SPF, DMARC lookup failed (${code}) — SPF, DMARC records and the email verdicts that depend on them were not evaluated`);
    }
  }
});

test('4: ENODATA and ENOTFOUND are "no record"; a name without DNS records of its own sets no marker', async () => {
  for (const code of ['ENODATA', 'ENOTFOUND']) {
    const d = await scanDns('shop.example', undefined, client({}, code));
    assert.deepEqual(ratings(d), ['missing', 'missing', 'info']);
    assert.equal(emailLookupError(d), null);
    assert.ok(!Object.keys(d).some((k) => k.endsWith('Error')));
  }
  const local = await scanDns('localhost', undefined, client({}, 'ESERVFAIL'));
  assert.ok(!Object.keys(local).some((k) => k.endsWith('Error')));
});

test('4: one failed query leaves the other verdicts alone', async () => {
  const spfOnly = await scanDns('shop.example', undefined, client({ 'shop.example': '!ESERVFAIL' }, 'ENODATA', MX));
  assert.deepEqual(ratings(spfOnly), ['info', 'missing', 'warning']);
  const dmarcOnly = await scanDns('shop.example', undefined, client({ '_dmarc.shop.example': '!ESERVFAIL' }));
  assert.deepEqual(ratings(dmarcOnly), ['missing', 'info', 'info']);
  // A failed selector probe matters only while no key was found on a host that sends mail.
  const probe = { 'zoho._domainkey.shop.example': '!ETIMEOUT' };
  const open = await scanDns('shop.example', undefined, client(probe, 'ENODATA', MX));
  assert.match(row(open, 'DKIM').detail, /^not evaluated/);
  assert.equal(emailLookupError(open), null, 'a failed DKIM probe is said on its row, never as a scan error: the row does not gate');
  const found = await scanDns('shop.example', undefined, client({ ...probe, 'google._domainkey.shop.example': key(2048) }, 'ENODATA', MX));
  assert.deepEqual([row(found, 'DKIM').rating, found.dkimError, emailLookupError(found)], ['good', 'ETIMEOUT', null]);
  assert.equal(emailLookupError(await scanDns('shop.example', undefined, client(probe))), null, 'no mail, no DKIM expected');
});

test('4: a failed organizational DMARC lookup is unknown for DMARC, and for SPF on a host without MX', async () => {
  const org = { '_dmarc.shop.example': '!ESERVFAIL' };
  const d = await scanDns('www.shop.example', undefined, client(org));
  assert.equal('dmarcOrg' in d, false);
  assert.equal(d.dmarcOrgError, 'ESERVFAIL');
  assert.deepEqual(ratings(d), ['info', 'info', 'info']);
  assert.match(emailLookupError(d)!, /^DMARC lookup failed/);
  assert.deepEqual(ratings(await scanDns('www.shop.example', undefined, client(org, 'ENODATA', MX))).slice(0, 2), ['missing', 'info']);
  const own = await scanDns('www.shop.example', undefined, client({ ...org, '_dmarc.www.shop.example': 'v=DMARC1; p=reject' }));
  assert.equal('dmarcOrgError' in own, false, 'the own record decides');
  // The host's own query failed under an enforcing organizational policy.
  const hidden = await scanDns('www.shop.example', undefined, client({ '_dmarc.www.shop.example': '!ESERVFAIL', '_dmarc.shop.example': 'v=DMARC1; p=reject' }));
  assert.deepEqual(ratings(hidden).slice(0, 2), ['info', 'info']);
  assert.match(row(hidden, 'SPF').detail, /^not evaluated/);
});

test('4: scanDomain records one dns error, which is the finding and fails check', async () => {
  // Loopback resolver: A and the rest NOERROR without records, TXT SERVFAIL.
  const sock = createSocket('udp4');
  sock.on('message', (q, from) => {
    let end = 12;
    while (q[end] !== 0) end += q[end]! + 1;
    const res = Buffer.from(q.subarray(0, end + 5));
    res.writeUInt16BE(q.readUInt16BE(end + 1) === 16 ? 0x8182 : 0x8180, 2);
    res.writeUInt16BE(0, 6);
    res.writeUInt32BE(0, 8);
    sock.send(res, from.port, from.address);
  });
  await new Promise<void>((r) => sock.bind(0, '127.0.0.1', r));
  try {
    const config = cfg({ scheme: undefined, dnsServer: `127.0.0.1:${sock.address().port}` });
    const r = await scanDomain('shop.example', { config, only: ['dns'] });
    assert.deepEqual(r.errors.map((e) => e.scanner), ['dns']);
    assert.match(r.errors[0]!.error, /^SPF, DMARC lookup failed \(ESERVFAIL\) — /);
    assert.deepEqual(r.findings?.map((f) => f.id), ['scan:shop.example/dns']);
    const { failures } = evaluateCheck('shop.example', r, {}, { minScore: 0, requireEmailAuth: true, only: ['dns'] } as never);
    assert.ok(failures.some((f) => f.includes('[dns]: SPF, DMARC lookup failed')), failures.join(' | '));
    assert.ok(!failures.some((f) => /missing/.test(f) && /SPF|DMARC/.test(f)), failures.join(' | '));
  } finally { sock.close(); }
});

test('4: diff names a failed SPF, DMARC or DKIM lookup and compares none of them', () => {
  const spfRaw = 'v=spf1 include:a.example -all';
  const full = dns({ mx: MX, txt: [spfRaw], spf: parseSpf(spfRaw), dmarc: parseDmarc('v=DMARC1; p=reject'), dkim: [{ selector: 'google', raw: key(2048) }, { selector: 's1', raw: key(1024) }] });
  const failed = dns({ mx: MX, txtError: 'ESERVFAIL', dmarcError: 'ESERVFAIL', dkimError: 'ESERVFAIL', dkim: [full.dkim![0]!] });
  const named = (which: string) => ['SPF', 'DMARC', 'DKIM'].map((n) => `shop.example: ${n} (lookup failed in the ${which} file)`);
  for (const [a, b, which] of [[full, failed, 'second'], [failed, full, 'first']] as const) {
    const r = buildDiff({ scans: [scan(a)] }, { scans: [scan(b)] }, 'a.json', 'b.json');
    assert.deepEqual(r.changes.map((x) => x.detail), []);
    assert.deepEqual(r.compared?.notCompared?.filter((n) => n.includes('lookup failed')), named(which));
  }
  const gone = buildDiff({ scans: [scan(full)] }, { scans: [scan(dns({ mx: MX }))] }, 'a.json', 'b.json');
  assert.ok(gone.changes.some((x) => /SPF good → missing/.test(x.detail)), 'a real removal is still reported');
});

// ── 5. A script included twice ──

test('5: a script included twice is fetched and listed once', async () => {
  const html = '<script src="/app.js"></script><script src="/b.js"></script><script async src="/app.js"></script>';
  assert.deepEqual(extractScriptSrcs(html), ['/app.js', '/b.js']);
  const hits: string[] = [];
  const s = await site((req, res) => { hits.push(req.url!); res.writeHead(200, { 'content-type': 'text/javascript' }).end('1'); });
  try {
    const r = await scanAssets(s.target, html, cfg());
    assert.deepEqual(r.jsHashes.map((j) => j.url), ['/app.js', '/b.js']);
    assert.equal(hits.filter((u) => u === '/app.js').length, 1);
  } finally { s.close(); }
});

// ── 6. Repeated wording ──

test('6: each email line says a fact once, on every rating branch', () => {
  const spf = (raw: string) => dns({ mx: MX, spf: parseSpf(raw) });
  const dmarc = (raw: string) => dns({ mx: MX, dmarc: parseDmarc(raw) });
  const org = (raw: string) => dns({ dmarcOrg: { domain: 'shop.example', record: parseDmarc(raw) } });
  const line = (d: DnsResult, name: string) => {
    const t = emailAuthText(row(d, name));
    return t.value === null ? t.detail : `${t.value} — ${t.detail}`;
  };
  const cases: Array<[DnsResult, string, RegExp]> = [
    [dns({ platform: 'pages.dev' }), 'SPF', /^no SPF record — pages\.dev is /],
    [dns({ platform: 'pages.dev' }), 'DMARC', /^no DMARC record — pages\.dev is /],
    [dns({ mx: MX }), 'SPF', /^No SPF record — any server/],
    [dns({ mx: MX }), 'DMARC', /^No _dmarc record — /],
    [dns({ mx: MX }), 'DKIM', /^no DKIM at common selectors/],
    [dns(), 'DKIM', /^none — no MX and no SPF sender/],
    [dns({ txtError: 'ETIMEOUT', dmarcError: 'ETIMEOUT' }), 'SPF', /^not evaluated — /],
    [dns({ txtError: 'ETIMEOUT', dmarcError: 'ETIMEOUT' }), 'DMARC', /^not evaluated — /],
    [dns({ mxError: 'ETIMEOUT' }), 'DKIM', /^not evaluated — /],
    [org('v=DMARC1; p=reject'), 'SPF', /^none — no MX; covered by shop\.example/],
    [org('v=DMARC1; p=reject'), 'DMARC', /^inherited from shop\.example sp=reject — no _dmarc record on this host \(RFC 7489 §6\.6\.3\), spoofed mail is rejected$/],
    [org('v=DMARC1; p=none'), 'DMARC', /^inherited from shop\.example sp=none — no _dmarc record on this host — monitoring only, /],
    [org('v=DMARC1; p=foo'), 'DMARC', /^inherited from shop\.example sp=foo — no _dmarc record on this host — malformed policy$/],
    [spf('v=spf1 +all'), 'SPF', /^\+all — every sender passes/],
    [spf('v=spf1 ?all'), 'SPF', /^\?all — unlisted senders are neutral/],
    [spf('v=spf1 include:a.example'), 'SPF', /^\(no all\) · include: a\.example — unlisted senders are neutral/],
    [spf('v=spf1 -all'), 'SPF', /^-all — hard fail/],
    [dmarc('v=DMARC1; p=none'), 'DMARC', /^p=none — monitoring only/],
    [dmarc('v=DMARC1; p=reject; pct=50'), 'DMARC', /^p=reject pct=50 — the policy does not cover all mail$/],
    [dmarc('v=DMARC1; p=foo'), 'DMARC', /^p=foo — malformed policy$/],
    [dmarc('v=DMARC1; rua=mailto:a@b.example'), 'DMARC', /^p=\? rua=a@b\.example — malformed, the record names no policy$/],
    [dmarc('v=DMARC1; p=reject'), 'DMARC', /^p=reject — spoofed mail is rejected$/],
    [dns({ dkim: [{ selector: 'google', raw: key(2048) }] }), 'DKIM', /^google \(2048-bit\) — key found$/],
    [dns({ dkim: [{ selector: 'google', raw: key(1024) }] }), 'DKIM', /^google \(1024-bit\) — weak RSA key — use a 2048-bit key$/],
    [dns({ dkim: [{ selector: 'google', raw: key(512) }] }), 'DKIM', /^google \(512-bit\) — weak RSA key — receivers ignore/],
  ];
  for (const [d, name, expected] of cases) assert.match(line(d, name), expected);

  const orig = console.log;
  let out = '';
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  try {
    printScanResult(scan(dns({ platform: 'pages.dev', dmarc: parseDmarc('v=DMARC1; p=none') })), { scanning: {}, fleet: { domains: [], clusters: {} }, thresholds: { adultScore: 30 } } as unknown as PeepConfig);
  } finally { console.log = orig; }
  out = out.replace(/\x1b\[[0-9;]*m/g, '');
  assert.match(out, /i SPF: no SPF record — pages\.dev is /);
  assert.match(out, /~ DMARC: p=none — monitoring only/);
});
