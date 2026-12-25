// Lane dns-whois of the 2026-12-25b round. No network: injected DNS clients, whois/fetch seams,
// canned response buffers and a loopback UDP server.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { generateKeyPairSync } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { scanDns, dkimKeyBits, emailPolicyLines, parseSpf, parseDmarc, type DnsClient } from '../src/scanners/dns.js';
import { buildHttpsQuery, parseHttpsResponse, queryHttps, splitDnsServer, httpsRecordLine } from '../src/scanners/svcb.js';
import { scanWhois, resetWhoisCacheForTests, parseWhois, queryRdap, whoisExpiryLine, whoisRegionLine, type WhoisDeps } from '../src/scanners/whois.js';
import { platformSuffix } from '../src/platform-hosts.js';
import { configProblems } from '../src/config.js';
import { emailAuthChecks, dmarcFixSuggestion, sendsNoMail } from '../src/utils.js';
import { toFindings } from '../src/findings.js';
import { scanDomain } from '../src/scanners/index.js';
import { dnsMxLine, printScanResult, whoisDnssecLine } from '../src/commands/scan.js';
import type { DnsResult, PeepConfig, ScanResult, ScanningConfig, WhoisResult } from '../src/types.js';

const MX = [{ exchange: 'mx.shop.example', priority: 10 }];
const dns = (over: Partial<DnsResult> = {}): DnsResult => ({
  a: ['192.0.2.1'], aaaa: [], mx: [], txt: [], ns: [], cname: [],
  googleVerification: null, microsoftVerification: null, facebookVerification: null,
  spf: null, dmarc: null, caa: [], dkim: [], ...over,
});
const scan = (over: Partial<ScanResult> = {}): ScanResult => ({
  domain: 'shop.example', url: 'https://shop.example', timestamp: '2026-12-25T00:00:00.000Z', duration: 1, isNoindex: false,
  dns: null, http: null, tls: null, whois: null, html: null, analytics: null, assets: null, robots: null,
  content: null, security: null, seo: null, tech: null, errors: [], ...over,
});
const whois = (over: Partial<WhoisResult> = {}): WhoisResult => ({
  registrar: 'Registrar X', createdDate: '2020-01-01', updatedDate: null, expiryDate: null, nameservers: [],
  registrantOrg: null, registrantCountry: null, dnssec: null, raw: '', ...over,
});
const row = (d: DnsResult, name: string) => emailAuthChecks(d)!.find((ch) => ch.name === name)!;

/** Fake resolver: TXT by exact name, everything else ENOTFOUND; `mxCode` / `txtCode` replace the error code. */
function client(txt: Record<string, string> = {}, opts: { mx?: typeof MX; mxCode?: string; txtCode?: string } = {}): DnsClient {
  const fail = (code: string) => Promise.reject(Object.assign(new Error(code), { code }));
  const nx = () => fail('ENOTFOUND');
  return {
    resolve4: () => Promise.resolve(['192.0.2.10']), resolve6: nx, resolveNs: nx, resolveCname: nx, resolveCaa: nx,
    resolveMx: () => (opts.mx ? Promise.resolve(opts.mx) : fail(opts.mxCode ?? 'ENODATA')),
    resolveTxt: (host: string) => (host in txt ? Promise.resolve([[txt[host]]]) : fail(opts.txtCode ?? 'ENOTFOUND')),
  } as unknown as DnsClient;
}

function printed(r: ScanResult): string {
  const orig = console.log;
  let out = '';
  console.log = (...a: unknown[]) => { out += `${a.join(' ')}\n`; };
  try { printScanResult(r, { scanning: {}, fleet: { domains: [], clusters: {} }, thresholds: { adultScore: 30 } } as unknown as PeepConfig); } finally { console.log = orig; }
  return out.replace(/\x1b\[[0-9;]*m/g, '');
}

// ── 1. MTA-STS, TLS-RPT, BIMI ──

test('MTA-STS / TLS-RPT / BIMI: records are read and printed, absent ones say "not published" on a mail host', async () => {
  const r = await scanDns('shop.example', undefined, client({ '_mta-sts.shop.example': 'v=STSv1; id=1', '_smtp._tls.shop.example': 'unrelated' }, { mx: MX }));
  assert.equal(r.mtaSts, 'v=STSv1; id=1');
  assert.equal(r.tlsRpt, null, 'a wildcard TXT answer is not a TLS-RPT record');
  assert.deepEqual(emailPolicyLines(r), ['MTA-STS: v=STSv1; id=1', 'TLS-RPT: not published', 'BIMI: not published']);
  const text = printed(scan({ dns: r }));
  assert.match(text, /i TLS-RPT: not published/);
  assert.ok(!toFindings(scan({ dns: r })).some((f) => /mta|tls-rpt|bimi/i.test(f.id)));
});

test('MTA-STS / TLS-RPT / BIMI: silent without a mail exchange and after a failed lookup', async () => {
  assert.deepEqual(emailPolicyLines(await scanDns('shop.example', undefined, client())), []);
  assert.deepEqual(emailPolicyLines(dns({ mx: [{ exchange: '', priority: 0 }], mtaSts: null, tlsRpt: null, bimi: null })), []);
  const failed = await scanDns('shop.example', undefined, client({}, { mx: MX, txtCode: 'ETIMEOUT' }));
  assert.equal('mtaSts' in failed, false);
  assert.deepEqual(emailPolicyLines(failed), []);
});

// ── 2. DKIM key size ──

const rsa = (bits: number): string =>
  `v=DKIM1; k=rsa; p=${generateKeyPairSync('rsa', { modulusLength: bits }).publicKey.export({ format: 'der', type: 'spki' }).toString('base64')}`;

test('DKIM key size: 1024 bits warns, under 1024 is bad, 2048 is good', () => {
  const weak = dns({ mx: MX, dkim: [{ selector: 'zmail', raw: rsa(1024) }, { selector: 'google', raw: rsa(2048) }] });
  assert.equal(row(weak, 'DKIM').rating, 'warning');
  assert.equal(row(weak, 'DKIM').value, 'zmail (1024-bit), google');
  assert.equal(toFindings(scan({ dns: weak })).find((f) => f.id === 'email:shop.example/dkim')?.severity, 'warn');
  assert.equal(row(dns({ dkim: [{ selector: 's1', raw: rsa(768) }] }), 'DKIM').rating, 'bad');
  const good = row(dns({ dkim: [{ selector: 's1', raw: rsa(2048) }] }), 'DKIM');
  assert.deepEqual([good.rating, good.value], ['good', 's1']);
  assert.match(good.detail, /s1 \(2048-bit\)/);
});

test('DKIM key size: bare RSAPublicKey and folded base64 parse; ed25519 and broken keys are unknown, never weak', async () => {
  const pkcs1 = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ format: 'der', type: 'pkcs1' }).toString('base64');
  assert.equal(dkimKeyBits(`p=${pkcs1}`), 1024);
  assert.equal(dkimKeyBits(rsa(2048).replace(/(.{60})/g, '$1 ')), 2048);
  for (const raw of ['v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=', 'v=DKIM1; p=abc']) {
    assert.equal(dkimKeyBits(raw), null);
    assert.equal(row(dns({ dkim: [{ selector: 's1', raw }] }), 'DKIM').rating, 'good');
  }
  const r = await scanDns('shop.example', undefined, client({ 's1._domainkey.shop.example': rsa(1024) }));
  assert.equal(r.dkim![0].keyBits, 1024);
});

// ── 3. HTTPS record ──

const u16 = (n: number): Buffer => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const param = (key: number, value: Buffer): Buffer => Buffer.concat([u16(key), u16(value.length), value]);
const RDATA = Buffer.concat([
  u16(1), Buffer.from([0]),
  param(1, Buffer.from('\x02h3\x02h2', 'latin1')),
  param(4, Buffer.from([192, 0, 2, 1, 192, 0, 2, 2])),
  param(5, Buffer.from([1, 2, 3])),
  param(6, Buffer.from('20010db8000000000000000000000001', 'hex')),
]);
/** Answer to `query`: `rdatas` as TYPE65 records whose owner is a compression pointer to the question. */
function answer(query: Buffer, rdatas: Buffer[], flags = 0x8180): Buffer {
  let end = 12;
  while (query[end] !== 0) end += query[end] + 1;
  const head = Buffer.concat([query.subarray(0, 2), u16(flags), u16(1), u16(rdatas.length), u16(0), u16(0)]);
  const rr = rdatas.map((d) => Buffer.concat([u16(0xc00c), u16(65), u16(1), Buffer.from([0, 0, 1, 0]), u16(d.length), d]));
  return Buffer.concat([head, query.subarray(12, end + 5), ...rr]);
}
const EXPECTED = { priority: 1, target: '.', alpn: ['h3', 'h2'], ipv4hint: ['192.0.2.1', '192.0.2.2'], ipv6hint: ['2001:db8::1'], ech: true };

async function udpServer(reply: (query: Buffer) => Buffer | null): Promise<{ server: string; close: () => void }> {
  const s = createSocket('udp4');
  s.on('message', (m, from) => { const r = reply(m); if (r) s.send(r, from.port, from.address); });
  await new Promise<void>((resolve) => s.bind(0, '127.0.0.1', resolve));
  return { server: `127.0.0.1:${(s.address() as AddressInfo).port}`, close: () => s.close() };
}

test('HTTPS record: alpn, hints, ECH and alias mode are decoded and printed on one line', () => {
  const q = buildHttpsQuery('shop.example', 7);
  assert.deepEqual(parseHttpsResponse(answer(q, [RDATA]), 7), [EXPECTED]);
  assert.equal(httpsRecordLine([EXPECTED]), 'HTTPS: alpn h3,h2 · ECH · ip hints');
  const alias = Buffer.concat([u16(0), Buffer.from('\x03cdn\x07example\x00', 'latin1')]);
  const both = parseHttpsResponse(answer(q, [RDATA, alias]), 7)!;
  assert.equal(httpsRecordLine(both), 'HTTPS: alias to cdn.example · +1 more');
  assert.match(printed(scan({ dns: dns({ https: [EXPECTED] }) })), /HTTPS: alpn h3,h2 · ECH · ip hints/);
});

test('HTTPS record: no record is [], anything unreadable is null, and neither prints', () => {
  const q = buildHttpsQuery('shop.example', 7);
  assert.deepEqual(parseHttpsResponse(answer(q, []), 7), []);
  const ok = answer(q, [RDATA]);
  assert.equal(parseHttpsResponse(ok, 8), null, 'another id');
  assert.equal(parseHttpsResponse(answer(q, [RDATA], 0x8380), 7), null, 'truncated');
  assert.equal(parseHttpsResponse(answer(q, [], 0x8182), 7), null, 'SERVFAIL');
  for (let n = 0; n < ok.length; n++) assert.equal(parseHttpsResponse(ok.subarray(0, n), 7), null, `cut at ${n}`);
  const loop = Buffer.concat([ok.subarray(0, 12), u16(0xc00c), Buffer.alloc(8)]);
  assert.equal(parseHttpsResponse(loop, 7), null, 'pointer loop');
  assert.equal(httpsRecordLine([]), null);
  assert.equal(httpsRecordLine(undefined), null);
});

test('queryHttps: asks the given resolver over UDP; silence is null after the timeout', async () => {
  const good = await udpServer((q) => answer(q, [RDATA]));
  const silent = await udpServer(() => null);
  try {
    assert.deepEqual(await queryHttps('shop.example', good.server), [EXPECTED]);
    assert.equal(await queryHttps('shop.example', silent.server, 50), null);
    assert.equal(await queryHttps('a..example', good.server), null);
  } finally { good.close(); silent.close(); }
  assert.deepEqual(splitDnsServer('[2001:db8::1]:5353'), { address: '2001:db8::1', port: 5353 });
  assert.deepEqual(splitDnsServer('2001:db8::1'), { address: '2001:db8::1', port: 53 });
  assert.equal(splitDnsServer('dns.example'), null);
});

test('scanDns: a failed HTTPS lookup leaves the field out; IP literals are not asked', async () => {
  assert.deepEqual((await scanDns('shop.example', undefined, client(), async () => [EXPECTED])).https, [EXPECTED]);
  assert.equal('https' in await scanDns('shop.example', undefined, client(), async () => null), false);
  assert.equal('https' in await scanDns('shop.example', undefined, client(), async () => { throw new Error('x'); }), false);
  let asked = 0;
  await scanDns('192.0.2.7', undefined, client(), async () => { asked++; return []; });
  assert.equal(asked, 0);
});

// ── 4-6. WHOIS text ──

test('WHOIS: state and updated date are parsed and printed; an empty state is null', async () => {
  const p = parseWhois('Updated Date: 2026-01-02\nRegistrant State/Province: Berlin\nRegistrant Country: DE\n');
  assert.equal(p.registrantState, 'Berlin');
  const text = printed(scan({ whois: whois({ ...p, registrar: 'Registrar X' }) }));
  assert.match(text, /Updated: 2026-01-02/);
  assert.match(text, /Country: DE · State\/Province: Berlin/);
  assert.equal(parseWhois('Registrant State/Province:\nRegistrant Country: DE\n').registrantState, null);
  assert.equal(whoisRegionLine({ registrantCountry: 'DE', registrantState: null }), 'Country: DE');
  assert.equal(whoisRegionLine({ registrantCountry: null }), null);
  const rdap = { entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['adr', {}, 'text', ['', '', '', '', 'Berlin', '', 'DE']]]] }] };
  const r = await queryRdap('https://rdap.example/', 'shop.example', async () => new Response(JSON.stringify(rdap)));
  assert.deepEqual([r.registrantState, r.registrantCountry], ['Berlin', 'DE']);
});

test('WHOIS expiry: days left, warning from 30 days, bad from 14, no finding', () => {
  const levels = [31, 30, 15, 14, 1, -3].map((n) => whoisExpiryLine('D', n));
  assert.deepEqual(levels.map((l) => l.level), ['ok', 'warn', 'warn', 'bad', 'bad', 'bad']);
  assert.equal(levels[0].text, 'Expires: D (31 days)');
  assert.equal(levels[4].text, 'Expires: D (1 day)');
  assert.equal(levels[5].text, 'Expires: D (expired 3 days ago)');
  assert.deepEqual(whoisExpiryLine('soon', null), { text: 'Expires: soon', level: 'ok' });
  const r = scan({ whois: whois({ expiryDate: '2026-12-30', expiresIn: 5 }) });
  assert.match(printed(r), /⚠ Expires: 2026-12-30 \(5 days\)/);
  assert.deepEqual(toFindings(r), []);
});

test('DNSSEC: every spelling of "off" warns at any provider; a signed zone does not', () => {
  for (const off of ['unsigned', 'Unsigned delegation', 'Inactive', 'no']) {
    const other = whoisDnssecLine(off, ['ns1.dns.example']);
    assert.equal(other.warn, true, off);
    assert.doesNotMatch(other.text, /one click/);
    assert.match(whoisDnssecLine(off, ['ns1.ns.cloudflare.com']).text, /Cloudflare enables it in one click/);
  }
  for (const on of ['signedDelegation', 'Active', 'yes', 'signed']) assert.deepEqual(whoisDnssecLine(on, []), { text: `DNSSEC: ${on}`, warn: false });
});

// ── 8. Platform hosts ──

test('platform host: SPF and DMARC name the platform, give no fix and no finding', async () => {
  const d = await scanDns('shop.pages.dev', undefined, client());
  assert.equal(d.platform, 'pages.dev');
  for (const name of ['SPF', 'DMARC']) {
    const ch = row(d, name);
    assert.deepEqual([ch.rating, ch.platform], ['info', 'pages.dev']);
    assert.match(ch.detail, /pages\.dev/);
    assert.doesNotMatch(ch.detail, /publish `/);
  }
  const r = scan({ domain: 'shop.pages.dev', url: 'https://shop.pages.dev', dns: d });
  assert.deepEqual(toFindings(r).filter((f) => f.id.startsWith('email:')), []);
  assert.equal(dmarcFixSuggestion('shop.pages.dev', r), null);
});

test('platform host: only names under a listed suffix count, and an own record is still judged', async () => {
  assert.equal(platformSuffix('a.b.vercel.app'), 'vercel.app');
  for (const h of ['pages.dev', 'mypages.dev', 'pages.dev.shop.example', 'shop.example']) assert.equal(platformSuffix(h), null, h);
  const own = await scanDns('shop.example', undefined, client());
  assert.deepEqual([own.platform, row(own, 'SPF').rating, row(own, 'DMARC').rating], [undefined, 'missing', 'missing']);
  const weak = dns({ platform: 'pages.dev', spf: parseSpf('v=spf1 +all'), dmarc: parseDmarc('v=DMARC1; p=none') });
  assert.deepEqual([row(weak, 'SPF').rating, row(weak, 'DMARC').rating], ['bad', 'warning']);
});

// ── 9-10. WHOIS timeout and cache ──

function whoisDeps(answerOf: (args: string[]) => string | Error): WhoisDeps & { calls: Array<{ args: string[]; timeoutMs: number }> } {
  const calls: Array<{ args: string[]; timeoutMs: number }> = [];
  return {
    calls,
    execWhois: async (args, timeoutMs) => {
      calls.push({ args, timeoutMs });
      const a = answerOf(args);
      if (a instanceof Error) throw a;
      return a;
    },
    fetchImpl: async () => new Response('', { status: 404 }),
  };
}

test('WHOIS: www and apex share one lookup, another domain does not, a failure is cached too', async () => {
  resetWhoisCacheForTests();
  const ok = whoisDeps(() => 'Registrar: X\nName Server: ns1.shop.example\n');
  const [a, b] = await Promise.all([scanWhois('www.shop.example', 1000, ok), scanWhois('Shop.example', 1000, ok)]);
  assert.equal(ok.calls.length, 1);
  a.nameservers.push('changed');
  assert.deepEqual(b.nameservers, ['ns1.shop.example'], 'results are not shared objects');
  await scanWhois('other.example', 1000, ok);
  assert.equal(ok.calls.length, 2);
  const bad = whoisDeps(() => new Error('refused'));
  await assert.rejects(scanWhois('down.example', 1000, bad), /refused/);
  await assert.rejects(scanWhois('www.down.example', 1000, bad), /refused/);
  assert.equal(bad.calls.length, 1);
  resetWhoisCacheForTests();
  await assert.rejects(scanWhois('down.example', 1000, bad));
  assert.equal(bad.calls.length, 2);
  resetWhoisCacheForTests();
});

test('WHOIS: scanning.timeout is used, capped at 30 s, and a killed query reads as a timeout', async () => {
  for (const [given, used] of [[4000.4, 4000], [120000, 30000], [0.2, 1]]) {
    resetWhoisCacheForTests();
    const d = whoisDeps(() => 'Registrar: X\n');
    await scanWhois('shop.example', given, d);
    assert.equal(d.calls[0].timeoutMs, used);
  }
  resetWhoisCacheForTests();
  const killed = whoisDeps(() => Object.assign(new Error('Command failed: whois shop.example'), { killed: true }));
  await assert.rejects(scanWhois('shop.example', 4000, killed), /whois query timed out after 4s/);
  resetWhoisCacheForTests();
});

// ── 11. scanning.dnsServer ──

test('config: scanning.dnsServer takes what --dns takes', () => {
  const invalid = (dnsServer: unknown) => configProblems({ scanning: { dnsServer } }).invalid;
  for (const ok of ['1.1.1.1', '192.0.2.53:5353', '2001:db8::1', '[2001:db8::1]:53']) assert.deepEqual(invalid(ok), [], ok);
  for (const bad of ['dns.example', '1.1.1.1:99999', '', 53]) {
    assert.equal(invalid(bad).length, 1, String(bad));
    assert.match(invalid(bad)[0], /^scanning\.dnsServer must be an IP address/);
  }
});

// ── 12. MX lookup failure ──

test('MX: a failed lookup is unknown, ENODATA and ENOTFOUND are really no MX', async () => {
  const failed = await scanDns('shop.example', undefined, client({}, { mxCode: 'ESERVFAIL' }));
  assert.equal(failed.mxError, 'ESERVFAIL');
  assert.equal(sendsNoMail(failed), false);
  assert.match(row(failed, 'DKIM').detail, /not evaluated/);
  assert.doesNotMatch(dmarcFixSuggestion('shop.example', scan({ dns: failed }))!, /no MX|null-sender/);
  assert.match(printed(scan({ dns: failed })), /MX: not evaluated \(lookup failed: ESERVFAIL\)/);
  const org = { domain: 'shop.example', record: parseDmarc('v=DMARC1; p=reject') };
  assert.match(row(dns({ mxError: 'ETIMEOUT', dmarcOrg: org }), 'SPF').detail, /not evaluated/);
  assert.equal(row(dns({ mxError: 'ETIMEOUT', spf: parseSpf('v=spf1 include:a.example -all') }), 'DKIM').rating, 'warning', 'an SPF sender decides without MX');
  for (const mxCode of ['ENODATA', 'ENOTFOUND']) {
    const none = await scanDns('shop.example', undefined, client({}, { mxCode }));
    assert.equal('mxError' in none, false);
    assert.equal(sendsNoMail(none), true);
  }
  assert.equal('mxError' in await scanDns('localhost', undefined, client({}, { mxCode: 'ESERVFAIL' })), false);
  assert.equal(dnsMxLine([]), 'MX: none');
});

// ── 7. emailAuth[] and the whole path, against a loopback DNS server ──

test('scanDomain: emailAuth[], dns.https and the MX error entry, all from the --dns server', async () => {
  const srv = await udpServer((q) => {
    let end = 12;
    while (q[end] !== 0) end += q[end] + 1;
    const type = q.readUInt16BE(end + 1);
    // HTTPS answered, MX SERVFAIL, everything else NOERROR without records
    return type === 65 ? answer(q, [RDATA]) : answer(q, [], type === 15 ? 0x8182 : 0x8180);
  });
  const config: ScanningConfig = { concurrency: 1, timeout: 2000, userAgent: 'test', followRedirects: true, whoisEnabled: false, hashContent: false, dnsServer: srv.server };
  try {
    const r = await scanDomain('shop.example', { config, only: ['dns'] });
    assert.deepEqual(r.dns?.https, [EXPECTED]);
    assert.equal(r.dns?.mxError, 'ESERVFAIL');
    assert.deepEqual(r.errors.map((e) => e.scanner), ['dns']);
    assert.match(r.errors[0].error, /^MX lookup failed \(ESERVFAIL\)/);
    assert.deepEqual(r.emailAuth, emailAuthChecks(r.dns));
    assert.deepEqual(r.emailAuth!.map((ch) => [ch.name, ch.rating]), [['SPF', 'missing'], ['DMARC', 'missing'], ['DKIM', 'info']]);
  } finally { srv.close(); }
  const skipped = await scanDomain('127.0.0.1:1', { config: { ...config, scheme: 'http' }, only: ['tls'] });
  assert.equal('emailAuth' in skipped, false, 'dns did not run: no verdict');
});
