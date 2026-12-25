// Follow-up of the 2026-12-25 verification recheck. Loopback only (ports from the OS), `*.example` names.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { parseArgs, validateCommandFlags, UsageError } from '../src/cli.js';
import { loadConfig } from '../src/config.js';
import { scanAssets } from '../src/scanners/assets.js';
import { scanDns, DNS_LOOKUP_FAILED_PREFIX } from '../src/scanners/dns.js';

type DnsClient = NonNullable<Parameters<typeof scanDns>[2]>;
function failing(code: string): DnsClient {
  const fail = () => Promise.reject(Object.assign(new Error(`query ${code}`), { code }));
  return { resolve4: fail, resolve6: fail, resolveMx: fail, resolveTxt: fail, resolveNs: fail, resolveCname: fail, resolveCaa: fail } as unknown as DnsClient;
}

test('-h is --help on a command, and never takes the next argument as its value', () => {
  const { command, domains, flags } = parseArgs(['node', 'peep', 'check', '-h', 'a.example']);
  assert.equal(command, 'check');
  assert.equal(flags.help, true);
  assert.deepEqual(domains, ['a.example']);
  assert.doesNotThrow(() => validateCommandFlags(command, flags));
});

test('--min-score / --min-seo: a decimal is refused and the message asks for a whole number', () => {
  for (const flag of ['min-score', 'min-seo']) {
    assert.throws(
      () => { const a = parseArgs(['node', 'peep', 'check', 'a.example', `--${flag}`, '50.5']); validateCommandFlags(a.command, a.flags); },
      (e: unknown) => e instanceof UsageError && e.message === `invalid --${flag}: 50.5 — expected a whole number from 0 to 100`,
    );
  }
});

test('dns: a resolver that answers nothing is a scanner error, not "no records"; a name with no records is not', async () => {
  for (const code of ['ECONNREFUSED', 'ETIMEOUT', 'ESERVFAIL']) {
    await assert.rejects(() => scanDns('site.example', undefined, failing(code)), (e: Error) => e.message.startsWith(DNS_LOOKUP_FAILED_PREFIX) && e.message.includes(code));
  }
  const empty = await scanDns('site.example', undefined, failing('ENODATA'));
  assert.deepEqual(empty.a, []);
});

test('assets: a local target that redirects to another private host is still hashed; a public target is not steered at a private host', async () => {
  let hits = 0;
  const server = createServer((req, res) => {
    hits++;
    if (req.url === '/favicon.svg') { res.writeHead(200, { 'content-type': 'image/svg+xml' }); res.end('<svg xmlns="http://www.w3.org/2000/svg"></svg>'); return; }
    if (req.url === '/app.js') { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end('console.log(1)'); return; }
    res.writeHead(404); res.end();
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  const html = '<link rel="icon" href="/favicon.svg"><script src="/app.js"></script>';
  const cfg = { ...loadConfig('/nonexistent/.peeprc').scanning, scheme: 'http' as const, hashContent: true };
  try {
    const local = await scanAssets(`localhost:${port + 1}`, html, cfg, `http://127.0.0.1:${port}/`);
    assert.ok(local.faviconHash, 'favicon on the final host is fetched and hashed');
    assert.equal(local.jsHashes[0]?.hashOf, undefined, 'the script is content-hashed');
    const before = hits;
    const pub = await scanAssets('site.example', html, { ...cfg, scheme: 'https' as const }, `http://127.0.0.1:${port}/`);
    assert.equal(hits, before, 'no request to the private host for a public target');
    assert.equal(pub.faviconHash ?? null, null);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
