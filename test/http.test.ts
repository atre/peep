import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildRequestHeaders, detectAuthGate } from '../src/scanners/http.js';
import type { ScanningConfig } from '../src/types.js';

const defaultConfig: ScanningConfig = {
  concurrency: 5,
  timeout: 8000,
  userAgent: 'peep/1.0',
  followRedirects: true,
  whoisEnabled: true,
  hashContent: false,
};

test('default config sends no Accept-Language', () => {
  const headers = buildRequestHeaders(defaultConfig);
  assert.equal('Accept-Language' in headers, false);
});

test('--lang de sets Accept-Language: de', () => {
  const headers = buildRequestHeaders({ ...defaultConfig, acceptLanguage: 'de' });
  assert.equal(headers['Accept-Language'], 'de');
});

test('default config sends no Host override', () => {
  const headers = buildRequestHeaders(defaultConfig);
  assert.equal('Host' in headers, false);
});

test('--host mysite.com sets the Host header for SNI/Host spoofing', () => {
  const headers = buildRequestHeaders({ ...defaultConfig, hostOverride: 'mysite.com' });
  assert.equal(headers['Host'], 'mysite.com');
});

test('detectAuthGate: cloudflareaccess.com login final URL detected', () => {
  const gate = detectAuthGate('https://team.cloudflareaccess.com/cdn-cgi/access/login/staging.example.com?kid=x', {});
  assert.equal(gate?.provider, 'cloudflare-access');
  assert.match(gate!.detail, /team\.cloudflareaccess\.com/);
});

test('detectAuthGate: cf-access-domain header detected without login-page URL', () => {
  const gate = detectAuthGate('https://staging.example.com/', { 'cf-access-domain': 'staging.example.com' });
  assert.equal(gate?.provider, 'cloudflare-access');
});

test('detectAuthGate: www-authenticate Cloudflare-Access detected', () => {
  const gate = detectAuthGate('https://staging.example.com/', { 'www-authenticate': 'Cloudflare-Access resource_metadata="x"' });
  assert.equal(gate?.provider, 'cloudflare-access');
});

test('detectAuthGate: normal site and unparseable URL yield no gate', () => {
  assert.equal(detectAuthGate('https://example.com/', { server: 'cloudflare' }), undefined);
  assert.equal(detectAuthGate('not a url', {}), undefined);
  assert.equal(detectAuthGate(null, {}), undefined);
});
