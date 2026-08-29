import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parsePagesFlag, DEFAULT_PAGES_LIMIT } from '../src/utils.js';
import { sitemapUrlsToRoutes } from '../src/scanners/index.js';
import { buildFleetScanOptions } from '../src/commands/fleet.js';
import { parseArgs } from '../src/cli.js';
import { loadConfig } from '../src/config.js';

// Acceptance tests for `--pages all` (plans/2026-08-30-pages-all-hygiene.md).
// FEEDBACK 2026-08-16 (session 5): "--pages accepts an explicit route list but not
// 'all sitemap routes' — I built the list with curl | grep -o '<loc>'". `all` walks
// the sitemap (index → children) with peep's own reader and audits every page.

test('parsePagesFlag: "all" sets allPages with the default limit', () => {
  assert.deepEqual(parsePagesFlag({ pages: 'all' }), { pages: 0, pageRoutes: [], allPages: true, pagesLimit: DEFAULT_PAGES_LIMIT });
  assert.equal(DEFAULT_PAGES_LIMIT, 100);
});

test('parsePagesFlag: --pages-limit raises the cap; a non-numeric value falls back to the default', () => {
  assert.equal(parsePagesFlag({ pages: 'all', 'pages-limit': '250' }).pagesLimit, 250);
  assert.equal(parsePagesFlag({ pages: 'all', 'pages-limit': 'lots' }).pagesLimit, DEFAULT_PAGES_LIMIT);
  assert.equal(parsePagesFlag({ pages: 'all', 'pages-limit': '0' }).pagesLimit, DEFAULT_PAGES_LIMIT);
});

test('parsePagesFlag: count and route forms are unchanged apart from the two new fields', () => {
  assert.deepEqual(parsePagesFlag({ pages: '5' }), { pages: 5, pageRoutes: [], allPages: false, pagesLimit: DEFAULT_PAGES_LIMIT });
  assert.deepEqual(parsePagesFlag({ pages: '/de, /fr ,' }), { pages: 0, pageRoutes: ['/de', '/fr'], allPages: false, pagesLimit: DEFAULT_PAGES_LIMIT });
  assert.deepEqual(parsePagesFlag({}), { pages: 0, pageRoutes: [], allPages: false, pagesLimit: DEFAULT_PAGES_LIMIT });
});

test('sitemapUrlsToRoutes: same-host URLs collapse to path+search, other hosts stay absolute, duplicates drop', () => {
  const routes = sitemapUrlsToRoutes(
    [
      'https://example.com/contact/',
      'https://example.com/pricing?ref=nav',
      'https://cdn.example.net/landing',
      'https://example.com/contact/',
      'http://example.com/about',
    ],
    'example.com',
  );
  assert.deepEqual(routes, ['/contact/', '/pricing?ref=nav', 'https://cdn.example.net/landing', '/about']);
});

test('sitemapUrlsToRoutes: an unparseable entry is skipped, not thrown', () => {
  assert.deepEqual(sitemapUrlsToRoutes(['not a url', 'https://example.com/x'], 'example.com'), ['/x']);
});

test('buildFleetScanOptions forwards --pages all and --pages-limit to every domain scan', () => {
  const config = loadConfig('/nonexistent/path/that/does/not/exist/.peeprc');
  const opts = buildFleetScanOptions(config, { pages: 'all', 'pages-limit': '20' });
  assert.equal(opts.allPages, true);
  assert.equal(opts.pagesLimit, 20);
  assert.equal(opts.pages, 0);
  assert.deepEqual(opts.pageRoutes, []);
});

test('parseArgs: `scan example.com --pages all --pages-limit 20` keeps the domain and both flags', () => {
  const r = parseArgs(['node', 'peep', 'scan', 'example.com', '--pages', 'all', '--pages-limit', '20']);
  assert.equal(r.command, 'scan');
  assert.deepEqual(r.domains, ['example.com']);
  assert.equal(r.flags.pages, 'all');
  assert.equal(r.flags['pages-limit'], '20');
});
