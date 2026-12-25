import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { fileURLToPath } from 'node:url';
import type { CliArgs } from './types.js';

const COMMANDS = ['scan', 'fleet', 'correlate', 'classify', 'report', 'diff', 'check', 'help', 'version'] as const;

/** Exit code for a mistake in the invocation (sysexits EX_USAGE). 2 is taken: it means "critical" in correlate / report / classify / scan. */
export const EXIT_USAGE = 64;

/** A mistake in what the user typed — invalid flag value, unknown name, missing argument, unreadable --config. */
export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UsageError';
  }
}

/** Process exit code for an error that reached main(): 64 for a UsageError, 1 for anything else. */
export function exitCodeFor(err: unknown): number {
  return err instanceof UsageError ? EXIT_USAGE : 1;
}

/** What validateCommandFlags needs beyond the flags: the positionals as typed and the scanner names --only accepts. */
export interface FlagContext {
  positionals?: readonly string[];
  scanners?: readonly string[];
}

/** How a parsed flag key is shown back to the user. */
function showFlag(key: string): string {
  if (Object.hasOwn(FLAG_ALIASES, key)) return FLAG_ALIASES[key];
  if (key.startsWith('-')) return key; // a single-dash token, stored as typed
  return key.length === 1 ? `-${key}` : `--${key}`;
}

/** The commands that read a parsed flag key, or null for a flag peep does not know. */
function flagCommands(key: string): readonly string[] | null {
  const name = Object.hasOwn(FLAG_ALIASES, key) ? FLAG_ALIASES[key] : `--${key}`;
  return Object.hasOwn(FLAG_COMMANDS, name) ? FLAG_COMMANDS[name] : null;
}

/** `--dns` takes what dns.Resolver.setServers takes: an IP, `ip:port` or `[ipv6]:port`. */
export function isDnsServer(value: string): boolean {
  if (isIP(value) !== 0) return true;
  const m = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(value) ?? /^([^:]+):(\d{1,5})$/.exec(value);
  if (m === null || isIP(m[1]) === 0) return false;
  return m[2] === undefined || (Number(m[2]) >= 1 && Number(m[2]) <= 65535);
}

/** Value flags that hold a comma-separated list. */
const LIST_FLAGS = ['only', 'pages', 'require-seo', 'expect-hreflang', 'expect-noindex'];

/** The message for a value flag given an empty value, or a list with no entries. */
function emptyValueMessage(key: string): string {
  // the wording of buildCheckGateOptions, which only sees the bare flag
  return key === 'expect-noindex'
    ? '--expect-noindex needs a route list, e.g. "/404*" — use --expect noindex for the whole site'
    : `${showFlag(key)} needs a value`;
}

/**
 * `help` and `version` run nothing, but a flag peep does not know is still a mistake in the
 * invocation. Flags of other commands are let through there; `-h` is the usual spelling of help.
 */
export function validateInfoFlags(command: string, flags: Record<string, string | boolean>): void {
  if (command !== 'help' && command !== 'version') return;
  for (const key of Object.keys(flags)) {
    if (key === 'help' || key === 'version' || key === 'h' || flagCommands(key)) continue;
    throw new UsageError(`unknown flag: ${showFlag(key)} — "peep help" lists the flags`);
  }
}

/**
 * Flags a command cannot honour are refused, never ignored. Run right after parseArgs.
 * Refused with a UsageError (exit 64): an unknown command, a flag peep does not know, a flag
 * the running command does not read, a value flag with no value, and a value outside what the
 * flag accepts. `--only` is rewritten in place without its empty entries.
 */
export function validateCommandFlags(command: string, flags: Record<string, string | boolean>, ctx: FlagContext = {}): void {
  if (command === 'help' || command === 'version') return;
  if (!(COMMANDS as readonly string[]).includes(command)) {
    throw new UsageError(`unknown command: ${command} (known: ${COMMANDS.join(', ')})`);
  }
  if (command === 'report' && flags.format === 'json') {
    throw new UsageError(
      'report has no JSON output on stdout — use "peep report --out <file>.json" (scans + correlation), "peep correlate -j" (correlation) or "peep fleet -j" (scans + gate rollup)',
    );
  }
  for (const key of Object.keys(flags)) {
    if (key === 'help') {
      if (flags.help !== true) throw new UsageError('--help takes no value');
      continue;
    }
    const commands = flagCommands(key);
    if (!commands) {
      throw new UsageError(`unknown flag: ${showFlag(key)} — "peep ${command} --help" lists the flags ${command} reads`);
    }
    // `report -f text` states the default; only its JSON form is refused (above).
    const reportText = command === 'report' && key === 'format' && flags.format === 'text';
    if (!reportText && !commands.includes(command)) {
      throw new UsageError(`${showFlag(key)} is not a flag of peep ${command} (it works on: ${commands.join(', ')})`);
    }
    if (BOOLEAN_FLAGS.has(key) && flags[key] !== true) {
      throw new UsageError(`${showFlag(key)} takes no value`);
    }
    // A bare --expect-noindex is left to buildCheckGateOptions, which names the flag the user meant.
    if (VALUE_FLAGS.has(key) && (flags[key] === '' || (flags[key] === true && key !== 'expect-noindex'))) {
      throw new UsageError(emptyValueMessage(key));
    }
  }
  for (const key of LIST_FLAGS) {
    const value = flags[key];
    if (typeof value === 'string' && value.split(',').every((entry) => entry.trim() === '')) {
      throw new UsageError(emptyValueMessage(key));
    }
  }
  if (typeof flags.format === 'string' && flags.format !== 'text' && flags.format !== 'json') {
    throw new UsageError(`invalid --format: ${flags.format} — expected text or json`);
  }
  if (typeof flags.only === 'string') {
    const names = flags.only.split(',').map((n) => n.trim()).filter((n) => n !== '');
    const unknown = ctx.scanners ? names.filter((n) => !ctx.scanners!.includes(n)) : [];
    if (unknown.length > 0) {
      throw new UsageError(`unknown scanner(s) in --only: ${unknown.join(', ')} (known: ${ctx.scanners!.join(', ')})`);
    }
    flags.only = names.join(',');
  }
  if (typeof flags.dns === 'string' && !isDnsServer(flags.dns)) {
    throw new UsageError(`invalid --dns: ${flags.dns} — expected an IP address, e.g. 1.1.1.1`);
  }
  // Plain digits only: Number() also reads "1e2", "0x10", "50.5" and " 90".
  for (const key of ['min-score', 'min-seo']) {
    const value = flags[key];
    if (typeof value === 'string' && !(/^\d+$/.test(value) && Number(value) <= 100)) {
      throw new UsageError(`invalid --${key}: ${value} — expected a whole number from 0 to 100`);
    }
  }
  if (typeof flags.expect === 'string' && flags.expect.toLowerCase() !== 'noindex') {
    throw new UsageError(`unknown --expect value: ${flags.expect} (only "noindex" is supported)`);
  }
  if (typeof flags['pages-limit'] === 'string' && !/^[1-9]\d*$/.test(flags['pages-limit'])) {
    throw new UsageError(`invalid --pages-limit: ${flags['pages-limit']} — expected a whole number above 0`);
  }
  const positionals = ctx.positionals ?? [];
  if (positionals.some((p) => p.trim() === '')) {
    throw new UsageError(`empty argument — a ${command === 'diff' ? 'file name' : 'domain'} is an empty string`);
  }
  if (command === 'diff' && positionals.length > 2) {
    throw new UsageError(`diff takes two files — got ${positionals.length}: ${positionals.join(', ')}`);
  }
}

/**
 * `--cluster` names the cluster the gate judges the site as. Run after loadConfig: accepted are a
 * name that starts with "clean" or "adult" (the prefix rule of isAdultCluster) and any cluster
 * the loaded config defines. Anything else used to be judged as a clean cluster without a word.
 */
export function validateClusterFlag(flags: Record<string, string | boolean>, configured: readonly string[]): void {
  const value = flags.cluster;
  if (typeof value !== 'string') return;
  const name = value.trim().toLowerCase();
  if (name.startsWith('clean') || name.startsWith('adult') || configured.includes(value)) return;
  const fromConfig = configured.length > 0 ? `, or a cluster of the config (${configured.join(', ')})` : '';
  throw new UsageError(`unknown --cluster value: ${value} — expected a name that starts with "clean" or "adult"${fromConfig}`);
}

/**
 * Flags that never take a value. Without this list the parser has to guess from
 * the shape of the next token, and any guess eats a domain: `peep scan -q
 * example.com` parsed `example.com` as the value of `-q`, scanning nothing and
 * silently disabling quiet mode at the same time.
 */
const BOOLEAN_FLAGS = new Set([
  'skip-whois',
  'skip-assets',
  'hash-content',
  'skip-content-hash',
  'require-security-txt',
  'require-email-auth',
  'require-indexable',
  'gate',
  'fail-on-regression',
  'prelaunch',
  'allow-noindex',
  'verbose',
  'quiet',
  'json',
  'brief',
  'help',
]);

/** Short flags that never take a value (mirrors BOOLEAN_FLAGS after shortMap expansion). */
const BOOLEAN_SHORT = new Set(['j', 'q', 'v', 'h']);

/** Long flags that take a value: the next token is the value, whatever it looks like (an empty string, a negative number, a command name). */
const VALUE_FLAGS = new Set([
  'format', 'out', 'config', 'only', 'pages', 'pages-limit', 'cluster', 'min-score', 'min-seo', 'require-seo',
  'expect-hreflang', 'expect-noindex', 'expect', 'stage', 'dns', 'lang', 'host', 'fleet', 'pair', 'headers-file',
]);

/** Parsed flag keys whose FLAG_COMMANDS row is not `--<key>`. */
const FLAG_ALIASES: Record<string, string> = { verbose: '-v', quiet: '-q' };

export function parseArgs(argv: string[]): CliArgs {
  const args = argv.slice(2);
  // `peep --version` / `-v` == `peep version`; `--help` == `help` (fleet contract: --version works)
  const first = args[0];
  const command =
    first === '--version' || first === '-v' ? 'version'
    : first && !first.startsWith('-') ? first
    : 'help';
  // args[0] is used up when it names the command; any other leading flag is parsed like the rest
  const namesCommand = first !== undefined && (!first.startsWith('-') || ['--version', '-v', '--help', '-h'].includes(first));
  const domains: string[] = [];
  const flags: Record<string, string | boolean> = {};
  // defineProperty: a plain `flags['__proto__'] = x` adds no key, so the flag would go unseen
  const setFlag = (key: string, value: string | boolean): void => {
    Object.defineProperty(flags, key, { value, enumerable: true, writable: true, configurable: true });
  };

  let i = namesCommand ? 1 : 0;
  while (i < args.length) {
    const arg = args[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const eqIdx = key.indexOf('=');
      if (eqIdx !== -1) {
        setFlag(key.slice(0, eqIdx), key.slice(eqIdx + 1));
      } else if (BOOLEAN_FLAGS.has(key)) {
        // Never consumes the next token, so a following domain stays a domain
        setFlag(key, true);
      } else if (i + 1 < args.length && (!args[i + 1].startsWith('-') || /^-\d/.test(args[i + 1]))) {
        const next = args[i + 1];
        if (VALUE_FLAGS.has(key) || (next && !COMMANDS.includes(next as any))) {
          setFlag(key, next);
          i++;
        } else {
          setFlag(key, true);
        }
      } else {
        setFlag(key, true);
      }
    } else if (arg.startsWith('-') && arg.length === 2) {
      // Short flags
      const shortMap: Record<string, string> = {
        f: 'format',
        o: 'out',
        c: 'config',
        j: 'json',
        q: 'quiet',
        v: 'verbose',
        h: 'help',
      };
      const key = shortMap[arg[1]] ?? arg[1];
      if (key === 'json') {
        flags.format = 'json';
      } else if (BOOLEAN_SHORT.has(arg[1])) {
        // -q/-v are boolean: never swallow the following domain
        setFlag(key, true);
      } else if (i + 1 < args.length && !args[i + 1].startsWith('-')) {
        setFlag(key, args[i + 1]);
        i++;
      } else {
        setFlag(key, true);
      }
    } else if (arg.startsWith('-')) {
      // `-min-seo`, `-xx`, a lone `-`: no flag and no domain. Kept as typed, so it is refused by name.
      setFlag(arg, true);
    } else {
      // Positional — treat as domain
      domains.push(arg);
    }
    i++;
  }

  // `--json` is the fleet-wide spelling (hub TOOLS.md § Finding schema); peep's
  // own flag is `-f json`. `json` was already in BOOLEAN_FLAGS but nothing mapped
  // it onto `format`, so `peep scan example.com --json` printed HUMAN TEXT and
  // exited 0 — a consumer asking for JSON got prose with no signal at all. Worse
  // than erroring, which is why hub-tui had to spell peep's args out by hand.
  if (flags.json === true) {
    if (typeof flags.format === 'string' && flags.format !== 'json') {
      throw new UsageError(`--json conflicts with --format ${flags.format} — pass one or the other`);
    }
    flags.format = 'json';
  }

  return { command, domains, flags };
}

const FLAGS_HELP = `FLAGS
  --format, -f <fmt>     Output format: text or json (default: text)
  --json, -j             Shorthand for --format json (fleet-standard spelling)
  --out, -o <file>       Write output to file (scan/classify: always JSON;
                          correlate/report: .json → JSON, else text report)
  --config, -c <path>    Custom .peeprc config path (must exist and hold only known keys with usable values, else exit 64)
  --only <scanners>      Comma-separated scanner list to run (scan, fleet,
                          correlate, report, check). An unknown name is a
                          usage error.
                          An explicit "whois" here overrides whoisEnabled=false.
  --skip-whois           Skip WHOIS lookups (slow). check skips them anyway,
                          unless --only names whois.
  --skip-assets          Skip asset fetching (favicon/CSS/JS downloads)
  --hash-content         Fetch and hash CSS/JS file content (on by default)
  --skip-content-hash    Skip CSS/JS content hashing (URL-only fingerprinting)
  --pages <n|routes>     Number: fetch top N sitemap pages (merges form endpoints).
                          Routes: comma-separated paths (e.g. /de,/fr) get a per-page
                          SEO/hreflang audit — use for i18n routes a homepage scan misses.
                          On check: each route must answer 2xx and not be noindex;
                          a number is a usage error there (use routes or all).
                          fleet does not gate-audit the pages a number crawls.
  --pages all             Every HTML page the sitemap lists (index followed one level),
                          audited like explicit routes; capped at 100.
  --pages-limit <n>       Raise the --pages all cap (default 100).
                          Pass --pages to report/correlate/fleet as well: without
                          it they correlate homepage markup only, so an identifier
                          that lives on a subpage (a form or booking id on /contact)
                          is never compared across domains.
  -v                     Verbose: check — one line per security check below good
                          (what costs the score); fleet — full per-domain gate
                          failures below the rollup; correlate/report — hash
                          values in correlation findings, and the signals that
                          raise a pair's similarity without a finding
  -q                     Quiet output (suppress per-domain lines, show summary only)
  --brief                Red-only output for gate/hook use: at most 10 lines
                          per domain — missing/bad checks, HTTP errors,
                          NOINDEX, scan errors. No good/warning lines.
                          Implies -q. Works on scan/check/fleet. check also
                          notes each gate you typed that was not evaluated.
  --cluster <name>       Cluster context for check/fleet gate: a name starting
                          with clean or adult, or a cluster of the config.
                          With clusters configured, a site in none is
                          judged as clean
  --min-score <n>        Minimum security score for check/fleet gate (default: 50)
  --require-security-txt Fail check/fleet gate if security.txt is absent or not
                          valid (no Contact, or Expires missing or past)
  --require-email-auth   check/fleet: fail unless SPF (-all/~all) and DMARC
                         (p=quarantine|reject) are published — spoofable domain
  --require-indexable    check/fleet: fail unless the root page and every --pages
                          route can be indexed — no robots.txt Disallow for
                          the route, no noindex in a robots/googlebot meta or
                          X-Robots-Tag, no canonical to another host
  --gate                 fleet: exit 1 when a deploy gate or a scanner fails on
                          any domain; the reason is on stderr
                          (default: fleet exits 0 and only reports the rollup)
  --pair <a=b>           diff: compare domain a of the first file with domain b
                          of the second (preview vs production). Repeatable as
                          a comma-separated list: a=b,c=d
  --fail-on-regression   diff: exit 1 when the comparison reports a regression,
                          or when nothing could be compared; sections that
                          were not compared are named on stderr
                          (default: diff exits 0 and only reports). A check the
                          older file did not evaluate is printed, not counted
  --headers-file <path>  Overlay response headers from a Cloudflare Pages /
                          Netlify _headers file onto what the server sent, per
                          route — grade a local preview with the headers the
                          host will add. The scan says which headers came from
                          the file. A path that is missing or holds no header
                          rule is a usage error; netlify.toml is not read.
  --min-seo <n>          check/fleet: fail if the SEO score of the root page or
                          any --pages route is below n; a partial score
                          names how many checks it covers
  --require-seo <checks> check/fleet: comma-separated SEO check names that must
                          pass on the root page and every --pages route, e.g.
                          "Open Graph,Canonical URL" — blocks a deploy where a
                          page lost its og:image
  --expect-hreflang <g>  check/fleet: comma-separated glob:none pairs, e.g.
                          "/blog/*:none" — routes matching the glob (trailing
                          * = prefix match) are expected to have no hreflang
                          (deliberately untranslated) and are exempted from
                          --require-seo Hreflang / --min-seo on that check
  --expect-noindex <g>   check/fleet: comma-separated route globs (trailing * = prefix) that are noindex by design, e.g. "/404*,/drafts/*" — a NOINDEX on those routes is a note, not a failure. "/" names the root. The routes are exempt from --require-indexable too
  --expect <state>       check/fleet: --expect noindex (aliases: --prelaunch,
                          --allow-noindex, --stage pre-launch)
                          converts a noindex failure into a PASS annotated
                          "noindex (declared pre-launch)" — for a site that's
                          public for a payment-provider review but
                          deliberately kept noindex until go-live. On a site
                          that is indexable it passes with a note. Must be
                          passed explicitly every time — never a .peeprc
                          default — so it can't mask a forgotten noindex
                          after launch. Only "noindex" is accepted — anything
                          else is a usage error.
  --stage pre-launch     check/fleet: alias for --expect noindex. Only
                          "pre-launch" is accepted — anything else is a
                          fatal error, not a silent no-op.
  --dns <server>          Pin DNS resolution to this server (e.g. 1.1.1.1)
                          instead of the OS resolver. Without it, the OS
                          resolver's result still wins — but if it returns
                          NXDOMAIN while <server> (default 1.1.1.1) resolves
                          fine, peep warns instead of a bare ENOTFOUND
                          (stale negative-cache signature after a fresh
                          cutover). Applies to every scanner — dns's own
                          queries plus the fetch()/tls.connect() fallback.
  --lang <xx>             Send Accept-Language: <xx> on every fetch. Default
                          is to send no Accept-Language at all (matches
                          Googlebot) — a hardcoded en-US would skew a
                          locale-default site (e.g. a DE-default store)
                          toward its EN variant. Applies to --pages too.
  --host <domain>         Override the TLS SNI hostname and HTTP Host header
                          sent to the target, while still connecting to the
                          literal target URL/domain — scan a preview URL
                          (e.g. pr-123.vercel.app) and get TLS/security
                          results as if it were the real domain. Independent
                          of an explicit http:// target (scanned over plain
                          HTTP, TLS skipped): usable on any https scan.
  --fleet <path>          Read domains/pages from a fleet.yaml (default:
                          ./fleet.yaml if present) — schema shared with
                          looksy/texter/trusty: domains: [...], pages: [...],
                          locales: [...], viewports: [...] (peep uses only
                          domains + pages). An explicit .peeprc domains list
                          always wins; --pages always wins over fleet.yaml.
                          An explicit path must exist and name a domain (exit 64).`;

const USAGE_LINES: Record<string, string> = {
  scan: 'Usage: peep scan <domain...> [flags]   Full fingerprint report for one or more domains',
  fleet: 'Usage: peep fleet [domain...] [flags]   Scan the given domains (else the .peeprc fleet) + deploy-gate rollup',
  correlate: 'Usage: peep correlate [domain...] [flags]   Scan + cross-site correlation matrix',
  classify: 'Usage: peep classify [domain...] [flags]   Grey-red content classification',
  report: 'Usage: peep report [domain...] [flags]   Full fleet audit — scan + correlate',
  diff: 'Usage: peep diff <fileA> <fileB> [flags]   Compare two scan/report JSON outputs',
  check: 'Usage: peep check <domain> [flags]   Deploy gate: exit 0 = pass, 1 = fail',
};

const SCANNING_COMMANDS = ['scan', 'fleet', 'correlate', 'classify', 'report', 'check'] as const;
const GATE_COMMANDS = ['check', 'fleet'] as const;
const PAGES_FLAG_COMMANDS = ['scan', 'fleet', 'correlate', 'report', 'check'] as const;

/**
 * Which commands read each flag of FLAGS_HELP. The key is the flag as its entry
 * starts (`--format`, `-v`). A flag missing here is shown for every command, so
 * a new flag is never hidden — test/round-2026-11-23-cli.test.ts fails until it is mapped.
 */
export const FLAG_COMMANDS: Record<string, readonly string[]> = {
  '--format': ['scan', 'fleet', 'correlate', 'classify', 'diff', 'check'],
  '--json': ['scan', 'fleet', 'correlate', 'classify', 'diff', 'check'],
  '--out': ['scan', 'classify', 'correlate', 'report'],
  '--config': SCANNING_COMMANDS,
  '--only': PAGES_FLAG_COMMANDS,
  '--skip-whois': ['scan', 'fleet', 'correlate', 'report', 'check'],
  '--skip-assets': ['scan', 'fleet', 'correlate', 'report'],
  '--hash-content': ['scan', 'fleet', 'correlate', 'report'],
  '--skip-content-hash': ['scan', 'fleet', 'correlate', 'report'],
  '--pages': PAGES_FLAG_COMMANDS,
  '--pages-limit': PAGES_FLAG_COMMANDS,
  '-v': ['check', 'fleet', 'correlate', 'report'],
  '-q': ['scan', 'fleet', 'correlate'],
  '--brief': ['scan', 'check', 'fleet'],
  '--cluster': GATE_COMMANDS,
  '--min-score': GATE_COMMANDS,
  '--require-security-txt': GATE_COMMANDS,
  '--require-email-auth': GATE_COMMANDS,
  '--require-indexable': GATE_COMMANDS,
  '--gate': ['fleet'],
  '--pair': ['diff'],
  '--fail-on-regression': ['diff'],
  '--headers-file': SCANNING_COMMANDS,
  '--min-seo': GATE_COMMANDS,
  '--require-seo': GATE_COMMANDS,
  '--expect-hreflang': GATE_COMMANDS,
  '--expect-noindex': GATE_COMMANDS,
  '--expect': GATE_COMMANDS,
  '--stage': GATE_COMMANDS,
  '--prelaunch': GATE_COMMANDS,
  '--allow-noindex': GATE_COMMANDS,
  '--dns': SCANNING_COMMANDS,
  '--lang': SCANNING_COMMANDS,
  '--host': SCANNING_COMMANDS,
  '--fleet': SCANNING_COMMANDS,
};

/** FLAGS_HELP split into one entry per flag: the flag line plus its continuation lines, verbatim. */
function flagEntries(): Array<{ key: string; text: string }> {
  const entries: Array<{ key: string; text: string }> = [];
  for (const line of FLAGS_HELP.split('\n').slice(1)) {
    const m = /^  (-{1,2}[a-z][a-z-]*)/.exec(line);
    if (m) entries.push({ key: m[1], text: line });
    else if (entries.length) entries[entries.length - 1].text += `\n${line}`;
  }
  return entries;
}

export function commandHelp(command: string): string | null {
  if (!USAGE_LINES[command]) return null;
  const flags = flagEntries()
    .filter((e) => !FLAG_COMMANDS[e.key] || FLAG_COMMANDS[e.key].includes(command))
    .map((e) => e.text)
    .join('\n');
  return `${USAGE_LINES[command]}\n\nFLAGS\n${flags}`;
}

export function printHelp(): void {
  console.log(`
peep — Fleet OPSEC scanner

Fingerprint detection, grey-red classification, and cross-site correlation
for a fleet of domains. Detects shared analytics IDs, favicon hashes,
TLS SAN overlap, WHOIS registrant matches, and more.

USAGE
  peep <command> [domains...] [flags]

COMMANDS
  scan <domain...>        Scan one or more domains (full fingerprint report)
  fleet [domain...]       Scan the given domains (else the .peeprc fleet), plus a
                          deploy-gate rollup ("same check fails on N/10
                          domains") using check's own gate flags below
  correlate [domain...]   Scan fleet + compute cross-site correlation matrix
                          (accepts domains as args, or uses .peeprc fleet config)
  classify [domain...]    Grey-red content classification (fleet if no args)
  report                  Full fleet audit — scan + correlate + write report
  diff <fileA> <fileB>    Compare two scan/report JSON outputs
  check <domain>          Deploy-gate check (exit 0=pass, 1=fail)
  version                 Print version
  help                    Show this help

SCANNERS
  dns        A/AAAA/MX/TXT/NS/CNAME/CAA/HTTPS records, SPF, DMARC, DKIM
             (key size), MTA-STS, TLS-RPT, BIMI
  http       Status, headers, timing, redirects, cookies
  tls        Certificate issuer, SAN, protocol, cipher, expiry
  whois      Registrar, registrant, dates, days to expiry (+ RDAP fallback)
  html       Title, meta/OG/Twitter card tags, JSON-LD/structured data,
             structure hashes, comments, form/booking endpoints
  analytics  GA4, GTM, AdSense, Umami, Clarity, Plausible, Hotjar, etc.
  assets     Favicon hash, CSS/JS hashes, fonts (including CSS @font-face),
             images (img + SVG + background-image), security headers of
             same-origin assets that differ from the page's
  robots     robots.txt, ads.txt, security.txt, humans.txt, sitemaps,
             sitemap content hash
  content    Adult keyword scoring, affiliate/ad network detection
  security   Security headers score (HSTS, CSP, X-Frame-Options, etc.),
             cookie flags, mixed content, CORS wildcard, HTML comments
             OPSEC, CSP script allowlist and vendor hosts
  tech       Stack detection (Next.js, WordPress, Tailwind, Cloudflare,
             NEL, etc.)

DERIVED SCORES (selectable via --only)
  security   Security-header score (a real scanner; also shown in reports)
  seo        SEO score derived from html + robots, plus one request per
             og:image. Selecting --only seo runs those source scanners and
             the derivation. Under a partial --only,
             checks whose source scanner didn't run are reported as
             "not evaluated", never as failing.

${FLAGS_HELP}

EXIT CODES
  0  All clear
  1  Warnings — isolation score below correlationWarning threshold, or check,
     fleet --gate or diff --fail-on-regression failed
  2  Critical — shared tracking IDs, cross-cluster violations, a high finding
     between an adult cluster site and a site outside one (raised to critical)
  64 Usage error — unknown command, unknown flag, a flag the command does not
     read, a flag with no value or an invalid one, unknown check or scanner
     name, missing argument, --config file missing or unparsable,
     --headers-file missing or without a rule, a diff input that cannot be
     read or is not JSON, a --pair name that is not in its file. The command
     did not run.

  check is the deploy gate for one domain, fleet --gate for the whole fleet.
  Without --gate, fleet (text or -j) exits 0 even when deploy gates or scanners
  fail. scan exits 0 when scanners fail (2 only for adult content on a clean
  cluster). diff exits 0 with changes; 1 comes only from --fail-on-regression.

CONFIG (.peeprc)
  Searched in order: --config path, ./.peeprc, ./.peeprc.json, ~/.peeprc

  {
    "fleet": {
      "domains": ["a.com", "b.com"],
      "clusters": {
        "clean-1": ["a.com"],
        "adult": ["b.com"]
      }
    },
    "thresholds": {
      "adultScore": 30,
      "correlationWarning": 40,
      "correlationCritical": 70
    },
    "scanning": {
      "concurrency": 5,
      "timeout": 25000,
      "whoisEnabled": true
    }
  }

  Cluster names starting with "adult" are treated as adult clusters.
  Cross-cluster violations (adult signals on clean sites) trigger exit 2.

  scanning.only limits which scanners run fleet-wide (e.g. ["html", "assets", "analytics"]).
  scanning.hashContent (default: true) fetches CSS/JS content for deeper fingerprinting.

EXAMPLES
  peep scan example.com
  peep scan https://example.com --only dns,tls,http
  peep scan example.com --only seo        # derived score: runs html + robots
  peep scan example.com another.com --format json
  peep fleet --skip-whois
  peep fleet -q
  peep correlate
  peep correlate a.com b.com c.com
  peep correlate -j
  peep correlate -v
  peep classify --format json
  peep report --out audit.json
  peep report --pages 5 --out audit.json   # correlate subpage identifiers too
  peep diff audit-2026-01.json audit-2026-02.json
  peep check example.com --cluster clean
  peep check example.com --min-score 70
  peep scan example.com --pages 5
  peep scan example.com --pages /de,/fr     # per-page SEO/hreflang audit
  peep check example.com --require-security-txt
  peep check example.com --require-email-auth              # SPF + DMARC enforced
  peep check example.com --cluster clean --expect noindex   # pre-launch gate
  peep check example.com --cluster clean --prelaunch        # same, shorthand
  peep check example.com --pages /de,/en --require-seo "Open Graph"  # per-route gate
  peep check example.com --pages all --require-indexable   # go-live gate
  peep fleet --gate --min-score 70          # exit 1 when any domain fails
  peep diff preview.json prod.json --pair preview.example.com=example.com
  peep diff before.json after.json --fail-on-regression
  peep scan http://localhost:4321 --headers-file dist/_headers  # local preview
  peep scan example.com --dns 1.1.1.1   # bypass a stale OS negative-cache entry
  peep scan https://pr-123.vercel.app --host example.com  # SNI/Host override

Repo/diff scanning is out of scope — use the gitleaks secrets gate under snuff.
`);
}

export function printVersion(): void {
  console.log(`peep ${PKG_VERSION}`);
}

/** Read once from package.json so `peep version` can't drift from the release. */
const PKG_VERSION: string = (() => {
  try {
    const pkgPath = fileURLToPath(new URL('../package.json', import.meta.url));
    return (JSON.parse(readFileSync(pkgPath, 'utf-8')) as { version?: string }).version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
})();
