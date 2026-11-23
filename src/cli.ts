import { readFileSync } from 'node:fs';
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

/** Flags a command cannot honour are refused, never ignored. Run right after parseArgs. */
export function validateCommandFlags(command: string, flags: Record<string, string | boolean>): void {
  if (command === 'report' && flags.format === 'json') {
    throw new UsageError(
      'report has no JSON output on stdout — use "peep report --out <file>.json" (scans + correlation), "peep correlate -j" (correlation) or "peep fleet -j" (scans + gate rollup)',
    );
  }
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
  'prelaunch',
  'allow-noindex',
  'verbose',
  'quiet',
  'json',
  'brief',
  'help',
]);

/** Short flags that never take a value (mirrors BOOLEAN_FLAGS after shortMap expansion). */
const BOOLEAN_SHORT = new Set(['j', 'q', 'v']);

export function parseArgs(argv: string[]): CliArgs {
  const args = argv.slice(2);
  // `peep --version` / `-v` == `peep version`; `--help` == `help` (fleet contract: --version works)
  const first = args[0];
  const command =
    first === '--version' || first === '-v' ? 'version'
    : first && !first.startsWith('-') ? first
    : 'help';
  const domains: string[] = [];
  const flags: Record<string, string | boolean> = {};

  let i = 1;
  while (i < args.length) {
    const arg = args[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const eqIdx = key.indexOf('=');
      if (eqIdx !== -1) {
        flags[key.slice(0, eqIdx)] = key.slice(eqIdx + 1);
      } else if (BOOLEAN_FLAGS.has(key)) {
        // Never consumes the next token, so a following domain stays a domain
        flags[key] = true;
      } else if (i + 1 < args.length && !args[i + 1].startsWith('-')) {
        const next = args[i + 1];
        if (next && !COMMANDS.includes(next as any)) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      } else {
        flags[key] = true;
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
      };
      const key = shortMap[arg[1]] ?? arg[1];
      if (key === 'json') {
        flags.format = 'json';
      } else if (BOOLEAN_SHORT.has(arg[1])) {
        // -q/-v are boolean: never swallow the following domain
        flags[key] = true;
      } else if (i + 1 < args.length && !args[i + 1].startsWith('-')) {
        flags[key] = args[i + 1];
        i++;
      } else {
        flags[key] = true;
      }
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
  --config, -c <path>    Custom .peeprc config path
  --only <scanners>      Comma-separated scanner list to run (scan, fleet, check).
                          An explicit "whois" here overrides whoisEnabled=false.
  --skip-whois           Skip WHOIS lookups (slow)
  --skip-assets          Skip asset fetching (favicon/CSS/JS downloads)
  --hash-content         Fetch and hash CSS/JS file content (on by default)
  --skip-content-hash    Skip CSS/JS content hashing (URL-only fingerprinting)
  --pages <n|routes>     Number: fetch top N sitemap pages (merges form endpoints).
                          Routes: comma-separated paths (e.g. /de,/fr) get a per-page
                          SEO/hreflang audit — use for i18n routes a homepage scan misses.
                          On check: each route must answer 2xx and not be noindex.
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
                          values in correlation findings
  -q                     Quiet output (suppress per-domain lines, show summary only)
  --brief                Red-only output for gate/hook use: at most 10 lines
                          per domain — missing/bad checks, HTTP errors,
                          NOINDEX, scan errors. No good/warning lines.
                          Implies -q. Works on scan/check/fleet.
  --cluster <name>       Cluster context for check/fleet gate (clean|adult)
  --min-score <n>        Minimum security score for check/fleet gate (default: 50)
  --require-security-txt Fail check/fleet gate if security.txt is absent
  --require-email-auth   check/fleet: fail unless SPF (-all/~all) and DMARC
                         (p=quarantine|reject) are published — spoofable domain
  --min-seo <n>          check/fleet: fail if the SEO score of the root page or
                          any --pages route is below n
  --require-seo <checks> check/fleet: comma-separated SEO check names that must
                          pass on the root page and every --pages route, e.g.
                          "Open Graph,Canonical URL" — blocks a deploy where a
                          page lost its og:image
  --expect-hreflang <g>  check/fleet: comma-separated glob:none pairs, e.g.
                          "/blog/*:none" — routes matching the glob (trailing
                          * = prefix match) are expected to have no hreflang
                          (deliberately untranslated) and are exempted from
                          --require-seo Hreflang / --min-seo on that check
  --expect-noindex <g>   check/fleet: comma-separated route globs (trailing * = prefix) that are noindex by design, e.g. "/404*,/drafts/*" — a NOINDEX on those routes is a note, not a failure
  --expect <state>       check/fleet: --expect noindex (aliases: --prelaunch,
                          --allow-noindex, --stage pre-launch)
                          converts a noindex failure into a PASS annotated
                          "noindex (declared pre-launch)" — for a site that's
                          public for a payment-provider review but
                          deliberately kept noindex until go-live. Must be
                          passed explicitly every time — never a .peeprc
                          default — so it can't mask a forgotten noindex
                          after launch.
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
                          of an explicit http:// target (which skips TLS
                          entirely — see below): usable on any https scan.
  --fleet <path>          Read domains/pages from a fleet.yaml (default:
                          ./fleet.yaml if present) — schema shared with
                          looksy/texter/trusty: domains: [...], pages: [...],
                          locales: [...], viewports: [...] (peep uses only
                          domains + pages). An explicit .peeprc domains list
                          always wins; --pages always wins over fleet.yaml.`;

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
  '--skip-whois': ['scan', 'fleet', 'correlate', 'report'],
  '--skip-assets': ['scan', 'fleet', 'correlate', 'report'],
  '--hash-content': ['scan', 'fleet', 'correlate'],
  '--skip-content-hash': ['scan', 'fleet', 'correlate'],
  '--pages': PAGES_FLAG_COMMANDS,
  '--pages-limit': PAGES_FLAG_COMMANDS,
  '-v': ['check', 'fleet', 'correlate'],
  '-q': ['scan', 'fleet', 'correlate'],
  '--brief': ['scan', 'check', 'fleet'],
  '--cluster': GATE_COMMANDS,
  '--min-score': GATE_COMMANDS,
  '--require-security-txt': GATE_COMMANDS,
  '--require-email-auth': GATE_COMMANDS,
  '--min-seo': GATE_COMMANDS,
  '--require-seo': GATE_COMMANDS,
  '--expect-hreflang': GATE_COMMANDS,
  '--expect-noindex': GATE_COMMANDS,
  '--expect': GATE_COMMANDS,
  '--stage': GATE_COMMANDS,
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
  dns        A/AAAA/MX/TXT/NS/CNAME records
  http       Status, headers, timing, redirects, cookies
  tls        Certificate issuer, SAN, protocol, cipher, expiry
  whois      Registrar, registrant, dates (+ RDAP fallback)
  html       Title, meta/OG/Twitter card tags, JSON-LD/structured data,
             structure hashes, comments, form/booking endpoints
  analytics  GA4, GTM, AdSense, Umami, Clarity, Plausible, Hotjar, etc.
  assets     Favicon hash, CSS/JS hashes, fonts (including CSS @font-face),
             images (img + SVG + background-image)
  robots     robots.txt, ads.txt, security.txt, humans.txt, sitemaps,
             sitemap content hash
  content    Adult keyword scoring, affiliate/ad network detection
  security   Security headers score (HSTS, CSP, X-Frame-Options, etc.),
             CORS wildcard, HTML comments OPSEC, CSP script allowlist
  tech       Stack detection (Next.js, WordPress, Tailwind, Cloudflare,
             NEL, etc.)

DERIVED SCORES (selectable via --only)
  security   Security-header score (a real scanner; also shown in reports)
  seo        SEO score derived from html + robots. Selecting --only seo runs
             those source scanners and the derivation. Under a partial --only,
             checks whose source scanner didn't run are reported as
             "not evaluated", never as failing.

${FLAGS_HELP}

EXIT CODES
  0  All clear
  1  Warnings — isolation score below correlationWarning threshold, or check failed
  2  Critical — shared tracking IDs, cross-cluster violations
  64 Usage error — invalid flag value, unknown check name, missing argument,
     --config file missing or unparsable. The command did not run.

  Only check is a deploy gate. scan and fleet (text or -j) exit 0 even when
  deploy gates or scanners fail (scan exits 2 only for adult content on a clean
  cluster) — gate with: peep check <domain>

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
