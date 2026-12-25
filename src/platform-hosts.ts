/** Hosting suffixes whose DNS zone belongs to the platform: the owner of
 *  `<site>.<suffix>` cannot publish a TXT or MX record there. */
export const PLATFORM_SUFFIXES = [
  'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'github.io', 'web.app',
  'firebaseapp.com', 'onrender.com', 'fly.dev', 'herokuapp.com', 'azurewebsites.net',
];

/** The platform suffix `host` sits under; null for any other host, and for the
 *  platform's own name (`pages.dev` itself). */
export function platformSuffix(host: string): string | null {
  const h = host.trim().toLowerCase().replace(/\.$/, '').replace(/:\d+$/, '');
  return PLATFORM_SUFFIXES.find((s) => h.endsWith(`.${s}`)) ?? null;
}
