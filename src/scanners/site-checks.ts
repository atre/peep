import type { HtmlResult, JsonLdIdMap, ScanningConfig } from '../types.js';
import { mapConcurrent } from '../concurrency.js';
import { isSingleLanguage, languageSigns, type LanguageSigns } from './languages.js';
import { jsonLdIdMap, pageIds, type PageIds } from './jsonld.js';
import { createOgImageProbe, type OgImageProbe, type OgImageState } from './og-image.js';

/** Facts about one page that need the rest of the site or one more request. The
 *  shape is what `scanSeo` takes, so a call site can spread it. */
export interface PageFacts {
  singleLanguage: boolean;
  ogImage?: OgImageState;
}

export interface SitePage { route: string; html: string; pageHtml: HtmlResult; finalUrl: string }

const OG_CONCURRENCY = 8;

function hostOf(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  try { return new URL(url).hostname; } catch { return undefined; }
}

/** What the root page and the `--pages` routes of one scan say together. */
export class SiteChecks {
  private readonly probe: OgImageProbe;
  private readonly targetHost: string | undefined;
  private canonicalHost: string | undefined;
  private rootSigns: LanguageSigns | null = null;
  private pageSigns: LanguageSigns[] = [];
  private ids: PageIds[] = [];

  constructor(private readonly opts: { domain: string; config: ScanningConfig; skipAssets?: boolean; probe?: OgImageProbe }) {
    this.probe = opts.probe ?? createOgImageProbe({ domain: opts.domain, config: opts.config });
    this.targetHost = hostOf(`http://${opts.domain}`);
  }

  get singleLanguage(): boolean { return isSingleLanguage(this.rootSigns, this.pageSigns); }

  async root(page: Omit<SitePage, 'route'>): Promise<PageFacts> {
    this.canonicalHost = hostOf(page.pageHtml.canonicalUrl);
    this.rootSigns = this.signs(page);
    this.ids.push(pageIds(page.html, '/', page.finalUrl));
    return { singleLanguage: this.singleLanguage, ogImage: await this.ogImage(page) };
  }

  /** Facts per page, in the order given. All pages are read before any verdict. */
  async pages(pages: SitePage[]): Promise<PageFacts[]> {
    for (const p of pages) {
      this.pageSigns.push(this.signs(p));
      this.ids.push(pageIds(p.html, p.route, p.finalUrl));
    }
    const singleLanguage = this.singleLanguage;
    return mapConcurrent(pages, OG_CONCURRENCY, async (p) => ({ singleLanguage, ogImage: await this.ogImage(p) }));
  }

  jsonLdIds(): JsonLdIdMap | undefined {
    return jsonLdIdMap(this.ids, [this.targetHost, this.canonicalHost]);
  }

  private signs(p: Omit<SitePage, 'route'>): LanguageSigns {
    return languageSigns(p.html, p.pageHtml.htmlLang, p.finalUrl, [this.targetHost, this.canonicalHost]);
  }

  private async ogImage(p: Omit<SitePage, 'route'>): Promise<OgImageState | undefined> {
    const image = p.pageHtml.ogTags['og:image'];
    if (!image) return undefined;
    if (this.opts.skipAssets) return { state: 'not-probed' };
    return this.probe(image, p.finalUrl, this.canonicalHost ?? hostOf(p.pageHtml.canonicalUrl));
  }
}
