import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DnsEngine, encodeAnswer } from "../src/dns/engine.js";
import {
  DomainRateLimiter,
  IdleSpider,
  OrganicIndex,
  PUBLIC_RESOLVERS,
  RankingLedger,
  buildPrivacyHeaders,
  classifyAddress,
  classifyInput,
  compareExternalWeb,
  computeAdaptiveRecrawlMs,
  computeFreshnessFactor,
  configureSearchProxy,
  enforceCompareWikipediaCap,
  expandQueryTerms,
  getSearchProxy,
  isDangerousScheme,
  needsRecrawl,
  parseBingHtml,
  parseBingRss,
  parseDuckDuckGoLite,
  parseGoogleBasicHtml,
  parseYahooHtml,
  recordClickFeedback,
  resolveOmniboxInput,
  stemToken,
  stripClickTrackers,
  unwrapRedirectUrl,
  validateProxyUrl,
  type OrganicDocument,
} from "../src/index.js";

describe("Phase 2: Universal Omnibox Classifier", () => {
  it("auto-detects every valid web address variation with HTTPS-first upgrade", () => {
    expect(classifyInput("anysite.com")).toEqual({ kind: "navigate", url: "https://anysite.com", query: "" });
    expect(classifyInput("www.anysite.com")).toEqual({ kind: "navigate", url: "https://www.anysite.com", query: "" });
    expect(classifyInput("https://anysite.com")).toEqual({ kind: "navigate", url: "https://anysite.com", query: "" });
    expect(classifyInput("http://anysite.com")).toEqual({ kind: "navigate", url: "http://anysite.com", query: "" });
    expect(classifyInput("//anysite.com")).toEqual({ kind: "navigate", url: "https://anysite.com", query: "" });
    expect(classifyInput("//anysite.com/docs?q=1#top")).toEqual({
      kind: "navigate",
      url: "https://anysite.com/docs?q=1#top",
      query: "",
    });
    expect(classifyInput("sub.domain.co.uk/path?a=1#frag")).toEqual({
      kind: "navigate",
      url: "https://sub.domain.co.uk/path?a=1#frag",
      query: "",
    });
    expect(classifyInput("api.site.io:8443")).toEqual({ kind: "navigate", url: "https://api.site.io:8443", query: "" });
    expect(classifyInput("example.technology")).toEqual({ kind: "navigate", url: "https://example.technology", query: "" });
    expect(classifyInput("louvre.museum")).toEqual({ kind: "navigate", url: "https://louvre.museum", query: "" });
    expect(resolveOmniboxInput("gopher://gopher.floodgap.com").kind).toBe("navigate");
    expect(resolveOmniboxInput("elysium://pqc").kind).toBe("navigate");
  });

  it("handles localhost, IPv4, bracketed IPv6, and Unicode/IDN domains safely", () => {
    expect(classifyAddress("localhost")).toEqual({ kind: "navigate", url: "http://localhost", query: "" });
    expect(classifyAddress("localhost:3000")).toEqual({ kind: "navigate", url: "http://localhost:3000", query: "" });
    expect(classifyAddress("//localhost:3000/api")).toEqual({ kind: "navigate", url: "http://localhost:3000/api", query: "" });
    expect(classifyAddress("127.0.0.1:8080")).toEqual({ kind: "navigate", url: "http://127.0.0.1:8080", query: "" });
    expect(classifyAddress("192.168.1.1")).toEqual({ kind: "navigate", url: "http://192.168.1.1", query: "" });
    expect(classifyAddress("[::1]:8080")).toEqual({ kind: "navigate", url: "http://[::1]:8080", query: "" });
    expect(classifyAddress("1.1.1.1")).toEqual({ kind: "navigate", url: "https://1.1.1.1", query: "" });
    expect(classifyAddress("[2001:db8::1]:8443/status")).toEqual({
      kind: "navigate",
      url: "https://[2001:db8::1]:8443/status",
      query: "",
    });
    const idn = classifyAddress("münchen.de");
    expect(idn.kind).toBe("navigate");
    expect(idn.url).toBe("https://xn--mnchen-3ya.de");
    expect(classifyAddress("xn--mnchen-3ya.de").url).toBe("https://xn--mnchen-3ya.de");
  });

  it("blocks dangerous executable schemes and routes non-URL dotted text to Organic search", () => {
    for (const bad of [
      "javascript:alert(1)",
      "  JaVaScRiPt:void(0)",
      "data:text/html,<script>alert(1)</script>",
      "vbscript:msgbox(1)",
      "file:///etc/passwd",
      "blob:https://example.org/1234",
    ]) {
      expect(isDangerousScheme(bad)).not.toBeNull();
      expect(classifyAddress(bad).kind).toBe("blocked");
    }

    for (const query of ["v2.1", "3.14", "Mr. Smith", "how to make money", "a.b", "hello world.com"]) {
      const res = classifyAddress(query);
      expect(res.kind, query).toBe("search");
      expect(res.query).toBe(query);
    }
  });
});

describe("Phase 2: Anti-Metadata Privacy Pack & Per-Search DoH Rotation", () => {
  it("unwraps Google, Bing, r.bing, DuckDuckGo, Yahoo, and Facebook redirects and strips click trackers", () => {
    expect(
      stripClickTrackers("https://www.google.com/url?q=https://example.org/guide%3Fid%3D7%26ved%3Dabc%26srsltid%3Dxyz&sa=U&ei=999"),
    ).toBe("https://example.org/guide?id=7");

    const b64 = Buffer.from("https://finance.example.org/save?msclkid=123&page=2").toString("base64url");
    expect(stripClickTrackers(`https://www.bing.com/ck/a?u=a1${b64}&ntb=1`)).toBe("https://finance.example.org/save?page=2");
    expect(unwrapRedirectUrl("https://r.bing.com/rp?u=https%3A%2F%2Fdocs.example.org%2F")).toBe("https://docs.example.org/");
    expect(stripClickTrackers("https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.net%2F%3Fyclid%3D9%26igshid%3D2")).toBe(
      "https://example.net/",
    );
    expect(unwrapRedirectUrl("https://r.search.yahoo.com/_ylt=1/RU=https%3A%2F%2Fnews.example.org%2Fstory/RK=2/RS=abc")).toBe(
      "https://news.example.org/story",
    );
    expect(unwrapRedirectUrl("https://l.facebook.com/l.php?u=https%3A%2F%2Fblog.example.org%2Fpost")).toBe(
      "https://blog.example.org/post",
    );
  });

  it("strips Sec-CH-UA* Client-Hints, Cookie, Referer and enforces no-store & gzip", () => {
    const headers = buildPrivacyHeaders({
      Cookie: "sid=secret",
      Referer: "https://internal.local/",
      "Sec-CH-UA": '"Chromium";v="128"',
      "Sec-CH-UA-Platform": '"Windows"',
      "Sec-CH-UA-Mobile": "?0",
      "X-Client-Data": "abc",
      "Accept-Language": "fr-FR",
    });
    const lowerKeys = Object.keys(headers).map((k) => k.toLowerCase());
    expect(lowerKeys).not.toContain("cookie");
    expect(lowerKeys).not.toContain("referer");
    expect(lowerKeys.some((k) => k.startsWith("sec-ch-ua"))).toBe(false);
    expect(lowerKeys).not.toContain("x-client-data");
    expect(headers["Accept-Language"]).toBe("en-US,en;q=0.9");
    expect(headers["Cache-Control"]).toBe("no-store");
    expect(headers["Accept-Encoding"]).toContain("gzip");
  });

  it("validates and stores optional SOCKS5/HTTP search proxy configuration", () => {
    expect(validateProxyUrl("socks5h://127.0.0.1:9050")).toBe("socks5h://127.0.0.1:9050");
    expect(validateProxyUrl("http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    expect(validateProxyUrl("ftp://bad.proxy")).toBeNull();
    configureSearchProxy("socks5h://127.0.0.1:9050");
    expect(getSearchProxy()).toBe("socks5h://127.0.0.1:9050");
    configureSearchProxy(null);
    expect(getSearchProxy()).toBeNull();
  });

  it("rotates DoH resolvers per search across the 15 built-in external DNS resolvers", async () => {
    expect(PUBLIC_RESOLVERS.length).toBe(15);
    const seenDohUrls: string[] = [];
    const dns = new DnsEngine({
      transport: {
        async queryUdp(_ip, packet) {
          return encodeAnswer(packet, "93.184.216.34");
        },
        async queryDoh(url, packet) {
          seenDohUrls.push(url);
          return encodeAnswer(packet, "93.184.216.34");
        },
      },
    });
    const r1 = await dns.lookupRotated("example.org");
    const r2 = await dns.lookupRotated("example.com");
    const r3 = await dns.lookupRotated("example.net");
    expect(r1.chosen).toBe("93.184.216.34");
    expect(r2.chosen).toBe("93.184.216.34");
    expect(r3.chosen).toBe("93.184.216.34");
    expect(new Set(seenDohUrls).size).toBe(3);
  });
});

describe("Phase 2: Multi-Engine Cookie-Free Web Compare & Wikipedia Cap", () => {
  it("parses Bing RSS/HTML, DDG Lite, Yahoo, Google basic HTML and caps Wikipedia to max 2", () => {
    const bingRss = parseBingRss(
      `<rss><channel><item><title>Budgeting 101</title><link>https://www.nerdwallet.com/article/finance/how-to-make-money</link><description>Practical ways to earn income</description></item></channel></rss>`,
    );
    expect(bingRss.length).toBe(1);
    expect(bingRss[0].source).toBe("bing");

    const bingHtml = parseBingHtml(
      `<li class="b_algo"><h2><a href="https://www.investopedia.com/ways-to-make-money">Investopedia Guide</a></h2><p>Legitimate income ideas.</p></li>`,
    );
    expect(bingHtml[0].url).toBe("https://www.investopedia.com/ways-to-make-money");

    const ddgLite = parseDuckDuckGoLite(
      `<a class="result-link" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.forbes.com%2Fadvisor%2F">Forbes Advisor</a>`,
    );
    expect(ddgLite[0].url).toBe("https://www.forbes.com/advisor/");

    const yahoo = parseYahooHtml(
      `<a href="https://r.search.yahoo.com/_ylt=1/RU=https%3A%2F%2Fwww.bankrate.com%2Ffinance%2F/RK=2/RS=x">Bankrate Finance Guide</a>`,
    );
    expect(yahoo[0].url).toBe("https://www.bankrate.com/finance/");

    const google = parseGoogleBasicHtml(
      `<a href="/url?q=https://www.shopify.com/blog/make-money-online&amp;sa=U&amp;ved=123">Shopify Make Money Online</a>`,
    );
    expect(google[0].url).toBe("https://www.shopify.com/blog/make-money-online");

    const capped = enforceCompareWikipediaCap(
      [
        { title: "W1", url: "https://en.wikipedia.org/wiki/Money", snippet: "s", source: "bing" },
        { title: "W2", url: "https://en.wikipedia.org/wiki/Income", snippet: "s", source: "bing" },
        { title: "W3", url: "https://en.wikipedia.org/wiki/Side_job", snippet: "s", source: "bing" },
        { title: "Real", url: "https://www.nerdwallet.com/make-money", snippet: "s", source: "bing" },
      ],
      2,
    );
    expect(capped.filter((h) => h.url.includes("wikipedia.org")).length).toBe(2);
    expect(capped.some((h) => h.url.includes("nerdwallet.com"))).toBe(true);
  });

  it("runs live cookie-free Web Compare on 'how to make money' with diverse non-Wikipedia mainstream web domains", async () => {
    const report = await compareExternalWeb("how to make money");
    expect(report.cookieFreeSession).toBe(true);
    const wikiCount = report.hits.filter((h) => h.url.includes("wikipedia.org")).length;
    expect(wikiCount).toBeLessThanOrEqual(2);
    const nonWikiHosts = new Set(
      report.hits
        .filter((h) => !h.url.includes("wikipedia.org"))
        .map((h) => {
          try {
            return new URL(h.url).hostname.replace(/^www\./, "");
          } catch {
            return "";
          }
        })
        .filter(Boolean),
    );
    expect(nonWikiHosts.size).toBeGreaterThanOrEqual(8);
    console.log(`[PHASE2 LIVE WEB COMPARE] q="how to make money" -> ${report.hits.length} hits, ${nonWikiHosts.size} distinct non-wiki hosts, wiki=${wikiCount}, ${report.elapsedMs}ms`);
  }, 20000);
});

describe("Phase 2: IdleSpider, Rate Limiter, Stemming/Freshness & Click-Feedback Learning", () => {
  it("enforces polite rate limiting, adaptive recrawl, and Private Mode pause in IdleSpider", async () => {
    const limiter = new DomainRateLimiter(5000);
    expect(limiter.canCrawl("https://example.org/a", 1000)).toBe(true);
    limiter.markCrawled("https://example.org/a", 1000);
    expect(limiter.canCrawl("https://example.org/b", 2000)).toBe(false);
    expect(limiter.canCrawl("https://example.org/b", 7000)).toBe(true);

    const staleDoc: OrganicDocument = {
      id: "d1",
      url: "https://seed.example.org/index",
      title: "Seed Guide",
      snippet: "Overview of seed topics.",
      text: "Overview of seed topics and curated primary references for testing.",
      outLinks: ["https://child.example.org/article"],
      protocol: "https",
      source: "rss-news",
      field: "news",
      crawledAt: new Date(Date.now() - 48 * 3600 * 1000).toISOString(),
    };
    expect(computeAdaptiveRecrawlMs(staleDoc)).toBe(4 * 60 * 60 * 1000);
    expect(needsRecrawl(staleDoc)).toBe(true);

    const dir = mkdtempSync(join(tmpdir(), "elysium-idle-test-"));
    try {
      const idx = new OrganicIndex(join(dir, "organic-index.json"), 20);
      idx.upsertMany([staleDoc]);
      const spider = new IdleSpider({
        index: idx,
        rateLimiter: new DomainRateLimiter(0),
        maxPerTick: 2,
        fetcher: async (u) => ({
          status: 200,
          body: `<html><head><title>Child Article ${u}</title></head><body><main><p>Substantial clean article body with plenty of useful information about independent publishing and open web research.</p></main></body></html>`,
          contentType: "text/html",
        }),
      });
      const skipped = await spider.tickOnce({ privateMode: true });
      expect(skipped.skippedPrivate).toBe(true);
      expect(skipped.crawled).toBe(0);

      const ran = await spider.tickOnce({ privateMode: false });
      expect(ran.skippedPrivate).toBe(false);
      expect(ran.crawled).toBeGreaterThanOrEqual(1);
      expect(idx.getAll().some((d) => d.url.includes("child.example.org"))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("applies stemming, synonym expansion, freshness decay, and Private-Mode-safe click feedback", () => {
    expect(stemToken("earning")).toBe("earn");
    expect(stemToken("strategies")).toBe("strategy");
    const expanded = expandQueryTerms("making money privacy");
    expect(expanded).toContain("income");
    expect(expanded).toContain("private");

    const fresh = computeFreshnessFactor(new Date().toISOString());
    const old = computeFreshnessFactor("2018-01-01T00:00:00Z");
    expect(fresh).toBeGreaterThan(old);

    const dir = mkdtempSync(join(tmpdir(), "elysium-click-test-"));
    try {
      const ledger = new RankingLedger(join(dir, "ranking-ledger.json.gz"));
      expect(recordClickFeedback("https://private.example.org/p", "test", { privateMode: true, ledger })).toBe(false);
      expect(ledger.getHostWeight("https://private.example.org/p")).toBe(1.0);

      expect(recordClickFeedback("https://useful.example.org/p", "test", { privateMode: false, ledger })).toBe(true);
      expect(ledger.getHostWeight("https://useful.example.org/p")).toBeGreaterThan(1.0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Phase 2: Desktop GUI Responsiveness, Developer Mode & Zero Dead Controls Audit", () => {
  const root = join(__dirname, "..", "..", "..");
  const chromeCss = readFileSync(join(root, "apps", "desktop", "src", "renderer", "chrome.css"), "utf8");
  const chromeJs = readFileSync(join(root, "apps", "desktop", "src", "renderer", "chrome.js"), "utf8");
  const indexHtml = readFileSync(join(root, "apps", "desktop", "src", "renderer", "index.html"), "utf8");
  const pagesTs = readFileSync(join(root, "apps", "desktop", "src", "main", "pages.ts"), "utf8");
  const mainTs = readFileSync(join(root, "apps", "desktop", "src", "main", "main.ts"), "utf8");

  it("enforces dynamic overlay height, responsive CSS, 26px lock + 16px favicon pairing, and no clipping", () => {
    expect(chromeJs).not.toContain("setOverlay(280)");
    expect(chromeJs).toContain("menuPanel.scrollHeight");
    expect(chromeCss).toContain("max-height: calc(100vh - 70px)");
    expect(chromeCss).toContain("overflow-y: auto");
    expect(chromeCss).toContain("height: 26px");
    expect(chromeCss).toContain("min-height: 36px");
    expect(chromeCss).toContain("@media (max-width: 640px)");
    expect(pagesTs).toContain("@media (max-width: 640px)");
    expect(indexHtml).toContain('id="siteFavicon"');
    expect(mainTs).toContain("page-favicon-updated");
  });

  it("hides technical telemetry behind optional Developer Mode and wires every menu route with zero dead controls", () => {
    expect(mainTs).toContain("let developerMode = false;");
    expect(chromeJs).toContain("if (!developerMode)");
    expect(indexHtml).toContain('id="menuDevMode"');
    expect(pagesTs).toContain('meta name="referrer" content="no-referrer"');
    expect(pagesTs).toContain('referrerpolicy="no-referrer"');

    // Every data-go="elysium://..." in index.html must have a handler in pages.ts
    const routes = [...indexHtml.matchAll(/data-go="elysium:\/\/([a-z0-9-]+)"/gi)].map((m) => m[1]);
    expect(routes.length).toBeGreaterThanOrEqual(7);
    for (const route of routes) {
      expect(pagesTs.includes(`url.hostname === "${route}"`), `pages.ts must handle elysium://${route}`).toBe(true);
    }
  });
});
