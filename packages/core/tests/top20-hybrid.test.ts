import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { DnsEngine } from "../src/dns/engine.js";
import {
  OrganicIndex,
  RankingLedger,
  buildQueryAwareSnippet,
  buildRankedOrganic,
  canonicalizeUrl,
  deduplicateOrganicDocs,
  extractCleanHtml,
  isAllowedCrawlContentType,
  isForbiddenScraperUrl,
  parseSitemapXml,
  runSearchAsync,
  sanitizeCrawlUrl,
  type OrganicDocument,
} from "../src/index.js";

function makeDoc(i: number, overrides: Partial<OrganicDocument> = {}): OrganicDocument {
  return {
    id: `doc-${i}`,
    url: `https://site${i}.example.org/guide-${i}`,
    title: ["Budgeting Basics for Households","Retirement Index Funds Explained","Small Business Accounting Principles","Tax Deduction Strategies for Freelancers","Real Estate Cash Flow Analysis","Emergency Savings Accounts Overview","Corporate Bond Yield Curves","Dividend Reinvestment Plans Guide"][i % 8] + " #" + i,
    snippet: `Practical steps and verified resources for guide ${i}.`,
    text: `Practical steps and verified resources for guide ${i}. Building long-term financial literacy requires budgeting, saving, and investing carefully.`,
    outLinks: [`https://ref${i}.example.org/source`],
    headings: [`Guide ${i} Overview`],
    publishedAt: "2026-01-15T10:00:00Z",
    protocol: "https",
    source: "primary-source",
    field: "finance",
    crawledAt: new Date(Date.now() - i * 1000).toISOString(),
    ...overrides,
  };
}

describe("Top-20 Hybrid Optimizations: Sharded .json.gz Index & Learned Capstone Ledger", () => {
  it("persists and reloads 16 compressed .json.gz shards with atomic manifest and migrates legacy organic-index.json", () => {
    const dir = mkdtempSync(join(tmpdir(), "elysium-shards-test-"));
    try {
      const legacyPath = join(dir, "organic-index.json");
      const legacyDocs = [makeDoc(1), makeDoc(2)];
      writeFileSync(legacyPath, JSON.stringify(legacyDocs), "utf8");

      // Legacy migration on load() -> writes organic-manifest.json + 16 .json.gz shards
      const idx = new OrganicIndex(legacyPath, 5);
      expect(idx.size).toBe(2);
      expect(existsSync(join(dir, "organic-manifest.json"))).toBe(true);

      // Verify shard files are valid gzipped JSON
      let totalFromShards = 0;
      for (let s = 0; s < 16; s++) {
        const sp = join(dir, `organic-shard-${String(s).padStart(2, "0")}.json.gz`);
        expect(existsSync(sp)).toBe(true);
        const raw = JSON.parse(gunzipSync(readFileSync(sp)).toString("utf8")) as OrganicDocument[];
        totalFromShards += raw.length;
      }
      expect(totalFromShards).toBe(2);

      // Upsert beyond maxDocs (5) -> LRU + quality eviction keeps <= 5
      idx.upsertMany([makeDoc(3), makeDoc(4), makeDoc(5), makeDoc(6), makeDoc(7)]);
      expect(idx.size).toBe(5);

      // Private mode firewall: must never mutate or persist
      const addedPrivate = idx.upsertMany([makeDoc(99)], { privateMode: true });
      expect(addedPrivate).toBe(0);
      expect(idx.size).toBe(5);
      expect(idx.indexVisitedPage("https://secret.example.org/", "Secret", "Private body content here.", [], { privateMode: true })).toBeNull();

      // Reload fresh instance from compressed shards
      const reloaded = new OrganicIndex(legacyPath, 5);
      expect(reloaded.size).toBe(5);
      expect(reloaded.getAll().some((d) => d.url.includes("secret.example.org"))).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("persists compressed learned Capstone 56 and Capstone 57 weight ledger (ranking-ledger.json.gz) and respects Private Mode", () => {
    const dir = mkdtempSync(join(tmpdir(), "elysium-ledger-test-"));
    try {
      const ledgerPath = join(dir, "ranking-ledger.json.gz");
      const ledger = new RankingLedger(ledgerPath);
      expect(ledger.getHostWeight("https://authority.example.org/a")).toBe(1.0);

      ledger.recordObservation("https://authority.example.org/a", 0.92, true);
      ledger.recordObservation("https://authority.example.org/b", 0.9, true);
      ledger.recordObservation("https://lowquality.example.org/c", 0.1, false);
      // Private mode must be ignored
      ledger.recordObservation("https://private-only.example.org/x", 0.95, true, { privateMode: true });

      expect(existsSync(ledgerPath)).toBe(true);
      const rawGz = JSON.parse(gunzipSync(readFileSync(ledgerPath)).toString("utf8")) as Record<string, unknown>;
      expect(Object.keys(rawGz)).toContain("authority.example.org");
      expect(Object.keys(rawGz)).not.toContain("private-only.example.org");

      const reloaded = new RankingLedger(ledgerPath);
      expect(reloaded.getHostWeight("https://authority.example.org/")).toBeGreaterThan(1.05);
      expect(reloaded.getHostWeight("https://lowquality.example.org/")).toBeLessThan(1.0);
      expect(reloaded.getHostWeight("https://private-only.example.org/")).toBe(1.0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Top-20 Hybrid Optimizations: Canonical URL, Sanitizer, Metadata, Sitemap & Snippet Windowing", () => {
  it("strips tracking parameters & fragments and blocks javascript:, data:, file: URLs", () => {
    expect(
      canonicalizeUrl("https://Example.ORG/path/to/article/?utm_source=x&utm_medium=social&fbclid=123&gclid=456&mc_cid=7&mc_eid=8&id=42#top"),
    ).toBe("https://example.org/path/to/article?id=42");
    expect(canonicalizeUrl("https://example.org/guide/")).toBe("https://example.org/guide");
    expect(canonicalizeUrl("https://example.org/")).toBe("https://example.org/");

    expect(sanitizeCrawlUrl("javascript:alert(1)")).toBeNull();
    expect(sanitizeCrawlUrl("  JaVaScRiPt:void(0)")).toBeNull();
    expect(sanitizeCrawlUrl("data:text/html,<script>alert(1)</script>")).toBeNull();
    expect(sanitizeCrawlUrl("file:///etc/passwd")).toBeNull();
    expect(sanitizeCrawlUrl("https://www.sba.gov/business-guide")).toBe("https://www.sba.gov/business-guide");
    expect(sanitizeCrawlUrl("gopher://gopher.floodgap.com/1/")).toBe("gopher://gopher.floodgap.com/1/");
  });

  it("extracts structured metadata, parses sitemap.xml, guards binary content-types, deduplicates near-duplicates, and windows snippets", () => {
    const html = `<!doctype html><html><head>
      <meta property="og:title" content="How to Start a Small Business"/>
      <meta property="og:description" content="Official step-by-step guide to launching a small business."/>
      <meta property="article:published_time" content="2026-03-01T12:00:00Z"/>
      <link rel="canonical" href="https://www.sba.gov/business-guide/?utm_campaign=spring"/>
      </head><body><h1>Small Business Steps</h1><h2>Funding Options</h2>
      <p>Starting a small business begins with market research and a clear business plan.</p>
      <a href="javascript:evil()">Evil</a><a href="https://www.irs.gov/businesses/">IRS</a></body></html>`;
    const parsed = extractCleanHtml(html, "https://www.sba.gov/business-guide/?fbclid=abc");
    expect(parsed.ok).toBe(true);
    expect(parsed.title).toBe("How to Start a Small Business");
    expect(parsed.publishedAt).toBe("2026-03-01T12:00:00Z");
    expect(parsed.canonicalUrl).toBe("https://www.sba.gov/business-guide");
    expect(parsed.headings).toContain("Small Business Steps");
    expect(parsed.outLinks).toContain("https://www.irs.gov/businesses");
    expect(parsed.outLinks.some((u) => u.startsWith("javascript:"))).toBe(false);

    const xml = `<?xml version="1.0"?><urlset>
      <url><loc>https://www.sba.gov/guide/plan/?utm_source=xml</loc></url>
      <url><loc>javascript:alert(1)</loc></url>
      <url><loc>https://www.sba.gov/guide/fund/</loc></url>
    </urlset>`;
    const locs = parseSitemapXml(xml, "https://www.sba.gov/");
    expect(locs).toEqual(["https://www.sba.gov/guide/plan", "https://www.sba.gov/guide/fund"]);

    expect(isAllowedCrawlContentType("text/html; charset=utf-8")).toBe(true);
    expect(isAllowedCrawlContentType("application/json")).toBe(true);
    expect(isAllowedCrawlContentType("image/png")).toBe(false);
    expect(isAllowedCrawlContentType("application/pdf")).toBe(false);
    expect(isAllowedCrawlContentType("video/mp4")).toBe(false);

    const deduped = deduplicateOrganicDocs([
      makeDoc(1, { url: "https://a.example.org/1", title: "How to Make Money Freelancing Online | Site A" }),
      makeDoc(2, { url: "https://b.example.org/2", title: "How to Make Money Freelancing Online - Site B", text: "Short" }),
    ]);
    expect(deduped).toHaveLength(1);

    const longText = "Welcome to our portal with general navigation links. " +
      "Here is an unrelated weather note about clouds. " +
      "Freelance software consulting is a reliable way to make money online with real skills. " +
      "Footer copyright information.";
    const snippet = buildQueryAwareSnippet(longText, "make money online", 160);
    expect(snippet.toLowerCase()).toContain("make money online");
  });
});

describe("Top-20 Hybrid Optimizations: Capstone 56 and Capstone 57 Domain-Diversity Cap & Desktop CSP/Wiki Compliance", () => {
  it("preserves all valid results without tail-dropping, interleaves hosts naturally, and keeps Capstone scores monotonically non-increasing", () => {
    const hits = [];
    for (let i = 0; i < 10; i++) {
      hits.push({
        id: `wiki-${i}`,
        title: `Finance Topic Number ${i} Overview`,
        url: `https://en.wikipedia.org/wiki/Topic_${i}`,
        path: "Organic/en.wikipedia.org",
        snippet: `Detailed encyclopedic overview of finance topic number ${i} with practical context.`,
        bm25: 0.9 - i * 0.01,
        semantic: 0.9 - i * 0.01,
        hybrid: 0.9 - i * 0.01,
        authority: 0.88,
        shard: "s1",
        field: "finance",
        source: "wikipedia-organic",
      });
    }
    for (let i = 0; i < 5; i++) {
      hits.push({
        id: `primary-${i}`,
        title: `Primary Finance Guide ${i}`,
        url: `https://site${i}.example.org/finance-guide`,
        path: `Organic/site${i}.example.org`,
        snippet: `Actionable primary finance guide ${i} with real steps and examples.`,
        bm25: 0.72,
        semantic: 0.72,
        hybrid: 0.72,
        authority: 0.85,
        shard: "s2",
        field: "finance",
        source: "primary-source",
      });
    }
    // Also inject an unsafe javascript: URL to ensure buildRankedOrganic rejects it
    hits.push({
      id: "xss-1",
      title: "Finance XSS",
      url: "javascript:alert(1)",
      path: "Bad",
      snippet: "Should never appear",
      bm25: 1.0,
      semantic: 1.0,
      hybrid: 1.0,
      authority: 1.0,
      shard: "s1",
      field: "web",
      source: "bad",
    });

    const ranked = buildRankedOrganic("finance guide", hits, [], { weights: { s1: 0.2, s2: 0.2 } }, 0.8);
    expect(ranked.some((c) => c.url.startsWith("javascript:"))).toBe(false);

    // Tail-drop fix: all 15 valid hits are preserved (zero silently discarded, zero artificial domain bans)
    expect(ranked).toHaveLength(15);
    // Natural host interleaving on first pass: all 5 distinct primary-source hosts + top 3 wiki hits appear in top 8
    const top8Hosts = new Set(ranked.slice(0, 8).map((c) => new URL(c.url).hostname.replace(/^www\./, "")));
    expect(top8Hosts.size).toBe(6);

    for (let i = 1; i < ranked.length; i++) {
      expect(ranked[i - 1].scores.capstone).toBeGreaterThanOrEqual(ranked[i].scores.capstone);
    }
  });

  it("verifies desktop pages.ts has strict CSP, Wiki search box, expanding-crawl state, URL sanitizer, and zero forbidden terms", () => {
    const pagesSrc = readFileSync(join(__dirname, "..", "..", "..", "apps/desktop/src/main/pages.ts"), "utf8");
    expect(pagesSrc).toContain("Content-Security-Policy");
    expect(pagesSrc).toContain("default-src 'none'");
    expect(pagesSrc).toContain("wikiSearch");
    expect(pagesSrc).toContain("No exact match yet — expanding crawl");
    expect(pagesSrc).toContain("sanitizeCrawlUrl");
    expect(pagesSrc).not.toMatch(/\b(ACME|SHA-512|50 rounds|MD6-128)\b/i);
  });

  it("runs live standalone 'how to make money' organic search with >= 12 distinct open-web domains, 0 elysium://, and 63/63 algorithms naturally", async () => {
    const dir = mkdtempSync(join(tmpdir(), "elysium-live-top20-"));
    try {
      const index = new OrganicIndex(join(dir, "organic-index.json"));
      const ledger = new RankingLedger(join(dir, "ranking-ledger.json.gz"));
      const dns = new DnsEngine();
      const result = await runSearchAsync({ inquiry: "how to make money" }, { online: true, dns, index, ledger });

      expect(result.organic).toBeTruthy();
      expect(result.organic!.externalScrapersUsed).toBe(false);
      expect(result.trace).toHaveLength(63);
      expect(result.trace.filter((t) => t.ran)).toHaveLength(63);
      expect(result.ranked_organic.length).toBeGreaterThan(5);

      for (const card of result.ranked_organic) {
        expect(card.url).toMatch(/^(https?|gopher):\/\//i);
        expect(card.url.toLowerCase().startsWith("elysium://")).toBe(false);
        expect(isForbiddenScraperUrl(card.url)).toBe(false);
      }

      // Verify natural open-web diversity (>= 12 distinct open-web domains) via hybrid crawling with zero artificial domain bans
      const page1 = result.ranked_organic.slice(0, 50);
      const counts = new Map<string, number>();
      for (const c of page1) {
        const h = new URL(c.url).hostname.replace(/^www\./, "");
        counts.set(h, (counts.get(h) || 0) + 1);
      }
      expect(counts.size).toBeGreaterThanOrEqual(12);

      expect(existsSync(join(dir, "organic-manifest.json"))).toBe(true);
      expect(existsSync(join(dir, "ranking-ledger.json.gz"))).toBe(true);
      console.log(
        `[TOP-20 LIVE] q="how to make money" -> ${result.ranked_organic.length} ranked URLs, ${counts.size} distinct hosts, index=${index.size}, ledger=${ledger.size}, ${result.organic!.elapsedMs}ms`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60000);
});
