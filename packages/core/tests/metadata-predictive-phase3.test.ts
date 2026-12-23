import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import {
  Bm25Index,
  KeywordCorrelationLedger,
  OrganicIndex,
  PredictiveTextEngine,
  RankingLedger,
  SemanticIndex,
  buildRankedOrganic,
  compareExternalWeb,
  crawlOrganicWeb,
  crossComparativeScore,
  extractPageMetadata,
  harvestWebMetadata,
  reciprocalRankFusion,
  runSearchAsync,
  compressShards,
} from "../src/index.js";
import { CitationGraph, safeMax, safeMin } from "../src/search/authority.js";
import type { CorpusDocument } from "../src/search/types.js";

const dirs: string[] = [];
function tempDir(): string {
  const d = mkdtempSync(join(tmpdir(), "elysium-pss103-"));
  dirs.push(d);
  return d;
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

const PAGES: Record<string, string> = {
  "https://moneyguide.example.com/make-money": "<!doctype html><html><head><title>How to Make Money Online: 21 Proven Ideas</title>" +
    "<meta name=\"description\" content=\"Learn how to make money online with freelancing, passive income streams and side hustles.\">" +
    "<meta property=\"og:title\" content=\"How to Make Money Online\">" +
    "<meta property=\"og:description\" content=\"Passive income and side hustle ideas that work.\">" +
    "<meta name=\"keywords\" content=\"make money, passive income, side hustle, freelancing\">" +
    "<link rel=\"canonical\" href=\"https://moneyguide.example.com/make-money\">" +
    "</head><body><h1>How to Make Money Online</h1><h2>Freelancing passive income</h2><h2>Side hustle ideas</h2><p>Lots of practical advice about earning income from home with real examples and steps.</p></body></html>",
  "https://incomehub.example.org/passive": "<html><head><title>Passive Income Streams Explained</title>" +
    "<meta content=\"Side hustle and passive income ideas to make money while you sleep.\" name=\"description\">" +
    "</head><body><h1>Passive Income</h1><h2>Make money online</h2><p>Income ideas for beginners who want financial freedom and extra cash every month.</p></body></html>",
  "https://www.sidehustle.example.net/ideas": "<html><head><title>Side Hustle Ideas for Extra Income</title></head><body><h1>Side hustle ideas</h1><h2>Freelancing gigs</h2><p>Extra income ideas including freelancing, tutoring and delivery driving for beginners.</p></body></html>",
};

function mockFetcher(calls: string[] = []) {
  return async (url: string) => {
    calls.push(url);
    const body = PAGES[url];
    if (!body) return { status: 404, body: "", contentType: "text/html" };
    return { status: 200, body, contentType: "text/html" };
  };
}

const noGopher = async (host: string, port: number, selector: string) => ({ host, port, selector, ok: false, body: "", ms: 1 });

describe("Web-to-Organic metadata harvesting & keyword correlation", () => {
  it("extracts structured metadata: title, description, og, keywords, h1/h2, canonical, domain, keyphrases", () => {
    const m = extractPageMetadata(PAGES["https://moneyguide.example.com/make-money"], "https://moneyguide.example.com/make-money");
    expect(m.title).toContain("How to Make Money Online");
    expect(m.metaDescription).toContain("freelancing");
    expect(m.ogTitle).toBe("How to Make Money Online");
    expect(m.ogDescription).toContain("Passive income");
    expect(m.metaKeywords).toEqual(expect.arrayContaining(["make money", "passive income", "side hustle"]));
    expect(m.h1).toContain("How to Make Money Online");
    expect(m.h2.length).toBe(2);
    expect(m.canonicalUrl).toBe("https://moneyguide.example.com/make-money");
    expect(m.domain).toBe("moneyguide.example.com");
    expect(m.keyphrases.length).toBeGreaterThan(3);
    expect(m.keyphrases.join(" ")).toMatch(/money|income/);
  });

  it("harvests metadata into the 16-shard .json.gz index and keyword-correlation-ledger.json.gz", async () => {
    const dir = tempDir();
    const index = new OrganicIndex(join(dir, "organic-index.json"));
    const ledger = new KeywordCorrelationLedger(join(dir, "keyword-correlation-ledger.json.gz"));
    const report = await harvestWebMetadata(
      "how to make money",
      Object.keys(PAGES).map((url) => ({ url, title: "fallback" })),
      { index, ledger, fetcher: mockFetcher() },
    );
    expect(report.harvested).toBe(3);
    expect(report.persistedDocs).toBe(3);
    expect(report.correlationEdges).toBeGreaterThan(0);
    expect(existsSync(join(dir, "keyword-correlation-ledger.json.gz"))).toBe(true);
    const shards = readdirSync(dir).filter((f) => /^organic-shard-\d\d\.json\.gz$/.test(f));
    expect(shards.length).toBe(16);
    const stored = shards.flatMap((f) => JSON.parse(gunzipSync(readFileSync(join(dir, f))).toString("utf8")) as Array<{ source: string; metaKeywords?: string[] }>);
    const harvested = stored.filter((d) => d.source === "metadata-harvest");
    expect(harvested.length).toBe(3);
    expect(harvested.some((d) => (d.metaKeywords || []).includes("passive income"))).toBe(true);
    const parsed = JSON.parse(gunzipSync(readFileSync(ledger.path)).toString("utf8")) as { version: number };
    expect(parsed.version).toBe(1);
    const lookup = ledger.lookup("how to make money");
    expect(lookup.matchedKeywords).toContain("how to make money");
    expect(lookup.urls.map((u) => u.domain)).toEqual(expect.arrayContaining(["moneyguide.example.com"]));
    expect(lookup.domains.length).toBeGreaterThanOrEqual(2);
    const related = ledger.lookup("make money online");
    expect(related.matchedKeywords.length).toBeGreaterThan(0);
  });

  it("enforces the Private Mode firewall: zero disk writes and zero shared-index writes", async () => {
    const dir = tempDir();
    const index = new OrganicIndex(join(dir, "organic-index.json"));
    const ledger = new KeywordCorrelationLedger(join(dir, "keyword-correlation-ledger.json.gz"));
    const report = await harvestWebMetadata(
      "how to make money",
      Object.keys(PAGES).map((url) => ({ url, title: "fallback" })),
      { index, ledger, fetcher: mockFetcher(), privateMode: true },
    );
    expect(report.harvested).toBe(3);
    expect(report.persistedDocs).toBe(0);
    expect(report.correlationEdges).toBe(0);
    expect(index.size).toBe(0);
    expect(ledger.size).toBe(0);
    expect(ledger.diskWrites).toBe(0);
    expect(existsSync(ledger.path)).toBe(false);
    expect(readdirSync(dir).filter((f) => f.endsWith(".json.gz"))).toEqual([]);
    ledger.recordQuery("secret private query", { privateMode: true });
    expect(ledger.getQueries()).toEqual([]);
    expect(existsSync(ledger.path)).toBe(false);
  });

  it("respects the per-host timeout and 256 KB cap", async () => {
    const dir = tempDir();
    const index = new OrganicIndex(join(dir, "organic-index.json"));
    const ledger = new KeywordCorrelationLedger(join(dir, "keyword-correlation-ledger.json.gz"));
    const slow = () => new Promise<{ status: number; body: string }>((resolve) => setTimeout(() => resolve({ status: 200, body: PAGES["https://incomehub.example.org/passive"] }), 4000));
    const t0 = Date.now();
    const report = await harvestWebMetadata("passive income", [{ url: "https://slow.example.com/x", title: "Slow Passive Income Page" }], { index, ledger, fetcher: slow });
    expect(Date.now() - t0).toBeLessThan(3500);
    expect(report.harvested).toBe(1);
    const big = "<html><head><title>Big</title></head><body>" + "<p>money</p>".repeat(100000) + "</body></html>";
    const m = extractPageMetadata(big, "https://big.example.com/");
    expect(m.title).toBe("Big");
  });

  it("Web Compare harvests external result metadata and Private compare persists nothing", async () => {
    const compareFetcher = async (url: string) => {
      if (url.includes("bing.com") && url.includes("format=rss")) {
        const items = Object.keys(PAGES).map((u) => "<item><title>Make money page</title><link>" + u + "</link><description>make money</description></item>").join("");
        return { status: 200, body: "<rss><channel>" + items + "</channel></rss>", headers: {} };
      }
      if (PAGES[url]) return { status: 200, body: PAGES[url], headers: {} };
      return { status: 404, body: "", headers: {} };
    };
    const report = await compareExternalWeb("make money", { fetcher: compareFetcher });
    expect(report.hits.length).toBeGreaterThan(0);
    expect(report.metadataHarvested || 0).toBeGreaterThan(0);
    const priv = await compareExternalWeb("make money", { fetcher: compareFetcher, privateMode: true });
    expect(priv.metadataPersisted || 0).toBe(0);
  });

  it("boosts correlated URLs on repeat/related Organic searches via cross-comparative score in the Capstone mesh", () => {
    const dir = tempDir();
    const ledger = new KeywordCorrelationLedger(join(dir, "keyword-correlation-ledger.json.gz"));
    ledger.recordHarvest("how to make money", Object.entries(PAGES).map(([url, html]) => extractPageMetadata(html, url)));
    const lookup = ledger.lookup("make money online");
    expect(lookup.matchedKeywords.length).toBeGreaterThan(0);
    const correlated = crossComparativeScore(lookup, { url: "https://moneyguide.example.com/make-money", title: "How to Make Money Online: 21 Proven Ideas", snippet: "passive income side hustle" });
    const unrelated = crossComparativeScore(lookup, { url: "https://unrelated.example.edu/geology", title: "Rock formations", snippet: "geology of basalt" });
    expect(correlated).toBeGreaterThan(unrelated);
    expect(correlated).toBeGreaterThan(0.3);

    const mk = (id: string, url: string, title: string, snippet: string) => ({
      id, title, url, path: "Organic/x", snippet, bm25: 0.6, semantic: 0.6, hybrid: 0.6, authority: 0.8, shard: "shard-0", field: "web", source: "web",
    });
    const hits = [
      mk("a", "https://other.example.com/earn", "Ways to make money from home", "Several ways to make money from home are described here in detail."),
      mk("b", "https://moneyguide.example.com/make-money", "Ways to make money online", "Several ways to make money online are described here in detail."),
    ];
    const ledgerStub = new RankingLedger(join(dir, "ranking-ledger.json.gz"));
    const without = buildRankedOrganic("make money online", hits, [], { weights: { "shard-0": 0.2 } }, 0.7, ledgerStub, null);
    const withCorr = buildRankedOrganic("make money online", hits, [], { weights: { "shard-0": 0.2 } }, 0.7, ledgerStub, lookup);
    expect(without).toHaveLength(2);
    expect(withCorr).toHaveLength(2);
    expect(withCorr[0].url).toBe("https://moneyguide.example.com/make-money");
    const before = without.find((c) => c.url.includes("moneyguide"))!.scores.capstone;
    const after = withCorr.find((c) => c.url.includes("moneyguide"))!.scores.capstone;
    expect(after).toBeGreaterThan(before);
  });

  it("seeds repeat Organic crawls from correlated harvested metadata and keeps 63/63 algorithms", async () => {
    const dir = tempDir();
    const index = new OrganicIndex(join(dir, "organic-index.json"));
    const ledger = new RankingLedger(join(dir, "ranking-ledger.json.gz"));
    const corr = new KeywordCorrelationLedger(join(dir, "keyword-correlation-ledger.json.gz"));
    corr.recordHarvest("how to make money", Object.entries(PAGES).map(([url, html]) => extractPageMetadata(html, url)));
    const fetched: string[] = [];
    const fetcher = async (url: string) => {
      fetched.push(url);
      if (PAGES[url]) return { status: 200, body: PAGES[url], contentType: "text/html" };
      return { status: 404, body: "", contentType: "text/html" };
    };
    const crawl = await crawlOrganicWeb("make money online", { fetcher, gopherFetcher: noGopher, index });
    expect(crawl.sources.some((s) => s.name === "metadata-correlation-seeds")).toBe(true);
    expect(fetched.some((u) => u.includes("moneyguide.example.com"))).toBe(true);
    const result = await runSearchAsync({ inquiry: "make money online" }, { online: true, index, ledger, organicFetcher: fetcher, gopherFetcher: noGopher });
    expect(result.trace).toHaveLength(63);
    expect(result.trace.filter((t) => t.ran)).toHaveLength(63);
    expect(result.ranked_organic.some((c) => c.url.includes("moneyguide.example.com"))).toBe(true);
  }, 30000);
});

describe("100%-local real-time predictive text", () => {
  function engineWithData() {
    const dir = tempDir();
    const index = new OrganicIndex(join(dir, "organic-index.json"));
    const ledger = new KeywordCorrelationLedger(join(dir, "keyword-correlation-ledger.json.gz"));
    index.upsertMany(
      Object.entries(PAGES).map(([url, html]) => {
        const m = extractPageMetadata(html, url);
        return {
          id: url, url, title: m.title, snippet: m.metaDescription, text: m.metaDescription + " " + m.h2.join(" "), outLinks: [], protocol: "https" as const,
          source: "metadata-harvest", field: "web", crawledAt: new Date().toISOString(), headings: [...m.h1, ...m.h2], metaKeywords: m.metaKeywords, keyphrases: m.keyphrases,
        };
      }),
    );
    ledger.recordHarvest("how to make money", Object.entries(PAGES).map(([url, html]) => extractPageMetadata(html, url)));
    ledger.recordQuery("how to make money fast");
    const engine = new PredictiveTextEngine({ index: () => index, ledger: () => ledger, history: () => [{ url: "https://moneyguide.example.com/make-money", title: "How to Make Money Online" }] });
    engine.rebuild();
    return { engine, ledger, dir };
  }

  it("returns ranked completions with inline ghost suffix, typed suggestions, under 5 ms, zero network", () => {
    const { engine } = engineWithData();
    const preds = engine.predict("how to ma");
    expect(preds.length).toBeGreaterThan(0);
    const top = preds[0];
    expect(top.inlineSuffix.length).toBeGreaterThan(0);
    expect(("how to ma" + top.inlineSuffix).toLowerCase()).toBe(top.text.toLowerCase());
    for (const p of preds) {
      expect(["query", "url", "metadata"]).toContain(p.type);
      expect(typeof p.score).toBe("number");
      expect(typeof p.inlineSuffix).toBe("string");
    }
    const urlPreds = engine.predict("moneyguide");
    expect(urlPreds.some((p) => p.type === "url" && p.text.includes("moneyguide.example.com"))).toBe(true);
    const next = engine.predict("passive ");
    expect(next.some((p) => p.text.toLowerCase().startsWith("passive i"))).toBe(true);
    const times: number[] = [];
    const inputs = ["h", "ho", "how", "how t", "how to", "how to m", "make", "passive in", "side"];
    for (let i = 0; i < 200; i++) {
      const s0 = performance.now();
      engine.predict(inputs[i % inputs.length]);
      times.push(performance.now() - s0);
    }
    times.sort((a, b) => a - b);
    const p95 = times[Math.floor(times.length * 0.95)];
    console.log("[PREDICTIVE] p50=" + times[Math.floor(times.length * 0.5)].toFixed(3) + "ms p95=" + p95.toFixed(3) + "ms top=\"" + top.text + "\"");
    expect(p95).toBeLessThan(5);
    expect(engine.networkCalls).toBe(0);
  });

  it("never persists Private Mode queries into the predictive model or ledger", () => {
    const { engine, ledger } = engineWithData();
    const before = ledger.getQueries().length;
    engine.observeQuery("private only phrase xyzzy", { privateMode: true });
    expect(ledger.getQueries().length).toBe(before);
    expect(engine.predict("private only phr").some((p) => p.text.includes("xyzzy"))).toBe(false);
    engine.predict("private only phr", { privateMode: true });
    expect(ledger.getQueries().length).toBe(before);
  });

  it("wires predictive text end-to-end into Electron IPC and the omnibox UI", () => {
    const root = join(__dirname, "..", "..", "..");
    const main = readFileSync(join(root, "apps/desktop/src/main/main.ts"), "utf8");
    const preload = readFileSync(join(root, "apps/desktop/src/preload/preload.ts"), "utf8");
    const renderer = readFileSync(join(root, "apps/desktop/src/renderer/chrome.js"), "utf8");
    const html = readFileSync(join(root, "apps/desktop/src/renderer/index.html"), "utf8");
    expect(main).toContain("\"search:predict\"");
    expect(preload).toContain("search:predict");
    expect(renderer).toContain("schedulePredict");
    expect(renderer).toContain(", 40)");
    expect(renderer).toContain("\"Tab\"");
    expect(renderer).toContain("\"ArrowRight\"");
    expect(renderer).toContain("\"ArrowDown\"");
    expect(renderer).toContain("\"Escape\"");
    expect(html).toContain("id=\"omniboxGhost\"");
  });
});

describe("Phase 3 IR core upgrades", () => {
  const doc = (id: string, title: string, text: string, extra: Partial<CorpusDocument> = {}): CorpusDocument => ({
    id, title, text, path: "Organic/x", url: "https://example.com/" + id, field: "web", source: "test", authority: 0.5, citations: [], ...extra,
  });

  it("BM25F applies separate field weights: title match outranks body match", () => {
    const idx = new Bm25Index();
    idx.add(doc("title", "Quantum computing", "general overview of hardware research"));
    idx.add(doc("body", "Hardware overview", "quantum computing is mentioned once in the body text"));
    idx.add(doc("head", "Overview", "nothing relevant here", { headings: ["Quantum computing advances"] }));
    const res = idx.search("quantum computing", 5);
    expect(res[0].id).toBe("title");
    const titleScore = res.find((r) => r.id === "title")!.score;
    const bodyScore = res.find((r) => r.id === "body")!.score;
    expect(titleScore).toBeGreaterThan(bodyScore);
    expect(res.find((r) => r.id === "head")).toBeTruthy();
  });

  it("indexes incrementally and scales to 50k documents without O(N^2) rebuilds", () => {
    const bm = new Bm25Index();
    const sem = new SemanticIndex();
    const N = 50000;
    const t0 = Date.now();
    for (let i = 0; i < N; i++) {
      const d = doc("d" + i, "Document " + i + " topic" + (i % 500), "Body text about topic" + (i % 500) + " and shared corpus words item " + (i % 97));
      bm.add(d);
      sem.add(d);
    }
    const insertMs = Date.now() - t0;
    expect(bm.size()).toBe(N);
    expect(sem.size()).toBe(N);
    const t1 = Date.now();
    const r1 = bm.search("topic42 shared", 10);
    const r2 = sem.search("topic42 shared", 10);
    const queryMs = Date.now() - t1;
    expect(r1.length).toBe(10);
    expect(r2.length).toBe(10);
    bm.remove("d42");
    expect(bm.size()).toBe(N - 1);
    sem.remove("d42");
    expect(sem.size()).toBe(N - 1);
    console.log("[PHASE3 SCALE] 50k inserts=" + insertMs + "ms queries=" + queryMs + "ms");
    expect(insertMs).toBeLessThan(60000);
  }, 120000);

  it("Reciprocal Rank Fusion combines heterogeneous rankings without score saturation", () => {
    const fused = reciprocalRankFusion([
      { name: "bm25f", weight: 1, ranking: ["a", "b", "c"] },
      { name: "semantic", weight: 0.8, ranking: ["b", "a", "d"] },
      { name: "pagerank", weight: 0.4, ranking: ["b", "c"] },
    ]);
    expect(fused.get("b")!.score).toBeGreaterThan(fused.get("a")!.score);
    expect(fused.get("b")!.normalized).toBeLessThanOrEqual(1);
    expect(fused.get("d")!.ranks.semantic).toBe(3);
  });

  it("safe max/min over a 150,000-element array never overflows the stack (no Math.max(...spread))", () => {
    const values = Array.from({ length: 150000 }, (_, i) => Math.sin(i) * 1000);
    expect(() => Math.max(...values)).toThrow(RangeError);
    expect(safeMax(values, 0)).toBeGreaterThan(0);
    let m = -Infinity;
    let mn = Infinity;
    for (const v of values) {
      if (v > m) m = v;
      if (v < mn) mn = v;
    }
    expect(safeMax(values)).toBe(m);
    expect(safeMin(values)).toBe(mn);
    expect(safeMax([], -1)).toBe(-1);
  });

  it("normalizes PageRank safely on a 5,000-node citation graph", () => {
    const docs: CorpusDocument[] = [];
    for (let i = 0; i < 5000; i++) docs.push(doc("g" + i, "t" + i, "x", { citations: i > 0 ? ["g" + (i - 1)] : [] }));
    const g = new CitationGraph(docs);
    const scores = g.scores();
    expect(scores.size).toBe(5000);
    for (const v of scores.values()) expect(Number.isFinite(v)).toBe(true);
  }, 120000);

  it("Capstone 56 compression is non-starving across populated shards", () => {
    const hit = (id: string, shard: string, hybrid: number) => ({ id, title: id, path: "p", url: "https://x.example/" + id, field: "web", source: "s", snippet: "", bm25: hybrid, semantic: hybrid, hybrid, authority: 0.5, shard });
    const c = compressShards([
      { shard: "shard-0", hits: [hit("a", "shard-0", 0.9)], top_score: 0.9 },
      { shard: "shard-1", hits: [hit("b", "shard-1", 0.01)], top_score: 0.0000001 },
      { shard: "shard-2", hits: [], top_score: 0 },
    ]);
    expect(c.weights["shard-1"]).toBeGreaterThan(0);
    expect(Object.keys(c.weights)).toHaveLength(3);
  });
});
