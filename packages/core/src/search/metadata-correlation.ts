import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { buildPrivacyHeaders } from "../privacy.js";
import {
  canonicalizeUrl,
  decodeHtmlEntities,
  getOrganicIndex,
  isForbiddenScraperUrl,
  sanitizeCrawlUrl,
  sanitizeSnippet,
  sanitizeText,
  type OrganicDocument,
  type OrganicIndex,
} from "./organic.js";

/**
 * Web-to-Organic Metadata Harvesting & Keyword Correlation.
 *
 * Whenever Web Compare or an open-web organic crawl returns external URLs, the pages are
 * fetched statelessly (cookie-free, privacy-normalized headers) with a strict 2.5s per-host
 * timeout and a 256 KB body cap. Structured metadata (title, meta description, og:title,
 * og:description, meta keywords, h1/h2 headings, canonical URL, domain, top keyphrases) is
 * persisted into the existing compressed 16-shard Organic index and into a compressed
 * keyword-correlation-ledger.json.gz that maps normalized keywords/phrases to correlated
 * URLs, co-occurring terms, domains and cross-web affinity scores.
 *
 * Private Mode firewall: when privateMode is true nothing is written to disk or to the
 * shared in-memory ledger, and no harvested document enters the shared Organic index.
 */

export const METADATA_FETCH_TIMEOUT_MS = 2500;
export const METADATA_MAX_BYTES = 256 * 1024;
export const METADATA_USER_AGENT = "ElysiumX2-OrganicCrawler/1.0 (+https://elysium.local)";

export interface PageMetadata {
  url: string;
  canonicalUrl?: string;
  domain: string;
  title: string;
  metaDescription: string;
  ogTitle: string;
  ogDescription: string;
  metaKeywords: string[];
  h1: string[];
  h2: string[];
  keyphrases: string[];
  harvestedAt: string;
}

export type MetadataFetcher = (
  url: string,
  headers: Record<string, string>,
) => Promise<{ status: number; body: string; contentType?: string }>;

export interface CorrelatedUrl {
  url: string;
  domain: string;
  affinity: number;
  hits: number;
}

export interface KeywordCorrelationEntry {
  keyword: string;
  urls: CorrelatedUrl[];
  coTerms: Record<string, number>;
  domains: Record<string, number>;
  observations: number;
  quality: number;
  lastSeenAt: string;
}

export interface CorrelationLedgerFile {
  version: 1;
  updatedAt: string;
  entries: Record<string, KeywordCorrelationEntry>;
  queries: Array<{ q: string; at: string; count: number }>;
}

export interface CorrelationLookup {
  query: string;
  matchedKeywords: string[];
  relatedKeywords: string[];
  domains: Array<{ domain: string; score: number }>;
  urls: Array<{ url: string; domain: string; affinity: number }>;
  coTerms: string[];
}

const STOP = new Set([
  "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "is", "are", "was", "were", "be", "by", "at",
  "from", "as", "it", "its", "this", "that", "these", "those", "your", "you", "we", "our", "their", "they", "i", "my",
  "how", "what", "why", "when", "where", "who", "which", "can", "will", "do", "does", "not", "but", "if", "so", "than",
  "then", "there", "here", "about", "into", "over", "up", "out", "all", "any", "more", "most", "other", "some", "such",
  "only", "own", "same", "too", "very", "just", "also", "has", "have", "had", "been", "being", "get", "new", "home",
  "page", "click", "read", "learn", "www", "com", "org", "net", "https", "http", "html", "amp",
]);

export function normalizeKeyword(raw: string): string {
  return String(raw || "")
    .toLowerCase()
    .normalize("NFKC")
    .replace(/[^\p{L}\p{N}\s'-]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function words(text: string): string[] {
  return normalizeKeyword(text)
    .split(" ")
    .map((w) => w.replace(/^['-]+|['-]+$/g, ""))
    .filter((w) => w.length >= 2);
}

function contentWords(text: string): string[] {
  return words(text).filter((w) => !STOP.has(w) && !/^\d+$/.test(w));
}

export function domainOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return "";
  }
}

function metaContent(html: string, attr: "name" | "property", key: string): string {
  const k = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const a = html.match(new RegExp(`<meta\\b[^>]*${attr}=["']${k}["'][^>]*content=["']([^"']*?)["'][^>]*>`, "i"));
  if (a?.[1]) return a[1];
  const b = html.match(new RegExp(`<meta\\b[^>]*content=["']([^"']*?)["'][^>]*${attr}=["']${k}["'][^>]*>`, "i"));
  return b?.[1] || "";
}

function headingTexts(html: string, tag: "h1" | "h2", limit: number): string[] {
  const out: string[] = [];
  const re = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)</${tag}>`, "gi");
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null && out.length < limit) {
    const t = sanitizeText(m[1], 140);
    if (t.length >= 3 && !out.includes(t)) out.push(t);
  }
  return out;
}

/** Extracts the top keyphrases using weighted term frequency across metadata fields plus adjacent bigrams. */
export function extractKeyphrases(meta: Pick<PageMetadata, "title" | "metaDescription" | "ogTitle" | "ogDescription" | "metaKeywords" | "h1" | "h2">, limit = 12): string[] {
  const scores = new Map<string, number>();
  const bump = (phrase: string, w: number) => {
    const k = normalizeKeyword(phrase);
    if (!k || k.length < 3) return;
    scores.set(k, (scores.get(k) || 0) + w);
  };
  const fields: Array<[string, number]> = [
    [meta.title, 3],
    [meta.ogTitle, 2.5],
    [meta.h1.join(" . "), 2.5],
    [meta.h2.join(" . "), 1.8],
    [meta.metaDescription, 1.5],
    [meta.ogDescription, 1.2],
  ];
  for (const kw of meta.metaKeywords) bump(kw, 3);
  for (const [text, w] of fields) {
    const toks = words(text);
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      if (!STOP.has(t) && t.length >= 3 && !/^\d+$/.test(t)) bump(t, w);
      if (i + 1 < toks.length) {
        const n = toks[i + 1];
        if (!STOP.has(t) && !STOP.has(n) && t.length >= 3 && n.length >= 2) bump(`${t} ${n}`, w * 0.9);
      }
    }
  }
  return [...scores.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([k]) => k);
}

/** Pure structured-metadata extraction from HTML (no network). */
export function extractPageMetadata(html: string, url: string): PageMetadata {
  const capped = html.length > METADATA_MAX_BYTES ? html.slice(0, METADATA_MAX_BYTES) : html;
  const headEnd = capped.search(/<\/head>/i);
  const head = headEnd > 0 ? capped.slice(0, headEnd) : capped.slice(0, 64 * 1024);
  const titleMatch = capped.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const canonMatch =
    head.match(/<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["']/i) ||
    head.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*rel=["']canonical["']/i);
  let canonicalUrl: string | undefined;
  if (canonMatch?.[1]) {
    try {
      const resolved = canonicalizeUrl(new URL(decodeHtmlEntities(canonMatch[1].trim()), url).toString());
      if (resolved && /^https?:\/\//i.test(resolved) && domainOf(resolved) === domainOf(url)) canonicalUrl = resolved;
    } catch {
      /* ignore invalid canonical */
    }
  }
  const metaKeywords = metaContent(head, "name", "keywords")
    .split(/[,;|]/)
    .map((k) => sanitizeText(k, 60))
    .filter((k) => k.length >= 2)
    .slice(0, 20);
  const bodyMatch = capped.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
  const body = bodyMatch ? bodyMatch[1] : capped;
  const base: PageMetadata = {
    url: canonicalizeUrl(url) || url,
    canonicalUrl,
    domain: domainOf(url),
    title: sanitizeText(titleMatch?.[1] || "", 200),
    metaDescription: sanitizeText(metaContent(head, "name", "description"), 400),
    ogTitle: sanitizeText(metaContent(head, "property", "og:title"), 200),
    ogDescription: sanitizeText(metaContent(head, "property", "og:description"), 400),
    metaKeywords,
    h1: headingTexts(body, "h1", 4),
    h2: headingTexts(body, "h2", 10),
    keyphrases: [],
    harvestedAt: new Date().toISOString(),
  };
  if (!base.title && base.ogTitle) base.title = base.ogTitle;
  base.keyphrases = extractKeyphrases(base);
  return base;
}

async function readCapped(res: Response, maxBytes: number): Promise<string> {
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (total < maxBytes) {
        const { done, value } = await reader.read();
        if (done || !value) break;
        const remaining = maxBytes - total;
        if (value.byteLength > remaining) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
    } finally {
      try {
        await reader.cancel();
      } catch {
        /* ignore */
      }
    }
    return Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength))).toString("utf8");
  }
  const text = await res.text();
  return text.length > maxBytes ? text.slice(0, maxBytes) : text;
}

/** Stateless cookie-free metadata fetcher: 2.5s timeout, 256 KB cap, credentials omitted. */
export const defaultMetadataFetcher: MetadataFetcher = async (url) => {
  const safeUrl = sanitizeCrawlUrl(url);
  if (!safeUrl || !/^https?:\/\//i.test(safeUrl)) throw new Error("metadata harvester refuses unsafe URL");
  const headers = buildPrivacyHeaders({}, {
    userAgent: METADATA_USER_AGENT,
    accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
  });
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), METADATA_FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(safeUrl, { headers, credentials: "omit", redirect: "follow", referrerPolicy: "no-referrer", signal: ctrl.signal });
    const contentType = res.headers.get("content-type") || "";
    if (contentType && !/text\/html|application\/xhtml|text\/plain/i.test(contentType)) {
      try {
        await res.body?.cancel();
      } catch {
        /* ignore */
      }
      return { status: res.status, body: "", contentType };
    }
    const body = await readCapped(res, METADATA_MAX_BYTES);
    return { status: res.status, body, contentType };
  } finally {
    clearTimeout(timer);
  }
};

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("metadata timeout")), ms);
    p.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e) => {
        clearTimeout(t);
        reject(e);
      },
    );
  });
}

function atomicWrite(filePath: string, data: Uint8Array | string): void {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmp = filePath + ".tmp." + process.pid + "." + Date.now() + "." + Math.random().toString(16).slice(2, 6);
  writeFileSync(tmp, data);
  renameSync(tmp, filePath);
}

const MAX_LEDGER_KEYWORDS = 6000;
const MAX_URLS_PER_KEYWORD = 40;
const MAX_COTERMS = 24;
const MAX_DOMAINS = 16;
const MAX_QUERIES = 500;

export class KeywordCorrelationLedger {
  readonly path: string;
  private entries = new Map<string, KeywordCorrelationEntry>();
  private queries: Array<{ q: string; at: string; count: number }> = [];
  private loaded = false;
  private writes = 0;

  constructor(filePath: string) {
    this.path = filePath;
  }

  load(): void {
    if (this.loaded) return;
    this.loaded = true;
    try {
      if (!existsSync(this.path)) return;
      const parsed = JSON.parse(gunzipSync(readFileSync(this.path)).toString("utf8")) as CorrelationLedgerFile;
      if (parsed && parsed.entries && typeof parsed.entries === "object") {
        for (const [k, v] of Object.entries(parsed.entries)) {
          if (v && typeof v.keyword === "string" && Array.isArray(v.urls)) this.entries.set(k, v);
        }
      }
      if (Array.isArray(parsed?.queries)) this.queries = parsed.queries.filter((q) => q && typeof q.q === "string");
    } catch {
      /* corrupt ledger starts fresh */
    }
  }

  save(): void {
    try {
      this.prune();
      const file: CorrelationLedgerFile = {
        version: 1,
        updatedAt: new Date().toISOString(),
        entries: Object.fromEntries(this.entries.entries()),
        queries: this.queries,
      };
      atomicWrite(this.path, gzipSync(Buffer.from(JSON.stringify(file), "utf8")));
      this.writes++;
    } catch {
      /* read-only fs */
    }
  }

  get diskWrites(): number {
    return this.writes;
  }

  private prune(): void {
    if (this.entries.size > MAX_LEDGER_KEYWORDS) {
      const ranked = [...this.entries.values()].sort((a, b) => retention(b) - retention(a));
      this.entries = new Map(ranked.slice(0, MAX_LEDGER_KEYWORDS).map((e) => [e.keyword, e]));
    }
    if (this.queries.length > MAX_QUERIES) {
      this.queries.sort((a, b) => b.count - a.count || b.at.localeCompare(a.at));
      this.queries = this.queries.slice(0, MAX_QUERIES);
    }
  }

  /** Records query->metadata correlation edges. Strictly a no-op in Private Mode. */
  recordHarvest(query: string, metas: PageMetadata[], opts: { privateMode?: boolean } = {}): number {
    if (opts.privateMode || metas.length === 0) return 0;
    this.load();
    const qNorm = normalizeKeyword(query);
    const qTerms = contentWords(query);
    const keys = new Set<string>();
    if (qNorm) keys.add(qNorm);
    for (const t of qTerms) keys.add(t);
    for (let i = 0; i + 1 < qTerms.length; i++) keys.add(`${qTerms[i]} ${qTerms[i + 1]}`);
    let edges = 0;
    const now = new Date().toISOString();
    for (const meta of metas) {
      const docUrl = meta.canonicalUrl || meta.url;
      if (!docUrl || isForbiddenScraperUrl(docUrl)) continue;
      const docTerms = new Map<string, number>();
      const addTerms = (text: string, w: number) => {
        for (const t of contentWords(text)) docTerms.set(t, (docTerms.get(t) || 0) + w);
      };
      addTerms(meta.title, 3);
      addTerms(meta.ogTitle, 2);
      addTerms(meta.h1.join(" "), 2.5);
      addTerms(meta.h2.join(" "), 1.5);
      addTerms(meta.metaDescription, 1.5);
      addTerms(meta.ogDescription, 1);
      for (const k of meta.metaKeywords) addTerms(k, 2);
      for (const k of meta.keyphrases) addTerms(k, 1);
      const matchedQ = qTerms.filter((t) => docTerms.has(t)).length;
      const qCoverage = qTerms.length ? matchedQ / qTerms.length : 0;
      const richness = Math.min(1, (meta.metaDescription.length + meta.ogDescription.length) / 200 + meta.h1.length * 0.1 + meta.h2.length * 0.05);
      const affinity = Math.round(Math.min(1, 0.35 + 0.45 * qCoverage + 0.2 * richness) * 10000) / 10000;
      const docKeys = new Set(keys);
      // Metadata-derived keyphrases also become correlation keys so related searches find this page.
      for (const kp of meta.keyphrases.slice(0, 6)) docKeys.add(kp);
      for (const key of docKeys) {
        if (!key) continue;
        let entry = this.entries.get(key);
        if (!entry) {
          entry = { keyword: key, urls: [], coTerms: {}, domains: {}, observations: 0, quality: 0, lastSeenAt: now };
          this.entries.set(key, entry);
        }
        entry.observations++;
        entry.lastSeenAt = now;
        const prev = entry.urls.find((u) => u.url === docUrl);
        if (prev) {
          prev.hits++;
          prev.affinity = Math.round(Math.min(1, prev.affinity * 0.7 + affinity * 0.3 + 0.02) * 10000) / 10000;
        } else {
          entry.urls.push({ url: docUrl, domain: meta.domain, affinity, hits: 1 });
        }
        entry.urls.sort((a, b) => b.affinity - a.affinity || b.hits - a.hits || a.url.localeCompare(b.url));
        if (entry.urls.length > MAX_URLS_PER_KEYWORD) entry.urls.length = MAX_URLS_PER_KEYWORD;
        if (meta.domain) entry.domains[meta.domain] = (entry.domains[meta.domain] || 0) + 1;
        const domEntries = Object.entries(entry.domains).sort((a, b) => b[1] - a[1]).slice(0, MAX_DOMAINS);
        entry.domains = Object.fromEntries(domEntries);
        for (const [t, w] of docTerms) {
          if (t === key) continue;
          entry.coTerms[t] = Math.round(((entry.coTerms[t] || 0) + w) * 100) / 100;
        }
        entry.coTerms = Object.fromEntries(Object.entries(entry.coTerms).sort((a, b) => b[1] - a[1]).slice(0, MAX_COTERMS));
        entry.quality = Math.round(Math.min(1, 0.3 + 0.1 * Math.log1p(entry.observations) + 0.3 * (entry.urls.length / MAX_URLS_PER_KEYWORD)) * 10000) / 10000;
        edges++;
      }
    }
    if (qNorm) this.recordQueryInternal(qNorm, now);
    this.save();
    return edges;
  }

  private recordQueryInternal(qNorm: string, now: string): void {
    const existing = this.queries.find((x) => x.q === qNorm);
    if (existing) {
      existing.count++;
      existing.at = now;
    } else {
      this.queries.push({ q: qNorm, at: now, count: 1 });
    }
  }

  /** Records a non-private search query for predictive text. No-op in Private Mode. */
  recordQuery(query: string, opts: { privateMode?: boolean } = {}): void {
    if (opts.privateMode) return;
    const q = normalizeKeyword(query);
    if (!q || q.length < 2 || /^https?:/.test(query.trim().toLowerCase())) return;
    this.load();
    this.recordQueryInternal(q, new Date().toISOString());
    this.save();
  }

  getQueries(): Array<{ q: string; at: string; count: number }> {
    this.load();
    return this.queries.map((q) => ({ ...q }));
  }

  getEntry(keyword: string): KeywordCorrelationEntry | undefined {
    this.load();
    return this.entries.get(normalizeKeyword(keyword));
  }

  allEntries(): KeywordCorrelationEntry[] {
    this.load();
    return [...this.entries.values()];
  }

  get size(): number {
    this.load();
    return this.entries.size;
  }

  /**
   * Cross-comparative lookup: exact phrase, query terms, bigrams and stemmed variants.
   * Related searches (sharing terms/co-terms) are included with reduced weight.
   */
  lookup(query: string): CorrelationLookup {
    this.load();
    const qNorm = normalizeKeyword(query);
    const qTerms = contentWords(query);
    const keys: Array<{ key: string; w: number }> = [];
    if (qNorm) keys.push({ key: qNorm, w: 1.0 });
    for (let i = 0; i + 1 < qTerms.length; i++) keys.push({ key: `${qTerms[i]} ${qTerms[i + 1]}`, w: 0.8 });
    for (const t of qTerms) keys.push({ key: t, w: 0.6 });
    const matched = new Map<string, number>();
    for (const { key, w } of keys) if (this.entries.has(key)) matched.set(key, Math.max(matched.get(key) || 0, w));
    // Related: ledger phrases that contain all query terms or share a co-term strongly
    if (qTerms.length) {
      for (const [k] of this.entries) {
        if (matched.has(k)) continue;
        const kw = k.split(" ");
        const overlap = qTerms.filter((t) => kw.includes(t) || kw.some((x) => x.length > 3 && t.length > 3 && (x.startsWith(t) || t.startsWith(x)))).length;
        if (overlap > 0 && overlap >= Math.ceil(qTerms.length / 2)) matched.set(k, 0.35 * (overlap / qTerms.length));
        if (matched.size > 40) break;
      }
    }
    const urlScores = new Map<string, { url: string; domain: string; affinity: number }>();
    const domainScores = new Map<string, number>();
    const co = new Map<string, number>();
    for (const [key, w] of matched) {
      const e = this.entries.get(key)!;
      for (const u of e.urls) {
        const s = u.affinity * w * (1 + Math.log1p(u.hits) * 0.1);
        const prev = urlScores.get(u.url);
        if (prev) prev.affinity += s;
        else urlScores.set(u.url, { url: u.url, domain: u.domain, affinity: s });
      }
      for (const [d, c] of Object.entries(e.domains)) domainScores.set(d, (domainScores.get(d) || 0) + c * w);
      for (const [t, c] of Object.entries(e.coTerms)) if (!qTerms.includes(t)) co.set(t, (co.get(t) || 0) + c * w);
    }
    const urls = [...urlScores.values()]
      .map((u) => ({ ...u, affinity: Math.round(Math.min(1, u.affinity / (1 + u.affinity)) * 10000) / 10000 }))
      .sort((a, b) => b.affinity - a.affinity || a.url.localeCompare(b.url));
    const domains = [...domainScores.entries()]
      .map(([domain, score]) => ({ domain, score: Math.round(score * 1000) / 1000 }))
      .sort((a, b) => b.score - a.score || a.domain.localeCompare(b.domain));
    const coTerms = [...co.entries()].sort((a, b) => b[1] - a[1]).map(([t]) => t).slice(0, 12);
    const relatedKeywords = [...matched.keys()].filter((k) => k !== qNorm).concat(coTerms.slice(0, 6)).filter((v, i, arr) => arr.indexOf(v) === i).slice(0, 12);
    return { query, matchedKeywords: [...matched.keys()], relatedKeywords, domains, urls, coTerms };
  }
}

function retention(e: KeywordCorrelationEntry): number {
  const ageDays = Math.max(0, (Date.now() - (Date.parse(e.lastSeenAt) || 0)) / 86400000);
  return e.quality * 0.6 + (1 / (1 + ageDays * 0.1)) * 0.4 + Math.min(0.2, e.observations * 0.005);
}

let sharedLedger: KeywordCorrelationLedger | null = null;

export function correlationLedgerPath(): string {
  return join(getOrganicIndex().dir, "keyword-correlation-ledger.json.gz");
}

const dirLedgers = new Map<string, KeywordCorrelationLedger>();

/** Ledger stored beside a specific Organic index directory (keeps isolated test/profile indexes self-contained). */
export function ledgerForDir(dir: string): KeywordCorrelationLedger {
  const path = join(dir, "keyword-correlation-ledger.json.gz");
  if (dir === getOrganicIndex().dir) return getCorrelationLedger();
  let l = dirLedgers.get(path);
  if (!l) {
    l = new KeywordCorrelationLedger(path);
    dirLedgers.set(path, l);
  }
  l.load();
  return l;
}

export function getCorrelationLedger(): KeywordCorrelationLedger {
  const expected = correlationLedgerPath();
  if (!sharedLedger || sharedLedger.path !== expected) {
    sharedLedger = new KeywordCorrelationLedger(expected);
  }
  sharedLedger.load();
  return sharedLedger;
}

export function configureCorrelationLedger(filePath: string): KeywordCorrelationLedger {
  sharedLedger = new KeywordCorrelationLedger(filePath);
  sharedLedger.load();
  return sharedLedger;
}

export interface HarvestReport {
  attempted: number;
  harvested: number;
  persistedDocs: number;
  correlationEdges: number;
  privateMode: boolean;
  elapsedMs: number;
  metadata: PageMetadata[];
}

export interface HarvestCandidate {
  url: string;
  title?: string;
  snippet?: string;
}

/** Converts harvested metadata into an Organic index document stored in the 16-shard .json.gz index. */
export function metadataToOrganicDoc(meta: PageMetadata, fallback?: HarvestCandidate): OrganicDocument {
  const url = meta.canonicalUrl || meta.url;
  const title = meta.title || meta.ogTitle || fallback?.title || meta.h1[0] || url;
  const desc = meta.metaDescription || meta.ogDescription || fallback?.snippet || "";
  const headings = [...meta.h1, ...meta.h2];
  const text = sanitizeText([title, desc, meta.ogDescription !== desc ? meta.ogDescription : "", headings.join(". "), meta.metaKeywords.join(", "), meta.keyphrases.join(", ")].filter(Boolean).join(". "), 1800);
  return {
    id: "meta-" + Buffer.from(url).toString("base64url").slice(0, 24),
    url,
    title: sanitizeText(title, 160),
    snippet: sanitizeSnippet(desc || headings[0] || title, 220),
    text,
    outLinks: [],
    headings,
    protocol: "https",
    source: "metadata-harvest",
    field: "web",
    crawledAt: meta.harvestedAt,
    metaDescription: desc || undefined,
    metaKeywords: meta.metaKeywords.length ? meta.metaKeywords : undefined,
    keyphrases: meta.keyphrases.length ? meta.keyphrases : undefined,
  };
}

/**
 * Harvests structured metadata for external URLs returned by Web Compare or open-web crawls.
 * At most one in-flight request per host at a time, 2.5s per host, 256 KB per page.
 */
export async function harvestWebMetadata(
  query: string,
  candidates: HarvestCandidate[],
  opts: {
    privateMode?: boolean;
    fetcher?: MetadataFetcher;
    index?: OrganicIndex;
    ledger?: KeywordCorrelationLedger;
    maxPages?: number;
    concurrency?: number;
    timeoutMs?: number;
    persist?: boolean;
  } = {},
): Promise<HarvestReport> {
  const started = Date.now();
  const privateMode = opts.privateMode === true;
  const fetcher = opts.fetcher || defaultMetadataFetcher;
  const timeoutMs = opts.timeoutMs ?? METADATA_FETCH_TIMEOUT_MS;
  const maxPages = opts.maxPages ?? 24;
  const concurrency = opts.concurrency ?? 8;
  const seen = new Set<string>();
  const queue: HarvestCandidate[] = [];
  for (const c of candidates) {
    const canon = canonicalizeUrl(c.url || "");
    if (!canon || !/^https?:\/\//i.test(canon) || isForbiddenScraperUrl(canon)) continue;
    if (seen.has(canon)) continue;
    seen.add(canon);
    queue.push({ ...c, url: canon });
    if (queue.length >= maxPages) break;
  }
  const metadata: PageMetadata[] = [];
  const inFlightHosts = new Map<string, Promise<void>>();
  let cursor = 0;
  const worker = async () => {
    while (cursor < queue.length) {
      const cand = queue[cursor++];
      const host = domainOf(cand.url);
      const prior = inFlightHosts.get(host);
      if (prior) {
        await prior.catch(() => {});
      }
      let release: () => void = () => {};
      inFlightHosts.set(host, new Promise<void>((r) => (release = r)));
      try {
        const res = await withTimeout(fetcher(cand.url, {}), timeoutMs);
        if (res.status >= 200 && res.status < 300 && res.body && /<html|<head|<title|<meta/i.test(res.body)) {
          const meta = extractPageMetadata(res.body, cand.url);
          if (meta.title || meta.metaDescription || meta.ogTitle || meta.h1.length) metadata.push(meta);
        } else if (cand.title) {
          // Non-HTML or blocked response: still correlate the result's own title/snippet metadata.
          metadata.push(fallbackMetadata(cand));
        }
      } catch {
        if (cand.title) metadata.push(fallbackMetadata(cand));
      } finally {
        release();
        if (inFlightHosts.get(host) !== undefined) inFlightHosts.delete(host);
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, queue.length)) }, worker));

  let persistedDocs = 0;
  let correlationEdges = 0;
  if (!privateMode && opts.persist !== false && metadata.length) {
    const index = opts.index || getOrganicIndex();
    const docs = metadata.filter((m) => m.title || m.ogTitle || m.h1.length).map((m) => metadataToOrganicDoc(m));
    if (docs.length) {
      index.upsertMany(docs, { privateMode: false });
      persistedDocs = docs.length;
    }
    const ledger = opts.ledger || (opts.index ? ledgerForDir(opts.index.dir) : getCorrelationLedger());
    correlationEdges = ledger.recordHarvest(query, metadata, { privateMode: false });
  }
  return {
    attempted: queue.length,
    harvested: metadata.length,
    persistedDocs,
    correlationEdges,
    privateMode,
    elapsedMs: Date.now() - started,
    metadata,
  };
}

function fallbackMetadata(c: HarvestCandidate): PageMetadata {
  const base: PageMetadata = {
    url: c.url,
    domain: domainOf(c.url),
    title: sanitizeText(c.title || "", 200),
    metaDescription: sanitizeText(c.snippet || "", 400),
    ogTitle: "",
    ogDescription: "",
    metaKeywords: [],
    h1: [],
    h2: [],
    keyphrases: [],
    harvestedAt: new Date().toISOString(),
  };
  base.keyphrases = extractKeyphrases(base);
  return base;
}

/**
 * Cross-comparative correlation score in [0, 1] for an organic hit against harvested metadata:
 * direct URL affinity + domain affinity + co-occurring term overlap with the hit's text.
 */
export function crossComparativeScore(
  lookup: CorrelationLookup,
  hit: { url: string; title: string; snippet: string },
  harvestedDoc?: Pick<OrganicDocument, "headings" | "metaDescription" | "metaKeywords" | "keyphrases">,
): number {
  if (!lookup.matchedKeywords.length) return 0;
  const canon = canonicalizeUrl(hit.url) || hit.url;
  const domain = domainOf(canon);
  let score = 0;
  const direct = lookup.urls.find((u) => u.url === canon || canonicalizeUrl(u.url) === canon);
  if (direct) score += 0.55 * direct.affinity + 0.15;
  const dIdx = lookup.domains.findIndex((d) => d.domain === domain);
  if (dIdx >= 0) score += 0.25 * (1 - dIdx / Math.max(1, lookup.domains.length)) ;
  const text = normalizeKeyword(
    [hit.title, hit.snippet, harvestedDoc?.headings?.join(" ") || "", harvestedDoc?.metaDescription || "", (harvestedDoc?.metaKeywords || []).join(" "), (harvestedDoc?.keyphrases || []).join(" ")].join(" "),
  );
  const textWords = new Set(text.split(" "));
  if (lookup.coTerms.length) {
    const overlap = lookup.coTerms.filter((t) => textWords.has(t)).length / lookup.coTerms.length;
    score += 0.3 * overlap;
  }
  if (harvestedDoc) score += 0.05;
  return Math.round(Math.min(1, score) * 10000) / 10000;
}

/** Correlated seed URLs (previously harvested pages and domain homepages) for repeat/related Organic searches. */
export function correlationSeeds(lookup: CorrelationLookup, limit = 6): string[] {
  const out: string[] = [];
  for (const u of lookup.urls) {
    if (out.length >= Math.ceil(limit * 0.7)) break;
    if (!isForbiddenScraperUrl(u.url)) out.push(u.url);
  }
  for (const d of lookup.domains) {
    if (out.length >= limit) break;
    const home = `https://${d.domain}/`;
    if (!out.some((u) => domainOf(u) === d.domain) && !isForbiddenScraperUrl(home)) out.push(home);
  }
  return out;
}
