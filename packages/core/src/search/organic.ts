import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { gunzipSync, gzipSync } from "node:zlib";
import type { DnsEngine } from "../dns/engine.js";
import { parseRobots, parseRssOrAtom } from "./crawler.js";
import { buildPrivacyHeaders, stripClickTrackers, unwrapRedirectUrl } from "../privacy.js";
import type { CorpusDocument } from "./types.js";
import {
  correlationSeeds,
  extractPageMetadata,
  getCorrelationLedger,
  harvestWebMetadata,
  metadataToOrganicDoc,
  type CorrelationLookup,
} from "./metadata-correlation.js";

export interface OrganicDocument {
  id: string;
  url: string;
  title: string;
  snippet: string;
  text: string;
  outLinks: string[];
  protocol: "https" | "gopher";
  source: string;
  field: string;
  crawledAt: string;
  publishedAt?: string;
  headings?: string[];
  quality?: number;
  lastAccessedAt?: string;
  lastCrawledAt?: string;
  recrawlIntervalMs?: number;
  metaDescription?: string;
  metaKeywords?: string[];
  keyphrases?: string[];
}

export interface OrganicSourceStatus {
  name: string;
  protocol: "https" | "gopher";
  ok: boolean;
  status: number;
  ms: number;
  count: number;
  error?: string;
}

export interface OrganicDnsSample {
  hostname: string;
  chosen: string | null;
  latencyMs: number;
  records: string[];
  resolvers: number;
}

export interface OrganicCrawlReport {
  query: string;
  documents: OrganicDocument[];
  totalIndexed: number;
  gopherCount: number;
  httpsCount: number;
  linkEdges: number;
  sources: OrganicSourceStatus[];
  dns: OrganicDnsSample[];
  elapsedMs: number;
  indexPath: string;
  externalScrapersUsed: false;
}

export interface GopherFetchResult {
  host: string;
  port: number;
  selector: string;
  ok: boolean;
  body: string;
  ms: number;
  error?: string;
}

export type OrganicHttpsFetcher = (
  url: string,
  headers: Record<string, string>,
) => Promise<{ status: number; body: string; contentType?: string }>;

export type OrganicGopherFetcher = (
  host: string,
  port: number,
  selector: string,
  timeoutMs?: number,
) => Promise<GopherFetchResult>;

export const ORGANIC_USER_AGENT = "ElysiumX2-OrganicCrawler/1.0 (+https://elysium.local)";

export const PUBLIC_GOPHERHOLES: ReadonlyArray<{ host: string; port: number; selector: string; name: string }> = [
  { host: "gopher.floodgap.com", port: 70, selector: "", name: "Floodgap Gopher" },
  { host: "sdf.org", port: 70, selector: "", name: "SDF Public Access Gopher" },
  { host: "tilde.club", port: 70, selector: "", name: "Tilde.club Gopher" },
  { host: "gopher.quux.org", port: 70, selector: "", name: "Quux.org Gopher" },
];

const FORBIDDEN_SCRAPER_HOSTS = [
  "duckduckgo.com",
  "html.duckduckgo.com",
  "mojeek.com",
  "www.mojeek.com",
  "google.com",
  "www.google.com",
  "bing.com",
  "www.bing.com",
  "search.yahoo.com",
  "search.brave.com",
];

const DIRECT_DOMAIN_SEEDS: Record<string, Array<{ url: string; field: string }>> = {
  nasa: [
    { url: "https://www.nasa.gov/", field: "science" },
    { url: "https://science.nasa.gov/", field: "science" },
  ],
  linux: [
    { url: "https://www.kernel.org/", field: "technology" },
    { url: "https://www.linuxfoundation.org/", field: "technology" },
  ],
  rust: [{ url: "https://www.rust-lang.org/", field: "technology" }],
  python: [{ url: "https://www.python.org/", field: "technology" }],
  mozilla: [{ url: "https://developer.mozilla.org/en-US/", field: "technology" }],
  weather: [{ url: "https://open-meteo.com/", field: "weather" }],
  gopher: [{ url: "https://gopher.floodgap.com/gopher/", field: "protocol" }],
  ietf: [{ url: "https://www.ietf.org/", field: "standards" }],
  w3c: [{ url: "https://www.w3.org/", field: "standards" }],
};

const OPEN_RSS_FEEDS: ReadonlyArray<{ name: string; url: string; field: string }> = [
  { name: "nasa-rss", url: "https://www.nasa.gov/rss/dyn/breaking_news.rss", field: "science" },
  { name: "hn-rss", url: "https://news.ycombinator.com/rss", field: "technology" },
  { name: "bbc-tech-rss", url: "https://feeds.bbci.co.uk/news/technology/rss.xml", field: "technology" },
  { name: "npr-rss", url: "https://feeds.npr.org/1001/rss.xml", field: "general" },
];

export function isForbiddenScraperUrl(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return FORBIDDEN_SCRAPER_HOSTS.some((h) => host === h || host.endsWith("." + h));
  } catch {
    return false;
  }
}

const TRACKING_PARAMS = new Set([
  "fbclid", "gclid", "mc_cid", "mc_eid", "yclid", "msclkid", "igshid", "ref_src", "ref_url", "spm",
]);

/**
 * Hardened URL sanitizer (#45): strictly blocks javascript:, data:, file:, vbscript:,
 * blob:, and any non-http(s)/gopher scheme from untrusted crawled pages.
 */
export function sanitizeCrawlUrl(rawUrl: string): string | null {
  if (typeof rawUrl !== "string") return null;
  const cleaned = rawUrl.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  if (!cleaned) return null;
  if (/^(javascript|data|file|vbscript|blob|about|mailto|tel):/i.test(cleaned)) return null;
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:" && parsed.protocol !== "gopher:") {
      return null;
    }
    if (isForbiddenScraperUrl(parsed.toString())) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Canonical URL normalization (#4): strips utm_*, fbclid, gclid, mc_cid, mc_eid,
 * fragment noise, and normalizes trailing slashes & lowercase hostnames.
 */
export function canonicalizeUrl(rawUrl: string): string {
  const unwrapped = unwrapRedirectUrl(rawUrl);
  const safe = sanitizeCrawlUrl(unwrapped);
  if (!safe) return "";
  if (safe.toLowerCase().startsWith("gopher://")) return safe;
  try {
    const u = new URL(stripClickTrackers(safe));
    u.hash = "";
    const toDelete: string[] = [];
    for (const [k] of u.searchParams.entries()) {
      const lower = k.toLowerCase();
      if (lower.startsWith("utm_") || TRACKING_PARAMS.has(lower)) {
        toDelete.push(k);
      }
    }
    for (const k of toDelete) u.searchParams.delete(k);
    if (u.pathname.length > 1 && u.pathname.endsWith("/")) {
      u.pathname = u.pathname.replace(/\/+$/, "") || "/";
    }
    return u.toString();
  } catch {
    return safe;
  }
}

/** Normalize a page title for near-duplicate detection (#5). */
export function normalizeTitleForDedup(title: string): string {
  return title
    .toLowerCase()
    .replace(/\s+[|\-–—]\s+[^|\-–—]{2,40}$/g, "")
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function computeDocQuality(doc: OrganicDocument): number {
  let score = 0.45;
  const textLen = (doc.text || "").trim().length;
  if (textLen >= 400) score += 0.2;
  else if (textLen >= 160) score += 0.1;
  else if (textLen < 60) score -= 0.2;
  if (doc.publishedAt) score += 0.06;
  if (doc.headings && doc.headings.length > 0) score += 0.06;
  if (doc.outLinks && doc.outLinks.length >= 3) score += 0.06;
  if (doc.source === "primary-source" || doc.source === "common-crawl" || doc.source === "sitemap-organic" || doc.source.startsWith("direct-domain")) {
    score += 0.12;
  }
  return Math.max(0.05, Math.min(1.0, Math.round(score * 1000) / 1000));
}

function titleTokenJaccard(a: string, b: string): number {
  const ta = new Set(a.split(" ").filter((w) => w.length >= 3));
  const tb = new Set(b.split(" ").filter((w) => w.length >= 3));
  if (ta.size < 3 || tb.size < 3) return 0;
  let inter = 0;
  for (const w of ta) if (tb.has(w)) inter++;
  return inter / (ta.size + tb.size - inter);
}

/** Collapse identical canonical URLs and identical/near-identical normalized titles (#5). */
export function deduplicateOrganicDocs(docs: OrganicDocument[]): OrganicDocument[] {
  const byUrl = new Map<string, OrganicDocument>();
  for (const raw of docs) {
    const canon = canonicalizeUrl(raw.url);
    if (!canon || !raw.title) continue;
    const doc: OrganicDocument = { ...raw, url: canon, quality: raw.quality ?? computeDocQuality(raw) };
    const prev = byUrl.get(canon);
    if (!prev || (doc.quality || 0) > (prev.quality || 0) || doc.text.length > prev.text.length) {
      byUrl.set(canon, doc);
    }
  }
  const kept: OrganicDocument[] = [];
  const normTitles: string[] = [];
  for (const doc of byUrl.values()) {
    const norm = normalizeTitleForDedup(doc.title);
    let dupIdx = -1;
    if (norm.length >= 14) {
      for (let i = 0; i < normTitles.length; i++) {
        if (normTitles[i] === norm || titleTokenJaccard(normTitles[i], norm) >= 0.85) {
          dupIdx = i;
          break;
        }
      }
    }
    if (dupIdx >= 0) {
      if ((doc.quality || 0) > (kept[dupIdx].quality || 0)) {
        kept[dupIdx] = doc;
        normTitles[dupIdx] = norm;
      }
    } else {
      kept.push(doc);
      normTitles.push(norm);
    }
  }
  return kept;
}

/** Query-aware snippet windowing (#28): selects the cleanest sentence around matched query terms. */
export function buildQueryAwareSnippet(text: string, query: string, maxLen = 220): string {
  const clean = sanitizeText(text, 2400);
  if (!clean) return "";
  const qLower = query.toLowerCase().trim();
  const qTokens = qLower.replace(/[^a-z0-9\s]/g, " ").split(/\s+/).filter((w) => w.length >= 2);
  if (!qTokens.length) return sanitizeSnippet(clean, maxLen);
  const sentences = clean.split(/(?<=[.!?])\s+/).map((s) => s.trim()).filter((s) => s.length >= 20);
  if (!sentences.length) return sanitizeSnippet(clean, maxLen);
  let bestIdx = 0;
  let bestScore = -1;
  for (let i = 0; i < sentences.length; i++) {
    const lower = sentences[i].toLowerCase();
    let score = 0;
    if (qLower.length >= 4 && lower.includes(qLower)) score += 6;
    for (const tok of qTokens) {
      if (lower.includes(tok)) score += 2;
    }
    if (sentences[i].length >= 45 && sentences[i].length <= 240) score += 0.5;
    if (score > bestScore) {
      bestScore = score;
      bestIdx = i;
    }
  }
  if (bestScore <= 0) return sanitizeSnippet(clean, maxLen);
  let windowText = sentences[bestIdx];
  if (windowText.length < maxLen - 50 && bestIdx + 1 < sentences.length) {
    windowText = windowText + " " + sentences[bestIdx + 1];
  }
  return sanitizeSnippet(windowText, maxLen);
}

/** Parse <loc> entries from sitemap.xml or sitemap index XML (#3). */
export function parseSitemapXml(xml: string, baseUrl: string, limit = 15): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const locRe = /<loc\b[^>]*>([\s\S]*?)<\/loc>/gi;
  let m: RegExpExecArray | null;
  while ((m = locRe.exec(xml)) !== null && out.length < limit) {
    const raw = decodeHtmlEntities(m[1].replace(/<!\[CDATA\[|\]\]>/g, "").trim());
    if (!raw) continue;
    try {
      const resolved = new URL(raw, baseUrl).toString();
      const canon = canonicalizeUrl(resolved);
      if (canon && !seen.has(canon) && /^https?:\/\//i.test(canon)) {
        seen.add(canon);
        out.push(canon);
      }
    } catch {
      /* skip malformed loc */
    }
  }
  return out;
}
export function decodeHtmlEntities(input: string): string {
  return input
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, "$1")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/gi, "'")
    .replace(/&mdash;/gi, "—")
    .replace(/&ndash;/gi, "–")
    .replace(/&hellip;/gi, "…")
    .replace(/&laquo;/gi, "«")
    .replace(/&raquo;/gi, "»")
    .replace(/&#(\d+);/g, (_, code) => {
      const n = Number(code);
      return Number.isFinite(n) && n >= 32 && n < 0x10ffff ? String.fromCodePoint(n) : " ";
    })
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const n = parseInt(hex, 16);
      return Number.isFinite(n) && n >= 32 && n < 0x10ffff ? String.fromCodePoint(n) : " ";
    })
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">");
}

export function sanitizeText(raw: string, maxLen = 1800): string {
  const noBlocks = raw
    .replace(/<!--([\s\S]*?)-->/g, " ")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, " ")
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi, " ");
  const decoded = decodeHtmlEntities(noBlocks);
  const stripped = decoded
    .replace(/<[^>]*>/g, " ")
    .replace(/[<>]/g, " ")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return stripped.length > maxLen ? stripped.slice(0, maxLen).trim() : stripped;
}

export function sanitizeSnippet(raw: string, maxLen = 240): string {
  const clean = sanitizeText(raw, maxLen + 40);
  if (clean.length <= maxLen) return clean;
  const cut = clean.slice(0, maxLen);
  const lastSpace = cut.lastIndexOf(" ");
  return (lastSpace > 80 ? cut.slice(0, lastSpace) : cut).trim() + "…";
}

export function isErrorPageText(title: string, text: string): boolean {
  const t = title.toLowerCase();
  const body = text.toLowerCase();
  if (!title.trim() || title.trim().length < 2) return true;
  if (/\b(404 not found|403 forbidden|500 internal server error|502 bad gateway|503 service unavailable|access denied|just a moment|attention required|enable javascript and cookies)\b/i.test(t)) {
    return true;
  }
  if (text.trim().length < 24) return true;
  if (body.includes("checking if the site connection is secure") && text.length < 300) return true;
  return false;
}

export interface ExtractedHtmlPage {
  title: string;
  snippet: string;
  text: string;
  outLinks: string[];
  headings: string[];
  publishedAt?: string;
  canonicalUrl?: string;
  ok: boolean;
}

export function extractCleanHtml(html: string, baseUrl: string): ExtractedHtmlPage {
  const titleMatch = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const ogTitleMatch =
    html.match(/<meta\b[^>]*property=["']og:title["'][^>]*content=["']([\s\S]*?)["'][^>]*>/i) ||
    html.match(/<meta\b[^>]*content=["']([\s\S]*?)["'][^>]*property=["']og:title["'][^>]*>/i);
  const metaDescMatch =
    html.match(/<meta\b[^>]*name=["']description["'][^>]*content=["']([\s\S]*?)["'][^>]*>/i) ||
    html.match(/<meta\b[^>]*content=["']([\s\S]*?)["'][^>]*name=["']description["'][^>]*>/i) ||
    html.match(/<meta\b[^>]*property=["']og:description["'][^>]*content=["']([\s\S]*?)["'][^>]*>/i) ||
    html.match(/<meta\b[^>]*content=["']([\s\S]*?)["'][^>]*property=["']og:description["'][^>]*>/i);
  const pubMatch =
    html.match(/<meta\b[^>]*property=["']article:published_time["'][^>]*content=["']([^"']+)["'][^>]*>/i) ||
    html.match(/<meta\b[^>]*content=["']([^"']+)["'][^>]*property=["']article:published_time["'][^>]*>/i) ||
    html.match(/<time\b[^>]*datetime=["']([^"']+)["'][^>]*>/i) ||
    html.match(/"datePublished"\s*:\s*"([^"]+)"/i);
  const canonMatch =
    html.match(/<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["'][^>]*>/i) ||
    html.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*rel=["']canonical["'][^>]*>/i);

  const title = sanitizeText(titleMatch?.[1] || ogTitleMatch?.[1] || "", 160);
  const metaDesc = sanitizeText(metaDescMatch?.[1] || "", 320);
  const publishedAt = pubMatch?.[1]?.trim() || undefined;
  let canonicalUrl: string | undefined;
  if (canonMatch?.[1]) {
    try {
      const resolvedCanon = canonicalizeUrl(new URL(canonMatch[1].trim(), baseUrl).toString());
      if (resolvedCanon && /^https?:\/\//i.test(resolvedCanon)) canonicalUrl = resolvedCanon;
    } catch {
      /* ignore invalid canonical */
    }
  }

  const outLinks: string[] = [];
  const seenLinks = new Set<string>();
  const canonBase = canonicalizeUrl(baseUrl) || baseUrl;
  const linkRe = /<a\b[^>]*href=["']([^"'#]+)["'][^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = linkRe.exec(html)) !== null && outLinks.length < 40) {
    const rawHref = m[1].trim();
    if (!rawHref || /^(javascript:|mailto:|tel:|data:|file:|vbscript:)/i.test(rawHref)) continue;
    try {
      const resolved = new URL(rawHref, baseUrl);
      if (resolved.protocol !== "https:" && resolved.protocol !== "http:") continue;
      const href = canonicalizeUrl(resolved.toString());
      if (!href || isForbiddenScraperUrl(href)) continue;
      if (!seenLinks.has(href) && href !== canonBase) {
        seenLinks.add(href);
        outLinks.push(href);
      }
    } catch {
      /* ignore invalid href */
    }
  }

  const bodyMatch = html.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
  const bodyHtml = bodyMatch ? bodyMatch[1] : html;
  const headings = [...bodyHtml.matchAll(/<h[1-3]\b[^>]*>([\s\S]*?)<\/h[1-3]>/gi)]
    .map((h) => sanitizeText(h[1], 140))
    .filter((h) => h.length >= 4)
    .slice(0, 8);
  const paragraphs = [...bodyHtml.matchAll(/<(?:p|article|main|h1|h2|h3|li)\b[^>]*>([\s\S]*?)<\/(?:p|article|main|h1|h2|h3|li)>/gi)]
    .map((p) => sanitizeText(p[1], 400))
    .filter((p) => p.length >= 25);

  const text = sanitizeText(
    [metaDesc, ...paragraphs.slice(0, 12)].filter(Boolean).join(" ") || bodyHtml,
    2000,
  );
  const snippet = sanitizeSnippet(metaDesc || paragraphs[0] || text, 220);
  const ok = !isErrorPageText(title, text);
  return { title, snippet, text, outLinks, headings, publishedAt, canonicalUrl, ok };
}

export function fetchGopherTcp(
  host: string,
  port = 70,
  selector = "",
  timeoutMs = 2500,
): Promise<GopherFetchResult> {
  return new Promise((resolve) => {
    const start = Date.now();
    let settled = false;
    let body = "";
    const done = (ok: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.destroy();
      } catch {
        /* ignore */
      }
      resolve({ host, port, selector, ok, body, ms: Date.now() - start, error });
    };
    const sock = createConnection({ host, port });
    const timer = setTimeout(() => done(body.length > 0, body.length > 0 ? undefined : "timeout"), timeoutMs);
    sock.on("connect", () => {
      try {
        sock.write(`${selector}\r\n`);
      } catch (err) {
        done(false, err instanceof Error ? err.message : String(err));
      }
    });
    sock.on("data", (chunk: Buffer) => {
      body += chunk.toString("utf8");
      if (body.length >= 256 * 1024) {
        done(true);
      }
    });
    sock.on("end", () => done(body.length > 0, body.length > 0 ? undefined : "empty"));
    sock.on("error", (err) => done(false, err.message));
  });
}

export function gopherUrlFor(host: string, port: number, type: string, selector: string): string {
  const portPart = port === 70 ? "" : `:${port}`;
  const cleanSel = selector.startsWith("/") ? selector : `/${selector}`;
  return `gopher://${host}${portPart}/${type}${cleanSel}`;
}

export function parseGopherToOrganicDocs(
  rawBody: string,
  host: string,
  port = 70,
  parentSelector = "",
): OrganicDocument[] {
  const items: Array<{ type: string; display: string; selector: string; host: string; port: number }> = [];
  for (const line of rawBody.split(/\r?\n/)) {
    if (!line || line === ".") continue;
    const type = line[0];
    const parts = line.slice(1).split("\t");
    if (parts.length < 3) continue;
    items.push({
      type,
      display: parts[0] || "",
      selector: parts[1] || "",
      host: parts[2] || host,
      port: Number(parts[3]) || port,
    });
  }
  const now = new Date().toISOString();
  const docs: OrganicDocument[] = [];
  const infoLines: string[] = [];
  const outLinks: string[] = [];

  for (const item of items) {
    if (item.type === "i") {
      const clean = sanitizeText(item.display, 180);
      if (clean) infoLines.push(clean);
      continue;
    }
    if (item.type === "h" && item.selector.startsWith("URL:")) {
      const httpUrl = item.selector.slice(4).trim();
      if (/^https?:\/\//i.test(httpUrl) && !isForbiddenScraperUrl(httpUrl)) {
        outLinks.push(httpUrl);
      }
      continue;
    }
    if (!["0", "1", "7", "h"].includes(item.type)) continue;
    const display = sanitizeText(item.display, 140);
    if (!display || display.length < 3) continue;
    const url =
      item.type === "h" && item.selector.startsWith("URL:")
        ? item.selector.slice(4).trim()
        : gopherUrlFor(item.host || host, item.port || port, item.type, item.selector);
    outLinks.push(url);
    docs.push({
      id: `gopher-${Buffer.from(url).toString("base64url").slice(0, 24)}`,
      url,
      title: display,
      snippet: sanitizeSnippet(`Gopher ${item.type === "1" ? "directory" : "document"} on ${item.host || host}: ${display}`, 200),
      text: sanitizeText(`${display}. Gopherhole ${item.host || host} selector ${item.selector}. ${infoLines.slice(-3).join(" ")}`, 900),
      outLinks: [],
      protocol: url.startsWith("http") ? "https" : "gopher",
      source: `gopher:${host}`,
      field: "gopher",
      crawledAt: now,
    });
  }

  const rootUrl = gopherUrlFor(host, port, "1", parentSelector);
  const summary = infoLines.slice(0, 8).join(" ");
  if (docs.length > 0 || summary.length > 20) {
    docs.unshift({
      id: `gopher-root-${host.replace(/[^a-z0-9]/gi, "-")}`,
      url: rootUrl,
      title: `${host} — Gopherhole Directory`,
      snippet: sanitizeSnippet(summary || `Public RFC 1436 Gopher directory on ${host} with ${docs.length} entries.`, 220),
      text: sanitizeText(`${host} Gopherhole directory. ${summary} ${docs.slice(0, 12).map((d) => d.title).join(". ")}`, 1800),
      outLinks: outLinks.slice(0, 30),
      protocol: "gopher",
      source: `gopher:${host}`,
      field: "gopher",
      crawledAt: now,
    });
  }

  return docs;
}

const MAX_ORGANIC_BODY_BYTES = 256 * 1024;
const ALLOWED_TEXT_CONTENT_TYPE =
  /^\s*(?:text\/|application\/(?:json|xml|rss\+xml|atom\+xml|xhtml\+xml|ld\+json|x-ndjson)|$)/i;

export function isAllowedCrawlContentType(contentType: string): boolean {
  if (!contentType || !contentType.trim()) return true;
  return ALLOWED_TEXT_CONTENT_TYPE.test(contentType);
}

export async function defaultOrganicHttpsFetcher(
  url: string,
  headers: Record<string, string>,
): Promise<{ status: number; body: string; contentType?: string }> {
  if (isForbiddenScraperUrl(url)) {
    throw new Error("Organic crawler refuses search-engine scraper URL: " + url);
  }
  const safeUrl = sanitizeCrawlUrl(url);
  if (!safeUrl || !/^https?:\/\//i.test(safeUrl)) {
    throw new Error("Organic crawler refuses unsafe URL: " + url);
  }
  const cleanHeaders = buildPrivacyHeaders(headers || {}, {
    userAgent: ORGANIC_USER_AGENT,
    accept: "text/html,application/json,application/xml,application/rss+xml,*/*;q=0.8",
    acceptGzip: true,
  });
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 3200);
  try {
    const res = await fetch(safeUrl, {
      headers: cleanHeaders,
      credentials: "omit",
      redirect: "follow",
      signal: ctrl.signal,
    });
    const contentType = res.headers.get("content-type") || "";
    if (!isAllowedCrawlContentType(contentType)) {
      try { await res.body?.cancel(); } catch { /* ignore */ }
      return { status: res.status, body: "", contentType };
    }
    const contentLength = Number(res.headers.get("content-length") || "0");
    if (contentLength > MAX_ORGANIC_BODY_BYTES * 8 && !res.body) {
      return { status: res.status, body: "", contentType };
    }
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (total < MAX_ORGANIC_BODY_BYTES) {
          const { done, value } = await reader.read();
          if (done || !value) break;
          const remaining = MAX_ORGANIC_BODY_BYTES - total;
          if (value.byteLength > remaining) {
            chunks.push(value.subarray(0, remaining));
            total += remaining;
            break;
          }
          chunks.push(value);
          total += value.byteLength;
        }
      } finally {
        try { await reader.cancel(); } catch { /* ignore */ }
      }
      const merged = Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength)));
      return { status: res.status, body: merged.toString("utf8"), contentType };
    }
    const text = await res.text();
    const capped = text.length > MAX_ORGANIC_BODY_BYTES ? text.slice(0, MAX_ORGANIC_BODY_BYTES) : text;
    return { status: res.status, body: capped, contentType };
  } finally {
    clearTimeout(timer);
  }
}

const SHARD_COUNT = 16;

function atomicWriteFileSync(filePath: string, data: string | Uint8Array): void {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmpPath = filePath + ".tmp." + process.pid + "." + Date.now() + "." + Math.random().toString(16).slice(2, 6);
  writeFileSync(tmpPath, data);
  renameSync(tmpPath, filePath);
}

function shardForUrl(url: string): number {
  let h = 2166136261;
  for (let i = 0; i < url.length; i++) {
    h ^= url.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) % SHARD_COUNT;
}

function shardFileName(shardIndex: number): string {
  return "organic-shard-" + String(shardIndex).padStart(2, "0") + ".json.gz";
}

export interface OrganicManifest {
  version: 2;
  shardCount: number;
  totalDocs: number;
  updatedAt: string;
  shardCounts: number[];
}

export class OrganicIndex {
  private readonly docs = new Map<string, OrganicDocument>();
  private readonly dirtyShards = new Set<number>();
  readonly path: string;
  readonly dir: string;
  readonly manifestPath: string;
  private readonly maxDocs: number;
  private loaded = false;

  constructor(filePath?: string, maxDocs = 4000) {
    this.path = filePath || join(tmpdir(), "elysiumx2-organic-index.json");
    this.dir = dirname(this.path);
    this.manifestPath = join(this.dir, "organic-manifest.json");
    this.maxDocs = maxDocs;
  }

  shardPath(shardIndex: number): string {
    return join(this.dir, shardFileName(shardIndex));
  }

  load(): void {
    if (this.loaded) return;
    this.loaded = true;
    try {
      if (existsSync(this.manifestPath)) {
        for (let i = 0; i < SHARD_COUNT; i++) {
          const sp = this.shardPath(i);
          if (!existsSync(sp)) continue;
          try {
            const raw = JSON.parse(gunzipSync(readFileSync(sp)).toString("utf8")) as OrganicDocument[];
            if (!Array.isArray(raw)) continue;
            for (const doc of raw) {
              if (!doc || typeof doc.url !== "string" || typeof doc.title !== "string") continue;
              const canon = canonicalizeUrl(doc.url);
              if (!canon || isForbiddenScraperUrl(canon)) continue;
              this.docs.set(canon, { ...doc, url: canon, quality: doc.quality ?? computeDocQuality(doc) });
            }
          } catch {
            /* skip corrupt shard */
          }
        }
        return;
      }
      // Backward-compatible migration from legacy plain organic-index.json
      if (existsSync(this.path)) {
        const raw = JSON.parse(readFileSync(this.path, "utf8")) as OrganicDocument[];
        if (Array.isArray(raw)) {
          for (const doc of raw) {
            if (!doc || typeof doc.url !== "string" || typeof doc.title !== "string") continue;
            const canon = canonicalizeUrl(doc.url);
            if (!canon || isForbiddenScraperUrl(canon)) continue;
            this.docs.set(canon, { ...doc, url: canon, quality: doc.quality ?? computeDocQuality(doc) });
            this.dirtyShards.add(shardForUrl(canon));
          }
          if (this.docs.size > 0) this.save(true);
        }
      }
    } catch {
      /* corrupt or missing index starts fresh */
    }
  }

  private evictIfNeeded(): boolean {
    if (this.docs.size <= this.maxDocs) return false;
    const nowMs = Date.now();
    const scored = [...this.docs.values()].map((doc) => {
      const ts = Date.parse(doc.lastAccessedAt || doc.crawledAt || "") || 0;
      const ageDays = Math.max(0, (nowMs - ts) / (24 * 60 * 60 * 1000));
      const recency = 1 / (1 + ageDays * 0.15);
      const quality = doc.quality ?? computeDocQuality(doc);
      return { doc, retention: quality * 0.55 + recency * 0.45 };
    });
    scored.sort((a, b) => b.retention - a.retention);
    const keep = scored.slice(0, this.maxDocs);
    this.docs.clear();
    for (const entry of keep) {
      this.docs.set(entry.doc.url, entry.doc);
    }
    return true;
  }

  save(forceAllShards = false): void {
    try {
      mkdirSync(this.dir, { recursive: true });
      const buckets: OrganicDocument[][] = Array.from({ length: SHARD_COUNT }, () => []);
      for (const doc of this.docs.values()) {
        buckets[shardForUrl(doc.url)].push(doc);
      }
      const shardCounts = buckets.map((b) => b.length);
      for (let i = 0; i < SHARD_COUNT; i++) {
        if (!forceAllShards && !this.dirtyShards.has(i) && existsSync(this.shardPath(i))) continue;
        const gz = gzipSync(Buffer.from(JSON.stringify(buckets[i]), "utf8"));
        atomicWriteFileSync(this.shardPath(i), gz);
      }
      this.dirtyShards.clear();
      const manifest: OrganicManifest = {
        version: 2,
        shardCount: SHARD_COUNT,
        totalDocs: this.docs.size,
        updatedAt: new Date().toISOString(),
        shardCounts,
      };
      atomicWriteFileSync(this.manifestPath, JSON.stringify(manifest));
    } catch {
      /* ignore read-only fs */
    }
  }

  upsertMany(items: OrganicDocument[], opts?: { privateMode?: boolean }): number {
    if (opts?.privateMode) return 0;
    this.load();
    const deduped = deduplicateOrganicDocs(items);
    let added = 0;
    const nowIso = new Date().toISOString();
    for (const item of deduped) {
      if (!item.url || !item.title || isForbiddenScraperUrl(item.url)) continue;
      const canon = canonicalizeUrl(item.url);
      if (!canon) continue;
      if (!this.docs.has(canon)) added++;
      this.docs.set(canon, {
        ...item,
        url: canon,
        quality: item.quality ?? computeDocQuality(item),
        lastAccessedAt: nowIso,
      });
      this.dirtyShards.add(shardForUrl(canon));
    }
    const evicted = this.evictIfNeeded();
    if (deduped.length > 0 || evicted) this.save(evicted);
    return added;
  }

  indexVisitedPage(
    url: string,
    title: string,
    htmlOrText: string,
    outLinks: string[] = [],
    opts?: { privateMode?: boolean },
  ): OrganicDocument | null {
    if (opts?.privateMode) return null;
    const canon = canonicalizeUrl(url);
    if (!canon || !/^https?:\/\//i.test(canon) || isForbiddenScraperUrl(canon)) return null;
    const isHtml = /<[a-z][\s\S]*>/i.test(htmlOrText);
    const extracted = isHtml
      ? extractCleanHtml(htmlOrText, canon)
      : {
          title: sanitizeText(title, 160),
          snippet: sanitizeSnippet(htmlOrText, 220),
          text: sanitizeText(htmlOrText, 1800),
          outLinks: outLinks.map((l) => canonicalizeUrl(l)).filter(Boolean),
          headings: [] as string[],
          publishedAt: undefined,
          canonicalUrl: undefined,
          ok: !isErrorPageText(title, htmlOrText),
        };
    if (!extracted.ok) return null;
    const finalUrl = extracted.canonicalUrl || canon;
    const doc: OrganicDocument = {
      id: "visited-" + Buffer.from(finalUrl).toString("base64url").slice(0, 24),
      url: finalUrl,
      title: extracted.title || sanitizeText(title, 160) || finalUrl,
      snippet: extracted.snippet,
      text: extracted.text,
      outLinks: extracted.outLinks.length ? extracted.outLinks : outLinks.map((l) => canonicalizeUrl(l)).filter(Boolean),
      headings: extracted.headings,
      publishedAt: extracted.publishedAt,
      protocol: "https",
      source: "visited-organic",
      field: "web",
      crawledAt: new Date().toISOString(),
    };
    this.upsertMany([doc], opts);
    return doc;
  }

  getAll(): OrganicDocument[] {
    this.load();
    return [...this.docs.values()];
  }

  get size(): number {
    this.load();
    return this.docs.size;
  }
}

export interface HostLedgerEntry {
  host: string;
  authorityWeight: number;
  queryQualityAvg: number;
  impressions: number;
  positiveSignals: number;
  updatedAt: string;
}

/**
 * Persistent compressed learned Capstone 56 and Capstone 57 weight ledger (#14).
 * Stored in ranking-ledger.json.gz with atomic writes and strict Private Mode isolation.
 */
export class RankingLedger {
  private readonly hosts = new Map<string, HostLedgerEntry>();
  readonly path: string;
  private loaded = false;

  constructor(filePath?: string) {
    this.path = filePath || join(tmpdir(), "ranking-ledger.json.gz");
  }

  private normalizeHost(hostOrUrl: string): string {
    try {
      if (hostOrUrl.includes("://")) return new URL(hostOrUrl).hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      /* fallback */
    }
    return hostOrUrl.toLowerCase().replace(/^www\./, "").trim();
  }

  load(): void {
    if (this.loaded) return;
    this.loaded = true;
    try {
      if (!existsSync(this.path)) return;
      const parsed = JSON.parse(gunzipSync(readFileSync(this.path)).toString("utf8")) as Record<string, HostLedgerEntry>;
      if (!parsed || typeof parsed !== "object") return;
      for (const [k, v] of Object.entries(parsed)) {
        if (v && typeof v.authorityWeight === "number") {
          this.hosts.set(k, v);
        }
      }
    } catch {
      /* start fresh on corrupt ledger */
    }
  }

  save(): void {
    try {
      const obj: Record<string, HostLedgerEntry> = {};
      for (const [k, v] of this.hosts.entries()) obj[k] = v;
      const gz = gzipSync(Buffer.from(JSON.stringify(obj), "utf8"));
      atomicWriteFileSync(this.path, gz);
    } catch {
      /* ignore read-only fs */
    }
  }

  getHostWeight(hostOrUrl: string): number {
    this.load();
    const host = this.normalizeHost(hostOrUrl);
    return this.hosts.get(host)?.authorityWeight ?? 1.0;
  }

  recordObservation(
    hostOrUrl: string,
    quality: number,
    positive = false,
    opts?: { privateMode?: boolean },
  ): void {
    if (opts?.privateMode) return;
    this.load();
    const host = this.normalizeHost(hostOrUrl);
    if (!host) return;
    const clampedQ = Math.max(0.05, Math.min(1.0, quality));
    const prev = this.hosts.get(host);
    const impressions = (prev?.impressions || 0) + 1;
    const positiveSignals = (prev?.positiveSignals || 0) + (positive ? 1 : 0);
    const queryQualityAvg = prev ? prev.queryQualityAvg * 0.8 + clampedQ * 0.2 : clampedQ;
    const signalBoost = positive ? 0.04 : (clampedQ - 0.5) * 0.03;
    const nextWeight = Math.max(0.65, Math.min(1.6, Math.round(((prev?.authorityWeight ?? 1.0) + signalBoost) * 10000) / 10000));
    this.hosts.set(host, {
      host,
      authorityWeight: nextWeight,
      queryQualityAvg: Math.round(queryQualityAvg * 10000) / 10000,
      impressions,
      positiveSignals,
      updatedAt: new Date().toISOString(),
    });
    this.save();
  }

  recordBatch(
    items: Array<{ url: string; quality: number }>,
    opts?: { privateMode?: boolean },
  ): void {
    if (opts?.privateMode || items.length === 0) return;
    this.load();
    let changed = false;
    for (const item of items.slice(0, 30)) {
      const host = this.normalizeHost(item.url);
      if (!host) continue;
      const clampedQ = Math.max(0.05, Math.min(1.0, item.quality));
      const prev = this.hosts.get(host);
      const impressions = (prev?.impressions || 0) + 1;
      const queryQualityAvg = prev ? prev.queryQualityAvg * 0.85 + clampedQ * 0.15 : clampedQ;
      const delta = (clampedQ - 0.5) * 0.025;
      const nextWeight = Math.max(0.65, Math.min(1.6, Math.round(((prev?.authorityWeight ?? 1.0) + delta) * 10000) / 10000));
      this.hosts.set(host, {
        host,
        authorityWeight: nextWeight,
        queryQualityAvg: Math.round(queryQualityAvg * 10000) / 10000,
        impressions,
        positiveSignals: prev?.positiveSignals || 0,
        updatedAt: new Date().toISOString(),
      });
      changed = true;
    }
    if (changed) this.save();
  }

  snapshot(): Record<string, HostLedgerEntry> {
    this.load();
    const out: Record<string, HostLedgerEntry> = {};
    for (const [k, v] of this.hosts.entries()) out[k] = v;
    return out;
  }

  get size(): number {
    this.load();
    return this.hosts.size;
  }
}

let sharedIndex = new OrganicIndex();
let sharedLedger = new RankingLedger(join(sharedIndex.dir, "ranking-ledger.json.gz"));
let lastOrganicCrawl: OrganicCrawlReport | null = null;
let lastGopherCrawlAt = 0;

export function configureOrganicIndexPath(filePath: string): OrganicIndex {
  sharedIndex = new OrganicIndex(filePath);
  sharedIndex.load();
  sharedLedger = new RankingLedger(join(dirname(filePath), "ranking-ledger.json.gz"));
  sharedLedger.load();
  return sharedIndex;
}

export function getOrganicIndex(): OrganicIndex {
  sharedIndex.load();
  return sharedIndex;
}

export function getRankingLedger(): RankingLedger {
  sharedLedger.load();
  return sharedLedger;
}

export function lastOrganicReport(): OrganicCrawlReport | null {
  return lastOrganicCrawl;
}

export function organicDocsToCorpusDocs(docs: OrganicDocument[]): CorpusDocument[] {
  const urlToId = new Map<string, string>();
  for (const d of docs) urlToId.set(d.url, d.id);
  const expires = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  return docs.map((d) => {
    const host = (() => {
      try {
        return new URL(d.url).hostname;
      } catch {
        return d.source;
      }
    })();
    const citations = d.outLinks
      .map((link) => urlToId.get(link) || link)
      .slice(0, 20);
    return {
      id: d.id,
      title: d.title,
      path: d.protocol === "gopher" ? `Gopher/${host}` : `Organic/${host}`,
      url: d.url,
      field: d.field || "web",
      source: d.source,
      headings: d.headings,
      metaKeywords: d.metaKeywords,
      metaDescription: d.metaDescription,
      keyphrases: d.keyphrases,
      authority:
        d.protocol === "gopher"
          ? 0.78
          : d.source.startsWith("direct-domain")
            ? 0.9
            : d.source === "primary-source" ||
                d.source === "common-crawl" ||
                d.source === "sitemap-organic" ||
                d.source === "outbound-crawl"
              ? 0.87
              : d.source.startsWith("hn-algolia") ||
                  d.source.startsWith("stackexchange") ||
                  d.source.startsWith("reddit") ||
                  d.source.startsWith("github") ||
                  d.source.startsWith("doaj") ||
                  d.source.startsWith("arxiv") ||
                  d.source.startsWith("rss:")
                ? 0.85
                : d.source === "wikipedia-organic" || d.source === "openlibrary-organic" || d.source === "archive-org"
                  ? 0.82
                  : d.source === "wikidata-organic" || d.source === "wiktionary-organic" || d.source === "wikibooks-organic"
                    ? 0.72
                    : 0.82,
      citations,
      text: `${d.title}. ${(d.headings || []).slice(0, 4).join(". ")} ${d.snippet} ${d.text}`.slice(0, 2400),
      indexed_at: d.crawledAt,
      expires_at: expires,
    };
  });
}

function queryTerms(query: string): string[] {
  return query
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 2);
}

function extractWeatherLocation(query: string): string | null {
  const lower = query.toLowerCase();
  if (!/\b(weather|forecast|temperature|rain|snow|humidity|wind|climate)\b/.test(lower)) return null;
  const cleaned = query
    .replace(/\b(weather|forecast|temperature|today|tomorrow|now|current|in|for|of|at|the)\b/gi, " ")
    .replace(/[^a-zA-Z0-9\s,-]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.length >= 2 ? cleaned : null;
}

let cachedCommonCrawlIndexUrl: { url: string; fetchedAt: number } | null = null;
const COMMON_CRAWL_FALLBACK_INDEX = "https://index.commoncrawl.org/CC-MAIN-2025-18-index";

async function resolveCommonCrawlIndexUrl(fetcher: OrganicHttpsFetcher): Promise<string> {
  if (cachedCommonCrawlIndexUrl && Date.now() - cachedCommonCrawlIndexUrl.fetchedAt < 6 * 60 * 60 * 1000) {
    return cachedCommonCrawlIndexUrl.url;
  }
  try {
    const res = await Promise.race([
      fetcher("https://index.commoncrawl.org/collinfo.json", {}),
      new Promise<{ status: number; body: string }>((_, reject) => setTimeout(() => reject(new Error("collinfo timeout")), 1500)),
    ]);
    if (res.status >= 200 && res.status < 300 && res.body) {
      const list = JSON.parse(res.body) as Array<{ "cdx-api"?: string; id?: string }>;
      const latest = list.find((c) => c["cdx-api"] && c["cdx-api"].startsWith("https://"));
      if (latest?.["cdx-api"]) {
        cachedCommonCrawlIndexUrl = { url: latest["cdx-api"], fetchedAt: Date.now() };
        return latest["cdx-api"];
      }
    }
  } catch {
    /* fallback cleanly */
  }
  return COMMON_CRAWL_FALLBACK_INDEX;
}

async function fetchWithTimeout(
  fetcher: OrganicHttpsFetcher,
  url: string,
  timeoutMs: number,
  headers: Record<string, string> = {},
): Promise<{ status: number; body: string; contentType?: string }> {
  return Promise.race([
    fetcher(url, headers),
    new Promise<{ status: number; body: string; contentType?: string }>((_, reject) =>
      setTimeout(() => reject(new Error("fetch timeout")), timeoutMs),
    ),
  ]);
}

export async function crawlOrganicWeb(
  query: string,
  opts: {
    dns?: DnsEngine;
    fetcher?: OrganicHttpsFetcher;
    gopherFetcher?: OrganicGopherFetcher;
    index?: OrganicIndex;
    includeGopher?: boolean;
    deepCrawl?: boolean;
    privateMode?: boolean;
    metadataHarvest?: boolean;
  } = {},
): Promise<OrganicCrawlReport> {
  const started = Date.now();
  const fetcher = opts.fetcher || defaultOrganicHttpsFetcher;
  const gopherFetcher = opts.gopherFetcher || fetchGopherTcp;
  const index = opts.index || getOrganicIndex();
  const sources: OrganicSourceStatus[] = [];
  const dnsSamples: OrganicDnsSample[] = [];
  const newlyCrawled: OrganicDocument[] = [];
  const now = new Date().toISOString();
  const terms = queryTerms(query);

  if (opts.dns) {
    const hostsToProbe = ["en.wikipedia.org", "www.wikidata.org", "gopher.floodgap.com"];
    const dnsResults = await Promise.all(
      hostsToProbe.map(async (hostname) => {
        const t0 = Date.now();
        try {
          const r = await opts.dns!.lookup(hostname, "race");
          return {
            hostname,
            chosen: r.chosen,
            latencyMs: Date.now() - t0,
            records: (r.addresses || []).slice(0, 4),
            resolvers: (r.results || []).length,
          };
        } catch {
          return null;
        }
      }),
    );
    for (const s of dnsResults) if (s) dnsSamples.push(s);
  }

  const tasks: Array<Promise<void>> = [];

  // 1. Live RFC 1436 Gopher TCP/70 crawl (run on first crawl, every 10 min, or whenever query mentions gopher/deepCrawl)
  const shouldCrawlGopher =
    opts.includeGopher !== false &&
    (Date.now() - lastGopherCrawlAt > 10 * 60 * 1000 ||
      query.toLowerCase().includes("gopher") ||
      opts.deepCrawl === true ||
      index.getAll().every((d) => d.protocol !== "gopher"));

  if (shouldCrawlGopher) {
    lastGopherCrawlAt = Date.now();
    for (const hole of PUBLIC_GOPHERHOLES) {
      tasks.push(
        (async () => {
          const res = await gopherFetcher(hole.host, hole.port, hole.selector, 2500);
          if (res.ok && res.body) {
            const docs = parseGopherToOrganicDocs(res.body, hole.host, hole.port, hole.selector);
            newlyCrawled.push(...docs);
            sources.push({ name: `gopher:${hole.host}`, protocol: "gopher", ok: true, status: 200, ms: res.ms, count: docs.length });
          } else {
            sources.push({ name: `gopher:${hole.host}`, protocol: "gopher", ok: false, status: 0, ms: res.ms, count: 0, error: res.error });
          }
        })(),
      );
    }
  }

  // 2. Direct Wikipedia REST summary + MediaWiki encyclopedia corpus + real HTML crawl of top article (outbound links!)
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const slug = encodeURIComponent(query.trim().replace(/\s+/g, "_"));
        const summaryUrl = `https://en.wikipedia.org/api/rest_v1/page/summary/${slug}`;
        const res = await fetcher(summaryUrl, {});
        if (res.status === 200) {
          const json = JSON.parse(res.body) as {
            title?: string;
            extract?: string;
            description?: string;
            content_urls?: { desktop?: { page?: string } };
          };
          const pageUrl = json.content_urls?.desktop?.page;
          if (json.title && pageUrl && json.extract) {
            let outLinks: string[] = [];
            try {
              const pageRes = await fetcher(pageUrl, {});
              if (pageRes.status === 200) {
                const parsed = extractCleanHtml(pageRes.body, pageUrl);
                outLinks = parsed.outLinks;
              }
            } catch {
              /* summary is still valid */
            }
            newlyCrawled.push({
              id: `wiki-direct-${Buffer.from(pageUrl).toString("base64url").slice(0, 24)}`,
              url: pageUrl,
              title: sanitizeText(json.title, 160),
              snippet: sanitizeSnippet(json.extract, 220),
              text: sanitizeText(`${json.title}. ${json.description || ""} ${json.extract}`, 1800),
              outLinks,
              protocol: "https",
              source: "wikipedia-organic",
              field: "encyclopedia",
              crawledAt: now,
            });
            sources.push({ name: "wikipedia-direct", protocol: "https", ok: true, status: 200, ms: Date.now() - t0, count: 1 });
            return;
          }
        }
        sources.push({ name: "wikipedia-direct", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "wikipedia-direct", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const limit = opts.deepCrawl ? 12 : 8;
        const apiUrl = `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(query)}&format=json&srlimit=${limit}`;
        const res = await fetcher(apiUrl, {});
        if (res.status === 200) {
          const json = JSON.parse(res.body) as { query?: { search?: Array<{ title: string; snippet?: string }> } };
          const rows = json.query?.search || [];
          let added = 0;
          for (const row of rows) {
            const title = sanitizeText(row.title, 160);
            const snippet = sanitizeSnippet(row.snippet || row.title, 220);
            const pageUrl = `https://en.wikipedia.org/wiki/${encodeURIComponent(row.title.replace(/ /g, "_"))}`;
            if (!title) continue;
            newlyCrawled.push({
              id: `wiki-art-${Buffer.from(pageUrl).toString("base64url").slice(0, 24)}`,
              url: pageUrl,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1200),
              outLinks: [],
              protocol: "https",
              source: "wikipedia-organic",
              field: "encyclopedia",
              crawledAt: now,
            });
            added++;
          }
          sources.push({ name: "wikipedia-corpus", protocol: "https", ok: added > 0, status: 200, ms: Date.now() - t0, count: added });
          return;
        }
        sources.push({ name: "wikipedia-corpus", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "wikipedia-corpus", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 3. Direct Wikidata open knowledge graph entities
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const wdUrl = `https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${encodeURIComponent(query)}&language=en&format=json&limit=5`;
        const res = await fetcher(wdUrl, {});
        if (res.status === 200) {
          const json = JSON.parse(res.body) as { search?: Array<{ id?: string; label?: string; description?: string }> };
          const rows = (json.search || []).filter((r) => r.id && r.label);
          for (const row of rows) {
            const url = `https://www.wikidata.org/wiki/${row.id}`;
            const title = sanitizeText(row.label!, 160);
            const snippet = sanitizeSnippet(row.description || `Wikidata open knowledge graph entity ${row.id}`, 220);
            newlyCrawled.push({
              id: `wikidata-${row.id}`,
              url,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 900),
              outLinks: [],
              protocol: "https",
              source: "wikidata-organic",
              field: "reference",
              crawledAt: now,
            });
          }
          sources.push({ name: "wikidata", protocol: "https", ok: rows.length > 0, status: 200, ms: Date.now() - t0, count: rows.length });
          return;
        }
        sources.push({ name: "wikidata", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "wikidata", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 4. Direct Open RSS/Atom Feeds (NASA, Hacker News, BBC Tech, NPR)
  for (const feed of OPEN_RSS_FEEDS) {
    tasks.push(
      (async () => {
        const t0 = Date.now();
        try {
          const res = await fetchWithTimeout(fetcher, feed.url, 3000);
          if (res.status === 200) {
            const items = parseRssOrAtom(res.body, feed.url).slice(0, 18);
            let count = 0;
            for (const item of items) {
              if (!/^https?:\/\//i.test(item.link) || isForbiddenScraperUrl(item.link)) continue;
              const title = sanitizeText(item.title, 160);
              const snippet = sanitizeSnippet(item.text || item.title, 220);
              if (!title || isErrorPageText(title, `${title} ${snippet} ${feed.name}`)) continue;
              newlyCrawled.push({
                id: `rss-${Buffer.from(item.link).toString("base64url").slice(0, 24)}`,
                url: item.link,
                title,
                snippet,
                text: sanitizeText(`${title}. ${item.text}`, 1400),
                outLinks: [feed.url],
                protocol: "https",
                source: `rss:${feed.name}`,
                field: feed.field,
                crawledAt: now,
              });
              count++;
            }
            sources.push({ name: feed.name, protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
            return;
          }
          sources.push({ name: feed.name, protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
        } catch (err) {
          sources.push({ name: feed.name, protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
        }
      })(),
    );
  }

  // 5. Direct Open-Meteo geocoding + live weather forecast for weather queries
  const weatherPlace = extractWeatherLocation(query);
  if (weatherPlace) {
    tasks.push(
      (async () => {
        const t0 = Date.now();
        try {
          const geoUrl = `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(weatherPlace)}&count=3&language=en&format=json`;
          const geoRes = await fetcher(geoUrl, {});
          if (geoRes.status === 200) {
            const geoJson = JSON.parse(geoRes.body) as {
              results?: Array<{ name: string; admin1?: string; country?: string; latitude: number; longitude: number }>;
            };
            const places = geoJson.results || [];
            let count = 0;
            for (const p of places.slice(0, 2)) {
              const fcUrl = `https://api.open-meteo.com/v1/forecast?latitude=${p.latitude}&longitude=${p.longitude}&current=temperature_2m,relative_humidity_2m,wind_speed_10m&temperature_unit=fahrenheit&wind_speed_unit=mph`;
              const fcRes = await fetcher(fcUrl, {});
              let summary = `Live weather coordinates (${p.latitude.toFixed(2)}, ${p.longitude.toFixed(2)}) for ${p.name}${p.admin1 ? ", " + p.admin1 : ""}${p.country ? ", " + p.country : ""}.`;
              if (fcRes.status === 200) {
                const fcJson = JSON.parse(fcRes.body) as {
                  current?: { temperature_2m?: number; relative_humidity_2m?: number; wind_speed_10m?: number };
                };
                if (fcJson.current) {
                  summary = `Current weather in ${p.name}${p.admin1 ? ", " + p.admin1 : ""}: ${fcJson.current.temperature_2m ?? "—"}°F, humidity ${fcJson.current.relative_humidity_2m ?? "—"}%, wind ${fcJson.current.wind_speed_10m ?? "—"} mph (Open-Meteo live meteorological data).`;
                }
              }
              const pageUrl = `https://open-meteo.com/en/docs#latitude=${p.latitude}&longitude=${p.longitude}`;
              newlyCrawled.push({
                id: `meteo-${p.name.toLowerCase().replace(/[^a-z0-9]/g, "")}-${count}`,
                url: pageUrl,
                title: `Weather Forecast for ${p.name}${p.admin1 ? ", " + p.admin1 : ""}${p.country ? " (" + p.country + ")" : ""}`,
                snippet: sanitizeSnippet(summary, 220),
                text: sanitizeText(`Weather forecast ${p.name} ${p.admin1 || ""} ${p.country || ""}. ${summary}`, 1200),
                outLinks: ["https://open-meteo.com/", "https://www.weather.gov/"],
                protocol: "https",
                source: "open-meteo-organic",
                field: "weather",
                crawledAt: now,
              });
              count++;
            }
            sources.push({ name: "open-meteo", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
            return;
          }
          sources.push({ name: "open-meteo", protocol: "https", ok: false, status: geoRes.status, ms: Date.now() - t0, count: 0 });
        } catch (err) {
          sources.push({ name: "open-meteo", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
        }
      })(),
    );
  }

  // 6. Direct official HTTPS domain crawl when query matches known open orgs/projects
  const directSeeds: Array<{ url: string; field: string }> = [];
  for (const term of terms) {
    const matched = DIRECT_DOMAIN_SEEDS[term];
    if (matched) directSeeds.push(...matched);
  }
  const urlMatch = query.match(/https?:\/\/\S+/i);
  if (urlMatch && !isForbiddenScraperUrl(urlMatch[0])) {
    directSeeds.push({ url: urlMatch[0], field: "web" });
  }

  for (const seed of directSeeds.slice(0, 3)) {
    tasks.push(
      (async () => {
        const t0 = Date.now();
        try {
          const res = await fetcher(seed.url, {});
          if (res.status >= 200 && res.status < 300) {
            const parsed = extractCleanHtml(res.body, seed.url);
            if (parsed.ok) {
              newlyCrawled.push({
                id: `direct-${Buffer.from(seed.url).toString("base64url").slice(0, 24)}`,
                url: seed.url,
                title: parsed.title,
                snippet: parsed.snippet,
                text: parsed.text,
                outLinks: parsed.outLinks,
                protocol: "https",
                source: "direct-domain-organic",
                field: seed.field,
                crawledAt: now,
              });
              sources.push({ name: `direct:${new URL(seed.url).hostname}`, protocol: "https", ok: true, status: res.status, ms: Date.now() - t0, count: 1 });
              return;
            }
          }
          sources.push({ name: `direct:${seed.url}`, protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
        } catch (err) {
          sources.push({ name: `direct:${seed.url}`, protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
        }
      })(),
    );
  }


  // 7. Hacker News Algolia API — real external web article https:// URLs
  const outboundCandidates: string[] = [];
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const limit = opts.deepCrawl ? 35 : 25;
        const apiUrl = `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(query)}&tags=story&hitsPerPage=${limit}`;
        const res = await fetchWithTimeout(fetcher, apiUrl, 3000);
        if (res.status === 200) {
          const json = JSON.parse(res.body) as {
            hits?: Array<{ title?: string; url?: string; objectID?: string; points?: number; num_comments?: number; story_text?: string }>;
          };
          let count = 0;
          for (const h of json.hits || []) {
            const title = sanitizeText(h.title || "", 160);
            const rawUrl = (h.url || "").trim();
            const articleUrl = /^https?:\/\//i.test(rawUrl)
              ? rawUrl
              : h.objectID
                ? `https://news.ycombinator.com/item?id=${h.objectID}`
                : "";
            if (!title || !articleUrl || isForbiddenScraperUrl(articleUrl)) continue;
            let host = "web";
            try { host = new URL(articleUrl).hostname; } catch { /* ignore */ }
            const snippet = sanitizeSnippet(
              h.story_text || `${title} — published on ${host} (${h.points || 0} points, ${h.num_comments || 0} comments).`,
              220,
            );
            newlyCrawled.push({
              id: `hn-${Buffer.from(articleUrl).toString("base64url").slice(0, 24)}`,
              url: articleUrl,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1400),
              outLinks: [],
              protocol: "https",
              source: "hn-algolia-organic",
              field: "web",
              crawledAt: now,
            });
            if (/^https:\/\//i.test(articleUrl) && !host.includes("ycombinator.com") && outboundCandidates.length < 8) {
              outboundCandidates.push(articleUrl);
            }
            count++;
          }
          sources.push({ name: "hn-algolia", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "hn-algolia", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "hn-algolia", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 8. StackExchange Search API (finance/money + stackoverflow)
  tasks.push(
    (async () => {
      const t0 = Date.now();
      const ql = query.toLowerCase();
      const sites: string[] = [];
      if (/\b(money|invest|income|finance|tax|budget|salary|stock|wealth|earn|freelance|business)\b/.test(ql)) {
        sites.push("money", "workplace");
      } else if (/\b(economics|market|inflation|gdp|trade)\b/.test(ql)) {
        sites.push("economics", "money");
      }
      sites.push("stackoverflow");
      let count = 0;
      for (const site of sites) {
        try {
          const apiUrl = `https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q=${encodeURIComponent(query)}&site=${site}&pagesize=15`;
          const res = await fetchWithTimeout(fetcher, apiUrl, 3000);
          if (res.status !== 200) continue;
          const json = JSON.parse(res.body) as {
            items?: Array<{ title?: string; link?: string; tags?: string[]; score?: number; answer_count?: number }>;
          };
          for (const item of json.items || []) {
            const title = sanitizeText(item.title || "", 160);
            const link = (item.link || "").trim();
            if (!title || !/^https?:\/\//i.test(link) || isForbiddenScraperUrl(link)) continue;
            const tags = (item.tags || []).join(", ");
            const snippet = sanitizeSnippet(
              `${title} — StackExchange (${site}): ${item.answer_count || 0} answers, score ${item.score || 0}${tags ? " · tags: " + tags : ""}.`,
              220,
            );
            newlyCrawled.push({
              id: `se-${Buffer.from(link).toString("base64url").slice(0, 24)}`,
              url: link,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1200),
              outLinks: [],
              protocol: "https",
              source: `stackexchange-${site}`,
              field: site === "money" ? "finance" : "technology",
              crawledAt: now,
            });
            count++;
          }
        } catch { /* ignore */ }
      }
      sources.push({ name: "stackexchange", protocol: "https", ok: count > 0, status: count > 0 ? 200 : 0, ms: Date.now() - t0, count });
    })(),
  );

  // 9. Wikibooks & Wiktionary OpenSearch
  tasks.push(
    (async () => {
      const t0 = Date.now();
      let count = 0;
      for (const [host, srcName] of [["en.wikibooks.org", "wikibooks"], ["en.wiktionary.org", "wiktionary"]] as const) {
        try {
          const osUrl = `https://${host}/w/api.php?action=opensearch&search=${encodeURIComponent(query)}&limit=4&format=json`;
          const res = await fetchWithTimeout(fetcher, osUrl, 2500);
          if (res.status !== 200) continue;
          const arr = JSON.parse(res.body) as [string, string[], string[], string[]];
          const titles = arr[1] || [];
          const descs = arr[2] || [];
          const urls = arr[3] || [];
          for (let i = 0; i < Math.min(titles.length, urls.length); i++) {
            const title = sanitizeText(titles[i] || "", 160);
            const link = (urls[i] || "").trim();
            if (!title || !/^https?:\/\//i.test(link)) continue;
            const snippet = sanitizeSnippet(descs[i] || `${title} — ${srcName} open reference`, 220);
            newlyCrawled.push({
              id: `${srcName}-${Buffer.from(link).toString("base64url").slice(0, 24)}`,
              url: link,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1000),
              outLinks: [],
              protocol: "https",
              source: `${srcName}-organic`,
              field: "reference",
              crawledAt: now,
            });
            count++;
          }
        } catch { /* ignore */ }
      }
      sources.push({ name: "wikibooks-wiktionary", protocol: "https", ok: count > 0, status: count > 0 ? 200 : 0, ms: Date.now() - t0, count });
    })(),
  );

  // 10. Archive.org Advanced Search JSON
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const archUrl = `https://archive.org/advancedsearch.php?q=${encodeURIComponent(query)}&fl[]=identifier&fl[]=title&fl[]=description&rows=15&output=json`;
        const res = await fetchWithTimeout(fetcher, archUrl, 3000);
        if (res.status === 200) {
          const json = JSON.parse(res.body) as { response?: { docs?: Array<{ identifier?: string; title?: string; description?: string | string[] }> } };
          let count = 0;
          for (const row of json.response?.docs || []) {
            const id = (row.identifier || "").trim();
            const title = sanitizeText(row.title || id, 160);
            if (!id || !title) continue;
            const rawDesc = Array.isArray(row.description) ? row.description.join(" ") : (row.description || "");
            const snippet = sanitizeSnippet(rawDesc || `Internet Archive open resource: ${title}`, 220);
            const link = `https://archive.org/details/${encodeURIComponent(id)}`;
            newlyCrawled.push({
              id: `arch-${Buffer.from(link).toString("base64url").slice(0, 24)}`,
              url: link,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1200),
              outLinks: [],
              protocol: "https",
              source: "archive-org",
              field: "archive",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "archive.org", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "archive.org", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "archive.org", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 11. OpenLibrary Search JSON
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const olUrl = `https://openlibrary.org/search.json?q=${encodeURIComponent(query)}&limit=15`;
        const res = await fetchWithTimeout(fetcher, olUrl, 3000);
        if (res.status === 200) {
          const json = JSON.parse(res.body) as { docs?: Array<{ key?: string; title?: string; author_name?: string[]; first_publish_year?: number }> };
          let count = 0;
          for (const row of json.docs || []) {
            const key = (row.key || "").trim();
            const title = sanitizeText(row.title || "", 160);
            if (!key || !title) continue;
            const author = (row.author_name || []).slice(0, 2).join(", ");
            const year = row.first_publish_year ? ` (${row.first_publish_year})` : "";
            const snippet = sanitizeSnippet(`${title}${author ? " by " + author : ""}${year} — Open Library open book record.`, 220);
            const link = `https://openlibrary.org${key}`;
            newlyCrawled.push({
              id: `ol-${Buffer.from(link).toString("base64url").slice(0, 24)}`,
              url: link,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1000),
              outLinks: [],
              protocol: "https",
              source: "openlibrary-organic",
              field: "books",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "openlibrary", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "openlibrary", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "openlibrary", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 12. Dynamic Common Crawl CDX open-web discovery (collinfo.json cached + fallback, timeout <= 3.5s, cookie-free)
  tasks.push(
    (async () => {
      const t0 = Date.now();
      let count = 0;
      const stopWords = new Set(["how", "the", "and", "for", "with", "that", "this", "from", "what", "when", "where", "make", "best", "about"]);
      const kw = terms.find((w) => w.length >= 4 && !stopWords.has(w)) || terms[0] || "";
      if (!kw) return;
      try {
        const cdxBase = await resolveCommonCrawlIndexUrl(fetcher);
        const cdxUrl = cdxBase + "?url=*" + encodeURIComponent(kw) + "*&output=json&limit=25&filter=status:200&filter=mime:text/html";
        const res = await fetchWithTimeout(fetcher, cdxUrl, 3000);
        if (res.status >= 200 && res.status < 300 && res.body) {
          const candidates: string[] = [];
          const seenHosts = new Set<string>();
          for (const line of res.body.split(/\r?\n/)) {
            if (!line.trim()) continue;
            try {
              const row = JSON.parse(line) as { url?: string };
              const canon = row.url ? canonicalizeUrl(row.url) : "";
              if (!canon || !/^https:\/\//i.test(canon) || isForbiddenScraperUrl(canon)) continue;
              const h = new URL(canon).hostname.toLowerCase();
              if (seenHosts.has(h)) continue;
              seenHosts.add(h);
              candidates.push(canon);
              if (candidates.length >= (opts.deepCrawl ? 8 : 5)) break;
            } catch { /* skip malformed cdx line */ }
          }
          await Promise.all(
            candidates.map(async (targetUrl) => {
              try {
                const page = await fetchWithTimeout(fetcher, targetUrl, 2500);
                if (page.status >= 200 && page.status < 300 && page.body) {
                  const parsed = extractCleanHtml(page.body, targetUrl);
                  if (parsed.ok) {
                    const finalUrl = parsed.canonicalUrl || targetUrl;
                    newlyCrawled.push({
                      id: "cc-" + Buffer.from(finalUrl).toString("base64url").slice(0, 24),
                      url: finalUrl,
                      title: parsed.title,
                      snippet: parsed.snippet,
                      text: parsed.text,
                      outLinks: parsed.outLinks,
                      headings: parsed.headings,
                      publishedAt: parsed.publishedAt,
                      protocol: "https",
                      source: "common-crawl",
                      field: "web",
                      crawledAt: now,
                    });
                    count++;
                  }
                }
              } catch { /* ignore individual host errors */ }
            }),
          );
          sources.push({ name: "common-crawl-cdx", protocol: "https", ok: count > 0, status: res.status, ms: Date.now() - t0, count });
        } else {
          sources.push({ name: "common-crawl-cdx", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
        }
      } catch (e) {
        sources.push({ name: "common-crawl-cdx", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: String(e) });
      }
    })(),
  );

  // 13. Deep primary-source external link extraction from MediaWiki references (prop=extlinks&ellimit=40)
  tasks.push(
    (async () => {
      const t0 = Date.now();
      let count = 0;
      try {
        const extApi = "https://en.wikipedia.org/w/api.php?action=query&generator=search&gsrsearch=" + encodeURIComponent(query) + "&gsrlimit=4&prop=extlinks&ellimit=40&format=json";
        const res = await fetchWithTimeout(fetcher, extApi, 2800);
        if (res.status >= 200 && res.status < 300 && res.body) {
          const data = JSON.parse(res.body) as {
            query?: { pages?: Record<string, { extlinks?: Array<{ "*"?: string; url?: string }> }> };
          };
          const extCandidates: string[] = [];
          const seenHosts = new Set<string>();
          const maxExt = opts.deepCrawl ? 10 : 7;
          for (const p of Object.values(data.query?.pages || {})) {
            for (const linkObj of p.extlinks || []) {
              const raw = linkObj.url || linkObj["*"] || "";
              const canon = canonicalizeUrl(raw);
              if (!canon || !/^https:\/\//i.test(canon) || isForbiddenScraperUrl(canon)) continue;
              try {
                const h = new URL(canon).hostname.toLowerCase();
                if (
                  h.endsWith("wikipedia.org") ||
                  h.endsWith("wikimedia.org") ||
                  h.endsWith("wikidata.org") ||
                  h.endsWith("archive.org") ||
                  h.endsWith("doi.org") ||
                  seenHosts.has(h)
                ) continue;
                seenHosts.add(h);
                extCandidates.push(canon);
                if (extCandidates.length >= maxExt) break;
              } catch { /* ignore */ }
            }
            if (extCandidates.length >= maxExt) break;
          }
          await Promise.all(
            extCandidates.map(async (targetUrl) => {
              try {
                const page = await fetchWithTimeout(fetcher, targetUrl, 2500);
                if (page.status >= 200 && page.status < 300 && page.body) {
                  const parsed = extractCleanHtml(page.body, targetUrl);
                  if (parsed.ok) {
                    const finalUrl = parsed.canonicalUrl || targetUrl;
                    newlyCrawled.push({
                      id: "prim-" + Buffer.from(finalUrl).toString("base64url").slice(0, 24),
                      url: finalUrl,
                      title: parsed.title,
                      snippet: parsed.snippet,
                      text: parsed.text,
                      outLinks: parsed.outLinks,
                      headings: parsed.headings,
                      publishedAt: parsed.publishedAt,
                      protocol: "https",
                      source: "primary-source",
                      field: "web",
                      crawledAt: now,
                    });
                    count++;
                  }
                }
              } catch { /* ignore */ }
            }),
          );
          sources.push({ name: "primary-source-links", protocol: "https", ok: count > 0, status: res.status, ms: Date.now() - t0, count });
        }
      } catch (e) {
        sources.push({ name: "primary-source-links", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: String(e) });
      }
    })(),
  );

  // 13b. DOAJ Open Access Journals API — real publisher & research article URLs across diverse domains
  tasks.push(
    (async () => {
      const t0 = Date.now();
      let count = 0;
      try {
        const doajUrl = `https://doaj.org/api/search/articles/${encodeURIComponent(query)}?pageSize=10`;
        const res = await fetchWithTimeout(fetcher, doajUrl, 2500);
        if (res.status === 200 && res.body) {
          const json = JSON.parse(res.body) as {
            results?: Array<{
              bibjson?: {
                title?: string;
                abstract?: string;
                year?: string;
                journal?: { title?: string };
                link?: Array<{ url?: string; type?: string }>;
              };
            }>;
          };
          for (const row of json.results || []) {
            const b = row.bibjson;
            const title = sanitizeText(b?.title || "", 160);
            const linkObj = (b?.link || []).find((l) => l.url && /^https?:\/\//i.test(l.url));
            const rawUrl = linkObj?.url ? canonicalizeUrl(linkObj.url) : "";
            if (!title || !rawUrl || !/^https?:\/\//i.test(rawUrl) || isForbiddenScraperUrl(rawUrl)) continue;
            const journal = b?.journal?.title ? ` — ${b.journal.title}${b.year ? " (" + b.year + ")" : ""}` : "";
            const snippet = sanitizeSnippet(b?.abstract || `${title}${journal}`, 220);
            newlyCrawled.push({
              id: `doaj-${Buffer.from(rawUrl).toString("base64url").slice(0, 24)}`,
              url: rawUrl,
              title,
              snippet,
              text: sanitizeText(`${title}${journal}. ${b?.abstract || snippet}`, 1400),
              outLinks: [],
              protocol: "https",
              source: "doaj-organic",
              field: "research",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "doaj", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "doaj", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "doaj", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 13c. arXiv Atom API — open-access scientific & economic preprints
  tasks.push(
    (async () => {
      const t0 = Date.now();
      let count = 0;
      try {
        const arxivUrl = `https://export.arxiv.org/api/query?search_query=all:${encodeURIComponent(query)}&max_results=8`;
        const res = await fetchWithTimeout(fetcher, arxivUrl, 2500);
        if (res.status === 200 && res.body) {
          const items = parseRssOrAtom(res.body, arxivUrl).slice(0, 8);
          for (const item of items) {
            const rawUrl = canonicalizeUrl(item.link);
            const title = sanitizeText(item.title, 160);
            if (!title || !/^https?:\/\//i.test(rawUrl) || isForbiddenScraperUrl(rawUrl)) continue;
            const snippet = sanitizeSnippet(item.text || title, 220);
            newlyCrawled.push({
              id: `arxiv-${Buffer.from(rawUrl).toString("base64url").slice(0, 24)}`,
              url: rawUrl,
              title,
              snippet,
              text: sanitizeText(`${title}. ${item.text || snippet}`, 1400),
              outLinks: [],
              protocol: "https",
              source: "arxiv-organic",
              field: "research",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "arxiv", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "arxiv", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "arxiv", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 13d. GitHub Public Repositories API — open projects & external project homepages
  tasks.push(
    (async () => {
      const t0 = Date.now();
      let count = 0;
      try {
        const ghUrl = `https://api.github.com/search/repositories?q=${encodeURIComponent(query)}&per_page=10`;
        const res = await fetchWithTimeout(fetcher, ghUrl, 2500, { Accept: "application/vnd.github+json" });
        if (res.status === 200 && res.body) {
          const json = JSON.parse(res.body) as {
            items?: Array<{
              full_name?: string;
              name?: string;
              html_url?: string;
              homepage?: string | null;
              description?: string | null;
              stargazers_count?: number;
              topics?: string[];
            }>;
          };
          for (const repo of json.items || []) {
            const title = sanitizeText(repo.full_name || repo.name || "", 160);
            const repoUrl = repo.html_url ? canonicalizeUrl(repo.html_url) : "";
            const homeUrl = repo.homepage && /^https?:\/\//i.test(repo.homepage.trim()) ? canonicalizeUrl(repo.homepage.trim()) : "";
            const targetUrl = homeUrl && !isForbiddenScraperUrl(homeUrl) ? homeUrl : repoUrl;
            if (!title || !targetUrl || !/^https?:\/\//i.test(targetUrl) || isForbiddenScraperUrl(targetUrl)) continue;
            const desc = repo.description || `Open-source repository ${title}`;
            const topics = (repo.topics || []).slice(0, 5).join(", ");
            const snippet = sanitizeSnippet(
              `${desc} (${repo.stargazers_count || 0} stars${topics ? " · " + topics : ""})`,
              220,
            );
            newlyCrawled.push({
              id: `gh-${Buffer.from(targetUrl).toString("base64url").slice(0, 24)}`,
              url: targetUrl,
              title: homeUrl ? `${repo.name || title} — ${sanitizeText(desc, 90)}` : title,
              snippet,
              text: sanitizeText(`${title}. ${desc} ${topics}`, 1200),
              outLinks: repoUrl && repoUrl !== targetUrl ? [repoUrl] : [],
              protocol: "https",
              source: "github-organic",
              field: "technology",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "github", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "github", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "github", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 13e. Reddit Public Search JSON — opportunistic open-web discussions & shared external URLs
  tasks.push(
    (async () => {
      const t0 = Date.now();
      let count = 0;
      try {
        const rdUrl = `https://www.reddit.com/search.json?q=${encodeURIComponent(query)}&limit=12&sort=relevance`;
        const res = await fetchWithTimeout(fetcher, rdUrl, 2000);
        if (res.status === 200 && res.body) {
          const json = JSON.parse(res.body) as {
            data?: {
              children?: Array<{
                data?: {
                  title?: string;
                  url?: string;
                  permalink?: string;
                  selftext?: string;
                  subreddit?: string;
                  score?: number;
                };
              }>;
            };
          };
          for (const child of json.data?.children || []) {
            const d = child.data;
            const title = sanitizeText(d?.title || "", 160);
            const extUrl = d?.url && /^https?:\/\//i.test(d.url) ? canonicalizeUrl(d.url) : "";
            const permUrl = d?.permalink ? `https://www.reddit.com${d.permalink}` : "";
            const targetUrl = extUrl && !isForbiddenScraperUrl(extUrl) ? extUrl : permUrl;
            if (!title || !targetUrl || isForbiddenScraperUrl(targetUrl)) continue;
            const snippet = sanitizeSnippet(
              d?.selftext || `${title} — r/${d?.subreddit || "web"} (${d?.score || 0} upvotes)`,
              220,
            );
            newlyCrawled.push({
              id: `rd-${Buffer.from(targetUrl).toString("base64url").slice(0, 24)}`,
              url: targetUrl,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1200),
              outLinks: [],
              protocol: "https",
              source: "reddit-organic",
              field: "web",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "reddit", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "reddit", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "reddit", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  await Promise.all(tasks);

  // 15. Cross-comparative correlation seeding: repeat/related Organic searches re-use previously
  // harvested Web metadata (keyword-correlation-ledger.json.gz) to seed correlated primary pages/domains
  // and related keywords discovered from prior scraped metadata. Read-only; never writes in Private Mode.
  let correlation: CorrelationLookup | null = null;
  try {
    correlation = getCorrelationLedger().lookup(query);
  } catch {
    correlation = null;
  }
  if (correlation && correlation.matchedKeywords.length > 0) {
    const seeds = correlationSeeds(correlation, opts.deepCrawl ? 8 : 6);
    const related = correlation.relatedKeywords.filter((k) => k && k !== query.toLowerCase().trim()).slice(0, 2);
    const tCorr = Date.now();
    let corrCount = 0;
    await Promise.all([
      ...seeds.map(async (seedUrl) => {
        try {
          const res = await fetchWithTimeout(fetcher, seedUrl, 2500);
          if (res.status >= 200 && res.status < 300 && res.body) {
            const meta = extractPageMetadata(res.body, seedUrl);
            const parsed = extractCleanHtml(res.body, seedUrl);
            if (parsed.ok && (meta.title || parsed.title)) {
              const doc = metadataToOrganicDoc(meta, { url: seedUrl, title: parsed.title, snippet: parsed.snippet });
              newlyCrawled.push({
                ...doc,
                id: "corr-" + Buffer.from(doc.url).toString("base64url").slice(0, 24),
                text: parsed.text || doc.text,
                snippet: parsed.snippet || doc.snippet,
                outLinks: parsed.outLinks,
                source: "correlation-seed",
              });
              corrCount++;
            }
          }
        } catch { /* correlated seeds are opportunistic */ }
      }),
      ...related.map(async (rk) => {
        try {
          const apiUrl = `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(rk)}&tags=story&hitsPerPage=8`;
          const res = await fetchWithTimeout(fetcher, apiUrl, 2500);
          if (res.status !== 200) return;
          const json = JSON.parse(res.body) as { hits?: Array<{ title?: string; url?: string; objectID?: string }> };
          for (const h of json.hits || []) {
            const title = sanitizeText(h.title || "", 160);
            const rawUrl = (h.url || "").trim();
            if (!title || !/^https?:\/\//i.test(rawUrl) || isForbiddenScraperUrl(rawUrl)) continue;
            newlyCrawled.push({
              id: `corr-rel-${Buffer.from(rawUrl).toString("base64url").slice(0, 24)}`,
              url: rawUrl,
              title,
              snippet: sanitizeSnippet(`${title} — related keyword "${rk}" from harvested web metadata`, 220),
              text: sanitizeText(`${title}. Related keyword ${rk}.`, 800),
              outLinks: [],
              protocol: "https",
              source: "correlation-related",
              field: "web",
              crawledAt: now,
            });
            corrCount++;
          }
        } catch { /* ignore */ }
      }),
    ]);
    sources.push({ name: "metadata-correlation-seeds", protocol: "https", ok: corrCount > 0, status: corrCount > 0 ? 200 : 0, ms: Date.now() - tCorr, count: corrCount });
  }

  // Multi-hop: follow real outbound https:// links discovered from top pages
  const seenOutbound = new Set<string>(newlyCrawled.map((d) => d.url));
  for (const d of newlyCrawled) {
    for (const link of d.outLinks) {
      if (outboundCandidates.length >= (opts.deepCrawl ? 6 : 4)) break;
      if (!/^https:\/\//i.test(link) || seenOutbound.has(link) || isForbiddenScraperUrl(link)) continue;
      try {
        const h = new URL(link).hostname.toLowerCase();
        if (h.endsWith("wikipedia.org") || h.endsWith("wikimedia.org") || h.endsWith("wikidata.org")) continue;
      } catch { continue; }
      outboundCandidates.push(link);
      seenOutbound.add(link);
    }
  }
  const hopTargets = [...new Set(outboundCandidates)].slice(0, opts.deepCrawl ? 8 : 6);
  if (hopTargets.length > 0) {
    const tHop = Date.now();
    let hopCount = 0;
    await Promise.all(
      hopTargets.map(async (targetUrl) => {
        try {
          const res = await fetchWithTimeout(fetcher, targetUrl, 2500);
          if (res.status >= 200 && res.status < 300) {
            const parsed = extractCleanHtml(res.body, targetUrl);
            if (parsed.ok) {
              newlyCrawled.push({
                id: `hop-${Buffer.from(targetUrl).toString("base64url").slice(0, 24)}`,
                url: targetUrl,
                title: parsed.title,
                snippet: parsed.snippet,
                text: parsed.text,
                outLinks: parsed.outLinks,
                protocol: "https",
                source: "outbound-crawl",
                field: "web",
                crawledAt: now,
              });
              hopCount++;
            }
          }
        } catch { /* ignore */ }
      }),
    );
    sources.push({ name: "outbound-hop", protocol: "https", ok: hopCount > 0, status: hopCount > 0 ? 200 : 0, ms: Date.now() - tHop, count: hopCount });
  }

  // 14. Robots-compliant sitemap.xml discovery on up to 4 newly discovered mainstream domains (#3)
  const sitemapHosts: string[] = [];
  const seenSitemapHosts = new Set<string>();
  for (const d of newlyCrawled) {
    if (sitemapHosts.length >= 4) break;
    if (d.protocol !== "https") continue;
    try {
      const u = new URL(d.url);
      const h = u.hostname.toLowerCase();
      if (
        seenSitemapHosts.has(h) ||
        h.endsWith("wikipedia.org") ||
        h.endsWith("wikidata.org") ||
        h.endsWith("wikimedia.org") ||
        h.endsWith("archive.org") ||
        h.endsWith("openlibrary.org") ||
        h.endsWith("stackexchange.com") ||
        h.endsWith("ycombinator.com")
      ) continue;
      seenSitemapHosts.add(h);
      sitemapHosts.push(u.origin);
    } catch { /* ignore */ }
  }
  if (sitemapHosts.length > 0) {
    const tSm = Date.now();
    let smCount = 0;
    await Promise.all(
      sitemapHosts.map(async (origin) => {
        try {
          const robotsRes = await fetcher(origin + "/robots.txt", {}).catch(() => ({ status: 404, body: "" }));
          const robotsTxt = robotsRes.status >= 200 && robotsRes.status < 300 ? robotsRes.body : "";
          const smRes = await Promise.race([
            fetcher(origin + "/sitemap.xml", {}),
            new Promise<{ status: number; body: string }>((_, reject) => setTimeout(() => reject(new Error("sitemap timeout")), 2000)),
          ]);
          if (smRes.status >= 200 && smRes.status < 300 && smRes.body && smRes.body.includes("<loc")) {
            const locs = parseSitemapXml(smRes.body, origin, 20)
              .filter((loc) => {
                try {
                  const p = new URL(loc).pathname;
                  return !robotsTxt || parseRobots(robotsTxt, p);
                } catch {
                  return false;
                }
              })
              .sort((a, b) => {
                const sa = terms.filter((t) => a.toLowerCase().includes(t)).length;
                const sb = terms.filter((t) => b.toLowerCase().includes(t)).length;
                return sb - sa;
              })
              .slice(0, 2);
            for (const locUrl of locs) {
              try {
                const page = await fetcher(locUrl, {});
                if (page.status >= 200 && page.status < 300 && page.body) {
                  const parsed = extractCleanHtml(page.body, locUrl);
                  if (parsed.ok) {
                    newlyCrawled.push({
                      id: "sm-" + Buffer.from(locUrl).toString("base64url").slice(0, 24),
                      url: parsed.canonicalUrl || locUrl,
                      title: parsed.title,
                      snippet: parsed.snippet,
                      text: parsed.text,
                      outLinks: parsed.outLinks,
                      headings: parsed.headings,
                      publishedAt: parsed.publishedAt,
                      protocol: "https",
                      source: "sitemap-organic",
                      field: "web",
                      crawledAt: now,
                    });
                    smCount++;
                  }
                }
              } catch { /* ignore */ }
            }
          }
        } catch { /* ignore */ }
      }),
    );
    sources.push({ name: "sitemap-xml", protocol: "https", ok: smCount > 0, status: smCount > 0 ? 200 : 0, ms: Date.now() - tSm, count: smCount });
  }

  let dedupedCrawled = deduplicateOrganicDocs(newlyCrawled);
  // 16. Web-to-Organic metadata harvesting for external URLs returned by the open-web crawl.
  // Stateless cookie-free fetches, 2.5s per host, 256 KB cap. Private Mode never persists.
  if (opts.metadataHarvest !== false) {
    try {
      const harvest = await harvestWebMetadata(
        query,
        dedupedCrawled.filter((d) => d.protocol === "https").map((d) => ({ url: d.url, title: d.title, snippet: d.snippet })),
        {
          privateMode: opts.privateMode === true,
          maxPages: opts.deepCrawl ? 24 : 16,
          index,
          fetcher: opts.fetcher ? (u) => opts.fetcher!(u, {}) : undefined,
        },
      );
      sources.push({ name: "metadata-harvest", protocol: "https", ok: harvest.harvested > 0, status: harvest.harvested > 0 ? 200 : 0, ms: harvest.elapsedMs, count: harvest.harvested });
      if (opts.privateMode && harvest.metadata.length) {
        // Private Mode: harvested metadata may inform this session's ranking only, never disk or shared index.
        dedupedCrawled = deduplicateOrganicDocs([...dedupedCrawled, ...harvest.metadata.map((m) => metadataToOrganicDoc(m))]);
      } else if (!opts.privateMode && harvest.metadata.length) {
        dedupedCrawled = deduplicateOrganicDocs([...dedupedCrawled, ...harvest.metadata.map((m) => metadataToOrganicDoc(m))]);
      }
    } catch { /* harvesting is best-effort */ }
  }
  // Persist all newly crawled organic documents to sharded .json.gz index unless in Private Mode (#18)
  if (!opts.privateMode) {
    index.upsertMany(dedupedCrawled);
  }
  const allIndexed = index.getAll();
  const gopherCount = allIndexed.filter((d) => d.protocol === "gopher").length;
  const httpsCount = allIndexed.filter((d) => d.protocol === "https").length;
  const linkEdges = allIndexed.reduce((sum, d) => sum + d.outLinks.length, 0);

  const report: OrganicCrawlReport = {
    query,
    documents: dedupedCrawled,
    totalIndexed: allIndexed.length,
    gopherCount,
    httpsCount,
    linkEdges,
    sources,
    dns: dnsSamples,
    elapsedMs: Date.now() - started,
    indexPath: index.path,
    externalScrapersUsed: false,
  };
  lastOrganicCrawl = report;
  return report;
}


/**
 * Per-domain polite rate limiter for organic crawling & idle spidering.
 */
export class DomainRateLimiter {
  private readonly lastHit = new Map<string, number>();
  readonly minIntervalMs: number;

  constructor(minIntervalMs = 250) {
    this.minIntervalMs = Math.max(0, minIntervalMs);
  }

  private hostOf(hostOrUrl: string): string {
    try {
      if (hostOrUrl.includes("://")) return new URL(hostOrUrl).hostname.toLowerCase();
    } catch {
      /* fallback */
    }
    return hostOrUrl.toLowerCase().trim();
  }

  canCrawl(hostOrUrl: string, now = Date.now()): boolean {
    if (this.minIntervalMs === 0) return true;
    const host = this.hostOf(hostOrUrl);
    const prev = this.lastHit.get(host);
    return prev === undefined || now - prev >= this.minIntervalMs;
  }

  markCrawled(hostOrUrl: string, now = Date.now()): void {
    const host = this.hostOf(hostOrUrl);
    if (host) this.lastHit.set(host, now);
  }

  async waitForHost(hostOrUrl: string): Promise<void> {
    const host = this.hostOf(hostOrUrl);
    if (!host) return;
    const now = Date.now();
    const prev = this.lastHit.get(host);
    if (prev !== undefined && this.minIntervalMs > 0) {
      const wait = this.minIntervalMs - (now - prev);
      if (wait > 0) {
        await new Promise((r) => setTimeout(r, Math.min(wait, 1500)));
      }
    }
    this.lastHit.set(host, Date.now());
  }

  trackedHosts(): number {
    return this.lastHit.size;
  }
}

const DEFAULT_RECRAWL_MS = 24 * 60 * 60 * 1000; // 24h
const NEWS_RECRAWL_MS = 4 * 60 * 60 * 1000; // 4h
const ARCHIVE_RECRAWL_MS = 7 * 24 * 60 * 60 * 1000; // 7d

/**
 * Adaptive recrawl interval based on content source & freshness signals.
 */
export function computeAdaptiveRecrawlMs(doc: Pick<OrganicDocument, "source" | "publishedAt" | "field" | "recrawlIntervalMs">): number {
  if (doc.recrawlIntervalMs && doc.recrawlIntervalMs >= 60_000) return doc.recrawlIntervalMs;
  const src = (doc.source || "").toLowerCase();
  if (src.includes("rss") || src.includes("news") || doc.field === "news") return NEWS_RECRAWL_MS;
  if (src.includes("gopher") || src.includes("archive") || src.includes("wiki")) return ARCHIVE_RECRAWL_MS;
  if (doc.publishedAt) {
    const ageMs = Date.now() - Date.parse(doc.publishedAt);
    if (!Number.isNaN(ageMs) && ageMs < 7 * 24 * 60 * 60 * 1000) return NEWS_RECRAWL_MS;
  }
  return DEFAULT_RECRAWL_MS;
}

export function needsRecrawl(doc: OrganicDocument, nowMs = Date.now()): boolean {
  const ts = Date.parse(doc.lastCrawledAt || doc.crawledAt || "");
  if (Number.isNaN(ts)) return true;
  const interval = computeAdaptiveRecrawlMs(doc);
  return nowMs - ts >= interval;
}

export interface IdleSpiderOptions {
  index?: OrganicIndex;
  fetcher?: OrganicHttpsFetcher;
  rateLimiter?: DomainRateLimiter;
  intervalMs?: number;
  maxPerTick?: number;
  isPrivate?: () => boolean;
}

/**
 * Background idle spider: politely expands unvisited outLinks and refreshes stale docs
 * using adaptive recrawl intervals and per-domain rate limiting. Strictly paused in Private Mode.
 */
export class IdleSpider {
  private readonly index: OrganicIndex;
  private readonly fetcher: OrganicHttpsFetcher;
  private readonly limiter: DomainRateLimiter;
  private readonly intervalMs: number;
  private readonly maxPerTick: number;
  private readonly isPrivate: () => boolean;
  private timer: ReturnType<typeof setInterval> | null = null;
  private running = false;
  private ticks = 0;
  private crawledCount = 0;

  constructor(opts: IdleSpiderOptions = {}) {
    this.index = opts.index || getOrganicIndex();
    this.fetcher = opts.fetcher || defaultOrganicHttpsFetcher;
    this.limiter = opts.rateLimiter || new DomainRateLimiter(300);
    this.intervalMs = opts.intervalMs ?? 45_000;
    this.maxPerTick = opts.maxPerTick ?? 2;
    this.isPrivate = opts.isPrivate || (() => false);
  }

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.tickOnce();
    }, this.intervalMs);
    if (typeof (this.timer as { unref?: () => void }).unref === "function") {
      (this.timer as { unref: () => void }).unref();
    }
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async tickOnce(opts: { privateMode?: boolean } = {}): Promise<{ crawled: number; skippedPrivate: boolean }> {
    if (opts.privateMode || this.isPrivate()) {
      return { crawled: 0, skippedPrivate: true };
    }
    if (this.running) return { crawled: 0, skippedPrivate: false };
    this.running = true;
    this.ticks++;
    let crawled = 0;
    try {
      const existing = this.index.getAll();
      const knownUrls = new Set(existing.map((d) => canonicalizeUrl(d.url)));
      const candidates: string[] = [];

      // 1. Collect unvisited outLinks from indexed pages
      for (const doc of existing) {
        for (const link of doc.outLinks || []) {
          const canon = canonicalizeUrl(link);
          if (!canon || !/^https?:\/\//i.test(canon)) continue;
          if (knownUrls.has(canon) || isForbiddenScraperUrl(canon)) continue;
          if (!candidates.includes(canon)) candidates.push(canon);
          if (candidates.length >= this.maxPerTick * 3) break;
        }
        if (candidates.length >= this.maxPerTick * 3) break;
      }

      // 2. Also collect stale docs due for adaptive recrawl
      const now = Date.now();
      for (const doc of existing) {
        if (doc.protocol !== "https") continue;
        if (!needsRecrawl(doc, now)) continue;
        const canon = canonicalizeUrl(doc.url);
        if (canon && !candidates.includes(canon)) candidates.push(canon);
        if (candidates.length >= this.maxPerTick * 4) break;
      }

      const docsToUpsert: OrganicDocument[] = [];
      for (const target of candidates) {
        if (crawled >= this.maxPerTick) break;
        if (!this.limiter.canCrawl(target)) continue;
        this.limiter.markCrawled(target);
        try {
          const res = await this.fetcher(target, {});
          if (res.status >= 200 && res.status < 300 && res.body && res.body.length >= 120) {
            const extracted = extractCleanHtml(res.body, target);
            if (extracted.title && extracted.text.length >= 80 && !isErrorPageText(extracted.title, extracted.text)) {
              const nowIso = new Date().toISOString();
              docsToUpsert.push({
                id: "idle-" + Math.abs(target.split("").reduce((a, c) => ((a << 5) - a + c.charCodeAt(0)) | 0, 0)).toString(16),
                url: target,
                title: extracted.title,
                snippet: extracted.snippet || sanitizeSnippet(extracted.text, 220),
                text: extracted.text,
                outLinks: extracted.outLinks,
                headings: extracted.headings,
                publishedAt: extracted.publishedAt,
                protocol: "https",
                source: "idle-spider",
                field: "web",
                crawledAt: nowIso,
                lastCrawledAt: nowIso,
                recrawlIntervalMs: computeAdaptiveRecrawlMs({ source: "idle-spider", publishedAt: extracted.publishedAt, field: "web" }),
              });
              crawled++;
              this.crawledCount++;
            }
          }
        } catch {
          /* ignore unreachable idle target */
        }
      }
      if (docsToUpsert.length > 0) {
        this.index.upsertMany(docsToUpsert, { privateMode: false });
      }
    } finally {
      this.running = false;
    }
    return { crawled, skippedPrivate: false };
  }

  stats(): { running: boolean; activeTimer: boolean; ticks: number; crawledCount: number; trackedHosts: number } {
    return {
      running: this.running,
      activeTimer: this.timer !== null,
      ticks: this.ticks,
      crawledCount: this.crawledCount,
      trackedHosts: this.limiter.trackedHosts(),
    };
  }
}

/**
 * Records click-feedback learning directly into the compressed Capstone 56 and Capstone 57 RankingLedger.
 * Strictly skipped when privateMode is true.
 */
export function recordClickFeedback(
  url: string,
  _query: string,
  opts: { privateMode?: boolean; ledger?: RankingLedger; useful?: boolean } = {},
): boolean {
  if (opts.privateMode) return false;
  const safe = sanitizeCrawlUrl(unwrapRedirectUrl(url));
  if (!safe) return false;
  const ledger = opts.ledger || getRankingLedger();
  const useful = opts.useful !== false;
  ledger.recordObservation(safe, useful ? 0.92 : 0.25, useful, { privateMode: false });
  return true;
}
