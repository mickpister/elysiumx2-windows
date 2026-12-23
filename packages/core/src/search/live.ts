import type { DnsEngine } from "../dns/engine.js";
import { buildPrivacyHeaders, NORMALIZED_SCRAPE_USER_AGENT, stripClickTrackers, unwrapRedirectUrl } from "../privacy.js";
import type { CorpusDocument } from "./types.js";
import { harvestWebMetadata } from "./metadata-correlation.js";

export interface LiveHit {
  title: string;
  url: string;
  snippet: string;
  source: string;
}

export interface LiveSourceStatus {
  name: string;
  ok: boolean;
  status: number;
  ms: number;
  count: number;
  error?: string;
}

export interface LiveDnsSample {
  hostname: string;
  chosen: string | null;
  latencyMs: number;
  records: string[];
  resolvers: number;
}

export interface LiveScourReport {
  query: string;
  hits: LiveHit[];
  sources: LiveSourceStatus[];
  dns: LiveDnsSample[];
  elapsedMs: number;
  cookieFreeSession?: boolean;
  setCookieDiscarded?: number;
  metadataHarvested?: number;
  metadataPersisted?: number;
}

export type LiveFetcher = (url: string, headers: Record<string, string>) => Promise<{ status: number; body: string; headers?: Record<string, string> }>;

const CHROME_UA = NORMALIZED_SCRAPE_USER_AGENT;
const ELYSIUM_UA = "ElysiumX2/1.2 (live search; +https://elysium.local)";

let lastReport: LiveScourReport | null = null;

export function lastLiveReport(): LiveScourReport | null {
  return lastReport;
}

export async function defaultLiveFetcher(url: string, headers: Record<string, string>): Promise<{ status: number; body: string; headers?: Record<string, string> }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 3500);
  try {
    const safeHeaders = buildPrivacyHeaders(headers);
    const res = await fetch(url, { headers: safeHeaders, credentials: "omit", redirect: "follow", signal: ctrl.signal });
    // Explicitly strip/discard any incoming Set-Cookie headers so external engines never persist state
    const cleanResHeaders: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      if (k.toLowerCase() !== "set-cookie") cleanResHeaders[k] = v;
    });
    return { status: res.status, body: await res.text(), headers: cleanResHeaders };
  } finally {
    clearTimeout(timer);
  }
}

function decodeEntities(text: string): string {
  return text
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (_, code) => String.fromCharCode(parseInt(code, 16)))
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function absolutize(href: string): string | null {
  try {
    const unwrapped = unwrapRedirectUrl(href.includes("uddg=") ? decodeURIComponent(href.split("uddg=")[1].split("&")[0]) : href);
    const url = new URL(unwrapped, "https://duckduckgo.com");
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (url.hostname.endsWith("duckduckgo.com")) return null;
    return stripClickTrackers(url.toString());
  } catch {
    return null;
  }
}

export function parseHnAlgolia(body: string): LiveHit[] {
  try {
    const json = JSON.parse(body) as { hits?: Array<{ title?: string; url?: string; points?: number; author?: string }> };
    return (json.hits || [])
      .filter((item) => item.url && item.url.startsWith("http") && item.title)
      .map((item) => ({
        title: item.title!,
        url: item.url!,
        snippet: item.points ? `Discussion on Hacker News · ${item.points} points${item.author ? " by " + item.author : ""}` : item.title!,
        source: "hackernews",
      }));
  } catch {
    return [];
  }
}

export function parseWikidataSearch(body: string): LiveHit[] {
  try {
    const json = JSON.parse(body) as { search?: Array<{ id?: string; label?: string; description?: string }> };
    return (json.search || [])
      .filter((item) => item.id && item.label)
      .map((item) => ({
        title: item.label!,
        url: `https://www.wikidata.org/wiki/${item.id}`,
        snippet: item.description || `Wikidata entity ${item.id}`,
        source: "wikidata",
      }));
  } catch {
    return [];
  }
}

export function parseWikipediaSearch(body: string): LiveHit[] {
  try {
    const json = JSON.parse(body) as { query?: { search?: Array<{ title: string; snippet?: string }> } };
    return (json.query?.search || []).map((row) => ({
      title: row.title,
      url: "https://en.wikipedia.org/wiki/" + encodeURIComponent(row.title.replace(/ /g, "_")),
      snippet: decodeEntities(row.snippet || row.title),
      source: "wikipedia",
    }));
  } catch {
    return [];
  }
}

export function parseDuckDuckGoHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const re = /class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>[\s\S]*?(?:class="result__snippet"[^>]*>([\s\S]*?)<\/(?:a|td|div)>)?/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    const url = absolutize(match[1].replace(/&amp;/g, "&"));
    if (!url) continue;
    hits.push({
      title: decodeEntities(match[2]) || url,
      url,
      snippet: decodeEntities(match[3] || ""),
      source: "duckduckgo",
    });
  }
  if (!hits.length) {
    for (const raw of body.match(/uddg=([^&"]+)/g) || []) {
      const url = absolutize(raw);
      if (url && !hits.some((h) => h.url === url)) hits.push({ title: url, url, snippet: "", source: "duckduckgo" });
    }
  }
  return hits;
}

export function parseGenericLinks(body: string, source: string, hostHint: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const re = /<a[^>]+href="(https?:\/\/[^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    const url = stripClickTrackers(unwrapRedirectUrl(match[1].replace(/&amp;/g, "&")));
    if (url.includes(hostHint)) continue;
    const title = decodeEntities(match[2]);
    if (title.length < 4) continue;
    if (!hits.some((h) => h.url === url)) hits.push({ title, url, snippet: title, source });
    if (hits.length >= 8) break;
  }
  return hits;
}

export function parseGopherMenu(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  for (const line of body.split(/\r?\n/)) {
    if (!line || line.startsWith("i") || line.startsWith(".")) continue;
    const parts = line.slice(1).split("\t");
    if (parts.length < 3) continue;
    const title = parts[0].trim();
    const selector = parts[1];
    const host = parts[2];
    const port = parts[3] || "70";
    if (!title || !host) continue;
    hits.push({
      title,
      url: `https://gopher.floodgap.com/gopher/gw?a=gopher://${host}:${port}/${line[0]}${selector}`,
      snippet: `Gopher ${host}${selector}`,
      source: "gopher",
    });
    if (hits.length >= 6) break;
  }
  return hits;
}

function hashId(url: string): string {
  let h = 2166136261;
  for (let i = 0; i < url.length; i++) h = Math.imul(h ^ url.charCodeAt(i), 16777619);
  return "live-" + (h >>> 0).toString(16);
}

export function liveHitsToDocs(hits: LiveHit[]): CorpusDocument[] {
  return hits.map((hit) => ({
    id: hashId(hit.url),
    title: hit.title,
    path: "Live/" + hit.source,
    url: hit.url,
    field: "web",
    source: hit.source,
    authority: hit.source === "wikipedia" ? 0.86 : 0.72,
    citations: [],
    text: `${hit.title}. ${hit.snippet}`,
  }));
}

async function probe(
  name: string,
  url: string,
  headers: Record<string, string>,
  fetcher: LiveFetcher,
  parse: (body: string) => LiveHit[],
): Promise<{ status: LiveSourceStatus; hits: LiveHit[] }> {
  const started = Date.now();
  try {
    const res = await fetcher(url, headers);
    const hits = res.status >= 200 && res.status < 400 ? parse(res.body) : [];
    return {
      status: { name, ok: hits.length > 0, status: res.status, ms: Date.now() - started, count: hits.length },
      hits,
    };
  } catch (error) {
    return {
      status: {
        name,
        ok: false,
        status: 0,
        ms: Date.now() - started,
        count: 0,
        error: error instanceof Error ? error.message : String(error),
      },
      hits: [],
    };
  }
}

async function sampleDns(dns: DnsEngine | undefined, hosts: string[]): Promise<LiveDnsSample[]> {
  if (!dns) return [];
  const unique = [...new Set(hosts.filter(Boolean))].slice(0, 8);
  return Promise.all(unique.map(async (hostname) => {
    const started = Date.now();
    try {
      const lookup = typeof dns.lookupRotated === "function" ? await dns.lookupRotated(hostname) : await dns.lookup(hostname);
      return {
        hostname,
        chosen: lookup.chosen,
        latencyMs: Date.now() - started,
        records: lookup.addresses,
        resolvers: lookup.results.length,
      };
    } catch {
      return { hostname, chosen: null, latencyMs: Date.now() - started, records: [], resolvers: 0 };
    }
  }));
}

export async function scourWeb(
  query: string,
  opts: { fetcher?: LiveFetcher; dns?: DnsEngine; privateMode?: boolean; metadataHarvest?: boolean } = {},
): Promise<LiveScourReport> {
  const started = Date.now();
  const fetcher = opts.fetcher || defaultLiveFetcher;
  const q = encodeURIComponent(query);
  const wikiHeaders = { "User-Agent": ELYSIUM_UA, Accept: "application/json" };
  const webHeaders = { "User-Agent": CHROME_UA, Accept: "text/html,application/json" };
  const jobs = await Promise.all([
    probe(
      "wikipedia",
      `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${q}&utf8=&format=json&srlimit=8`,
      wikiHeaders,
      fetcher,
      parseWikipediaSearch,
    ),
    probe(
      "hn-algolia",
      `https://hn.algolia.com/api/v1/search?query=${q}&hitsPerPage=6`,
      wikiHeaders,
      fetcher,
      parseHnAlgolia,
    ),
    probe(
      "wikidata",
      `https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${q}&language=en&format=json&limit=5`,
      wikiHeaders,
      fetcher,
      parseWikidataSearch,
    ),
    probe("duckduckgo-html", `https://html.duckduckgo.com/html/?q=${q}`, webHeaders, fetcher, parseDuckDuckGoHtml),
    probe("mojeek", `https://www.mojeek.com/search?q=${q}`, webHeaders, fetcher, (body) => parseGenericLinks(body, "mojeek", "mojeek.com")),
  ]);

  const seen = new Set<string>();
  const hits: LiveHit[] = [];
  for (const job of jobs) {
    for (const hit of job.hits) {
      if (seen.has(hit.url)) continue;
      seen.add(hit.url);
      hits.push(hit);
    }
  }
  const hosts = [
    "en.wikipedia.org",
    "html.duckduckgo.com",
    "www.mojeek.com",
    "search.brave.com",
    ...hits.map((hit) => {
      try {
        return new URL(hit.url).hostname;
      } catch {
        return "";
      }
    }),
  ];
  const report: LiveScourReport = {
    query,
    hits,
    sources: jobs.map((job) => job.status),
    dns: await sampleDns(opts.dns, hosts.slice(0, 6)),
    elapsedMs: Date.now() - started,
  };
  lastReport = report;
  return report;
}


function isWikipediaHost(rawUrl: string): boolean {
  try {
    const h = new URL(rawUrl).hostname.toLowerCase();
    return h === "wikipedia.org" || h.endsWith(".wikipedia.org");
  } catch {
    return false;
  }
}

function isEngineInternalHost(rawUrl: string): boolean {
  try {
    const h = new URL(rawUrl).hostname.toLowerCase();
    return (
      h.endsWith("duckduckgo.com") ||
      h.endsWith("bing.com") ||
      h.endsWith("microsoft.com") ||
      h.endsWith("yahoo.com") ||
      h.endsWith("google.com") ||
      h.endsWith("googleusercontent.com") ||
      h.endsWith("gstatic.com") ||
      h.endsWith("brave.com") ||
      h.endsWith("mojeek.com")
    );
  } catch {
    return true;
  }
}

function cleanExternalHitUrl(rawHref: string, base: string): string | null {
  try {
    const decodedHref = rawHref.replace(/&amp;/g, "&").trim();
    const resolved = new URL(decodedHref, base).toString();
    const unwrapped = unwrapRedirectUrl(resolved);
    const cleaned = stripClickTrackers(unwrapped);
    const u = new URL(cleaned);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (isEngineInternalHost(cleaned)) return null;
    return cleaned;
  } catch {
    return null;
  }
}

export function parseDuckDuckGoLite(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const re = /<a[^>]+class=["'][^"']*result-link[^"']*["'][^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body))) {
    const url = cleanExternalHitUrl(m[1], "https://lite.duckduckgo.com");
    if (!url) continue;
    const title = decodeEntities(m[2]) || url;
    if (title.length < 3 || hits.some((h) => h.url === url)) continue;
    hits.push({ title, url, snippet: title, source: "duckduckgo" });
    if (hits.length >= 15) break;
  }
  return hits;
}

export function parseBingRss(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const itemRe = /<item>([\s\S]*?)<\/item>/gi;
  let m: RegExpExecArray | null;
  while ((m = itemRe.exec(body))) {
    const block = m[1];
    const titleMatch = /<title>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?<\/title>/i.exec(block);
    const linkMatch = /<link>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?<\/link>/i.exec(block);
    const descMatch = /<description>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?<\/description>/i.exec(block);
    if (!linkMatch) continue;
    const url = cleanExternalHitUrl(linkMatch[1], "https://www.bing.com");
    if (!url || hits.some((h) => h.url === url)) continue;
    const title = decodeEntities(titleMatch?.[1] || "") || url;
    const snippet = decodeEntities(descMatch?.[1] || "") || title;
    hits.push({ title, url, snippet, source: "bing" });
    if (hits.length >= 18) break;
  }
  return hits;
}

export function parseBingHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const blockRe = /<li[^>]+class=["'][^"']*b_algo[^"']*["'][^>]*>([\s\S]*?)<\/li>/gi;
  let m: RegExpExecArray | null;
  while ((m = blockRe.exec(body))) {
    const block = m[1];
    const aMatch = /<h2[^>]*>[\s\S]*?<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/i.exec(block);
    if (!aMatch) continue;
    const url = cleanExternalHitUrl(aMatch[1], "https://www.bing.com");
    if (!url || hits.some((h) => h.url === url)) continue;
    const title = decodeEntities(aMatch[2]) || url;
    const pMatch = /<p[^>]*>([\s\S]*?)<\/p>/i.exec(block);
    const snippet = decodeEntities(pMatch?.[1] || "") || title;
    hits.push({ title, url, snippet, source: "bing" });
    if (hits.length >= 15) break;
  }
  return hits;
}

export function parseYahooHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const re = /<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body))) {
    const href = m[1];
    if (!href.includes("/RU=") && !href.startsWith("http")) continue;
    const url = cleanExternalHitUrl(href, "https://search.yahoo.com");
    if (!url || hits.some((h) => h.url === url)) continue;
    const title = decodeEntities(m[2]);
    if (title.length < 6 || /^https?:\/\//i.test(title)) continue;
    hits.push({ title, url, snippet: title, source: "yahoo" });
    if (hits.length >= 15) break;
  }
  return hits;
}

export function parseGoogleBasicHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const re = /<a[^>]+href=["'](\/url\?[^"']+|https?:\/\/[^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body))) {
    const url = cleanExternalHitUrl(m[1], "https://www.google.com");
    if (!url || hits.some((h) => h.url === url)) continue;
    const title = decodeEntities(m[2]);
    if (title.length < 5) continue;
    hits.push({ title, url, snippet: title, source: "google" });
    if (hits.length >= 15) break;
  }
  return hits;
}

export function parseBraveHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const re = /<a[^>]+href=["'](https?:\/\/[^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body))) {
    const url = cleanExternalHitUrl(m[1], "https://search.brave.com");
    if (!url || hits.some((h) => h.url === url)) continue;
    const title = decodeEntities(m[2]);
    if (title.length < 6) continue;
    hits.push({ title, url, snippet: title, source: "brave" });
    if (hits.length >= 12) break;
  }
  return hits;
}

export function enforceCompareWikipediaCap(hits: LiveHit[], maxWiki = 2): LiveHit[] {
  const out: LiveHit[] = [];
  let wikiCount = 0;
  for (const h of hits) {
    if (isWikipediaHost(h.url)) {
      if (wikiCount >= maxWiki) continue;
      wikiCount++;
    }
    out.push(h);
  }
  return out;
}

let lastCompareSession: LiveScourReport | null = null;

export function lastCompareReport(): LiveScourReport | null {
  return lastCompareSession;
}

export async function compareExternalWeb(
  query: string,
  opts: { fetcher?: LiveFetcher; dns?: DnsEngine; privateMode?: boolean; metadataHarvest?: boolean } = {},
): Promise<LiveScourReport> {
  // Wipe any prior ephemeral scrape session before starting a new query
  lastCompareSession = null;
  const started = Date.now();
  const baseFetcher = opts.fetcher || defaultLiveFetcher;
  // Stateless, cookie-free ephemeral wrapper: strips outgoing Cookie & Client-Hints and discards incoming Set-Cookie
  let setCookieDiscarded = 0;
  const fetcher: LiveFetcher = async (url, headers) => {
    const cleanHeaders = buildPrivacyHeaders(headers, { userAgent: CHROME_UA });
    const res = await baseFetcher(url, cleanHeaders);
    if (res.headers) {
      const stripped: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.headers)) {
        if (k.toLowerCase() === "set-cookie") {
          setCookieDiscarded += 1;
        } else {
          stripped[k] = v;
        }
      }
      return { status: res.status, body: res.body, headers: stripped };
    }
    return { status: res.status, body: res.body };
  };
  const q = encodeURIComponent(query);
  const webHeaders = { "User-Agent": CHROME_UA, Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" };
  const rssHeaders = { "User-Agent": CHROME_UA, Accept: "application/rss+xml,application/xml,text/xml;q=0.9,*/*;q=0.8" };
  const jobs = await Promise.all([
    probe("duckduckgo-html", `https://html.duckduckgo.com/html/?q=${q}`, webHeaders, fetcher, parseDuckDuckGoHtml),
    probe("duckduckgo-lite", `https://lite.duckduckgo.com/lite/?q=${q}`, webHeaders, fetcher, parseDuckDuckGoLite),
    probe("bing-rss", `https://www.bing.com/search?q=${q}&format=rss`, rssHeaders, fetcher, parseBingRss),
    probe("bing-news-rss", `https://www.bing.com/news/search?q=${q}&format=rss`, rssHeaders, fetcher, parseBingRss),
    probe("bing-html", `https://www.bing.com/search?q=${q}`, webHeaders, fetcher, parseBingHtml),
    probe("yahoo", `https://search.yahoo.com/search?p=${q}`, webHeaders, fetcher, parseYahooHtml),
    probe("google-basic", `https://www.google.com/search?gbv=1&num=20&q=${q}`, webHeaders, fetcher, parseGoogleBasicHtml),
    probe("brave", `https://search.brave.com/search?q=${q}`, webHeaders, fetcher, parseBraveHtml),
    probe("mojeek", `https://www.mojeek.com/search?q=${q}`, webHeaders, fetcher, (body) => parseGenericLinks(body, "mojeek", "mojeek.com")),
  ]);
  const seen = new Set<string>();
  const rawHits: LiveHit[] = [];
  for (const job of jobs) {
    for (const hit of job.hits) {
      const cleanedUrl = stripClickTrackers(unwrapRedirectUrl(hit.url));
      if (!cleanedUrl || seen.has(cleanedUrl) || isEngineInternalHost(cleanedUrl)) continue;
      seen.add(cleanedUrl);
      rawHits.push({ ...hit, url: cleanedUrl });
    }
  }
  // Enforce strict max-2 Wikipedia cap in Web Compare (never flood with Wikipedia)
  const hits = enforceCompareWikipediaCap(rawHits, 2);
  const dns = await sampleDns(opts.dns, ["html.duckduckgo.com", "www.bing.com", "search.yahoo.com", "www.google.com"]);
  const report: LiveScourReport = {
    query,
    hits,
    sources: jobs.map((j) => j.status),
    dns,
    elapsedMs: Date.now() - started,
    cookieFreeSession: true,
    setCookieDiscarded,
  };
  // Web-to-Organic metadata harvesting: stateless cookie-free scrape of structured page metadata
  // from the external URLs returned by Web Compare, persisted to the 16-shard .json.gz Organic index
  // and keyword-correlation-ledger.json.gz. Strict Private Mode firewall: nothing is persisted.
  if (opts.metadataHarvest !== false && hits.length) {
    try {
      const harvest = await harvestWebMetadata(
        query,
        hits.map((h) => ({ url: h.url, title: h.title, snippet: h.snippet })),
        {
          privateMode: opts.privateMode === true,
          maxPages: 20,
          fetcher: opts.fetcher ? (u, h) => fetcher(u, h) : undefined,
        },
      );
      report.metadataHarvested = harvest.harvested;
      report.metadataPersisted = opts.privateMode ? 0 : harvest.persistedDocs;
    } catch {
      /* metadata harvesting is best-effort and never blocks compare results */
    }
  }
  lastCompareSession = report;
  return report;
}
