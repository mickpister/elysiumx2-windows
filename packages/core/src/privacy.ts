/**
 * Anti-Metadata Privacy Pack for ElysiumX²:
 * - Unwraps Google, Bing, DuckDuckGo, Yahoo, and Facebook click-redirect wrappers.
 * - Strips click-tracking query parameters (ved, ei, srsltid, msclkid, yclid, igshid, fbclid, gclid, utm_*).
 * - Strips Sec-CH-UA* Client-Hints, Cookie, Referer, and fingerprinting headers.
 * - Normalizes User-Agent & Accept-Language and disables HTTP disk caching (Cache-Control: no-store).
 * - Manages optional SOCKS5 / HTTP proxy relay configuration for search & scrape clients.
 */

export const NORMALIZED_ACCEPT_LANGUAGE = "en-US,en;q=0.9";
export const NORMALIZED_SCRAPE_USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36";

const CLICK_TRACKER_PARAMS = new Set([
  "ved",
  "ei",
  "srsltid",
  "msclkid",
  "yclid",
  "igshid",
  "fbclid",
  "gclid",
  "gbraid",
  "wbraid",
  "dclid",
  "mc_cid",
  "mc_eid",
  "ref_src",
  "ref_url",
  "spm",
  "sxsrf",
  "uact",
  "oq",
  "gs_lcrp",
  "sca_esv",
  "sourceid",
  "aqs",
  "si",
  "feature",
]);

const STRIPPED_HEADER_PREFIXES = ["sec-ch-ua"];
const STRIPPED_HEADERS = new Set([
  "cookie",
  "referer",
  "referrer",
  "x-client-data",
  "sec-ch-ua",
  "sec-ch-ua-mobile",
  "sec-ch-ua-platform",
  "sec-ch-ua-platform-version",
  "sec-ch-ua-full-version",
  "sec-ch-ua-full-version-list",
  "sec-ch-ua-arch",
  "sec-ch-ua-model",
  "sec-ch-ua-bitness",
  "sec-ch-ua-wow64",
  "dnt",
]);

function decodeBase64Url(input: string): string | null {
  try {
    const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((input.length + 3) % 4);
    return Buffer.from(padded, "base64").toString("utf8");
  } catch {
    return null;
  }
}

function unwrapOneHop(rawUrl: string): string {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return rawUrl;
  }
  const host = u.hostname.toLowerCase();
  const path = u.pathname.toLowerCase();

  // Google redirect: https://www.google.com/url?q=https://target.example&sa=U&ved=...
  if ((host === "google.com" || host.endsWith(".google.com") || host.includes(".google.")) && path === "/url") {
    const target = u.searchParams.get("q") || u.searchParams.get("url");
    if (target && /^https?:\/\//i.test(target)) return target;
  }

  // Bing r.bing.com redirect: https://r.bing.com/rp/... or ?u=https://...
  if (host === "r.bing.com" || host.endsWith(".r.bing.com")) {
    const target = u.searchParams.get("u") || u.searchParams.get("url") || u.searchParams.get("r");
    if (target) {
      if (/^https?:\/\//i.test(target)) return target;
      const encoded = target.startsWith("a1") ? target.slice(2) : target;
      const decoded = decodeBase64Url(encoded);
      if (decoded && /^https?:\/\//i.test(decoded)) return decoded;
    }
  }

  // Bing redirect: https://www.bing.com/ck/a?...&u=a1aHR0cHM6Ly9...
  if ((host === "bing.com" || host.endsWith(".bing.com")) && path.startsWith("/ck/a")) {
    const uParam = u.searchParams.get("u");
    if (uParam) {
      const encoded = uParam.startsWith("a1") ? uParam.slice(2) : uParam;
      const decoded = decodeBase64Url(encoded);
      if (decoded && /^https?:\/\//i.test(decoded)) return decoded;
    }
  }

  // Bing News RSS redirect: https://www.bing.com/news/apiclick.aspx?...&url=https%3A%2F%2F...
  if ((host === "bing.com" || host.endsWith(".bing.com")) && path.includes("/news/apiclick")) {
    const newsTarget = u.searchParams.get("url") || u.searchParams.get("u");
    if (newsTarget && /^https?:\/\//i.test(newsTarget)) return newsTarget;
  }

  // DuckDuckGo redirect: https://duckduckgo.com/l/?uddg=https%3A%2F%2F...
  if (host === "duckduckgo.com" || host.endsWith(".duckduckgo.com")) {
    const uddg = u.searchParams.get("uddg");
    if (uddg && /^https?:\/\//i.test(uddg)) return uddg;
  }

  // Facebook link shim: https://l.facebook.com/l.php?u=https%3A%2F%2F...
  if ((host === "l.facebook.com" || host === "lm.facebook.com") && path === "/l.php") {
    const target = u.searchParams.get("u");
    if (target && /^https?:\/\//i.test(target)) return target;
  }

  // Yahoo search redirect: .../RU=https%3A%2F%2F.../RK=...
  if (host.endsWith(".search.yahoo.com") && u.pathname.includes("/RU=")) {
    const match = /\/RU=([^/]+)/.exec(u.pathname);
    if (match) {
      try {
        const decoded = decodeURIComponent(match[1]);
        if (/^https?:\/\//i.test(decoded)) return decoded;
      } catch {
        /* ignore */
      }
    }
  }

  return rawUrl;
}

/**
 * Unwraps Google, Bing, DuckDuckGo, Yahoo, and Facebook click-redirect wrappers (up to 3 hops).
 */
export function unwrapRedirectUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return rawUrl;
  let current = rawUrl.trim();
  for (let hop = 0; hop < 3; hop++) {
    const next = unwrapOneHop(current);
    if (next === current) break;
    current = next;
  }
  return current;
}

/**
 * Unwraps redirect wrappers and strips click-tracking query parameters
 * (ved, ei, srsltid, msclkid, yclid, igshid, fbclid, gclid, utm_*, etc.).
 */
export function stripClickTrackers(rawUrl: string): string {
  const unwrapped = unwrapRedirectUrl(rawUrl);
  if (!/^https?:\/\//i.test(unwrapped)) return unwrapped;
  try {
    const u = new URL(unwrapped);
    const toDelete: string[] = [];
    for (const [k] of u.searchParams.entries()) {
      const lower = k.toLowerCase();
      if (lower.startsWith("utm_") || CLICK_TRACKER_PARAMS.has(lower)) {
        toDelete.push(k);
      }
    }
    for (const k of toDelete) u.searchParams.delete(k);
    return u.toString();
  } catch {
    return unwrapped;
  }
}

/**
 * Builds privacy-hardened HTTP headers for crawler & Web Compare requests:
 * - Strips Cookie, Referer, Sec-CH-UA* Client-Hints, X-Client-Data, DNT
 * - Normalizes User-Agent & Accept-Language
 * - Sets Cache-Control: no-store, Pragma: no-cache, and Accept-Encoding: gzip, deflate, br
 */
export function buildPrivacyHeaders(
  baseHeaders: Record<string, string> = {},
  opts: { userAgent?: string; accept?: string; acceptGzip?: boolean } = {},
): Record<string, string> {
  const out: Record<string, string> = {
    "User-Agent": opts.userAgent || NORMALIZED_SCRAPE_USER_AGENT,
    Accept: opts.accept || "text/html,application/json,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": NORMALIZED_ACCEPT_LANGUAGE,
    "Cache-Control": "no-store",
    Pragma: "no-cache",
  };
  if (opts.acceptGzip !== false) {
    out["Accept-Encoding"] = "gzip, deflate, br";
  }
  for (const [k, v] of Object.entries(baseHeaders)) {
    const lower = k.toLowerCase();
    if (STRIPPED_HEADERS.has(lower)) continue;
    if (STRIPPED_HEADER_PREFIXES.some((prefix) => lower.startsWith(prefix))) continue;
    if (lower === "accept-language") continue;
    if (lower === "cache-control" || lower === "pragma") continue;
    if (lower === "user-agent" && opts.userAgent) continue;
    out[k] = v;
  }
  return out;
}

const VALID_PROXY_SCHEMES = new Set(["socks5:", "socks5h:", "http:", "https:"]);
let activeSearchProxy: string | null = null;

export function validateProxyUrl(raw: string | null | undefined): string | null {
  if (!raw || !raw.trim()) return null;
  const trimmed = raw.trim();
  try {
    const parsed = new URL(trimmed);
    if (!VALID_PROXY_SCHEMES.has(parsed.protocol.toLowerCase())) return null;
    if (!parsed.hostname) return null;
    return parsed.toString().replace(/\/$/, "");
  } catch {
    return null;
  }
}

export function configureSearchProxy(raw: string | null | undefined): string | null {
  if (!raw || !raw.trim()) {
    activeSearchProxy = null;
    return null;
  }
  const validated = validateProxyUrl(raw);
  if (!validated) {
    throw new Error("Unsupported proxy URL. Use socks5://, socks5h://, http://, or https://");
  }
  activeSearchProxy = validated;
  return activeSearchProxy;
}

export function getSearchProxy(): string | null {
  return activeSearchProxy;
}
