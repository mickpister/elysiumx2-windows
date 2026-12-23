export type AddressKind = "home" | "navigate" | "search" | "blocked";

export interface ClassifiedAddress {
  kind: AddressKind;
  url: string;
  query: string;
  blockedScheme?: string;
}

const DANGEROUS_SCHEME_RE = /^(javascript|data|vbscript|file|blob):/i;
const EXPLICIT_SCHEME_RE = /^([a-z][a-z0-9+.-]*):/i;
const IPV4_HOST_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const BRACKETED_IPV6_PREFIX_RE = /^\[([0-9a-f:.]+)\](?::(\d{1,5}))?(?:[/?#].*)?$/i;
const LOCAL_HOST_PREFIX_RE = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::(\d{1,5}))?(?:[/?#].*)?$/i;
const PRIVATE_IPV4_RE = /^(?:10\.|127\.|0\.0\.0\.0$|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)/;
const VALID_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;
const VALID_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function stripControlChars(raw: string): string {
  return raw.replace(/[\u0000-\u001f\u007f]/g, "").trim();
}

export function isDangerousScheme(raw: string): string | null {
  const cleaned = stripControlChars(raw);
  const match = DANGEROUS_SCHEME_RE.exec(cleaned);
  return match ? match[1].toLowerCase() : null;
}

function isLocalOrLanHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h === "::1" || h === "0:0:0:0:0:0:0:1") return true;
  if (h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
  if (IPV4_HOST_RE.test(h) && PRIVATE_IPV4_RE.test(h)) return true;
  return false;
}

function isValidPort(portStr?: string): boolean {
  if (!portStr) return true;
  const n = Number(portStr);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

function stripTrailingHostDot(input: string): string {
  const idx = input.search(/[/?#:]/);
  if (idx < 0) return input.replace(/\.+$/, "");
  return input.slice(0, idx).replace(/\.+$/, "") + input.slice(idx);
}

function normalizeParsedUrl(raw: string, keepBareFormat = false): string | null {
  try {
    const parsed = new URL(raw);
    if (parsed.port && !isValidPort(parsed.port)) return null;
    if (keepBareFormat && parsed.pathname === "/" && !raw.endsWith("/") && !parsed.search && !parsed.hash) {
      return parsed.origin;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function tryClassifyBareHost(input: string): ClassifiedAddress | null {
  if (!input || /\s/.test(input)) return null;

  // Bracketed IPv6: [::1], [::1]:8080, [2001:db8::1]:8443/path
  const ipv6Match = BRACKETED_IPV6_PREFIX_RE.exec(input);
  if (ipv6Match) {
    const host = ipv6Match[1];
    const port = ipv6Match[2];
    if (!isValidPort(port)) return null;
    const scheme = isLocalOrLanHost(host) ? "http://" : "https://";
    const normalized = normalizeParsedUrl(scheme + input, true);
    if (normalized) return { kind: "navigate", url: normalized, query: "" };
    return null;
  }

  // localhost / loopback with optional port and path
  const localMatch = LOCAL_HOST_PREFIX_RE.exec(input);
  if (localMatch) {
    if (!isValidPort(localMatch[1])) return null;
    const normalized = normalizeParsedUrl("http://" + input, true);
    if (normalized) return { kind: "navigate", url: normalized, query: "" };
    return null;
  }

  // Separate host[:port] from path/query/hash
  const stripped = stripTrailingHostDot(input);
  const pathIdx = stripped.search(/[/?#]/);
  const authority = pathIdx >= 0 ? stripped.slice(0, pathIdx) : stripped;
  const rest = pathIdx >= 0 ? stripped.slice(pathIdx) : "";

  // Split host and optional port
  const lastColon = authority.lastIndexOf(":");
  let hostPart = authority;
  let portPart: string | undefined;
  if (lastColon > 0) {
    const maybePort = authority.slice(lastColon + 1);
    if (/^\d{1,5}$/.test(maybePort)) {
      hostPart = authority.slice(0, lastColon);
      portPart = maybePort;
    } else {
      return null;
    }
  }
  if (!isValidPort(portPart)) return null;

  // IPv4 host (private LAN -> http://, public IPv4 -> https://)
  if (IPV4_HOST_RE.test(hostPart)) {
    const scheme = isLocalOrLanHost(hostPart) ? "http://" : "https://";
    const normalized = normalizeParsedUrl(scheme + stripped, true);
    if (normalized) return { kind: "navigate", url: normalized, query: "" };
    return null;
  }

  // Must contain at least one dot for a bare domain (single words like "hello" go to search)
  if (!hostPart.includes(".") || hostPart.startsWith(".") || hostPart.endsWith(".") || hostPart.includes("..")) {
    return null;
  }

  // Let WHATWG URL convert Unicode / IDN domains into punycode (xn--...) and validate syntax
  let parsed: URL;
  try {
    parsed = new URL("https://" + hostPart + (portPart ? ":" + portPart : "") + rest);
  } catch {
    return null;
  }

  const asciiHost = parsed.hostname.toLowerCase();
  const labels = asciiHost.split(".");
  if (labels.length < 2) return null;

  // Every label must be a valid DNS label (rejects version strings like v2.1, numbers like 3.14, etc.)
  const tld = labels[labels.length - 1];
  if (!VALID_TLD_RE.test(tld)) return null;
  for (const label of labels) {
    if (!VALID_LABEL_RE.test(label)) return null;
  }

  const scheme = isLocalOrLanHost(asciiHost) ? "http://" : "https://";
  const finalRaw = scheme + asciiHost + (portPart ? ":" + portPart : "") + rest;
  const normalized = normalizeParsedUrl(finalRaw, true);
  if (!normalized) return null;
  return { kind: "navigate", url: normalized, query: "" };
}

/**
 * Universal Omnibox Classifier:
 * - Auto-detects every valid web address variation (bare domains, www, https, http,
 *   protocol-relative //, localhost + ports, IPv4, bracketed IPv6, Unicode/IDN, long TLDs).
 * - Enforces HTTPS-first auto-upgrade for public domains; allows http:// for explicit http:// or loopback/LAN.
 * - Blocks dangerous executable schemes (javascript:, data:, vbscript:, file:, blob:).
 * - Routes non-URL dotted text (v2.1, 3.14, Mr. Smith, strings with spaces) directly to Organic search.
 */
export function classifyAddress(raw: string): ClassifiedAddress {
  const input = stripControlChars(raw);
  if (!input) return { kind: "home", url: "elysium://newtab", query: "" };

  const blocked = isDangerousScheme(input);
  if (blocked) {
    return { kind: "blocked", url: "", query: "", blockedScheme: blocked };
  }

  const lower = input.toLowerCase();
  if (lower.startsWith("elysium:")) {
    return { kind: "navigate", url: "elysium:" + input.slice(8), query: "" };
  }
  if (lower.startsWith("https://")) {
    const normalized = normalizeParsedUrl("https://" + input.slice(8), true);
    if (normalized) return { kind: "navigate", url: normalized, query: "" };
    return { kind: "search", url: "elysium://search?q=" + encodeURIComponent(input), query: input };
  }
  if (lower.startsWith("http://")) {
    const normalized = normalizeParsedUrl("http://" + input.slice(7), true);
    if (normalized) return { kind: "navigate", url: normalized, query: "" };
    return { kind: "search", url: "elysium://search?q=" + encodeURIComponent(input), query: input };
  }
  if (lower.startsWith("gopher://")) {
    return { kind: "navigate", url: "gopher://" + input.slice(9), query: "" };
  }

  // Protocol-relative URLs: //anysite.com/path -> https://anysite.com/path (or http:// for localhost/LAN)
  if (input.startsWith("//") && input.length > 2 && !/\s/.test(input)) {
    const withoutSlashes = input.slice(2);
    const bare = tryClassifyBareHost(withoutSlashes);
    if (bare) return bare;
  }

  // Reject unknown schemes like mailto:, ftp:, custom: from bare-host matching unless it's host:port
  const schemeMatch = EXPLICIT_SCHEME_RE.exec(input);
  if (schemeMatch && !/^\d/.test(input.slice(schemeMatch[0].length))) {
    // Could be a search query like "note: check this" or unsupported scheme
    return { kind: "search", url: "elysium://search?q=" + encodeURIComponent(input), query: input };
  }

  const bare = tryClassifyBareHost(input);
  if (bare) return bare;

  return { kind: "search", url: "elysium://search?q=" + encodeURIComponent(input), query: input };
}

export const classifyInput = classifyAddress;
export const resolveOmniboxInput = classifyAddress;
