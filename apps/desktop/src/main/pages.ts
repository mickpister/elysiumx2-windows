import {
  compareExternalWeb,
  describeElysium,
  fetchGopherTcp,
  getOrganicIndex,
  getSearchEngine,
  lastOrganicReport,
  lastSearchResult,
  LOGO_DATA_URI,
  recordResultFeedback,
  runSearch,
  runSearchAsync,
  type DnsEngine,
  type RankedOrganicCard,
  getSearchProxy,
  sanitizeCrawlUrl,
  stripClickTrackers,
  unwrapRedirectUrl,
  type ShieldEngine,
} from "@elysiumx2/core";
import { randomBytes } from "node:crypto";

const ICON = LOGO_DATA_URI;

export interface RenderPageOptions {
  developerMode?: boolean;
  searchProxy?: string | null;
}

export function shell(title: string, body: string, theme: "dark" | "light" = "dark", opts: RenderPageOptions = {}): string {
  const nextTheme = theme === "dark" ? "light" : "dark";
  const darkLabel = theme === "dark" ? "On" : "Off";
  const cspNonce = randomBytes(12).toString("base64");
  const csp = `default-src 'none'; img-src data: elysium:; style-src 'unsafe-inline'; script-src 'nonce-${cspNonce}'; form-action elysium:; base-uri 'none'; object-src 'none'`;
  return `<!doctype html>
<html lang="en" data-theme="${theme}">
<head>
  <meta charset="utf-8"/>
  <meta http-equiv="Content-Security-Policy" content="${csp}"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <meta name="referrer" content="no-referrer"/>
  <title>${title} · ElysiumX² Browser</title>
  <link rel="icon" href="${ICON}"/>
  <style>
    :root {
      --bg: #0f1115;
      --surface: #17191f;
      --elevated: #22252e;
      --border: #2c303c;
      --text: #f3f4f6;
      --muted: #9aa0a6;
      --accent: #4c8bf5;
      --link: #8ab4f8;
      --url: #81c995;
      --chip: #1e2129;
      --pill-bg: rgba(76, 139, 245, 0.14);
      --pill-text: #93bbf8;
      color-scheme: dark;
    }
    html[data-theme="light"] {
      --bg: #ffffff;
      --surface: #f8f9fa;
      --elevated: #f1f3f4;
      --border: #e0e3e7;
      --text: #1f1f1f;
      --muted: #5f6368;
      --accent: #1a73e8;
      --link: #1a0dab;
      --url: #188038;
      --chip: #f1f3f4;
      --pill-bg: rgba(26, 115, 232, 0.1);
      --pill-text: #1a73e8;
      color-scheme: light;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      font: 14px/1.5 -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    a { color: var(--link); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .top-bar {
      position: sticky;
      top: 0;
      z-index: 30;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
      padding: 10px 16px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    .top-left { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 14px; min-width: 0; }
    .brand { display: inline-flex; align-items: center; gap: 8px; color: var(--text); font-weight: 600; font-size: 15px; letter-spacing: -0.02em; text-decoration: none; flex-shrink: 0; }
    .brand:hover { text-decoration: none; }
    .brand img { width: 24px; height: 24px; border-radius: 6px; }
    .seg-tabs {
      display: inline-flex;
      align-items: center;
      background: var(--elevated);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 2px;
      gap: 2px;
    }
    .seg-tab {
      padding: 5px 13px;
      border-radius: 999px;
      font-size: 12.5px;
      font-weight: 500;
      color: var(--muted);
      text-decoration: none;
      transition: background 0.15s, color 0.15s;
    }
    .seg-tab:hover { color: var(--text); text-decoration: none; }
    .seg-tab.active { background: var(--accent); color: #ffffff; }
    .top-right { display: flex; align-items: center; gap: 8px; position: relative; }
    .meta-caption { color: var(--muted); font-size: 12px; white-space: nowrap; }
    .dots-btn {
      width: 32px;
      height: 32px;
      border-radius: 999px;
      border: 1px solid transparent;
      background: transparent;
      color: var(--muted);
      font-size: 18px;
      line-height: 1;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }
    .dots-btn:hover { background: var(--elevated); color: var(--text); }
    .dots-menu {
      display: none;
      position: absolute;
      top: 38px;
      right: 0;
      width: 248px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 12px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.32);
      z-index: 50;
    }
    .dots-menu.open { display: block; }
    .menu-section { margin-bottom: 12px; }
    .menu-section:last-child { margin-bottom: 0; }
    .menu-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin-bottom: 6px; }
    .per-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; }
    .menu-pill {
      display: block;
      text-align: center;
      padding: 6px 8px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--elevated);
      color: var(--text);
      font-size: 12px;
      font-weight: 500;
      text-decoration: none;
      cursor: pointer;
    }
    .menu-pill:hover { border-color: var(--accent); text-decoration: none; }
    .menu-pill.active { background: var(--accent); border-color: var(--accent); color: #fff; }
    .mode-stack { display: flex; flex-direction: column; gap: 6px; }
    main {
      flex: 1;
      width: 100%;
      max-width: 820px;
      margin: 0 auto;
      padding: 14px 20px 28px;
    }
    .results-frame { display: flex; flex-direction: column; }
    .result-card { padding: 13px 0; border-bottom: 1px solid var(--border); }
    .result-card:last-child { border-bottom: 0; }
    .result-meta { display: flex; align-items: center; gap: 8px; margin-bottom: 3px; min-width: 0; }
    .result-url { color: var(--url); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .brand-pill {
      flex-shrink: 0;
      font-size: 11px;
      font-weight: 500;
      padding: 1px 8px;
      border-radius: 999px;
      background: var(--pill-bg);
      color: var(--pill-text);
    }
    .brand-pill.compare { background: var(--elevated); color: var(--muted); }
    .result-title { display: block; font-size: 17px; font-weight: 500; line-height: 1.35; margin-bottom: 4px; letter-spacing: -0.01em; overflow-wrap: anywhere; }
    .result-snippet {
      color: var(--muted);
      font-size: 13.5px;
      line-height: 1.48;
      margin: 0;
      display: -webkit-box;
      -webkit-line-clamp: 2;
      -webkit-box-orient: vertical;
      overflow: hidden;
    }
    .pagination {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 22px 0 8px;
      flex-wrap: wrap;
    }
    .page-btn {
      min-width: 36px;
      min-height: 36px;
      padding: 0 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 13px;
      font-weight: 500;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      text-decoration: none;
    }
    .page-btn:hover { border-color: var(--accent); text-decoration: none; }
    .page-btn.active { background: var(--accent); border-color: var(--accent); color: #fff; }
    .page-btn.disabled { opacity: 0.4; pointer-events: none; }
    .home-note { padding: 14px 0 10px; color: var(--muted); font-size: 13.5px; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; margin: 10px 0; text-align: left; }
    .muted { color: var(--muted); }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    td, th { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); }
    .stages { display: flex; gap: 6px; flex-wrap: wrap; margin: 10px 0; }
    .stages a { background: var(--elevated); border: 1px solid var(--border); color: var(--text); padding: 6px 12px; border-radius: 999px; font-size: 12px; text-decoration: none; }
    .page-head { display: flex; gap: 12px; align-items: center; padding: 12px 20px; border-bottom: 1px solid var(--border); background: var(--surface); }
    .page-head img { width: 28px; height: 28px; border-radius: 7px; }
    .page-head h1 { font-size: 16px; font-weight: 600; margin: 0; }
    .footer {
      margin-top: auto;
      padding: 10px 20px;
      border-top: 1px solid var(--border);
      background: var(--surface);
      display: flex;
      flex-wrap: wrap;
      gap: 16px;
      justify-content: center;
      font-size: 12px;
      color: var(--muted);
    }
    .footer a { color: var(--muted); }
    .footer a:hover { color: var(--text); }
    pre { white-space: pre-wrap; word-break: break-word; font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
    .table-wrap { width: 100%; overflow-x: auto; }
    .dev-banner {
      background: var(--elevated);
      border: 1px dashed var(--border);
      border-radius: 10px;
      padding: 10px 14px;
      margin-bottom: 12px;
      font-size: 12px;
      line-height: 1.45;
      color: var(--muted);
      overflow-wrap: anywhere;
    }
    .form-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 10px; }
    .form-input {
      flex: 1 1 220px;
      min-height: 36px;
      padding: 6px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--elevated);
      color: var(--text);
      font: 13.5px/1.35 inherit;
      outline: none;
    }
    .form-input:focus { border-color: var(--accent); }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 36px;
      padding: 6px 14px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--elevated);
      color: var(--text);
      font: 500 13px/1.3 inherit;
      cursor: pointer;
      text-decoration: none;
    }
    .btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    .btn:hover { border-color: var(--accent); text-decoration: none; }
    @media (max-width: 640px) {
      .top-bar { padding: 8px 12px; }
      main { padding: 12px 12px 24px; }
      .page-head { padding: 10px 12px; }
      .dots-menu { width: min(260px, calc(100vw - 24px)); right: 0; }
      .seg-tab { padding: 6px 10px; font-size: 12px; }
      .result-title { font-size: 16px; }
    }
  </style>
</head>
<body>
  ${body}
  <footer class="footer">
    <a href="elysium://theme?mode=${nextTheme}">Dark Mode: ${darkLabel}</a>
    <a href="elysium://pqc">Security</a>
    <a href="elysium://dns">DNS</a>
    <a href="elysium://shield">Shield</a>
    <a href="elysium://privacy">Privacy &amp; Proxy</a>
    ${opts.developerMode ? '<a href="elysium://model">Engine</a>' : ""}
  </footer>
  <script nonce="${cspNonce}">
    (function(){
      var btn = document.getElementById("dotsBtn");
      var menu = document.getElementById("dotsMenu");
      if (btn && menu) {
        btn.addEventListener("click", function(e) {
          e.stopPropagation();
          menu.classList.toggle("open");
        });
        document.addEventListener("click", function(e) {
          if (!menu.contains(e.target) && e.target !== btn) menu.classList.remove("open");
        });
      }
      var wikiInput = document.getElementById("wikiSearch");
      if (wikiInput) {
        var sections = Array.prototype.slice.call(document.querySelectorAll(".wiki-section"));
        var statusEl = document.getElementById("wikiCount");
        var emptyEl = document.getElementById("wikiEmpty");
        var filterWiki = function() {
          var q = (wikiInput.value || "").toLowerCase().trim();
          var shown = 0;
          sections.forEach(function(sec) {
            var text = (sec.textContent || "").toLowerCase();
            var match = !q || text.indexOf(q) !== -1;
            sec.style.display = match ? "" : "none";
            if (match) shown++;
          });
          if (statusEl) statusEl.textContent = q ? ("Showing " + shown + " of " + sections.length + " documentation sections") : (sections.length + " documentation sections · Strictly local help (isolated from web search)");
          if (emptyEl) emptyEl.style.display = shown === 0 ? "" : "none";
        };
        wikiInput.addEventListener("input", filterWiki);
        filterWiki();
      }
    })();
  </script>
</body>
</html>`;
}

export interface PqcPageStatus {
  keyring: { fingerprint: string; mlDsa: string; slhDsa: string; kem: string };
  proxyPort: number | null;
  origins: Array<{
    host: string;
    tlsVersion: string;
    fingerprint: string;
    state: string;
    mode: string;
    sealed: number;
    lock?: {
      lock?: string | null;
      mode?: string | null;
      title?: string | null;
      protocolVersion?: string | null;
      parentBinding?: string | null;
      childDelegation?: string | null;
      zkPok?: string | null;
      dnsAnchor?: string | null;
      dnsAnchorName?: string | null;
      suite?: string | null;
      badge?: string | null;
      algSuite?: string | null;
      zkChallenge?: string | null;
      certFirewall?: string | null;
      matchedIp?: string | null;
      matchedPort?: number | null;
      epSha3?: string | null;
      dnsQuorum?: string | null;
      ipfsLock?: string | null;
      ipfsCid?: string | null;
      ipfsEpoch?: number | null;
      issuedAt?: number | null;
      expiresAt?: number | null;
      genesis?: string | null;
      gateway?: string | null;
    };
  }>;
}

function searchHref(q: string, tab: "organic" | "compare", page: number, per: number, mix: boolean): string {
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  params.set("tab", tab);
  if (page > 1) params.set("page", String(page));
  if (per !== 50) params.set("per", String(per));
  if (mix) params.set("mix", "1");
  return `elysium://search?${params.toString()}`;
}

function compactHeader(opts: {
  q: string;
  tab: "organic" | "compare";
  per: number;
  mix: boolean;
  caption: string;
}): string {
  const { q, tab, per, mix, caption } = opts;
  const perButtons = [10, 25, 50, 100]
    .map(
      (n) =>
        `<a class="menu-pill ${per === n ? "active" : ""}" href="${escapeHtml(searchHref(q, tab, 1, n, mix))}">${n}</a>`,
    )
    .join("");
  return `<header class="top-bar">
    <div class="top-left">
      <a class="brand" href="elysium://newtab"><img src="${ICON}" alt="ElysiumX²"/><span>ElysiumX²</span></a>
      <nav class="seg-tabs" aria-label="Search view">
        <a class="seg-tab ${tab === "organic" ? "active" : ""}" href="${escapeHtml(searchHref(q, "organic", 1, per, mix))}">Organic</a>
        <a class="seg-tab ${tab === "compare" ? "active" : ""}" href="${escapeHtml(searchHref(q, "compare", 1, per, mix))}">Web Compare</a>
      </nav>
    </div>
    <div class="top-right">
      <span class="meta-caption">${escapeHtml(caption)}</span>
      <button id="dotsBtn" class="dots-btn" type="button" aria-label="Search settings" title="Search settings">⋮</button>
      <div id="dotsMenu" class="dots-menu">
        <div class="menu-section">
          <div class="menu-label">Results per page</div>
          <div class="per-row">${perButtons}</div>
        </div>
        <div class="menu-section">
          <div class="menu-label">Search mode</div>
          <div class="mode-stack">
            <a class="menu-pill ${!mix ? "active" : ""}" href="${escapeHtml(searchHref(q, tab, 1, per, false))}">ElysiumX² Only</a>
            <a class="menu-pill ${mix ? "active" : ""}" href="${escapeHtml(searchHref(q, tab, 1, per, true))}">Mix Scraped Engines</a>
          </div>
        </div>
        <div class="menu-section">
          <div class="menu-label">Learn</div>
          <a class="menu-pill" href="elysium://wiki">ElysiumX² Wiki</a>
        </div>
      </div>
    </div>
  </header>`;
}

function renderCard(card: { title: string; url: string; snippet: string; badge: string; isCompare?: boolean; query?: string }): string {
  const cleanTarget = stripClickTrackers(unwrapRedirectUrl(card.url));
  const safeUrl = sanitizeCrawlUrl(cleanTarget);
  if (!safeUrl) return "";
  const href = safeUrl.toLowerCase().startsWith("gopher://")
    ? `elysium://gopher-view?url=${encodeURIComponent(safeUrl)}`
    : card.query && !card.isCompare
      ? `elysium://go?url=${encodeURIComponent(safeUrl)}&q=${encodeURIComponent(card.query)}`
      : safeUrl;
  let breadcrumb = safeUrl;
  try {
    const parsed = new URL(safeUrl);
    breadcrumb = parsed.hostname + (parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "");
  } catch {
    /* keep raw */
  }
  return `<article class="result-card">
    <div class="result-meta">
      <span class="result-url">${escapeHtml(breadcrumb)}</span>
      <span class="brand-pill ${card.isCompare ? "compare" : ""}">${escapeHtml(card.badge)}</span>
    </div>
    <a class="result-title" href="${escapeHtml(href)}" rel="noopener noreferrer" referrerpolicy="no-referrer">${escapeHtml(card.title)}</a>
    <p class="result-snippet">${escapeHtml(card.snippet)}</p>
  </article>`;
}

function renderPagination(q: string, tab: "organic" | "compare", page: number, totalPages: number, per: number, mix: boolean): string {
  if (totalPages <= 1) return "";
  const shownPages = Math.min(Math.max(totalPages, 1), 5);
  const items: string[] = [];
  items.push(
    `<a class="page-btn ${page <= 1 ? "disabled" : ""}" href="${escapeHtml(searchHref(q, tab, Math.max(1, page - 1), per, mix))}">‹ Prev</a>`,
  );
  for (let p = 1; p <= shownPages; p++) {
    items.push(
      `<a class="page-btn ${p === page ? "active" : ""}" href="${escapeHtml(searchHref(q, tab, p, per, mix))}">${p}</a>`,
    );
  }
  items.push(
    `<a class="page-btn ${page >= shownPages ? "disabled" : ""}" href="${escapeHtml(searchHref(q, tab, Math.min(shownPages, page + 1), per, mix))}">Next ›</a>`,
  );
  return `<nav class="pagination" aria-label="Pagination">${items.join("")}</nav>`;
}

function homeView(): string {
  const index = getOrganicIndex();
  const recent = index.getAll().slice(0, 12);
  const cards = recent.length
    ? recent
        .map((doc) =>
          renderCard({
            title: doc.title,
            url: doc.url,
            snippet: doc.snippet,
            badge: "ElysiumX²",
          }),
        )
        .join("")
    : `<div class="card"><p class="muted" style="margin:0">Type a search query or website address in the unified bar above to launch an organic ElysiumX² search.</p></div>`;
  return `${compactHeader({
    q: "",
    tab: "organic",
    per: 50,
    mix: false,
    caption: recent.length ? `${index.size} indexed` : "Ready",
  })}<main><div class="results-frame">${cards}</div></main>`;
}

type PqcOrigin = PqcPageStatus["origins"][number];

/**
 * elysium://pqc card status lines. Maroon (non-Certbot) origins run only the local
 * unidirectional browser-side overlay, so the server-side Certbot tier fields would all
 * read n/a; show plain Browser Overlay / Server Certbot status instead. Certbot-enabled
 * origins (Green, Amber, Red) keep the full Tier 1/2/3, K_sess suite and sealed cookie detail.
 */
export function pqcStatusLines(origin: PqcOrigin): string {
  const lock = origin.lock || {};
  const lockColor = (lock.lock || "").toLowerCase();
  const mode = lock.mode || origin.mode;
  const sealed = origin.sealed ?? 0;
  const maroon = lockColor === "maroon" || (!lockColor && mode === "UNIDIRECTIONAL");
  if (maroon && mode === "UNIDIRECTIONAL") {
    return (
      `<p>Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · ${sealed} sealed cookies)</p>` +
      `<p>Server Certbot: Not installed on this site (standard HTTPS)</p>`
    );
  }
  const tier1 = lock.algSuite || "n/a";
  const tier2 = lock.dnsQuorum || "n/a";
  const epoch = lock.ipfsEpoch == null ? "n/a" : String(lock.ipfsEpoch);
  return (
    `<p>Tier 1: ${escapeHtml(tier1)} · Tier 2: ${escapeHtml(tier2)}</p>` +
    `<p>Tier 3: ${escapeHtml(lock.ipfsLock || "Not Enabled")} · ${escapeHtml(lock.ipfsCid || "n/a")} · epoch ${escapeHtml(epoch)}</p>` +
    `<p>Active K_sess suite: ${escapeHtml(lock.suite || "none")} · Sealed cookies: ${sealed}</p>`
  );
}

function pqcOriginCard(origin: PqcOrigin): string {
  const lock = origin.lock || {};
  const color = (lock.lock || (origin.mode === "UNIDIRECTIONAL" ? "maroon" : "")).toUpperCase() || "—";
  const title = lock.title || lock.badge || origin.mode;
  return (
    `<div class="card"><h3 style="margin:0 0 8px;font-size:16px">${escapeHtml(origin.host)} · ${escapeHtml(color)}</h3>` +
    `<p>${escapeHtml(title)}</p>` +
    pqcStatusLines(origin) +
    `</div>`
  );
}

export async function renderInternalPage(
  url: URL,
  shield: ShieldEngine,
  dns: DnsEngine,
  pqc?: PqcPageStatus,
  theme: "dark" | "light" = "dark",
  privateMode = false,
  opts: RenderPageOptions = {},
): Promise<string> {
  if (url.hostname === "complete") {
    const q = url.searchParams.get("q") || "";
    const ac = getSearchEngine().autocomplete(q);
    return JSON.stringify([...(ac.completions || []), ...(ac.expansions || [])].slice(0, 8));
  }
  if (url.hostname === "newtab" || url.hostname === "newtab/" || (url.pathname === "/" && url.hostname === "newtab")) {
    return shell("ElysiumX²", homeView(), theme, opts);
  }
  if (url.hostname === "gopher-view") {
    const raw = url.searchParams.get("url") || "";
    let host = "gopher.floodgap.com";
    let port = 70;
    let selector = "";
    try {
      const parsed = new URL(raw);
      host = parsed.hostname || host;
      port = Number(parsed.port) || 70;
      const path = parsed.pathname.replace(/^\//, "");
      selector = path.length > 1 ? path.slice(1) : "";
    } catch {
      /* fallback */
    }
    const fetched = await fetchGopherTcp(host, port, selector, 3000);
    const lines = (fetched.body || "").split(/\r?\n/).filter(Boolean);
    const rows = lines
      .map((line) => {
        if (line === ".") return "";
        const type = line[0];
        const parts = line.slice(1).split("\t");
        if (parts.length < 3) return `<div>${escapeHtml(line)}</div>`;
        const label = parts[0] || parts[1];
        const sel = parts[1] || "";
        const h = parts[2] || host;
        const p = Number(parts[3]) || 70;
        if (type === "i") return `<div class="muted">${escapeHtml(label)}</div>`;
        if (type === "h" && sel.startsWith("URL:")) {
          const http = sanitizeCrawlUrl(sel.slice(4).trim());
          if (!http) return `<div class="muted">${escapeHtml(label)}</div>`;
          return `<div><a href="${escapeHtml(http)}" rel="noopener noreferrer" referrerpolicy="no-referrer">${escapeHtml(label)}</a></div>`;
        }
        const target = `gopher://${h}${p === 70 ? "" : ":" + p}/${type}${sel.startsWith("/") ? sel : "/" + sel}`;
        return `<div><a href="elysium://gopher-view?url=${encodeURIComponent(target)}">${escapeHtml(label)}</a></div>`;
      })
      .join("");
    return shell(
      host,
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>${escapeHtml(host)}${escapeHtml(selector)}</h1></header>
       <main><div class="card">${fetched.ok ? rows : `<p class="muted">Could not reach ${escapeHtml(raw)} (${escapeHtml(fetched.error || "unavailable")}).</p>`}</div></main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "search") {
    const q = (url.searchParams.get("q") || "").trim();
    const tab: "organic" | "compare" = url.searchParams.get("tab") === "compare" ? "compare" : "organic";
    const perRaw = Number(url.searchParams.get("per") || "50");
    const per = [10, 25, 50, 100].includes(perRaw) ? perRaw : 50;
    const page = Math.max(1, Number(url.searchParams.get("page") || "1") || 1);
    const mix = url.searchParams.get("mix") === "1";

    if (!q) return shell("ElysiumX²", homeView(), theme);

    if (tab === "compare") {
      const external = await compareExternalWeb(q, { dns, privateMode });
      const totalPages = Math.max(1, Math.ceil(external.hits.length / per));
      const slice = external.hits.slice((page - 1) * per, page * per);
      const cards = slice
        .map((hit) =>
          renderCard({
            title: hit.title,
            url: hit.url,
            snippet: hit.snippet,
            badge: hit.source === "duckduckgo" ? "DuckDuckGo" : hit.source === "bing" ? "Bing" : hit.source === "yahoo" ? "Yahoo" : hit.source === "google" ? "Google" : hit.source === "brave" ? "Brave" : hit.source === "mojeek" ? "Mojeek" : "Compare",
            isCompare: true,
          }),
        )
        .join("");
      const caption = `${external.hits.length} compare · ${(external.elapsedMs / 1000).toFixed(1)}s`;
      return shell(
        q,
        `${compactHeader({ q, tab, per, mix, caption })}
         <main>
           <div class="results-frame">${cards || `<div class="card"><p class="muted" style="margin:0">No external comparison results returned for <strong>${escapeHtml(q)}</strong>.</p></div>`}</div>
           ${renderPagination(q, tab, page, totalPages, per, mix)}
         </main>`,
      theme,
      opts,
    );
    }

    // Primary Organic tab — 100% driven by OrganicCrawler + 1+5+55+2 Capstone 56 and Capstone 57 ranked_organic
    const expand = url.searchParams.get("expand") === "1";
    const result = await runSearchAsync(
      { inquiry: q, limit: Math.max(per * 5, 250) },
      { online: true, deepCrawl: page > 1 || expand, privateMode, dns },
    );
    const organicCards: Array<{ title: string; url: string; snippet: string; badge: string; isCompare?: boolean; query?: string }> =
      (result.ranked_organic as RankedOrganicCard[]).map((card) => ({
        title: card.title,
        url: card.url,
        snippet: card.snippet,
        badge: "ElysiumX²",
        query: q,
      }));

    if (mix) {
      try {
        const external = await compareExternalWeb(q, { dns, privateMode });
        const seen = new Set(organicCards.map((c) => c.url));
        for (const hit of external.hits) {
          if (seen.has(hit.url)) continue;
          seen.add(hit.url);
          organicCards.push({
            title: hit.title,
            url: hit.url,
            snippet: hit.snippet,
            badge: hit.source === "duckduckgo" ? "DuckDuckGo" : hit.source === "bing" ? "Bing" : hit.source === "yahoo" ? "Yahoo" : hit.source === "google" ? "Google" : hit.source === "brave" ? "Brave" : hit.source === "mojeek" ? "Mojeek" : "Compare",
            isCompare: true,
          });
        }
      } catch {
        /* organic results remain intact */
      }
    }

    const totalPages = Math.max(1, Math.ceil(organicCards.length / per));
    const clampedPage = Math.min(page, totalPages);
    const slice = organicCards.slice((clampedPage - 1) * per, clampedPage * per);
    const cardsHtml = slice.map((c) => renderCard(c)).join("");
    const elapsedSec = ((result.organic?.elapsedMs || 0) / 1000).toFixed(1);
    const caption = opts.developerMode ? `${organicCards.length} results · ${elapsedSec}s` : `${organicCards.length} results`;
    const activeResolver = dns.lastRotatedResolver ? `${dns.lastRotatedResolver.name} (${dns.lastRotatedResolver.ip})` : "15-DNS pool";
    const devBanner = opts.developerMode
      ? `<div class="dev-banner"><strong>Developer Mode</strong> · Algorithms: ${result.trace.filter((t) => t.ran).length}/${result.trace.length} active (Capstone 56 and Capstone 57) · Sharded Index: ${getOrganicIndex().size} docs (16 .json.gz shards) · Rotated DoH: ${escapeHtml(activeResolver)} · Proxy: ${escapeHtml(opts.searchProxy || getSearchProxy() || "Direct")}</div>`
      : "";

    return shell(
      q,
      `${compactHeader({ q, tab: "organic", per, mix, caption })}
       <main>
         ${devBanner}
         <div class="results-frame">${cardsHtml || `<div class="card">
           <h2 style="margin:0 0 6px;font-size:16px">No exact match yet — expanding crawl</h2>
           <p class="muted" style="margin:0 0 12px">No local or live organic pages matched <strong>${escapeHtml(q)}</strong> on the first pass. Expand into a deeper multi-hop crawl or compare external engines cookie-free.</p>
           <div class="stages" style="display:flex;gap:10px;flex-wrap:wrap">
             <a href="${escapeHtml(searchHref(q, "organic", 1, per, mix))}&amp;expand=1">Expand Deep Crawl</a>
             <a href="${escapeHtml(searchHref(q, "compare", 1, per, mix))}">Open Web Compare</a>
           </div>
         </div>`}</div>
         ${renderPagination(q, "organic", clampedPage, totalPages, per, mix)}
       </main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "gopher") {
    const path = url.pathname.replace(/^\//, "");
    const { menus, documents } = getSearchEngine().gopher.list(path);
    const menuHtml = menus.map((m) => `<div class="card"><a href="elysium://gopher/${escapeHtml(m.path)}">${escapeHtml(m.name)}</a></div>`).join("");
    const docHtml = documents
      .map((d) => `<div class="card"><strong>${escapeHtml(d.title)}</strong><p>${escapeHtml(d.text)}</p></div>`)
      .join("");
    return shell("Directory", `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Directory</h1></header><main><p class="muted">/${escapeHtml(path)}</p>${menuHtml}${docHtml}</main>`, theme);
  }
  if (url.hostname === "feedback") {
    const q = url.searchParams.get("q") || "";
    const id = url.searchParams.get("id") || "";
    const useful = url.searchParams.get("useful") === "1";
    if (id) recordResultFeedback(q, id, useful);
    return shell("Feedback", `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Feedback</h1></header><main><div class="card"><p>Recorded ${useful ? "useful" : "unused"} feedback for ${escapeHtml(id)}.</p></div></main>`, theme);
  }
  if (url.hostname === "dns") {
    const host = url.searchParams.get("host") || "";
    let lookup = "";
    if (host) {
      const res = await dns.lookup(host, "consensus");
      lookup = `<div class="card"><strong>${escapeHtml(host)}</strong> → ${escapeHtml(res.chosen || "none")} (mode ${res.mode})</div>`;
    }
    const rows = dns.resolvers.map((r) => `<tr><td>${escapeHtml(r.name)}</td><td>${escapeHtml(r.ip)}</td></tr>`).join("");
    return shell(
      "DNS Resolvers",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>15-DNS Resolvers</h1></header>
       <main>${lookup}<div class="table-wrap"><table><thead><tr><th>Resolver</th><th>IP</th></tr></thead><tbody>${rows}</tbody></table></div></main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "shield") {
    const snap = shield.snapshot();
    return shell(
      "Shield",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Shield</h1></header>
       <main><div class="card"><p>Status: <strong>${snap.enabled ? "Enabled" : "Disabled"}</strong> · Blocked requests: <strong>${snap.blocked}</strong> · Allowed: ${snap.allowed}</p></div></main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "pqc" || url.hostname === "security") {
    const status = pqc || { keyring: { fingerprint: "offline", mlDsa: "ML-DSA-65", slhDsa: "SLH-DSA-128s", kem: "ML-KEM-768" }, proxyPort: null, origins: [] };
    const cards = status.origins.map((o) => pqcOriginCard(o)).join("");
    return shell(
      "PQC Security & Lock",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>PQC Security &amp; Lock</h1></header>
       <main><div class="card"><p>Dynamic keyring fingerprint: <strong>${escapeHtml(status.keyring.fingerprint)}</strong></p>
       <p class="muted" style="margin:0">${escapeHtml(status.keyring.mlDsa)} · ${escapeHtml(status.keyring.kem)} · active K_sess suite follows the bound origin.</p></div>
       ${cards || '<div class="card"><p class="muted" style="margin:0">No HTTPS origin bound yet.</p></div>'}</main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "wiki") {
    return shell(
      "ElysiumX² Wiki",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>ElysiumX² Search &amp; Privacy Wiki</h1></header>
       <main>
         <div class="card">
           <label for="wikiSearch" style="display:block;font-weight:600;margin-bottom:8px">Search Internal Documentation</label>
           <input id="wikiSearch" type="search" placeholder="Filter ElysiumX² Wiki topics (organic search, common crawl, gzip shards, cookies, private mode)…" aria-label="Search ElysiumX² Wiki" style="width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:var(--elevated);color:var(--text);font-size:14px;outline:none"/>
           <p id="wikiCount" class="muted" style="margin:8px 0 0;font-size:12px">Strictly local help (isolated from web search)</p>
         </div>
         <div id="wikiEmpty" class="card" style="display:none">
           <p class="muted" style="margin:0">No internal Wiki sections matched that filter.</p>
         </div>
         <div class="card wiki-section">
           <h2 style="margin:0 0 8px;font-size:17px">Self-Sovereign Organic Search</h2>
           <p class="muted" style="margin:0">ElysiumX² runs its search engine directly on your own device using the 1 + 5 + 55 + 2 ranking architecture and a local organic crawler. Your queries are scored and ranked locally from your persistent organic index without relying on any centralized third-party search server.</p>
         </div>
         <div class="card wiki-section">
           <h2 style="margin:0 0 8px;font-size:17px">Hybrid Open-Web Discovery (Common Crawl + Primary Sources + Sitemaps)</h2>
           <p class="muted" style="margin:0">To discover mainstream sites across the open web without scraping commercial search engines, the crawler combines Common Crawl CDX domain discovery, primary-source external reference extraction, robots-compliant <code>sitemap.xml</code> spidering, canonical URL normalization, and near-duplicate deduplication.</p>
         </div>
         <div class="card wiki-section">
           <h2 style="margin:0 0 8px;font-size:17px">Sharded Gzip Index &amp; Learned Capstone 56 and Capstone 57 Ledger</h2>
           <p class="muted" style="margin:0">Your local organic index is stored on disk across 16 compressed <code>.json.gz</code> shards with atomic crash-safe writes, LRU quality-weighted eviction, and a compressed learned Capstone 56 and Capstone 57 host-authority ledger (<code>ranking-ledger.json.gz</code>) that improves ranking quality over time while keeping disk usage small.</p>
         </div>
         <div class="card wiki-section">
           <h2 style="margin:0 0 8px;font-size:17px">Ephemeral, Cookie-Free Web Compare</h2>
           <p class="muted" style="margin:0">When you open the optional <strong>Web Compare</strong> tab or turn on <strong>Mix Scraped Engines</strong> from the ⋮ menu, external search queries run inside a stateless, cookie-free ephemeral session. Prior scrape state is wiped on every new search, zero cookies are sent, and any <code>Set-Cookie</code> headers returned by external search engines are stripped and discarded.</p>
         </div>
         <div class="card wiki-section">
           <h2 style="margin:0 0 8px;font-size:17px">Tier-2 Encrypted Cookie Vault Isolation</h2>
           <p class="muted" style="margin:0">Your own browsing cookies stay persistently stored and encrypted on your device inside the <strong>Tier-2 Encrypted Cookie Vault</strong>, strictly isolated per visited site. External search scrapes never read from, write to, or contaminate your Cookie Vault.</p>
         </div>
         <div class="card wiki-section">
           <h2 style="margin:0 0 8px;font-size:17px">Private Mode Index Firewall</h2>
           <p class="muted" style="margin:0">Private Mode tabs enforce a strict storage firewall: pages visited or searched inside Private Mode are never written into your persistent sharded organic index or your learned Capstone ranking ledger.</p>
         </div>
       </main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "cookies") {
    const status = pqc || { keyring: { fingerprint: "offline", mlDsa: "ML-DSA-65", slhDsa: "SLH-DSA-128s", kem: "ML-KEM-768" }, proxyPort: null, origins: [] };
    const rows = status.origins
      .map((o) => `<tr><td>${escapeHtml(o.host)}</td><td>${o.sealed}</td><td>${escapeHtml(o.mode)}</td></tr>`)
      .join("");
    return shell(
      "Cookie Vault",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Tier-2 Encrypted Cookie Vault</h1></header>
       <main>
         <div class="card">
           <p style="margin:0 0 6px"><strong>Per-origin encrypted cookie isolation is active.</strong></p>
           <p class="muted" style="margin:0">Site cookies are sealed per visited origin on your device. Organic crawling and Web Compare scrapes run statelessly with zero cookies and never read from or write to your Cookie Vault.</p>
         </div>
         <div class="card"><div class="table-wrap"><table><thead><tr><th>Origin</th><th>Sealed Cookies</th><th>Mode</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="muted">No site cookies sealed in this session yet</td></tr>'}</tbody></table></div></div>
       </main>`,
      theme,
      opts,
    );
  }
  // DNIS routes are normally served by the desktop main process (which owns the DNIS controller);
  // these fallbacks keep the menu routes handled if the page renderer is reached directly.
  if (url.hostname === "irc") {
    return shell("DNIS IRC", '<header class="page-head"><h1>DNIS IRC · Isolated BusyBox Container Wizard</h1></header><main><div class="card"><p>Manage the isolated BusyBox IRC container on <code>127.0.0.1:17780</code>, run/confirm the daemon, export <code>install-irc.sh</code> / <code>install-irc.ps1</code>, and open local IRC rooms.</p><p><a href="elysium://dnis">DNIS Network &amp; BusyBox</a></p></div></main>', theme, opts);
  }
  if (url.hostname === "dnis") {
    return shell(
      "DNIS Network & BusyBox",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>DNIS Distributed Network &amp; BusyBox Onboarding</h1></header>
       <main><div class="card"><p style="margin:0">Optional DNIS Distributed Address Network ID integration: daemon toggle, network-wide token, cryptographic name registration, signed container import, BusyBox SSH credential pack, and flavor install command.</p></div></main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "dnis-site") {
    return shell(
      "DNIS Distributed Address",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>DNIS Distributed Address</h1></header>
       <main><div class="card"><p style="margin:0">Distributed Address Network ID view with the internal High-Level ZK-TLS padlock.</p></div></main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "vault") {
    return shell(
      "Password Vault",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Password Vault</h1></header>
       <main>
         <div class="card">
           <p style="margin:0 0 6px"><strong>Local encrypted Password Vault</strong></p>
           <p class="muted" style="margin:0">Use the Password Vault toolbar panel above to create, unlock, save, lookup, copy, autofill, or lock your site credentials locally on this device.</p>
         </div>
       </main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "privacy" || url.hostname === "settings") {
    const activeProxy = opts.searchProxy ?? getSearchProxy() ?? "";
    const devOn = Boolean(opts.developerMode);
    const saved = url.searchParams.get("saved") === "1";
    const errMsg = url.searchParams.get("error") || "";
    const activeResolver = dns.lastRotatedResolver ? `${dns.lastRotatedResolver.name} (${dns.lastRotatedResolver.ip})` : "Rotating across all 15 resolvers";
    return shell(
      "Privacy & Proxy",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Privacy &amp; Proxy Settings</h1></header>
       <main>
         ${saved ? '<div class="card"><strong>Settings saved.</strong></div>' : ""}
         ${errMsg ? `<div class="card"><strong style="color:#e5534b">${escapeHtml(errMsg)}</strong></div>` : ""}
         <div class="card">
           <h2 style="margin:0 0 8px;font-size:16px">Anti-Metadata Search Protections (Always Active)</h2>
           <p class="muted" style="margin:0 0 6px">• <strong>Strict no-referrer &amp; redirect unwrapping:</strong> Strips Google, Bing, DuckDuckGo, Yahoo, and Facebook redirect wrappers plus tracking parameters (<code>ved</code>, <code>ei</code>, <code>srsltid</code>, <code>msclkid</code>, <code>yclid</code>, <code>fbclid</code>, <code>gclid</code>, <code>utm_*</code>).</p>
           <p class="muted" style="margin:0 0 6px">• <strong>Client-Hints stripping &amp; header normalization:</strong> Strips <code>Sec-CH-UA*</code> hardware hints and normalizes <code>Accept-Language</code> &amp; <code>User-Agent</code> on every crawl and Web Compare request.</p>
           <p class="muted" style="margin:0 0 6px">• <strong>Zero search disk cache:</strong> All search and scrape traffic uses <code>Cache-Control: no-store</code> and zero cookies.</p>
           <p class="muted" style="margin:0">• <strong>Per-search DoH rotation:</strong> Rotates encrypted DNS queries across the 15 built-in external resolvers (last: ${escapeHtml(activeResolver)}).</p>
         </div>
         <div class="card">
           <h2 style="margin:0 0 8px;font-size:16px">Optional SOCKS5 / HTTP Proxy Relay</h2>
           <p class="muted" style="margin:0 0 8px">Route search and scrape traffic through your own SOCKS5, Tor (<code>socks5h://127.0.0.1:9050</code>), or HTTP proxy relay. Leave blank for direct connection.</p>
           <form action="elysium://set-proxy" method="get" class="form-row">
             <input class="form-input" name="proxy" value="${escapeHtml(activeProxy)}" placeholder="socks5h://127.0.0.1:9050 or http://127.0.0.1:8080"/>
             <button class="btn primary" type="submit">Save Proxy</button>
             <a class="btn" href="elysium://set-proxy?proxy=">Clear</a>
           </form>
         </div>
         <div class="card">
           <h2 style="margin:0 0 8px;font-size:16px">Developer Mode</h2>
           <p class="muted" style="margin:0 0 10px">Keep the interface clean by default. Turn Developer Mode on to inspect algorithm execution summaries, compressed shard metrics, and full Tier 1/2/3 cryptographic handshake details.</p>
           <a class="btn ${devOn ? "primary" : ""}" href="elysium://set-devmode?enabled=${devOn ? "0" : "1"}">Developer Mode: ${devOn ? "On (Click to Hide)" : "Off (Click to Enable)"}</a>
         </div>
       </main>`,
      theme,
      opts,
    );
  }
  if (url.hostname === "model") {
    const model = describeElysium();
    const res = lastSearchResult() || runSearch({ inquiry: "ElysiumX2 organic search" });
    const org = lastOrganicReport();
    const traceRows = (res.trace || [])
      .map((t) => `<tr><td>${escapeHtml(t.id)}</td><td>${escapeHtml(t.name)}</td><td>${t.ran ? "ran" : "skipped"}</td><td>${escapeHtml(t.summary)}</td></tr>`)
      .join("");
    const sourceRows = (org?.sources || [])
      .map((s) => `<tr><td>${escapeHtml(s.name)}</td><td>${escapeHtml(s.protocol)}</td><td>${s.count}</td><td>${s.ms} ms</td></tr>`)
      .join("");
    return shell(
      "Engine",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>1 + 5 + 55 + 2 Engine</h1></header>
       <main>
         <div class="card"><strong>Architecture:</strong> ${escapeHtml(String(model.architecture || "1 + 5 + 55 + 2"))} · <strong>Organic Index:</strong> ${getOrganicIndex().size} docs · <strong>Ranked:</strong> ${res.ranked_organic.length}</div>
         ${sourceRows ? `<div class="card"><table><thead><tr><th>Organic Source</th><th>Protocol</th><th>Docs</th><th>Time</th></tr></thead><tbody>${sourceRows}</tbody></table></div>` : ""}
         <div class="card"><table><thead><tr><th>ID</th><th>Channel</th><th>State</th><th>Summary</th></tr></thead><tbody>${traceRows}</tbody></table></div>
       </main>`,
      theme,
      opts,
    );
  }
  return shell("ElysiumX²", homeView(), theme);
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
