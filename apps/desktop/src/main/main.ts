import { app, BrowserView, BrowserWindow, ipcMain, protocol, session } from "electron";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { loadVaultWasm, PasswordVault, type VaultWasm } from "@elysiumx2/password-vault";
import {
  DnsEngine,
  ShieldEngine,
  IdleSpider,
  classifyAddress,
  configureOrganicIndexPath,
  predictOmnibox,
  setPredictiveHistoryProvider,
  configureSearchProxy,
  createDnsFetcher,
  dohEndpoints,
  getOrganicIndex,
  getSearchEngine,
  maintainIndex,
  recordClickFeedback,
  sanitizeCrawlUrl,
  setDefaultFetcher,
  stripClickTrackers,
  unwrapRedirectUrl,
} from "@elysiumx2/core";
import { createKeyring, keyringStatus, lockInspection, startCookieProxy, type CookieProxy } from "@elysiumx2/pqc-overlay";
import { renderInternalPage, shell } from "./pages.js";
import {
  DnisBrowserController,
  genesisSelfCheck,
  resolveDnisRoute,
  routeFromInternalUrl,
  type OnboardingFlavorAlias,
  type PersistedDnisBrowserState,
} from "@elysiumx2/dnis";
import { renderDnisOnboardingBody, renderDnisSiteBody, renderOwnerPrivateViewerHtml } from "./dnis-pages.js";
import { DnisContainersStore } from "./dnis-containers-store.js";
import {
  DnisNetworkIdIsolation,
  getDiscoverability,
  handleLiveDnisProtocolRequest,
  ircContainerStatus,
  DNIS_GATEWAY_ORIGIN,
  openPrivateViewSession,
  parseElysiumAddress,
  renderDnisBlockedBody,
  searchGopherRelay,
  renderDiscoverabilityToggle,
  renderIrcWizardBody,
  setDiscoverability,
  type DnisLiveRoute,
} from "./dnis-live.js";
import {
  checkDaemonHealth,
  DesktopDaemonRunner,
  detectProxyOrVpn,
  generateDnisInstallPs1,
  generateDnisInstallSh,
  generateIrcInstallPs1,
  generateIrcInstallSh,
} from "./dnis-daemon-runner.js";
import {
  DnisActionTokenGuard,
  isDnisActionUrl,
  isDnisExportUrl,
  classifyExternalDnisNavigation,
  pageNavigationToDnisActionBlocked,
} from "./dnis-action-guard.js";
import { allModulesChecked, buildDnisWizardBundle, dnisExportFile, setConnectStatusNote, setModuleCheck } from "./dnis-wizard-ui.js";

const CHROME_HEIGHT = 92;
const VAULT_PANEL_HEIGHT = 168;

protocol.registerSchemesAsPrivileged([
  { scheme: "elysium", privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true } },
  { scheme: "dnis", privileges: { standard: true, secure: true, supportFetchAPI: true } },
  { scheme: "elysium-irc", privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true } },
]);

interface Tab {
  id: string;
  view: BrowserView;
  title: string;
  url: string;
  favicon?: string;
  private: boolean;
  bareFallbackQuery?: string;
  /** True while this tab's main frame is loading an Organic / Web Compare search results page. */
  searchLoading?: boolean;
}

/**
 * A search is "running" while elysium://search?q=... is loading: Organic, Web Compare,
 * pagination, per-page / mix changes and reloads all go through that URL. An empty query
 * renders the home view and an address-like query redirects to the site, so neither counts.
 */
function isSearchResultsUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "elysium:" || parsed.hostname !== "search") return false;
    const q = (parsed.searchParams.get("q") || "").trim();
    if (!q) return false;
    if (resolveDnisRoute(q)) return false;
    return classifyAddress(q).kind !== "navigate";
  } catch {
    return false;
  }
}

let win: BrowserWindow | null = null;
const tabs: Tab[] = [];
let activeId = "";
const shield = new ShieldEngine();
const dns = new DnsEngine({ sinkhole: (host) => shield.isBlockedHost(host) });
setDefaultFetcher(createDnsFetcher(dns));
const keyring = createKeyring();
let proxy: CookieProxy | null = null;
const passwordVault = new PasswordVault();
let vaultWasm: VaultWasm | null = null;
let vaultPanelOpen = false;
let currentTheme: "dark" | "light" = "dark";
let developerMode = false;
let searchProxy = "";
const dnis = new DnisBrowserController();
let dnisNotice: { ok: boolean; text: string } | undefined;
let containersStore: DnisContainersStore | null = null;
let pendingDeleteContainer: { canonicalAddress: string; challengeId: string } | undefined;
let pendingDeepLinkUrl: string | undefined;

function getContainersStore(): DnisContainersStore {
  if (!containersStore) {
    containersStore = new DnisContainersStore(join(app.getPath("userData"), "dnis-containers"));
  }
  return containersStore;
}
let ircNotice: { ok: boolean; text: string } | undefined;
const dnisIsolation = new DnisNetworkIdIsolation();
const daemonRunner = new DesktopDaemonRunner();
let dnisPendingConfirmation: { op: "onboard" | "reset"; label?: string; tierMb?: number; flavor?: string } | undefined;
/** External Allow prompts are kept per tab so one tab's prompt never appears in, or is approved from, another tab. */
const dnisPendingExternalPrompts = new Map<string, { origin: string; op: string; url: string }>();

/** Removes confirmed=1 (and confirmed=true) from an external dnis-action URL so Allow can never skip the identity-replace confirmation. */
function stripExternalConfirmed(raw: string): string {
  try {
    const u = new URL(raw);
    u.searchParams.delete("confirmed");
    return u.toString();
  } catch {
    return raw;
  }
}

/**
 * Resolves the tab that issued an internal elysium:// request. The initiating frame URL (document URL) carries the
 * per-tab promptTab marker when that tab was diverted to its own Allow prompt; otherwise fall back to the active tab.
 */
function tabForProtocolRequest(request: Request | undefined, url: URL): Tab | undefined {
  for (const candidate of [url.searchParams.get("promptTab"), (() => { try { return new URL(request?.referrer || "").searchParams.get("promptTab"); } catch { return null; } })()]) {
    if (candidate) {
      const tab = tabs.find((t) => t.id === candidate);
      if (tab) return tab;
    }
  }
  return tabs.find((t) => t.id === activeId);
}
/** T11: one-time action token embedded only into the internal elysium://dnis page. */
const dnisActionGuard = new DnisActionTokenGuard();

function dnisStatePath(): string {
  return join(app.getPath("userData"), "dnis-browser-state.json");
}

function persistDnis(): void {
  try {
    writeFileSync(dnisStatePath(), JSON.stringify(dnis.exportState(), null, 2), { mode: 0o600 });
  } catch {}
}

function loadDnis(): void {
  try {
    const f = dnisStatePath();
    if (existsSync(f)) dnis.load(JSON.parse(readFileSync(f, "utf8")) as PersistedDnisBrowserState);
  } catch {}
}


function liveRouteUrl(route: { scheme: string; canonical: string; rest: string }): string {
  const scheme = route.scheme === "elysium-irc" ? "elysium-irc" : "dnis";
  const rest = route.rest || "/";
  return scheme + "://" + route.canonical + (rest.startsWith("/") ? rest : "/" + rest);
}

async function serveLiveDnis(route: DnisLiveRoute, request?: Request): Promise<Response> {
  const req = request ?? new Request(liveRouteUrl(route));
  return handleLiveDnisProtocolRequest(route, req, dnisIsolation, (reason) =>
    shell("DNIS", renderDnisBlockedBody(route, route.canonical, reason), currentTheme, { developerMode, searchProxy }),
  );
}

/** Handles elysium://dnis, elysium://dnis-site and elysium://dnis-action. Returns null for other hosts. */
async function handleDnisPage(url: URL, theme: "dark" | "light", request?: Request, cspNonce = "elysium-static-nonce", tabId?: string): Promise<Response | null> {
  const html = (title: string, body: string) =>
    new Response(shell(title, body, theme, { developerMode, searchProxy }), {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      },
    });
  if (url.hostname === "dnis") {
    const notice = dnisNotice;
    dnisNotice = undefined;
    const [discoverability, liveHealth, proxyWarning] = await Promise.all([
      getDiscoverability(),
      checkDaemonHealth("dnis"),
      detectProxyOrVpn((u) => session.fromPartition("persist:elysium").resolveProxy(u)),
    ]);
    const actionTok = dnisActionGuard.token();
    return html(
      "DNIS Network & BusyBox",
      renderDnisOnboardingBody(dnis, genesisSelfCheck(), notice, actionTok, {
        hostPlatform: process.platform,
        cspNonce,
        pendingConfirmation: dnisPendingConfirmation,
        pendingExternalPrompt: tabId ? dnisPendingExternalPrompts.get(tabId) : undefined,
        promptTabId: tabId && dnisPendingExternalPrompts.has(tabId) ? tabId : undefined,
        liveHealth,
        runner: daemonRunner.getSnapshot("dnis"),
        proxyWarning,
      }) +
        renderDiscoverabilityToggle(discoverability, actionTok) +
        '<div class="card"><h2 style="margin-top:0">DNIS IRC</h2><p><a href="elysium://irc">Open the isolated BusyBox IRC container wizard (elysium://irc)</a></p></div>',
    );
  }
  if (url.hostname === "private-view") {
    const rawAddr = url.searchParams.get("address") || "";
    const parsed = parseElysiumAddress(rawAddr);
    if (parsed.kind !== "node") {
      return html("Private Container", renderDnisSiteBody(null, null, rawAddr, { developerMode }));
    }
    const store = getContainersStore();
    const owned = store.getContainer(parsed.canonicalAddress);
    const ownerToken = owned ? owned.roleRecord.recordDigestHex : null;
    const sessionInfo = await openPrivateViewSession(parsed.canonicalAddress, ownerToken);
    return html("Private Desktop", renderOwnerPrivateViewerHtml(parsed.canonicalAddress, sessionInfo, { cspNonce, developerMode }));
  }
  if (url.hostname === "dnis-site") {
    const route = routeFromInternalUrl(url.toString());
    if (route) return Response.redirect(liveRouteUrl(route), 302);
    const raw = url.searchParams.get("address") || "";
    return html("DNIS", renderDnisSiteBody(null, null, raw));
  }
  if (url.hostname === "irc") {
    const notice = ircNotice;
    ircNotice = undefined;
    const label = (url.searchParams.get("label") || "myirc").trim().toLowerCase().replace(/[^a-z0-9-]/g, "") || "myirc";
    const [status, proxyWarning] = await Promise.all([
      ircContainerStatus(),
      detectProxyOrVpn((u) => session.fromPartition("persist:elysium").resolveProxy(u)),
    ]);
    return html(
      "DNIS IRC",
      renderIrcWizardBody(status, {
        label,
        actionToken: dnisActionGuard.token(),
        hostPlatform: process.platform,
        cspNonce,
        runner: daemonRunner.getSnapshot("irc"),
        proxyWarning,
        notice,
      }),
    );
  }
  if (url.hostname === "dnis-action") {
    const op = url.searchParams.get("op") || "";
    const target = "elysium://dnis";
    const decision = dnisActionGuard.authorize(url.searchParams.get("token"), {
      method: request?.method,
      referrer: request?.referrer,
      headers: request?.headers,
    });
    if (!decision.allowed) {
      if (decision.needsPrompt && tabId) {
        dnisPendingExternalPrompts.set(tabId, {
          origin: decision.requestingOrigin || "external website",
          op: op || "unknown",
          url: stripExternalConfirmed(url.toString()),
        });
      } else {
        dnisNotice = {
          ok: false,
          text: "DNIS action refused: it must be started with a button on this DNIS page. Nothing was changed.",
        };
      }
      return Response.redirect(target, 302);
    }
    const executeDnisOp = (actionUrl: URL): void => {
      const actionOp = actionUrl.searchParams.get("op") || "";
      if (actionOp === "assign-role") {
        const addr = actionUrl.searchParams.get("address") || dnis.getOnboarding()?.step3.distributedId || "";
        const roleRaw = actionUrl.searchParams.get("role") === "irc-forum" ? "irc-forum" : "linux-kernel";
        const modeRaw = roleRaw === "irc-forum"
          ? "irc-forum"
          : actionUrl.searchParams.get("mode") === "private-desktop"
            ? "private-desktop"
            : "web-server";
        const visRaw = modeRaw === "private-desktop" || actionUrl.searchParams.get("visibility") === "private" ? "private" : "public";
        const disc = actionUrl.searchParams.get("discoverable") === "yes";
        const saved = getContainersStore().assignContainerRole({
          address: addr,
          role: roleRaw,
          mode: modeRaw,
          visibility: visRaw,
          discoverable: disc,
        });
        dnisNotice = { ok: true, text: "Container role signed and autosaved: " + saved.role + "/" + saved.mode + " at " + saved.canonicalAddress };
        return;
      }
      if (actionOp === "run-daemon" || actionOp === "confirm-daemon" || actionOp === "irc-run-daemon" || actionOp === "irc-confirm-daemon" || actionOp === "discoverability") {
        // Handled asynchronously right below.
      } else if (actionOp === "onboard") {
        const tierRaw = Number(actionUrl.searchParams.get("tier") || "250");
        const tierMb = (tierRaw === 150 || tierRaw === 500 ? tierRaw : 250) as 150 | 250 | 500;
        const flavor = (actionUrl.searchParams.get("flavor") || "alpine") as OnboardingFlavorAlias;
        const label = actionUrl.searchParams.get("label") || "";
        if (dnis.getOnboarding() && actionUrl.searchParams.get("confirmed") !== "1") {
          dnisPendingConfirmation = { op: "onboard", label, tierMb, flavor };
          return;
        }
        dnisPendingConfirmation = undefined;
        const summary = dnis.runOnboarding({ label, tierMb, flavor });
        dnisNotice = {
          ok: true,
          text:
            "Parameters prepared — not yet built on device: " +
            summary.step3.distributedId +
            ". Run the Wizard Complete Script at the bottom of this page in your terminal to install, build and start the local container.",
        };
      } else if (actionOp === "reset") {
        if (dnis.getOnboarding() && actionUrl.searchParams.get("confirmed") !== "1") {
          dnisPendingConfirmation = { op: "reset" };
          return;
        }
        dnisPendingConfirmation = undefined;
        dnis.load({ version: 1, daemonEnabled: false, sites: [] });
        dnisNotice = { ok: true, text: "DNIS identity and onboarding state reset." };
      } else if (actionOp === "cancel-confirm") {
        dnisPendingConfirmation = undefined;
      } else if (actionOp === "module") {
        // INT-GUI2: user checkmark for one Connect-gate module (persisted), same as Android/iOS action=module.
        const idx = Number(actionUrl.searchParams.get("m") || "0");
        const res = setModuleCheck(idx, actionUrl.searchParams.get("checked") !== "0");
        if (!res.ok) dnisNotice = { ok: false, text: res.error || "Unknown module number; nothing was changed." };
      } else if (actionOp === "connect") {
        // INT-GUI2: Connect unlocks only when every module is checkmarked (Android/iOS parity).
        if (!dnis.getOnboarding()) {
          dnisNotice = { ok: false, text: "Register a cryptographic DNIS name first (Step 3) so the container parameters can be prepared." };
        } else if (!allModulesChecked()) {
          dnisNotice = { ok: false, text: "Check off every module first. Connect unlocks only when all modules are checkmarked." };
        } else {
          setConnectStatusNote("All modules go — the Wizard Complete Script is highlighted below. Copy it, paste it into your terminal, then clear your clipboard.");
          dnisNotice = { ok: true, text: "All Modules Go — Connect: the Wizard Complete Script is shown at the bottom of this page." };
          redirectTarget = "elysium://dnis#dnis-wizard-complete";
        }
      } else if (actionOp === "approve-external") {
        const pending = tabId ? dnisPendingExternalPrompts.get(tabId) : undefined;
        if (tabId) dnisPendingExternalPrompts.delete(tabId);
        if (pending && !isDnisExportUrl(pending.url)) {
          executeDnisOp(new URL(stripExternalConfirmed(pending.url)));
        }
      } else if (actionOp === "deny-external") {
        if (tabId) dnisPendingExternalPrompts.delete(tabId);
        dnisNotice = { ok: true, text: "External website DNIS action request cancelled." };
      }
    };
    let redirectTarget = target;
    try {
      executeDnisOp(url);
    } catch (error) {
      dnisNotice = { ok: false, text: error instanceof Error ? error.message : "DNIS action failed" };
    }
    if (op === "run-daemon") {
      const done = dnis.getOnboarding();
      const snap = await daemonRunner.startDaemon("dnis", {
        label: done?.label,
        distributedId: done?.step3.distributedId,
      });
      dnisNotice = snap.healthy
        ? { ok: true, text: "DNIS daemon is running and verified healthy on 127.0.0.1:17777/health (200 OK)." }
        : snap.state === "error"
          ? { ok: false, text: snap.error || "Failed to start DNIS daemon." }
          : { ok: true, text: "Starting/installing DNIS daemon automatically — live progress log and /health polling active below." };
    } else if (op === "confirm-daemon") {
      const h = await daemonRunner.confirmDaemon("dnis");
      dnisNotice = h.ok
        ? { ok: true, text: "Confirmed: DNIS daemon answered HTTP 200 OK at http://127.0.0.1:17777/health." }
        : { ok: false, text: "DNIS daemon not confirmed: " + (h.error || "127.0.0.1:17777 unreachable") };
    } else if (op === "irc-run-daemon") {
      const label = (url.searchParams.get("label") || "myirc").trim().toLowerCase().replace(/[^a-z0-9-]/g, "") || "myirc";
      redirectTarget = "elysium://irc?label=" + encodeURIComponent(label);
      const snap = await daemonRunner.startDaemon("irc", { label });
      ircNotice = snap.healthy
        ? { ok: true, text: "IRC container daemon is running and verified healthy on 127.0.0.1:17780/health (200 OK)." }
        : snap.state === "error"
          ? { ok: false, text: snap.error || "Failed to start IRC daemon." }
          : { ok: true, text: "Starting/installing isolated BusyBox IRC container automatically — live progress log and /health polling active below." };
    } else if (op === "irc-confirm-daemon") {
      const label = (url.searchParams.get("label") || "myirc").trim().toLowerCase().replace(/[^a-z0-9-]/g, "") || "myirc";
      redirectTarget = "elysium://irc?label=" + encodeURIComponent(label);
      const h = await daemonRunner.confirmDaemon("irc");
      ircNotice = h.ok
        ? { ok: true, text: "Confirmed: IRC container daemon answered HTTP 200 OK at http://127.0.0.1:17780/health." }
        : { ok: false, text: "IRC daemon not confirmed: " + (h.error || "127.0.0.1:17780 unreachable") };
    } else if (op === "discoverability") {
      const result = await setDiscoverability(url.searchParams.get("approved") === "1");
      dnisNotice = { ok: result.ok, text: result.message };
    }
    persistDnis();
    publishSoon();
    return Response.redirect(redirectTarget, 302);
  }
  return null;
}

/**
 * elysium://dnis-export?kind=private|public|script|install-sh|install-ps1|irc-install-sh|irc-install-ps1
 */
function handleDnisExport(url: URL, request?: Request): Response {
  const decision = dnisActionGuard.authorizeReadOnly(url.searchParams.get("token"), {
    method: request?.method,
    referrer: request?.referrer,
    headers: request?.headers,
  });
  const kind = url.searchParams.get("kind") || "";
  const done = dnis.getOnboarding();
  if (!decision.allowed) {
    dnisNotice = { ok: false, text: "DNIS export refused: it must be started with an Export button on this page." };
    return Response.redirect(kind.startsWith("irc-") ? "elysium://irc" : "elysium://dnis", 302);
  }
  if (kind === "install-sh" || kind === "install-ps1" || kind === "irc-install-sh" || kind === "irc-install-ps1") {
    const label = (url.searchParams.get("label") || done?.label || (kind.startsWith("irc-") ? "myirc" : "mynode")).trim().toLowerCase().replace(/[^a-z0-9-]/g, "") || "mynode";
    const body =
      kind === "install-sh"
        ? generateDnisInstallSh({ label, distributedId: done?.step3.distributedId })
        : kind === "install-ps1"
          ? generateDnisInstallPs1({ label, distributedId: done?.step3.distributedId })
          : kind === "irc-install-sh"
            ? generateIrcInstallSh({ label })
            : generateIrcInstallPs1({ label });
    const filename =
      kind === "install-sh" ? "install-dnis.sh" : kind === "install-ps1" ? "install-dnis.ps1" : kind === "irc-install-sh" ? "install-irc.sh" : "install-irc.ps1";
    return new Response(body, {
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "content-disposition": `attachment; filename="${filename}"`,
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      },
    });
  }
  if (!done) {
    dnisNotice = { ok: false, text: "Nothing to export yet: register a DNIS name first." };
    return Response.redirect("elysium://dnis", 302);
  }
  const file = dnisExportFile(buildDnisWizardBundle(done, process.platform), kind, url.searchParams.get("platform"));
  if (!file) return new Response("unknown export", { status: 404 });
  return new Response(file.body, {
    headers: {
      "content-type": file.contentType,
      "content-disposition": `attachment; filename="${file.filename.replace(/[^A-Za-z0-9._-]/g, "_")}"`,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  });
}

function publishSoon(): void {
  setTimeout(() => publish(), 0);
}
let idleSpider: IdleSpider | null = null;

function settingsPath(): string {
  return join(app.getPath("userData"), "settings.json");
}

function persistSettings(): void {
  try {
    writeFileSync(settingsPath(), JSON.stringify({ theme: currentTheme, developerMode, searchProxy }, null, 2));
  } catch {}
}

function loadSettings(): void {
  try {
    const f = settingsPath();
    if (existsSync(f)) {
      const parsed = JSON.parse(readFileSync(f, "utf8")) as { theme?: string; developerMode?: boolean; searchProxy?: string };
      currentTheme = parsed.theme === "light" ? "light" : "dark";
      developerMode = Boolean(parsed.developerMode);
      searchProxy = typeof parsed.searchProxy === "string" ? parsed.searchProxy : "";
      if (searchProxy) {
        try { configureSearchProxy(searchProxy); } catch { searchProxy = ""; }
      }
      return;
    }
    const legacy = join(app.getPath("userData"), "theme.txt");
    if (existsSync(legacy) && readFileSync(legacy, "utf8").trim() === "light") currentTheme = "light";
  } catch {}
}

function setAppTheme(mode: string): "dark" | "light" {
  currentTheme = mode === "light" ? "light" : "dark";
  try { writeFileSync(join(app.getPath("userData"), "theme.txt"), currentTheme); } catch {}
  persistSettings();
  if (win) win.setBackgroundColor(currentTheme === "dark" ? "#121316" : "#ffffff");
  for (const t of tabs) {
    if (t.url.startsWith("elysium:")) void t.view.webContents.loadURL(t.url);
  }
  publish();
  return currentTheme;
}

function setDeveloperMode(enabled: boolean): boolean {
  developerMode = Boolean(enabled);
  persistSettings();
  for (const t of tabs) {
    if (t.url.startsWith("elysium:")) void t.view.webContents.loadURL(t.url);
  }
  publish();
  return developerMode;
}

function setSearchProxySetting(raw: string): { ok: boolean; proxy: string; error?: string } {
  const trimmed = (raw || "").trim();
  try {
    const next = configureSearchProxy(trimmed || null);
    searchProxy = next || "";
    persistSettings();
    publish();
    return { ok: true, proxy: searchProxy };
  } catch (err) {
    return { ok: false, proxy: searchProxy, error: err instanceof Error ? err.message : "Invalid proxy URL" };
  }
}
let chromeOverlay = 0;

function vaultPath(): string {
  return join(app.getPath("userData"), "password-vault.bin");
}

function persistVault(): void {
  const bytes = passwordVault.bytes();
  if (bytes) writeFileSync(vaultPath(), bytes);
}

function chromeHeight(): number {
  return CHROME_HEIGHT + (vaultPanelOpen ? VAULT_PANEL_HEIGHT : 0) + chromeOverlay;
}

function deriveWithWasm(password: string, siteUrl: string): string {
  if (!vaultWasm) throw new Error("vault derivation module is not loaded");
  return vaultWasm.derive(password, siteUrl);
}

export function pqcStatus() {
  return {
    keyring: keyringStatus(keyring),
    proxyPort: proxy?.port ?? null,
    origins: proxy?.status() ?? [],
  };
}

const history: Array<{ url: string; title: string; at: string }> = [];
const bookmarks: Array<{ url: string; title: string }> = [];

function resourcePath(...parts: string[]): string {
  const candidates = [
    join(__dirname, "..", "renderer", ...parts),
    join(__dirname, "..", "..", "resources", ...parts),
    join(app.getAppPath(), "resources", ...parts),
  ];
  return candidates.find((p) => existsSync(p)) || candidates[0];
}

function layout(): void {
  if (!win) return;
  const [width, height] = win.getContentSize();
  const tab = tabs.find((t) => t.id === activeId);
  if (tab) tab.view.setBounds({ x: 0, y: chromeHeight(), width, height: Math.max(0, height - chromeHeight()) });
}

function currentLock() {
  const tab = tabs.find((t) => t.id === activeId);
  const url = tab?.url || "";
  if (url.startsWith("elysium://dnis-site")) {
    const route = routeFromInternalUrl(url);
    if (route) return dnis.padlockFor(route);
    return { lock: "red", dnis: true, title: "Invalid DNIS distributed address", badge: "DNIS ZK-TLS · RED", checks: {} };
  }
  if (!url.startsWith("https://")) return { lock: "none" };
  let host = "";
  try {
    host = new URL(url).hostname;
  } catch {
    return { lock: "none" };
  }
  const bound = proxy?.status().find((item) => item.host === host);
  if (!bound) {
    return lockInspection({ host, fingerprint: "", tlsVersion: "", state: "ACTIVE", mode: "UNIDIRECTIONAL" });
  }
  return bound.lock;
}

function state() {
  const tab = tabs.find((t) => t.id === activeId);
  return {
    tabs: tabs.map((t) => ({ id: t.id, title: t.title, url: t.url, private: t.private })),
    activeId,
    url: tab?.url || "elysium://newtab",
    theme: currentTheme,
    searching: Boolean(tab?.searchLoading),
    canGoBack: tab?.view.webContents.canGoBack() || false,
    canGoForward: tab?.view.webContents.canGoForward() || false,
    shield: shield.snapshot(),
    dnsMode: dns.mode,
    lock: currentLock(),
  };
}

function publish(): void {
  win?.webContents.send("browser:state", state());
}

const dnisExportDialogSessions = new WeakSet<Electron.Session>();

function attachDnisExportSaveDialog(ses: Electron.Session): void {
  if (dnisExportDialogSessions.has(ses)) return;
  dnisExportDialogSessions.add(ses);
  // DNIS exports (private key, public key, Wizard Complete Script) always ask where to save.
  ses.on("will-download", (_event, item) => {
    if (!isDnisExportUrl(item.getURL())) return;
    item.setSaveDialogOptions({
      title: "Save DNIS file",
      defaultPath: join(app.getPath("downloads"), item.getFilename()),
      buttonLabel: "Save",
    });
  });
}

/** PQC cookie proxy + local CA verification + Shield (+ DNIS export Save dialog) for a browsing session. */
async function hardenBrowsingSession(ses: Electron.Session): Promise<void> {
  if (!proxy) return;
  await ses.setProxy({ proxyRules: "https=127.0.0.1:" + proxy.port, proxyBypassRules: "<-loopback>" });
  ses.setCertificateVerifyProc((request, callback) => {
    const issuer = request.certificate.issuerName || "";
    callback(issuer.includes("ElysiumX2 Local Keyring CA") ? 0 : -3);
  });
  attachShield(ses);
}

function attachShield(ses: Electron.Session): void {
  attachDnisExportSaveDialog(ses);
  ses.webRequest.onBeforeRequest((details, callback) => {
    // T11: embedded content (images, frames, fetch/XHR, ...) can never reach DNIS actions.
    if ((isDnisActionUrl(details.url) || isDnisExportUrl(details.url)) && details.resourceType !== "mainFrame") {
      callback({ cancel: true });
      return;
    }
    const cleaned = shield.stripTracking(details.url);
    const page = tabs.find((t) => t.id === activeId)?.url;
    let pageHost = "";
    try {
      pageHost = page ? new URL(page).hostname : "";
    } catch {
      pageHost = "";
    }
    const decision = shield.filterRequest(cleaned, pageHost);
    if (decision.blocked) {
      callback({ cancel: true });
      publish();
      return;
    }
    if (cleaned !== details.url) callback({ redirectURL: cleaned });
    else callback({});
  });
  ses.webRequest.onBeforeSendHeaders((details, callback) => {
    const page = tabs.find((t) => t.id === activeId)?.url;
    callback({ requestHeaders: shield.sanitizeHeaders(details.requestHeaders as Record<string, string>, details.url, page) });
  });
}

async function handleElysiumRequest(request: Request, isPrivate = false): Promise<Response> {
  const url = new URL(request.url);
  if (url.hostname === "dnis-status") {
    const svc = url.searchParams.get("service") === "irc" ? "irc" : "dnis";
    return new Response(JSON.stringify(daemonRunner.getSnapshot(svc)), {
      headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
    });
  }
  if (url.hostname === "dnis-export") {
    const exportResponse = handleDnisExport(url, request);
    if (exportResponse) return exportResponse;
  }
  if (url.pathname.startsWith("/api/private-view/")) {
    const restPath = url.pathname;
    const isStream = restPath.endsWith("/stream");
    const isInput = restPath.endsWith("/input");
    if (isStream || isInput) {
      const m = /^\/api\/private-view\/([^/]+)\/(stream|input)$/.exec(restPath);
      const addr = m ? decodeURIComponent(m[1]!) : "";
      const owned = getContainersStore().getContainer(addr);
      const headers: Record<string, string> = {};
      if (owned) headers["x-elysium-owner-token"] = owned.roleRecord.recordDigestHex;
      if (isInput) headers["content-type"] = "application/json";
      const bodyText = isInput ? await request.text() : undefined;
      return fetch(DNIS_GATEWAY_ORIGIN + restPath, {
        method: isInput ? "POST" : "GET",
        headers,
        body: bodyText,
      });
    }
  }
  const parsedElysium = parseElysiumAddress(request.url);
  if (parsedElysium.kind === "node") {
    const owned = getContainersStore().getContainer(parsedElysium.canonicalAddress);
    if (owned && owned.mode === "private-desktop") {
      return Response.redirect("elysium://private-view?address=" + encodeURIComponent(parsedElysium.canonicalAddress), 302);
    }
    const rest = (parsedElysium.path === "/" ? "" : parsedElysium.path) + parsedElysium.query + parsedElysium.fragment;
    return serveLiveDnis({
      scheme: parsedElysium.plane === "irc" ? "elysium-irc" : "dnis",
      canonical: parsedElysium.canonicalAddress,
      rest,
    });
  }
  if (parsedElysium.kind === "blocked") {
    return new Response(shell("DNIS", renderDnisSiteBody(null, null, request.url, { developerMode }), currentTheme, { developerMode, searchProxy }), {
      status: 400,
      headers: { "content-type": "text/html; charset=utf-8", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" },
    });
  }
  if (url.hostname === "dnis" || url.hostname === "dnis-site" || url.hostname === "dnis-action" || url.hostname === "irc" || url.hostname === "private-view") {
    const cspNonce = randomBytes(16).toString("base64url");
    const dnisResponse = await handleDnisPage(url, currentTheme, request, cspNonce, tabForProtocolRequest(request, url)?.id);
    if (dnisResponse) return dnisResponse;
  }
  if (url.hostname === "assets") {
    const rel = url.pathname.replace(/^\//, "");
    const file = join(__dirname, "..", "renderer", rel);
    if (!existsSync(file)) return new Response("missing", { status: 404 });
    const body = readFileSync(file);
    const type = file.endsWith(".svg") ? "image/svg+xml" : file.endsWith(".png") ? "image/png" : "application/octet-stream";
    return new Response(body, { headers: { "content-type": type } });
  }
  if (url.hostname === "theme") {
    setAppTheme(url.searchParams.get("mode") || "dark");
    return Response.redirect("elysium://newtab", 302);
  }
  if (url.hostname === "set-devmode") {
    setDeveloperMode(url.searchParams.get("enabled") === "1");
    return Response.redirect("elysium://privacy?saved=1", 302);
  }
  if (url.hostname === "set-proxy") {
    const result = setSearchProxySetting(url.searchParams.get("proxy") || "");
    if (!result.ok) {
      return Response.redirect("elysium://privacy?error=" + encodeURIComponent(result.error || "Invalid proxy"), 302);
    }
    return Response.redirect("elysium://privacy?saved=1", 302);
  }
  if (url.hostname === "go") {
    const rawTarget = url.searchParams.get("url") || "";
    const q = url.searchParams.get("q") || "";
    const cleaned = sanitizeCrawlUrl(stripClickTrackers(unwrapRedirectUrl(rawTarget)));
    if (!cleaned || !/^https?:\/\//i.test(cleaned)) {
      return Response.redirect("elysium://newtab", 302);
    }
    recordClickFeedback(cleaned, q, { privateMode: isPrivate });
    const safe = cleaned.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
    return new Response(
      `<!doctype html><html><head><meta charset="utf-8"/><meta name="referrer" content="no-referrer"/><meta http-equiv="refresh" content="0;url=${safe}"/><script>location.replace(${JSON.stringify(cleaned)});</script></head><body></body></html>`,
      { headers: { "content-type": "text/html; charset=utf-8", "referrer-policy": "no-referrer" } },
    );
  }
  if (url.hostname === "complete") {
    const body = await renderInternalPage(url, shield, dns, pqcStatus(), currentTheme);
    return new Response(body, { headers: { "content-type": "application/json; charset=utf-8" } });
  }
  if (url.hostname === "search") {
    const q = url.searchParams.get("q") || "";
    const classified = resolveDnisRoute(q) ? { kind: "navigate" } : classifyAddress(q);
    if (classified.kind === "navigate") {
      const target = normalize(q);
      const safe = target.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
      return new Response(
        `<!doctype html><html><head><meta charset="utf-8"/><meta http-equiv="refresh" content="0;url=${safe}"/><script>location.replace(${JSON.stringify(target)});</script></head><body></body></html>`,
        { headers: { "content-type": "text/html; charset=utf-8" } },
      );
    }
  }
  const html = await renderInternalPage(url, shield, dns, pqcStatus(), currentTheme, isPrivate, { developerMode, searchProxy });
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  });
}

async function handleDnisSchemeRequest(request: Request): Promise<Response> {
  const route = resolveDnisRoute(request.url);
  if (route) return serveLiveDnis(route, request);
  return new Response(shell("DNIS", renderDnisSiteBody(null, null, request.url), currentTheme, { developerMode, searchProxy }), {
    headers: { "content-type": "text/html; charset=utf-8", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" },
  });
}

function registerElysiumProtocol(ses: Electron.Session, isPrivate = false): void {
  if (!ses.protocol.isProtocolHandled("elysium")) {
    ses.protocol.handle("elysium", (request) => handleElysiumRequest(request, isPrivate));
  }
  if (!ses.protocol.isProtocolHandled("dnis")) {
    ses.protocol.handle("dnis", (request) => handleDnisSchemeRequest(request));
  }
  if (!ses.protocol.isProtocolHandled("elysium-irc")) {
    ses.protocol.handle("elysium-irc", (request) => handleDnisSchemeRequest(request));
  }
}

function createTab(url = "elysium://newtab", isPrivate = false): Tab {
  const partition = isPrivate ? `private-${Date.now()}` : "persist:elysium";
  const ses = session.fromPartition(partition);
  registerElysiumProtocol(ses, isPrivate);
  if (isPrivate) {
    void hardenBrowsingSession(ses);
  }
  const view = new BrowserView({
    webPreferences: {
      sandbox: true,
      contextIsolation: true,
      partition,
    },
  });
  view.setBackgroundColor("#ffffff");
  const tab: Tab = { id: `t${Date.now()}${Math.random().toString(16).slice(2)}`, view, title: "New Tab", url, private: isPrivate };
  tabs.push(tab);
  view.webContents.setWindowOpenHandler(({ url: next }) => {
    // T11: pages cannot open DNIS actions in a new tab/window.
    if (isDnisActionUrl(next) || isDnisExportUrl(next)) return { action: "deny" };
    createTab(next, isPrivate);
    selectTab(tabs[tabs.length - 1].id);
    return { action: "deny" };
  });
  view.webContents.on("page-title-updated", (_e, title) => {
    tab.title = title;
    publish();
  });
  view.webContents.on("page-favicon-updated", (_e, favicons) => {
    tab.favicon = favicons && favicons.length ? favicons[0] : "";
    publish();
  });
  const setSearchLoading = (loading: boolean) => {
    if (Boolean(tab.searchLoading) === loading) return;
    tab.searchLoading = loading;
    publish();
  };
  view.webContents.on("did-start-navigation", (details) => {
    if (!details.isMainFrame || details.isSameDocument) return;
    setSearchLoading(isSearchResultsUrl(details.url));
  });
  const finishSearchLoading = () => {
    if (!view.webContents.isLoadingMainFrame()) setSearchLoading(false);
  };
  view.webContents.on("did-stop-loading", () => setSearchLoading(false));
  view.webContents.on("did-fail-load", (_e, _code, _desc, _url, isMainFrame) => {
    if (isMainFrame) finishSearchLoading();
  });
  view.webContents.on("render-process-gone", () => setSearchLoading(false));
  const syncUrl = (next?: string) => {
    const loaded = next || view.webContents.getURL();
    if (loaded) tab.url = loaded;
    publish();
  };
  view.webContents.on("will-navigate", (event, next) => {
    // T11: internal pages proceed (token-checked); external key export is hard-blocked;
    // visible top-level external website actions open an explicit Allow / Cancel prompt.
    const dnisNavPolicy = classifyExternalDnisNavigation(view.webContents.getURL(), next);
    if (dnisNavPolicy === "block") {
      event.preventDefault();
      return;
    }
    if (dnisNavPolicy === "prompt") {
      event.preventDefault();
      let origin = view.webContents.getURL() || "external website";
      try { origin = new URL(origin).origin; } catch {}
      let op = "unknown";
      try { op = new URL(next).searchParams.get("op") || "unknown"; } catch {}
      dnisPendingExternalPrompts.set(tab.id, { origin, op, url: stripExternalConfirmed(next) });
      const promptPage = "elysium://dnis?promptTab=" + encodeURIComponent(tab.id);
      tab.url = promptPage;
      void view.webContents.loadURL(promptPage);
      publish();
      return;
    }
    const dnisNext = resolveDnisRoute(next);
    if (dnisNext) {
      event.preventDefault();
      tab.url = dnisNext.internalUrl;
      void view.webContents.loadURL(dnisNext.internalUrl);
      publish();
      return;
    }
    if (next.startsWith("elysium://search")) {
      try {
        const q = new URL(next).searchParams.get("q") || "";
        const classified = classifyAddress(q);
        if (classified.kind === "navigate") {
          event.preventDefault();
          const target = normalize(q);
          tab.url = target;
          void view.webContents.loadURL(target);
          publish();
        }
      } catch {
        /* ignore malformed search url */
      }
    }
  });
  view.webContents.on("did-navigate", (_e, next) => {
    if (next.startsWith("elysium:")) tab.favicon = "";
    syncUrl(next);
    if (!tab.private) history.push({ url: tab.url, title: tab.title, at: new Date().toISOString() });
  });
  view.webContents.on("did-navigate-in-page", (_e, next) => {
    syncUrl(next);
  });
  view.webContents.on("did-fail-load", (_e, errorCode, _desc, validatedURL, isMainFrame) => {
    if (!isMainFrame) return;
    const fallbackQ = tab.bareFallbackQuery;
    if (fallbackQ && [-105, -102, -109, -118, -106, -2, -7].includes(errorCode) && validatedURL.startsWith("http")) {
      tab.bareFallbackQuery = undefined;
      const searchUrl = "elysium://search?q=" + encodeURIComponent(fallbackQ);
      tab.url = searchUrl;
      void view.webContents.loadURL(searchUrl);
      publish();
    }
  });
  view.webContents.on("did-finish-load", () => {
    syncUrl();
    tab.bareFallbackQuery = undefined;
    if (!tab.private && tab.url.startsWith("https://")) {
      void view.webContents
        .executeJavaScript(
          '({ title: document.title || "", text: (document.body && document.body.innerText ? document.body.innerText : "").slice(0, 1800), links: Array.from(document.querySelectorAll("a[href]")).map(a => a.href).filter(h => /^https?:\/\//.test(h)).slice(0, 20) })',
        )
        .then((page: { title?: string; text?: string; links?: string[] }) => {
          if (page && page.text) {
            getOrganicIndex().indexVisitedPage(tab.url, page.title || tab.title, page.text, page.links || [], { privateMode: tab.private });
          }
        })
        .catch(() => {});
    }
  });
  void view.webContents.loadURL(normalize(url));
  return tab;
}

function selectTab(id: string): void {
  const tab = tabs.find((t) => t.id === id);
  if (!tab || !win) return;
  const current = tabs.find((t) => t.id === activeId);
  if (current) win.removeBrowserView(current.view);
  activeId = id;
  win.addBrowserView(tab.view);
  layout();
  publish();
}

/** "/dnis-irc/<id>/" and "/dnis/<id>/" gateway paths typed in the address bar map to the matching DNIS route. */
function gatewayPathToRoute(input: string): string | null {
  const m = /^\/?(dnis-irc|dnis)\/([^/?#]+)(\/[^#]*)?$/.exec((input || "").trim());
  if (!m) return null;
  const route = resolveDnisRoute((m[1] === "dnis-irc" ? "elysium-irc://" : "dnis://") + decodeURIComponent(m[2]!) + (m[3] || "/"));
  return route ? liveRouteUrl(route) : null;
}

function normalize(input: string): string {
  if (/^elysium:\/\/irc\/?$/i.test((input || "").trim())) return "elysium://irc";
  const gatewayPath = gatewayPathToRoute(input);
  if (gatewayPath) return gatewayPath;
  // Additive DNIS: pure distributed address network IDs never touch clearnet DNS.
  const dnisRoute = resolveDnisRoute(input);
  if (dnisRoute) return liveRouteUrl(dnisRoute);
  const classified = classifyAddress(input);
  if (classified.kind === "blocked") return "";
  if (classified.kind === "home") return "elysium://newtab";
  if (classified.kind === "search") return classified.url;
  if (classified.url.toLowerCase().startsWith("gopher://")) {
    return "elysium://gopher-view?url=" + encodeURIComponent(classified.url);
  }
  try {
    const host = new URL(classified.url).hostname;
    if (host) void dns.lookup(host);
  } catch {
    /* navigation still proceeds */
  }
  return shield.stripTracking(classified.url);
}

function createWindow(): void {
  win = new BrowserWindow({
    width: 1280,
    height: 840,
    title: "ElysiumX²",
    icon: resourcePath("icon.png"),
    backgroundColor: currentTheme === "dark" ? "#121316" : "#ffffff",
    webPreferences: {
      preload: join(__dirname, "..", "preload", "preload.js"),
      contextIsolation: true,
      sandbox: false,
    },
  });
  win.loadFile(join(__dirname, "..", "renderer", "index.html"));
  win.on("resize", layout);
  loadSettings();
  loadDnis();
  const first = createTab("elysium://newtab");
  selectTab(first.id);
}

app.whenReady().then(async () => {
  app.configureHostResolver({
    secureDnsMode: "secure",
    secureDnsServers: dohEndpoints(),
  });
  try {
    app.setAsDefaultProtocolClient("elysium");
    app.setAsDefaultProtocolClient("elysium-irc");
  } catch {}
  void getContainersStore().autoRestartAssignedContainers({
    startContainer: async () => {
      const h = await checkDaemonHealth("dnis");
      return { ok: h.ok, error: h.ok ? undefined : h.error || "Local DNIS gateway offline" };
    },
  });
  protocol.handle("elysium", (request) => handleElysiumRequest(request));
  registerElysiumProtocol(session.fromPartition("persist:elysium"));
  registerElysiumProtocol(session.defaultSession);

  proxy = await startCookieProxy({
    dir: join(app.getPath("userData"), "pqc"),
    keyring,
    rejectUnauthorized: true,
    cacheFile: join(app.getPath("userData"), "pqc", "anchors.json"),
  });
  const proxyRules = `https=127.0.0.1:${proxy.port}`;
  for (const ses of [session.fromPartition("persist:elysium"), session.defaultSession]) {
    await ses.setProxy({ proxyRules, proxyBypassRules: "<-loopback>" });
    ses.setCertificateVerifyProc((request, callback) => {
      const issuer = request.certificate.issuerName || "";
      callback(issuer.includes("ElysiumX2 Local Keyring CA") ? 0 : -3);
    });
    attachShield(ses);
  }
  const wasmCandidates = [
    join(__dirname, "..", "..", "resources", "elysium-vault.wasm"),
    join(app.getAppPath(), "resources", "elysium-vault.wasm"),
    join(process.resourcesPath, "resources", "elysium-vault.wasm"),
    join(process.resourcesPath, "elysium-vault.wasm"),
    join(__dirname, "..", "..", "..", "packages", "password-vault", "wasm", "elysium-vault.wasm"),
  ];
  const wasmFile = wasmCandidates.find((candidate) => existsSync(candidate));
  if (!wasmFile) throw new Error("elysium-vault.wasm is missing");
  vaultWasm = await loadVaultWasm(wasmFile);
  if (existsSync(vaultPath())) passwordVault.load(readFileSync(vaultPath()));
  configureOrganicIndexPath(join(app.getPath("userData"), "organic-index.json"));
  setPredictiveHistoryProvider(() => history.map((h) => ({ url: h.url, title: h.title })));
  getSearchEngine();
  void maintainIndex({ online: true });
  setInterval(() => {
    void maintainIndex({ online: true });
  }, 15 * 60 * 1000);
  idleSpider = new IdleSpider({
    isPrivate: () => Boolean(tabs.find((t) => t.id === activeId)?.private),
  });
  idleSpider.start();
  createWindow();
  const argvUrl = process.argv.find((a) => /^(elysium|elysium-irc):\/\//i.test(a)) || pendingDeepLinkUrl;
  if (argvUrl) {
    pendingDeepLinkUrl = undefined;
    openExternalProtocolUrl(argvUrl);
  }
});

app.on("before-quit", () => { daemonRunner.dispose(); });
app.on("before-quit", () => {
  idleSpider?.stop();
});

function openExternalProtocolUrl(rawUrl: string): void {
  const parsed = parseElysiumAddress(rawUrl);
  if (parsed.kind !== "node" && parsed.kind !== "internal-page") return;
  if (!win) {
    pendingDeepLinkUrl = rawUrl;
    return;
  }
  const tab = createTab(rawUrl);
  selectTab(tab.id);
  if (win.isMinimized()) win.restore();
  win.focus();
}

app.on("open-url", (event, rawUrl) => {
  event.preventDefault();
  openExternalProtocolUrl(rawUrl);
});

app.on("second-instance", (_event, argv) => {
  const match = argv.find((a) => /^(elysium|elysium-irc):\/\//i.test(a));
  if (match) openExternalProtocolUrl(match);
  else if (win) {
    if (win.isMinimized()) win.restore();
    win.focus();
  }
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});

ipcMain.handle("browser:state", () => state());
ipcMain.handle("nav:go", (_e, url: string) => {
  const tab = tabs.find((t) => t.id === activeId);
  if (!tab) return;
  const trimmed = (url || "").trim();
  const isBareDomain = !trimmed.includes("://") && !trimmed.includes(" ") && trimmed.includes(".");
  const next = normalize(trimmed);
  if (!next) return;
  tab.bareFallbackQuery = isBareDomain && next.startsWith("https://") ? trimmed : undefined;
  tab.url = next;
  void tab.view.webContents.loadURL(next);
  publish();
});
ipcMain.handle("nav:back", () => tabs.find((t) => t.id === activeId)?.view.webContents.goBack());
ipcMain.handle("nav:forward", () => tabs.find((t) => t.id === activeId)?.view.webContents.goForward());
ipcMain.handle("nav:reload", () => tabs.find((t) => t.id === activeId)?.view.webContents.reload());
ipcMain.handle("tab:new", (_e, url?: string) => {
  const tab = createTab(url || "elysium://newtab");
  selectTab(tab.id);
});
ipcMain.handle("tab:newPrivate", (_e, url?: string) => {
  const tab = createTab(url || "elysium://newtab", true);
  selectTab(tab.id);
});
ipcMain.handle("tab:close", (_e, id: string) => {
  const idx = tabs.findIndex((t) => t.id === id);
  if (idx < 0 || !win) return;
  const [tab] = tabs.splice(idx, 1);
  win.removeBrowserView(tab.view);
  tab.view.webContents.close();
  if (!tabs.length) {
    const fresh = createTab();
    selectTab(fresh.id);
  } else if (activeId === id) {
    selectTab(tabs[Math.max(0, idx - 1)].id);
  } else publish();
});
ipcMain.handle("tab:select", (_e, id: string) => selectTab(id));
ipcMain.handle("search:complete", (_e, prefix: string) => getSearchEngine().autocomplete(prefix));
ipcMain.handle("search:predict", (_e, prefix: string) => {
  // 100% local predictive text: no network, no keystroke persistence. Private tabs never record queries.
  const tab = tabs.find((t) => t.id === activeId);
  const started = performance.now();
  const predictions = predictOmnibox(String(prefix || ""), { limit: 8, privateMode: Boolean(tab?.private) });
  return { predictions, privateMode: Boolean(tab?.private), elapsedMs: performance.now() - started };
});
ipcMain.handle("shield:state", () => shield.snapshot());
ipcMain.handle("shield:enable", (_e, enabled: boolean) => {
  shield.enabled = enabled;
  publish();
});
ipcMain.handle("shield:site", (_e, host: string, enabled: boolean) => {
  shield.setSiteEnabled(host, enabled);
  publish();
});
ipcMain.handle("dns:lookup", (_e, host: string, mode: string) => dns.lookup(host, mode as "race" | "consensus" | "ad-filter"));
ipcMain.handle("dns:mode", (_e, mode: string) => {
  dns.setMode(mode as "race" | "consensus" | "ad-filter");
  publish();
});
ipcMain.handle("theme:get", () => currentTheme);
ipcMain.handle("theme:set", (_e, mode: string) => setAppTheme(mode));
ipcMain.handle("settings:setDeveloperMode", (_e, enabled: boolean) => setDeveloperMode(enabled));
ipcMain.handle("settings:setSearchProxy", (_e, proxyUrl: string) => setSearchProxySetting(proxyUrl));
ipcMain.handle("vault:panel", (_e, open: boolean) => {
  vaultPanelOpen = open;
  layout();
});
ipcMain.handle("chrome:overlay", (_e, height: number) => {
  chromeOverlay = Math.max(0, Number(height) || 0);
  layout();
});
ipcMain.handle("vault:status", () => {
  const snap = passwordVault.snapshot();
  return { exists: passwordVault.exists(), unlocked: snap.unlocked, entries: snap.entries };
});
ipcMain.handle("vault:create", (_e, master: string) => {
  try {
    passwordVault.create(master);
    persistVault();
    return { ok: true };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : "create failed" };
  }
});
ipcMain.handle("vault:unlock", (_e, master: string) => ({ ok: passwordVault.unlock(master) }));
ipcMain.handle("vault:lock", () => {
  passwordVault.lock();
  return { ok: true };
});
ipcMain.handle("vault:save", (_e, url: string, password: string) => {
  try {
    const entry = passwordVault.saveDerived(url, password, deriveWithWasm);
    persistVault();
    return { ok: true, origin: entry.origin, password: entry.password };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : "save failed" };
  }
});
ipcMain.handle("vault:lookup", (_e, url: string) => {
  try {
    if (passwordVault.locked) return { ok: false, error: "vault is locked" };
    const entry = passwordVault.lookup(url);
    return entry ? { ok: true, origin: entry.origin, password: entry.password } : { ok: false, error: "No entry" };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : "lookup failed" };
  }
});
ipcMain.handle("vault:remove", (_e, url: string) => {
  try {
    passwordVault.remove(url);
    persistVault();
    return { ok: true };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : "delete failed" };
  }
});
ipcMain.handle("vault:autofill", async (_e, url: string) => {
  try {
    if (passwordVault.locked) return { ok: false, error: "vault is locked" };
    const entry = passwordVault.lookup(url);
    if (!entry) return { ok: false, error: "No entry" };
    const tab = tabs.find((item) => item.id === activeId);
    if (!tab) return { ok: false, error: "No active tab" };
    const script = `document.querySelectorAll('input[type=password]').forEach((el)=>{el.value=${JSON.stringify(entry.password)};el.dispatchEvent(new Event('input',{bubbles:true}));el.dispatchEvent(new Event('change',{bubbles:true}));});`;
    await tab.view.webContents.executeJavaScript(script);
    return { ok: true };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : "autofill failed" };
  }
});

void bookmarks;
