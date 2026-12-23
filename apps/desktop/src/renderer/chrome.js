const tabsEl = document.getElementById("tabs");
const omnibox = document.getElementById("omnibox");
const suggest = document.getElementById("suggest");
const siteFaviconEl = document.getElementById("siteFavicon");
const menuDevModeBtn = document.getElementById("menuDevMode");
const menuEngineBtn = document.getElementById("menuEngine");
let developerMode = false;
let lastLockState = null;

function render(state) {
  tabsEl.innerHTML = "";
  for (const tab of state.tabs) {
    const el = document.createElement("div");
    el.className = "tab" + (tab.id === state.activeId ? " active" : "");
    el.innerHTML = `<span>${tab.private ? "Private · " : ""}${escapeHtml(tab.title || tab.url)}</span>`;
    const close = document.createElement("button");
    close.textContent = "×";
    close.setAttribute("aria-label", "Close tab");
    close.onclick = (e) => {
      e.stopPropagation();
      window.elysium.closeTab(tab.id);
    };
    el.appendChild(close);
    el.onclick = () => window.elysium.selectTab(tab.id);
    tabsEl.appendChild(el);
  }
  if (!omniboxEditing) omnibox.value = displayUrl(state.url || "");
  if (state.theme) applyTheme(state.theme);
  if (typeof state.developerMode === "boolean") {
    developerMode = state.developerMode;
    syncDeveloperModeUi();
  }
  renderFavicon(state.favicon || "", state.url || "");
  renderSearchIndicator(Boolean(state.searching));
  lastLockState = state.lock || null;
  renderLock(state.lock);
  if ((state.url || "").startsWith("elysium://vault") && !vaultOpen) toggleVault(true);
}

function syncDeveloperModeUi() {
  if (menuDevModeBtn) {
    menuDevModeBtn.textContent = developerMode ? "Developer Mode: On" : "Developer Mode: Off";
  }
  if (menuEngineBtn) {
    menuEngineBtn.hidden = !developerMode;
  }
}

const searchLogoBtn = document.getElementById("home");
const searchStatusEl = document.getElementById("searchStatus");
function renderSearchIndicator(searching) {
  if (!searchLogoBtn) return;
  const wasSearching = searchLogoBtn.classList.contains("searching");
  if (searching === wasSearching) return;
  searchLogoBtn.classList.toggle("searching", searching);
  searchLogoBtn.setAttribute("aria-busy", searching ? "true" : "false");
  if (searchStatusEl) searchStatusEl.textContent = searching ? "Crawling" : "";
}

function renderFavicon(faviconUrl, currentUrl) {
  if (!siteFaviconEl) return;
  if (faviconUrl && /^https?:\/\//i.test(currentUrl) && /^(https?:|data:image\/)/i.test(faviconUrl)) {
    siteFaviconEl.src = faviconUrl;
    siteFaviconEl.hidden = false;
  } else {
    siteFaviconEl.hidden = true;
    siteFaviconEl.removeAttribute("src");
  }
}

function renderLock(lock) {
  const button = document.getElementById("lock");
  const popover = document.getElementById("lockPopover");
  if (!lock || lock.lock === "none") {
    button.hidden = true;
    button.className = "lock none";
    popover.hidden = true;
    if (typeof menuPanel !== "undefined" && menuPanel.hidden) syncOverlay();
    return;
  }
  button.hidden = false;
  button.className = `lock ${lock.lock}`;
  button.title = lock.title || "Connection security";
  if (lock.dnis) {
    const c = lock.checks || {};
    const pass = (v) => (v ? "pass" : "not verified");
    const daemon = lock.daemonState === "DISABLED" ? "off" : String(lock.daemonState || "").toLowerCase();
    popover.innerHTML = `<strong>${escapeHtml(lock.title)}</strong>
      <p class="lock-badge ${escapeHtml(lock.lock)}">${escapeHtml(badge)}</p>
      <p>${escapeHtml(lock.reason || "")}</p>
      <p>Distributed Address Network ID: ${escapeHtml(lock.distributedId || "")}</p>
      <p>Transport: ${escapeHtml(lock.transport || "")}</p>
      <p>DNIS daemon: ${escapeHtml(daemon)}</p>
      ${developerMode ? `<p>ECDSA P-384 leaf signature: ${pass(c.ecdsaP384Valid)}</p>
      <p>Hybrid ML-DSA-65 / Ed25519 binding: ${pass(c.hybridBindingValid)}</p>
      <p>Dual-matched PCHMessageStart: ${pass(c.dualMatchValid)}</p>
      <p>IC_container pin: ${pass(c.icPinValid)}${lock.icFingerprint ? " · " + escapeHtml(lock.icFingerprint) : ""}</p>
      <p>Validity window: ${pass(c.timeWindowValid)}</p>
      <p>Settled ZK rollup: ${pass(c.zkRollupSettled)}</p>
      <p>Genesis Anchor: ${pass(c.genesisAnchorValid)} · ${escapeHtml(lock.genesisAnchorHex || "")}</p>
      <p>Merkle Genesis Root: ${escapeHtml(lock.merkleGenesisRootHex || "")}</p>
      <p>Certificate fingerprint: ${escapeHtml(lock.fingerprint || "n/a")}</p>` : ""}
      <p><a href="elysium://dnis">DNIS settings &amp; BusyBox onboarding</a></p>`;
    return;
  }
  const warning = lock.warning ? `<p>${escapeHtml(lock.warning)}</p>` : "";
  const link = lock.wrapperRepo ? `<p><a href="${escapeHtml(lock.wrapperRepo)}" target="_blank" rel="noopener noreferrer">${escapeHtml(lock.wrapperRepo)}</a></p>` : "";
  const badge = lock.badge || lock.title || "";
  const plainSummary = lock.endToEnd
    ? "<p>Your connection is verified and post-quantum encrypted end-to-end.</p>"
    : lock.lock === "green"
      ? "<p>Your connection is encrypted with verified HTTPS transport.</p>"
      : lock.lock === "amber"
        ? "<p>Encrypted connection with advisory verification notice.</p>"
        : "<p>Connection verification warning — review before entering sensitive information.</p>";

  if (!developerMode) {
    popover.innerHTML = `<strong>${escapeHtml(lock.title)}</strong>
      <p class="lock-badge ${escapeHtml(lock.lock)}">${escapeHtml(badge)}</p>
      ${plainSummary}
      ${warning}
      ${link}
      <p style="margin-top:8px;opacity:0.8">Enable <strong>Developer Mode</strong> in ⋮ to inspect cryptographic handshake &amp; Cert-Firewall telemetry.</p>`;
    return;
  }

  const suite = lock.suite ? `<p>Active K_sess suite: ${escapeHtml(lock.suite)}</p>` : "";
  const endToEnd = lock.endToEnd ? "<p>Traffic is post-quantum encrypted end-to-end over the wire.</p>" : "";
  const issued = lock.issuedAt ? new Date(lock.issuedAt * 1000).toISOString() : "n/a";
  const expires = lock.expiresAt ? new Date(lock.expiresAt * 1000).toISOString() : "n/a";
  popover.innerHTML = `<strong>${escapeHtml(lock.title)}</strong>
    <p class="lock-badge ${escapeHtml(lock.lock)}">${escapeHtml(badge)}</p>
    <p>Leaf certificate fingerprint (pk_TLS SHA3-256): ${escapeHtml(lock.fingerprint || "")}</p>
    <p>Active layer: ${escapeHtml(lock.layer || "")}</p>
    ${suite}
    <p><strong>Tier 1 · Transport and PQC handshake</strong></p>
    <p>TLS: ${escapeHtml(lock.tlsVersion || "n/a")}</p>
    <p>Algorithm suite: ${escapeHtml(lock.algSuite || "n/a")}</p>
    <p>zk-challenge: ${escapeHtml(lock.zkChallenge || lock.zkPok || "n/a")}</p>
    <p>Protocol: ${escapeHtml(lock.protocolVersion || "n/a")}</p>
    <p>Parent pk_TLS binding: ${escapeHtml(lock.parentBinding || "n/a")}</p>
    <p>Child delegation: ${escapeHtml(lock.childDelegation || "n/a")}</p>
    <p><strong>Tier 2 · Endpoint Cert-Firewall</strong></p>
    <p>Matched IP/port: ${escapeHtml(lock.matchedIp || "n/a")}${lock.matchedPort ? ":" + escapeHtml(String(lock.matchedPort)) : ""}</p>
    <p>ep_sha3: ${escapeHtml(lock.epSha3 || "n/a")}</p>
    <p>Cert-Firewall: ${escapeHtml(lock.certFirewall || "n/a")}</p>
    <p>15-DNS quorum: ${escapeHtml(lock.dnsQuorum || "n/a")}</p>
    <p>DNS anchor: ${escapeHtml(lock.dnsAnchor || "n/a")}${lock.dnsAnchorName ? " (" + escapeHtml(lock.dnsAnchorName) + ")" : ""}</p>
    <p><strong>Tier 3 · IPFS Cybersecurity Lock</strong></p>
    <p>IPFS lock: ${escapeHtml(lock.ipfsLock || "Not Enabled")}</p>
    <p>ipfs_cid: ${escapeHtml(lock.ipfsCid || "n/a")}</p>
    <p>epoch: ${escapeHtml(lock.ipfsEpoch == null ? "n/a" : String(lock.ipfsEpoch))}</p>
    <p>issued_at → expires_at: ${escapeHtml(issued)} → ${escapeHtml(expires)}</p>
    <p>Genesis coherence: ${escapeHtml(lock.genesis || "n/a")}</p>
    <p>Verified gateway: ${escapeHtml(lock.gateway || "n/a")}</p>
    ${endToEnd}${warning}${link}`;
}

let omniboxEditing = false;

function displayUrl(url) {
  if (!url || url.startsWith("elysium://newtab")) return "";
  if (url.startsWith("elysium://search")) {
    try { return new URL(url).searchParams.get("q") || ""; } catch { return url; }
  }
  return url;
}

function setOverlay(height) {
  window.elysium.overlay(height);
}

function syncOverlay() {
  const maxAvail = Math.max(180, window.innerHeight - 64);
  if (!menuPanel.hidden) {
    setOverlay(Math.min(maxAvail, Math.max(200, menuPanel.scrollHeight + 24)));
  } else if (!lockPopover.hidden) {
    setOverlay(Math.min(maxAvail, Math.max(200, lockPopover.scrollHeight + 36)));
  } else if (suggest.style.display === "block") {
    setOverlay(Math.min(maxAvail, Math.max(160, suggest.scrollHeight + 24)));
  } else {
    setOverlay(0);
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

document.getElementById("back").onclick = () => window.elysium.back();
document.getElementById("forward").onclick = () => window.elysium.forward();
document.getElementById("reload").onclick = () => window.elysium.reload();
document.getElementById("reloadPill").onclick = () => window.elysium.reload();
document.getElementById("home").onclick = () => window.elysium.navigate("elysium://newtab");
const menuPanel = document.getElementById("menuPanel");
const lockPopover = document.getElementById("lockPopover");
document.getElementById("menu").onclick = () => {
  menuPanel.hidden = !menuPanel.hidden;
  lockPopover.hidden = true;
  syncOverlay();
};
for (const button of menuPanel.querySelectorAll("button")) {
  button.onclick = async () => {
    menuPanel.hidden = true;
    syncOverlay();
    if (button.dataset.action === "theme") {
      const next = currentTheme === "dark" ? "light" : "dark";
      applyTheme(next);
      await window.elysium.setTheme(next);
    } else if (button.dataset.action === "newPrivate") {
      await window.elysium.newPrivateTab("elysium://newtab");
    } else if (button.dataset.action === "devmode") {
      developerMode = !developerMode;
      syncDeveloperModeUi();
      renderLock(lastLockState);
      await window.elysium.setDeveloperMode(developerMode);
    } else if (button.dataset.go === "elysium://vault") {
      toggleVault(true);
    } else if (button.dataset.go) {
      window.elysium.navigate(button.dataset.go);
    }
  };
}

const vaultPanel = document.getElementById("vaultPanel");
let vaultOpen = false;
let recovered = "";

async function toggleVault(forceOpen) {
  vaultOpen = forceOpen === true ? true : !vaultOpen;
  vaultPanel.hidden = !vaultOpen;
  await window.elysium.vaultPanel(vaultOpen);
  if (vaultOpen) {
    window.elysium.navigate("elysium://vault");
    const state = await window.elysium.state();
    if ((state.url || "").startsWith("http")) document.getElementById("vaultUrl").value = state.url;
    await refreshVault();
  }
}

async function refreshVault(message) {
  const status = await window.elysium.vaultStatus();
  const label = !status.exists ? "No vault yet" : status.unlocked ? "Vault unlocked" : "Vault locked";
  document.getElementById("vaultStatus").textContent = message ? `${label} · ${message}` : label;
  document.getElementById("vaultEntries").textContent = (status.entries || []).map((entry) => entry.origin).join(" · ") || "No saved sites";
}

document.getElementById("vaultCreate").onclick = async () => {
  const result = await window.elysium.vaultCreate(document.getElementById("vaultMaster").value);
  await refreshVault(result.ok ? "created" : result.error);
};
document.getElementById("vaultUnlock").onclick = async () => {
  const result = await window.elysium.vaultUnlock(document.getElementById("vaultMaster").value);
  if (result.ok) {
    recovered = "";
    document.getElementById("vaultResult").textContent = "";
  }
  await refreshVault(result.ok ? "unlocked" : "unlock failed");
};
document.getElementById("vaultLock").onclick = async () => {
  await window.elysium.vaultLock();
  recovered = "";
  document.getElementById("vaultResult").textContent = "";
  await refreshVault("locked");
};
document.getElementById("vaultSave").onclick = async () => {
  const result = await window.elysium.vaultSave(document.getElementById("vaultUrl").value, document.getElementById("vaultPassword").value);
  if (result.ok) {
    recovered = result.password;
    document.getElementById("vaultResult").textContent = result.password;
  }
  await refreshVault(result.ok ? "saved" : result.error);
};
document.getElementById("vaultLookup").onclick = async () => {
  const result = await window.elysium.vaultLookup(document.getElementById("vaultUrl").value);
  if (result.ok) {
    recovered = result.password;
    document.getElementById("vaultResult").textContent = result.password;
  } else {
    recovered = "";
    document.getElementById("vaultResult").textContent = result.error || "Not found";
  }
};
document.getElementById("vaultCopy").onclick = async () => {
  if (recovered && navigator.clipboard) {
    try { await navigator.clipboard.writeText(recovered); } catch {}
  }
};
document.getElementById("vaultAutofill").onclick = async () => {
  const result = await window.elysium.vaultAutofill(document.getElementById("vaultUrl").value);
  await refreshVault(result.ok ? "autofilled" : result.error);
};
document.getElementById("vaultDelete").onclick = async () => {
  const result = await window.elysium.vaultRemove(document.getElementById("vaultUrl").value);
  if (result.ok) {
    recovered = "";
    document.getElementById("vaultResult").textContent = "";
  }
  await refreshVault(result.ok ? "deleted" : result.error);
};
document.getElementById("vaultClose").onclick = () => toggleVault(false);

document.getElementById("lock").onclick = (e) => {
  e.stopPropagation();
  lockPopover.hidden = !lockPopover.hidden;
  menuPanel.hidden = true;
  syncOverlay();
};

document.addEventListener("click", (e) => {
  if (!menuPanel.hidden && !menuPanel.contains(e.target) && e.target.id !== "menu") {
    menuPanel.hidden = true;
    syncOverlay();
  }
  if (!lockPopover.hidden && !lockPopover.contains(e.target) && e.target.id !== "lock") {
    lockPopover.hidden = true;
    syncOverlay();
  }
});

let currentTheme = "dark";
function applyTheme(mode) {
  currentTheme = mode === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", currentTheme);
  const toggleBtn = document.getElementById("themeToggle");
  if (toggleBtn) toggleBtn.textContent = currentTheme === "dark" ? "☀" : "☾";
  const menuTheme = document.getElementById("menuTheme");
  if (menuTheme) menuTheme.textContent = currentTheme === "dark" ? "☀ Light Mode" : "☾ Dark Mode";
}
document.getElementById("themeToggle").onclick = async () => {
  const next = currentTheme === "dark" ? "light" : "dark";
  applyTheme(next);
  await window.elysium.setTheme(next);
};

omnibox.onfocus = () => {
  omniboxEditing = true;
  omnibox.select();
};
omnibox.onblur = () => {
  omniboxEditing = false;
  setTimeout(() => {
    hideSuggest();
  }, 150);
};
// ---- 100%-local real-time predictive text & auto-refining omnibox ----
const ghost = document.getElementById("omniboxGhost");
const ghostTyped = ghost ? ghost.querySelector(".ghost-typed") : null;
const ghostSuffix = ghost ? ghost.querySelector(".ghost-suffix") : null;
let predictItems = [];
let predictActive = -1;
let predictTimer = null;
let predictSeq = 0;
let inlineCompletion = null;

function clearGhost() {
  inlineCompletion = null;
  if (ghostTyped) ghostTyped.textContent = "";
  if (ghostSuffix) ghostSuffix.textContent = "";
}

function hideSuggest() {
  suggest.style.display = "none";
  predictItems = [];
  predictActive = -1;
  omnibox.setAttribute("aria-expanded", "false");
  clearGhost();
  syncOverlay();
}

function renderGhost() {
  if (!ghost || !inlineCompletion) return clearGhost();
  const typed = omnibox.value;
  if (omnibox.selectionStart !== typed.length || omnibox.selectionEnd !== typed.length) {
    ghostTyped.textContent = "";
    ghostSuffix.textContent = "";
    return;
  }
  ghostTyped.textContent = typed;
  ghostSuffix.textContent = inlineCompletion.suffix;
  ghost.scrollLeft = omnibox.scrollLeft;
}

function highlightActive() {
  [...suggest.children].forEach((row, i) => row.classList.toggle("active", i === predictActive));
}

function acceptInline() {
  if (!inlineCompletion || !inlineCompletion.suffix) return false;
  omnibox.value = inlineCompletion.text;
  omnibox.setSelectionRange(omnibox.value.length, omnibox.value.length);
  clearGhost();
  schedulePredict();
  return true;
}

function choosePrediction(item) {
  if (predictTimer) clearTimeout(predictTimer);
  predictSeq++;
  hideSuggest();
  omniboxEditing = false;
  omnibox.value = item.text;
  window.elysium.navigate(item.text);
  omnibox.blur();
}

async function runPredict(seq) {
  const value = omnibox.value;
  const prefix = value.trim();
  if (!prefix) return hideSuggest();
  let predictions = [];
  try {
    if (window.elysium.predict) {
      const res = await window.elysium.predict(value);
      predictions = (res && res.predictions) || [];
    }
  } catch { predictions = []; }
  if (!predictions.length) {
    try {
      const ac = await window.elysium.autocomplete(prefix);
      predictions = [...(ac.completions || []), ...(ac.expansions || [])].map((t) => ({ text: t, inlineSuffix: "", type: "query", score: 0 }));
    } catch { predictions = []; }
  }
  if (seq !== predictSeq || omnibox.value !== value) return;
  if (!predictions.length) return hideSuggest();
  predictItems = predictions.slice(0, 8);
  predictActive = -1;
  const inline = predictItems.find((p) => p.inlineSuffix);
  inlineCompletion = null;
  if (inline) {
    const cmp = inline.type === "url" ? value.replace(/^https?:\/\//i, "") : value;
    if (cmp) inlineCompletion = { suffix: inline.inlineSuffix, text: value + inline.inlineSuffix };
  }
  renderGhost();
  suggest.innerHTML = "";
  predictItems.forEach((item, idx) => {
    const row = document.createElement("div");
    row.className = "sg-row";
    row.setAttribute("role", "option");
    const icon = document.createElement("span");
    icon.className = "sg-icon";
    icon.textContent = item.type === "url" ? "\u2197" : "\u2315";
    const text = document.createElement("span");
    text.className = "sg-text";
    const label = item.type === "url" ? item.text.replace(/^https?:\/\//i, "") : item.text;
    if (label.toLowerCase().startsWith(prefix.toLowerCase())) {
      const b = document.createElement("span");
      b.textContent = label.slice(0, prefix.length);
      const rest = document.createElement("b");
      rest.textContent = label.slice(prefix.length);
      text.appendChild(b);
      text.appendChild(rest);
    } else {
      text.textContent = label;
    }
    row.appendChild(icon);
    row.appendChild(text);
    if (item.sourceDomain && item.type !== "url") {
      const dom = document.createElement("span");
      dom.className = "sg-domain";
      dom.textContent = item.sourceDomain;
      row.appendChild(dom);
    }
    row.onmousedown = (e) => {
      e.preventDefault();
      choosePrediction(item);
    };
    row.onmouseenter = () => {
      predictActive = idx;
      highlightActive();
    };
    suggest.appendChild(row);
  });
  suggest.style.display = "block";
  omnibox.setAttribute("aria-expanded", "true");
  syncOverlay();
}

function schedulePredict() {
  if (predictTimer) clearTimeout(predictTimer);
  const seq = ++predictSeq;
  predictTimer = setTimeout(() => runPredict(seq), 40);
}

omnibox.onkeydown = (e) => {
  const open = suggest.style.display === "block" && predictItems.length > 0;
  if (e.key === "ArrowDown" && open) {
    e.preventDefault();
    predictActive = (predictActive + 1) % predictItems.length;
    highlightActive();
    return;
  }
  if (e.key === "ArrowUp" && open) {
    e.preventDefault();
    predictActive = predictActive <= 0 ? predictItems.length - 1 : predictActive - 1;
    highlightActive();
    return;
  }
  if ((e.key === "Tab" || (e.key === "ArrowRight" && omnibox.selectionStart === omnibox.value.length && omnibox.selectionEnd === omnibox.value.length)) && inlineCompletion && inlineCompletion.suffix) {
    e.preventDefault();
    acceptInline();
    return;
  }
  if (e.key === "Enter") {
    if (predictTimer) clearTimeout(predictTimer);
    predictSeq++;
    const chosen = open && predictActive >= 0 ? predictItems[predictActive] : null;
    hideSuggest();
    omniboxEditing = false;
    if (chosen) {
      omnibox.value = chosen.text;
      window.elysium.navigate(chosen.text);
    } else {
      window.elysium.navigate(omnibox.value);
    }
    omnibox.blur();
  } else if (e.key === "Escape") {
    if (predictTimer) clearTimeout(predictTimer);
    predictSeq++;
    if (suggest.style.display === "block" || inlineCompletion) {
      hideSuggest();
      return;
    }
    omniboxEditing = false;
    omnibox.blur();
  }
};
omnibox.oninput = () => {
  clearGhost();
  schedulePredict();
};
omnibox.addEventListener("scroll", () => {
  if (ghost) ghost.scrollLeft = omnibox.scrollLeft;
});

window.elysium.onState(render);
window.elysium.state().then(render);
