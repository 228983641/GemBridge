let latestData = null;
let currentLang = "zh";
let currentView = "overview";
let auditFilter = "all";
let toastTimer = null;
let pendingConfirmFn = null;
let folderTarget = "workspace";
let fpState = { current: "", parent: "", is_drives: false, dirs: [] };
let obSelectedMode = "power";
let hdImportMode = "auto";
let haTab = "form";
let activeDiffCpId = "";
let discoveredSources = [];
let consecutiveFetchFailures = 0;
let isGatewayOffline = false;

const MAX_OPEN_JOBS = 40;
const MAX_OPEN_AUDIT = 60;
const MAX_PROC_DRAFTS = 30;
const openJobIds = new Set();
const openAuditKeys = new Set();
const procDrafts = new Map();

let pairingState = { code: "", expiresAtMs: 0, timer: null };
let hubPresets = null;
let hubPresetsLoading = false;
let hubPresetsError = "";
const addingPresets = new Set();

let lastSig = {
  ovModes: "", glance: "", oauth: "",
  mounts: "", hub: "", hubPresets: "", procsList: "", jobs: "",
  checkpoints: "", audit: "", obModes: ""
};

try {
  const savedLang = localStorage.getItem("gembridge-lang");
  if (savedLang === "en" || savedLang === "zh") currentLang = savedLang;
  const savedView = localStorage.getItem("gembridge-view");
  if (["overview", "workspace", "hub", "runtime", "activity"].includes(savedView)) currentView = savedView;
} catch (e) {}

function tr() { return I18N[currentLang] || I18N.zh; }

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

function addCappedSet(set, key, maxSize) {
  if (!key) return;
  set.delete(key);
  set.add(key);
  while (set.size > maxSize) {
    const first = set.values().next().value;
    if (first === undefined) break;
    set.delete(first);
  }
}

function pruneSetTo(set, allowedSet, maxSize) {
  for (const k of Array.from(set)) {
    if (!allowedSet.has(k)) set.delete(k);
  }
  while (set.size > maxSize) {
    const first = set.values().next().value;
    if (first === undefined) break;
    set.delete(first);
  }
}

function setCappedMap(map, key, val, maxSize) {
  if (!key) return;
  map.delete(key);
  map.set(key, val);
  while (map.size > maxSize) {
    const first = map.keys().next().value;
    if (first === undefined) break;
    map.delete(first);
  }
}

function pruneMapTo(map, allowedSet, maxSize) {
  for (const k of Array.from(map.keys())) {
    if (!allowedSet.has(k)) map.delete(k);
  }
  while (map.size > maxSize) {
    const first = map.keys().next().value;
    if (first === undefined) break;
    map.delete(first);
  }
}

async function copyText(text) {
  const str = String(text ?? "");
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(str);
      return;
    } catch (e) {}
  }
  const host = document.querySelector("dialog[open]") || document.body;
  const ta = document.createElement("textarea");
  ta.value = str;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-9999px";
  ta.style.left = "-9999px";
  ta.style.opacity = "0";
  host.appendChild(ta);
  try {
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, str.length);
    const ok = document.execCommand("copy");
    if (!ok) throw new Error("Clipboard unavailable");
  } finally {
    ta.remove();
  }
}

function effectiveProfile(d) {
  if (!d) return "standard";
  if (d.security_profile === "power" || d.security_profile === "standard" || d.security_profile === "readonly") {
    return d.security_profile;
  }
  if (d.read_only) return "readonly";
  if (d.allow_shell) return "power";
  return "standard";
}

function normalizeMounts(d) {
  if (!d) return [];
  if (Array.isArray(d.extra_mounts)) {
    return d.extra_mounts.map(m => ({
      alias: String(m.alias || ""),
      path: String(m.path || ""),
      mode: String(m.mode || "rw").toLowerCase() === "ro" ? "ro" : "rw"
    })).filter(m => m.alias && m.path);
  }
  return Object.entries(d.extra_roots || {}).map(([alias, path]) => ({
    alias: String(alias),
    path: String(path),
    mode: "rw"
  }));
}

function normalizeHub(d) {
  const h = (d && (d.mcp_hub || d.hub)) || {};
  const servers = Array.isArray(h.servers) ? h.servers : [];
  const total = typeof h.total_bridged_tools === "number"
    ? h.total_bridged_tools
    : servers.reduce((acc, s) => acc + (s.enabled ? (s.tool_count ?? (s.cached_tools || []).length) : 0), 0);
  return { servers, total_bridged_tools: total };
}

function applyTheme(t, persist) {
  if (t !== "light" && t !== "sage" && t !== "dark") t = "light";
  document.documentElement.dataset.theme = t;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.content = (t === "dark") ? "dark" : "light";
  document.querySelectorAll("[data-theme-btn]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.themeBtn === t));
  });
  if (persist) {
    try { localStorage.setItem("gembridge-theme", t); } catch (e) {}
  }
}

function setLang(lang) {
  currentLang = (lang === "en") ? "en" : "zh";
  try { localStorage.setItem("gembridge-lang", currentLang); } catch (e) {}
  resetSigs();
  applyStaticLabels();
  if (latestData) render(latestData);
  renderHubPresets();
}

function resetSigs() {
  Object.keys(lastSig).forEach(k => { lastSig[k] = ""; });
}

function setView(v) {
  if (!["overview", "workspace", "hub", "runtime", "activity"].includes(v)) v = "overview";
  currentView = v;
  try { localStorage.setItem("gembridge-view", v); } catch (e) {}
  syncVisibleView();
  if (v === "hub" && hubPresets === null && !hubPresetsLoading) {
    loadHubPresets(false);
  }
}

function syncVisibleView() {
  const isSetup = !!(latestData && latestData.setup_required);
  document.getElementById("view-onboarding").hidden = !isSetup;
  ["overview", "workspace", "hub", "runtime", "activity"].forEach(v => {
    const sec = document.getElementById("view-" + v);
    if (sec) sec.hidden = isSetup || (currentView !== v);
  });
  document.querySelectorAll(".nav-btn").forEach(b => {
    if (!isSetup && b.dataset.view === currentView) {
      b.setAttribute("aria-current", "page");
    } else {
      b.removeAttribute("aria-current");
    }
    b.disabled = isSetup;
  });
}

function setText(id, txt) {
  const el = document.getElementById(id);
  if (el) el.textContent = txt;
}

function setConnectionState(offline) {
  isGatewayOffline = !!offline;
  const badge = document.getElementById("rail-offline-badge");
  if (badge) {
    badge.textContent = tr().offlineBadge;
    badge.hidden = !isGatewayOffline;
  }
  const railDot = document.getElementById("rail-dot");
  if (railDot && isGatewayOffline) {
    railDot.className = "dot offline";
  }
}

function applyStaticLabels() {
  const L = tr();
  document.title = L.title;
  document.documentElement.lang = currentLang === "zh" ? "zh-CN" : "en";
  Object.entries(L.nav).forEach(([k, v]) => setText("nav-lbl-" + k, v));
  document.querySelector('[data-theme-btn="light"]').textContent = L.themes.light;
  document.querySelector('[data-theme-btn="sage"]').textContent = L.themes.sage;
  document.querySelector('[data-theme-btn="dark"]').textContent = L.themes.dark;
  document.querySelectorAll("[data-lang-btn]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.langBtn === currentLang));
  });
  setText("rail-lock-note", L.railLock);
  setText("rail-offline-badge", L.offlineBadge);

  // Onboarding
  setText("ob-title", L.obTitle);
  setText("ob-sub", L.obSub);
  setText("ob-s1-title", L.obS1Title);
  setText("ob-s1-desc", L.obS1Desc);
  document.getElementById("ob-ws-input").placeholder = L.obS1Ph;
  setText("ob-browse-btn", L.browse);
  setText("ob-s2-title", L.obS2Title);
  setText("ob-s2-desc", L.obS2Desc);
  setText("ob-submit-btn", L.obSubmit);

  // Overview
  setText("ov-title", L.ovTitle);
  setText("ov-sub", L.ovSub);
  setText("btn-refresh-ov", L.refreshNow);
  setText("pause-title", L.pauseTitle);
  setText("btn-copy-url", L.copyMcp);
  setText("btn-copy-tok-hero", L.copyToken);
  setText("pairing-hint", L.pairHint);
  setText("pairing-active-hint", L.pairActiveHint);
  setText("btn-copy-pair", L.pairCopyBtn);
  renderPairingState();
  setText("guide-summary", L.guideSummary);
  document.getElementById("guide-steps").innerHTML = L.guideSteps.map(s => "<li>" + esc(s) + "</li>").join("");
  setText("btn-copy-snippet", L.connectCopyBtn);
  setText("job-log-title", L.jobLogTitle);
  setText("job-log-copy", L.jobLogCopy);
  setText("job-log-cancel", L.jobLogCancel);
  setText("job-log-close", L.close);
  renderConnectSnippet();
  setText("mode-heading", L.modeHeading);
  setText("mode-sub", L.modeSub);
  setText("mode-live-pill", L.modeLive);
  setText("oauth-heading", L.oauthHeading);
  setText("oauth-sub", L.oauthSub);
  setText("btn-copy-tok-oauth", L.copyToken);
  setText("btn-revoke-all", L.revokeAll);
  setText("revoke-title", L.revokeTitle);
  setText("revoke-desc", L.revokeDesc);
  setText("revoke-cancel", L.cancel);
  setText("revoke-confirm", L.revokeConfirm);

  // Workspace
  setText("ws-title", L.wsTitle);
  setText("ws-sub", L.wsSub);
  setText("ws-primary-sec", L.wsPrimarySec);
  setText("ws-primary-title", L.wsPrimaryTitle);
  setText("ws-primary-desc", L.wsPrimaryDesc);
  setText("ws-browse-btn", L.browse);
  setText("ws-mounts-title", L.wsMountsTitle);
  setText("ws-mounts-desc", L.wsMountsDesc);
  setText("ws-add-mount-btn", L.wsAddMount);
  setText("ws-shield-title", L.wsShieldTitle);
  setText("ws-shield-desc", L.wsShieldDesc);
  setText("ws-broad-title", L.wsBroadTitle);
  setText("ws-broad-desc", L.wsBroadDesc);
  setText("ws-broad-active-msg", L.wsBroadActiveMsg);
  setText("ws-mount-all-btn", L.wsMountAllBtn);
  setText("ws-desktop-sec", L.wsDesktopSec);
  setText("ws-desktop-sub", L.wsDesktopSub);
  setText("ws-desktop-title", L.wsDesktopTitle);
  setText("ws-desktop-desc", L.wsDesktopDesc);
  setText("ws-clip-title", L.wsClipTitle);
  setText("ws-clip-badge", L.wsClipBadge);
  setText("ws-clip-desc", L.wsClipDesc);

  // Mount dialog
  setText("mdlg-title", L.mdlgTitle);
  setText("mdlg-sub", L.mdlgSub);
  setText("mdlg-path-lbl", L.mdlgPathLbl);
  document.getElementById("mdlg-path").placeholder = L.mdlgPathPh;
  setText("mdlg-browse-btn", L.browseShort);
  setText("mdlg-alias-lbl", L.mdlgAliasLbl);
  document.getElementById("mdlg-alias").placeholder = L.mdlgAliasPh;
  setText("mdlg-mode-lbl", L.mdlgModeLbl);
  setText("mdlg-opt-rw", L.mdlgOptRW);
  setText("mdlg-opt-ro", L.mdlgOptRO);
  setText("mdlg-cancel", L.cancel);
  setText("mdlg-save", L.save);

  // Folder picker
  setText("fp-sub", L.fpSub);
  setText("fp-go-btn", L.fpGo);
  document.getElementById("fp-filter-input").placeholder = L.fpFilterPh;
  setText("fp-cancel-btn", L.cancel);
  setText("fp-select-btn", L.fpSelect);

  // Hub
  setText("hub-title", L.hubTitle);
  setText("hub-sub", L.hubSub);
  setText("hub-discover-btn", L.hubDiscoverBtn);
  setText("hub-add-btn", L.hubAddBtn);
  setText("hub-presets-title", L.hubPresetsTitle);
  setText("hub-presets-sub", L.hubPresetsSub);
  setText("hub-presets-refresh-btn", L.hubPresetsRefresh);
  setText("hd-title", L.hdTitle);
  setText("hd-sub", L.hdSub);
  setText("hd-cancel", L.cancel);
  setText("hd-import-btn", L.hdImportBtn);
  document.querySelector('[data-hd-mode="direct"]').textContent = L.haOptDirect;
  document.querySelector('[data-hd-mode="catalog"]').textContent = L.haOptCatalog;
  setText("ha-title", L.haTitle);
  setText("ha-sub", L.haSub);
  setText("ha-tab-form", L.haTabForm);
  setText("ha-tab-json", L.haTabJson);
  setText("ha-name-lbl", L.haNameLbl);
  setText("ha-cmd-lbl", L.haCmdLbl);
  setText("ha-args-lbl", L.haArgsLbl);
  setText("ha-cwd-lbl", L.haCwdLbl);
  setText("ha-cwd-browse", L.browseShort);
  setText("ha-env-lbl", L.haEnvLbl);
  setText("ha-json-lbl", L.haJsonLbl);
  setText("ha-mode-lbl", L.haModeLbl);
  setText("ha-opt-direct", L.haOptDirect);
  setText("ha-opt-catalog", L.haOptCatalog);
  setText("ha-ro-lbl", L.haRoLbl);
  setText("ha-cancel", L.cancel);
  setText("ha-save", L.haSave);

  // Runtime
  setText("rt-title", L.rtTitle);
  setText("rt-sub", L.rtSub);
  setText("btn-refresh-rt", L.refreshNow);
  setText("procs-title", L.procsTitle);
  setText("procs-desc", L.procsDesc);
  setText("jobs-title", L.jobsTitle);
  setText("jobs-desc", L.jobsDesc);

  // Activity
  setText("act-title", L.actTitle);
  setText("act-sub", L.actSub);
  setText("btn-refresh-act", L.refreshNow);
  setText("cp-title", L.cpTitle);
  setText("cp-desc", L.cpDesc);
  setText("audit-title", L.auditTitle);
  setText("audit-desc", L.auditDesc);
  document.querySelector('[data-filter="all"]').textContent = L.filterAll;
  document.querySelector('[data-filter="mut"]').textContent = L.filterMut;
  document.querySelector('[data-filter="err"]').textContent = L.filterErr;
  document.getElementById("audit-search").placeholder = L.searchPh;
  setText("diff-title", L.diffTitle);
  setText("diff-close", L.close);
  setText("diff-restore-btn", L.cpRestoreBtn);
  setText("confirm-cancel", L.cancel);

  renderOnboardingModes();
}

function announce(msg) {
  if (typeof document.ariaNotify === "function") {
    try { document.ariaNotify(msg); return; } catch (e) {}
  }
  const live = document.getElementById("aria-live-fallback");
  if (live) {
    live.textContent = "";
    setTimeout(() => { live.textContent = msg; }, 20);
  }
}

function hideToast() {
  clearTimeout(toastTimer);
  const el = document.getElementById("toast-pop");
  if (!el) return;
  if (typeof el.hidePopover === "function") {
    try { el.hidePopover(); } catch (e) {}
  } else {
    el.classList.remove(":popover-open");
  }
}

function showToast(msg) {
  announce(msg);
  if (document.querySelector("dialog[open]")) return;
  const el = document.getElementById("toast-pop");
  const txt = document.getElementById("toast-msg");
  if (!el || !txt) return;
  txt.textContent = msg;
  if (typeof el.showPopover === "function") {
    try { el.showPopover(); } catch (e) {}
  } else {
    el.classList.add(":popover-open");
  }
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    if (el.contains(document.activeElement)) return;
    hideToast();
  }, 3200);
}

function setDlgErr(id, msg) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = msg || "";
  el.classList.toggle("show", !!msg);
  if (msg) announce(msg);
}

let activeUiCsrf = UI_CSRF;

async function refreshUiCsrfToken() {
  try {
    const r = await fetch("/ui", { cache: "no-store", credentials: "same-origin" });
    if (!r.ok) return false;
    const html = await r.text();
    const m = html.match(/const\s+UI_CSRF\s*=\s*"([^"]+)"/);
    if (m && m[1] && m[1] !== activeUiCsrf) {
      activeUiCsrf = m[1];
      return true;
    }
  } catch (e) {}
  return false;
}

async function apiPost(path, body, _retried) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-GemBridge-UI-CSRF": activeUiCsrf },
    body: JSON.stringify(body || {})
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (r.status === 403 && !_retried && /csrf/i.test(String(data.error || ""))) {
    const refreshed = await refreshUiCsrfToken();
    if (refreshed) {
      return apiPost(path, body, true);
    }
  }
  if (!r.ok || data.ok === false) {
    throw new Error(data.error || ("HTTP " + r.status));
  }
  return data;
}

function openModal(id) {
  const dlg = document.getElementById(id);
  if (!dlg) return;
  dlg.returnValue = "";
  if (!dlg.open) dlg.showModal();
}

function closeModal(id) {
  const dlg = document.getElementById(id);
  if (dlg && dlg.open) dlg.close("cancel");
}

function openConfirm(title, desc, confirmLabel, onConfirm) {
  setText("confirm-title", title);
  setText("confirm-desc", desc);
  setText("confirm-ok", confirmLabel || tr().confirm);
  pendingConfirmFn = onConfirm;
  openModal("confirm-dialog");
}

function wireAllDialogs() {
  document.querySelectorAll("dialog").forEach(dlg => {
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const outside = (e) => {
        const r = dlg.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let pressedOut = false;
      dlg.addEventListener("pointerdown", (e) => { pressedOut = (e.target === dlg) && outside(e); });
      dlg.addEventListener("pointerup", (e) => { if (pressedOut && e.target === dlg && outside(e)) dlg.close("cancel"); });
    }
  });

  const rev = document.getElementById("revoke-dialog");
  rev.addEventListener("close", async () => {
    const choice = rev.returnValue;
    rev.returnValue = "";
    if (choice !== "confirm") return;
    try {
      const d = await apiPost("/_local/api/oauth/revoke", {});
      showToast(tr().toastRevoked(d.revoked_tokens ?? 0));
      refresh(false);
    } catch (e) { showToast(tr().toastErr(e.message)); }
  });

  const cfm = document.getElementById("confirm-dialog");
  cfm.addEventListener("close", async () => {
    const choice = cfm.returnValue;
    cfm.returnValue = "";
    const fn = pendingConfirmFn;
    pendingConfirmFn = null;
    if (choice === "confirm" && typeof fn === "function") {
      try { await fn(); } catch (e) { showToast(tr().toastErr(e.message)); }
    }
  });
}

function fmtTime(ts) {
  if (!ts) return "-";
  try {
    const d = (typeof ts === "number") ? new Date(ts * 1000) : new Date(ts);
    if (!isNaN(d.getTime())) {
      return d.toLocaleTimeString(currentLang === "zh" ? "zh-CN" : "en-US", { hour12: false });
    }
  } catch (e) {}
  return String(ts).slice(11, 19) || "-";
}

function fmtDateTime(ts) {
  if (!ts) return "-";
  try {
    const d = (typeof ts === "number") ? new Date(ts * 1000) : new Date(ts);
    if (!isNaN(d.getTime())) {
      return d.toLocaleString(currentLang === "zh" ? "zh-CN" : "en-US", {
        month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false
      });
    }
  } catch (e) {}
  return fmtTime(ts);
}

function fmtCountdown(sec) {
  const s = Math.max(0, Math.floor(sec));
  const mm = Math.floor(s / 60);
  const ss = s % 60;
  return String(mm) + ":" + (ss < 10 ? ("0" + ss) : String(ss));
}

// 2-Minute One-Time Pairing Code Controller
function stopPairingTimer() {
  if (pairingState.timer) {
    clearInterval(pairingState.timer);
    pairingState.timer = null;
  }
}

function renderPairingState() {
  const L = tr();
  const idleEl = document.getElementById("pairing-idle");
  const activeEl = document.getElementById("pairing-active");
  const codeEl = document.getElementById("pairing-code-val");
  const cdEl = document.getElementById("pairing-countdown");
  const copyBtn = document.getElementById("btn-copy-pair");
  const genBtn = document.getElementById("btn-gen-pair");
  if (!idleEl || !activeEl || !codeEl || !cdEl || !copyBtn || !genBtn) return;

  if (!pairingState.code) {
    idleEl.hidden = false;
    activeEl.hidden = true;
    copyBtn.hidden = true;
    genBtn.textContent = L.pairGenBtn;
    return;
  }

  idleEl.hidden = true;
  activeEl.hidden = false;
  copyBtn.hidden = false;
  codeEl.textContent = pairingState.code;

  const remSec = Math.max(0, Math.ceil((pairingState.expiresAtMs - Date.now()) / 1000));
  const expired = remSec <= 0;
  codeEl.classList.toggle("is-expired", expired);
  copyBtn.disabled = expired;
  genBtn.textContent = expired ? L.pairGenBtn : L.pairRegenBtn;

  if (expired) {
    cdEl.className = "pill mono danger";
    cdEl.textContent = L.pairExpired;
    stopPairingTimer();
  } else {
    cdEl.className = "pill mono " + (remSec <= 20 ? "warn" : "ok");
    cdEl.textContent = fmtCountdown(remSec);
  }
}

async function generatePairingCode(btnEl) {
  if (btnEl) btnEl.disabled = true;
  try {
    const res = await apiPost("/_local/api/oauth/pairing-code", {});
    const code = String(res.code || "").trim();
    if (!code) throw new Error("Missing pairing code in response");
    const rawExp = Number(res.expires_at);
    const ttlSec = Math.max(10, Number(res.ttl_sec) || 120);
    const expMs = (isFinite(rawExp) && rawExp > 1e9)
      ? (rawExp > 1e12 ? rawExp : rawExp * 1000)
      : (Date.now() + ttlSec * 1000);
    stopPairingTimer();
    pairingState.code = code;
    pairingState.expiresAtMs = expMs;
    renderPairingState();
    pairingState.timer = setInterval(renderPairingState, 500);
    showToast(tr().toastPairGenerated);
  } finally {
    if (btnEl) btnEl.disabled = false;
  }
}

function statusPillHtml(st, exitCode) {
  const L = tr();
  const label = (L.stLabels && L.stLabels[st]) || st;
  const cls = st === "succeeded" ? "ok" : (st === "running" || st === "queued" ? "info" : "danger");
  const code = (exitCode !== null && exitCode !== undefined) ? (" (" + esc(exitCode) + ")") : "";
  return '<span class="pill ' + cls + '">' + esc(label) + code + '</span>';
}

function httpStatusPill(code) {
  const n = Number(code) || 0;
  const cls = n >= 200 && n < 300 ? "ok" : (n === 423 || n === 403 ? "warn" : (n >= 400 ? "danger" : ""));
  const sym = n >= 200 && n < 300 ? "✓ " : (n === 423 ? "⏸ " : (n >= 400 ? "✕ " : ""));
  return '<span class="pill mono ' + cls + '">' + sym + esc(code) + '</span>';
}

function renderModeCardsHtml(activeId, actionName) {
  const L = tr();
  return L.modes.map(m => {
    const checked = (m.id === activeId);
    return '<button type="button" class="mode-card" role="radio" aria-checked="' + String(checked) + '" data-action="' + esc(actionName) + '" data-mode="' + esc(m.id) + '">' +
      '<div class="mode-card-top">' +
        '<span class="mode-name">' + esc(m.name) + '</span>' +
        '<span class="mode-check" aria-hidden="true">' + (checked ? "✓" : "") + '</span>' +
      '</div>' +
      '<span class="mode-tag">' + esc(m.badge) + '</span>' +
      '<span class="mode-desc">' + esc(m.desc) + '</span>' +
    '</button>';
  }).join("");
}

function renderOnboardingModes() {
  const sig = currentLang + "|" + obSelectedMode;
  if (sig === lastSig.obModes) return;
  lastSig.obModes = sig;
  const el = document.getElementById("ob-mode-group");
  if (el) el.innerHTML = renderModeCardsHtml(obSelectedMode, "select-ob-mode");
}

function humanizeCheckpointAction(act) {
  const mapZh = {
    write: "写入文件", files_write: "写入文件",
    patch: "修改文件补丁", files_patch: "修改文件补丁",
    patch_multi: "多文件原子补丁", files_patch_multi: "多文件原子补丁",
    move: "移动或重命名文件", files_move: "移动或重命名文件",
    delete: "删除文件或目录", files_delete: "删除文件或目录"
  };
  const mapEn = {
    write: "Write file", files_write: "Write file",
    patch: "Patch file", files_patch: "Patch file",
    patch_multi: "Multi-file patch", files_patch_multi: "Multi-file patch",
    move: "Move / rename", files_move: "Move / rename",
    delete: "Delete path", files_delete: "Delete path"
  };
  const k = String(act || "").toLowerCase();
  return (currentLang === "zh" ? mapZh[k] : mapEn[k]) || act || (currentLang === "zh" ? "文件变更" : "File change");
}

function humanizeAuditEvent(a) {
  const p = String(a.path || "");
  const m = String(a.method || "").toUpperCase();
  const det = (a.detail && typeof a.detail === "object") ? a.detail : {};
  const zh = currentLang === "zh";
  const target = det.path || det.target || det.src || det.tool || det.name || det.preset_id || det.proc_id || det.job_id || det.cp_id || "";
  const suffix = target ? (" " + String(target)) : "";
  const batchCount = det.count ?? det.succeeded ?? det.requested;
  const shellCmd = det.cmd || det.command || "";

  if (p === "/v1/files/read") return (zh ? "读取文件" : "Read file") + suffix;
  if (p === "/v1/files/read_batch") {
    return (zh ? "批量读取文件" : "Batch read files") + (batchCount !== undefined && batchCount !== null ? (" (" + batchCount + ")") : "");
  }
  if (p === "/v1/files/read_image") return (zh ? "读取图片" : "Read image") + suffix;
  if (p === "/v1/files/patch") return (zh ? "修改文件补丁" : "Patch file") + suffix;
  if (p === "/v1/files/patch_multi") {
    let filesTag = "";
    if (Array.isArray(det.files) && det.files.length) {
      const names = det.files.map(f => typeof f === "string" ? f : (f && f.path ? String(f.path) : "")).filter(Boolean);
      filesTag = names.length
        ? (" " + names.slice(0, 2).join(", ") + (names.length > 2 ? (" +" + (names.length - 2)) : ""))
        : (" (" + det.files.length + ")");
    } else if (typeof det.files === "string" && det.files) {
      filesTag = " " + det.files;
    } else if (batchCount !== undefined && batchCount !== null) {
      filesTag = " (" + batchCount + ")";
    } else {
      filesTag = suffix;
    }
    return (zh ? "多文件原子补丁" : "Multi-file patch") + filesTag;
  }
  if (p === "/v1/files/write") return (zh ? "写入文件" : "Write file") + suffix;
  if (p === "/v1/files/move") return (zh ? "移动或重命名文件" : "Move file") + (det.src ? (" " + det.src + (det.dst ? " -> " + det.dst : "")) : suffix);
  if (p === "/v1/files/delete") return (zh ? "删除文件" : "Delete path") + suffix;
  if (p === "/v1/files/search") return (zh ? "搜索代码内容" : "Search code") + (det.pattern ? (" [" + String(det.pattern).slice(0, 32) + "]") : "");
  if (p === "/v1/files/search_batch") {
    const cnt = det.count ?? det.queries ?? batchCount;
    return (zh ? "批量搜索代码" : "Batch search code") + (cnt !== undefined && cnt !== null ? (" (" + cnt + ")") : "");
  }
  if (p === "/v1/files/glob") return (zh ? "按模式查找文件" : "Glob files") + (det.pattern ? (" " + det.pattern) : "");
  if (p === "/v1/files/list") return (zh ? "列出目录内容" : "List directory") + suffix;
  if (p === "/v1/files/outline") return (zh ? "查看代码大纲" : "Inspect code outline") + suffix;
  if (p === "/v1/shell") return (zh ? "执行终端命令" : "Run shell command") + (shellCmd ? (" " + String(shellCmd).slice(0, 48)) : "");
  if (p === "/v1/exec") return (zh ? "运行开发工具" : "Run dev tool") + suffix;
  if (p === "/v1/desktop/handoff") return (zh ? "桌面协作动作" : "Desktop handoff") + (det.action ? (" " + String(det.action)) : suffix);
  if (p.startsWith("/v1/procs")) return (zh ? "操作后台进程" : "Manage background process") + suffix;
  if (p === "/v1/net/local_http") return (zh ? "探测本机 HTTP 端口" : "Probe local HTTP") + (det.port ? (" :" + det.port) : "");
  if (p.startsWith("/jobs")) {
    if (m === "POST" && p.endsWith("/cancel")) return (zh ? "终止异步任务" : "Cancel async job") + suffix;
    if (m === "POST") return (zh ? "提交异步任务" : "Submit async job") + suffix;
    return (zh ? "查询异步任务状态" : "Inspect async job") + suffix;
  }
  if (p === "/mcp") {
    if (det.tool) return (zh ? "MCP 调用工具 " : "MCP tool ") + det.tool;
    if (det.method) return (zh ? "MCP 请求 " : "MCP ") + det.method;
    return zh ? "MCP 协议交互" : "MCP request";
  }
  if (p.startsWith("/oauth/")) return (zh ? "OAuth 授权操作 " : "OAuth ") + p.replace("/oauth/", "");
  if (p === "/_local/api/pause") return det.writes_paused ? (zh ? "开启紧急写入暂停" : "Enabled emergency write pause") : (zh ? "恢复工作区写入" : "Resumed workspace writes");
  if (p === "/_local/api/config") return zh ? "热更新网关配置" : "Updated live gateway config";
  if (p === "/_local/api/runtime-url") return zh ? "同步运行期隧道地址" : "Synced runtime tunnel URL";
  if (p === "/_local/api/token") return zh ? "本机复制访问令牌" : "Copied access token locally";
  if (p === "/_local/api/oauth/pairing-code") return zh ? "生成 2 分钟配对码" : "Generated 2-min pairing code";
  if (p === "/_local/api/oauth/revoke") return (zh ? "吊销全部 OAuth 令牌" : "Revoked all OAuth tokens") + (det.revoked_tokens !== undefined ? (" (" + det.revoked_tokens + ")") : "");
  if (p === "/_local/api/hub/preset") return (zh ? "添加 MCP 预设" : "Added MCP preset") + (det.preset_id ? (" " + det.preset_id) : "");
  if (p.startsWith("/_local/api/hub")) return (zh ? "管理本地 MCP 聚合" : "Manage local MCP Hub") + suffix;
  if (p.startsWith("/_local/api/checkpoints") && p.endsWith("/restore")) return (zh ? "回滚文件快照" : "Restored file snapshot") + suffix;
  if (p.startsWith("/_local/api/procs")) return (zh ? "控制后台进程" : "Control background process") + suffix;
  return (m ? m + " " : "") + p + suffix;
}

function auditEventKey(ev) {
  const det = (ev && ev.detail && typeof ev.detail === "object") ? ev.detail : {};
  const evKind = ev.event || ev.path || "";
  const firstFile = Array.isArray(det.files) && det.files.length
    ? (typeof det.files[0] === "string" ? det.files[0] : (det.files[0] && det.files[0].path ? det.files[0].path : ""))
    : "";
  const evRef = det.path || det.cmd || det.command || det.pattern || firstFile || det.name || det.preset_id || det.job_id || det.proc_id || det.cp_id || "";
  return String(ev.ts || "") + "|" + String(evKind) + "|" + String(evRef);
}

function renderOverview(d) {
  const L = tr();
  const profile = effectiveProfile(d);
  const paused = !!d.writes_paused && !d.read_only;
  const ro = !!d.read_only || profile === "readonly";

  const heroCard = document.getElementById("hero-card");
  heroCard.classList.toggle("is-paused", paused);

  const heroPill = document.getElementById("hero-pill");
  const heroDot = document.getElementById("hero-dot");
  const railDot = document.getElementById("rail-dot");
  const modeObj = L.modes.find(x => x.id === profile);
  heroPill.className = "pill " + (paused ? "danger" : (ro ? "warn" : ""));
  heroDot.className = "dot " + (paused ? "paused" : (ro ? "ro" : ""));
  railDot.className = isGatewayOffline ? "dot offline" : heroDot.className;

  setText("hero-pill-text", paused ? L.statePaused : (modeObj ? modeObj.name : L.stateOnline));
  setText("hero-heading", ro ? L.heroRO : (paused ? L.heroPaused : L.heroReady));
  setText("hero-tools-pill", String(d.mcp_tools_count ?? 0) + " " + L.toolsUnit);
  setText("ov-mcp-url", d.mcp_url || ("http://127.0.0.1:" + d.port + "/mcp"));
  renderConnectSnippet();

  const pauseBox = document.getElementById("pause-box");
  const pauseSw = document.getElementById("pause-switch");
  pauseBox.classList.toggle("active", paused);
  pauseSw.setAttribute("aria-checked", String(paused));
  pauseSw.disabled = ro;
  setText("pause-sub", ro ? L.pauseSubRO : L.pauseSub);

  const badgeOv = document.getElementById("nav-badge-overview");
  badgeOv.hidden = !paused;

  const modeSig = currentLang + "|" + profile;
  if (modeSig !== lastSig.ovModes) {
    lastSig.ovModes = modeSig;
    document.getElementById("ov-mode-group").innerHTML = renderModeCardsHtml(profile, "switch-mode");
  }

  // Glance Tiles
  const wsRaw = String(d.workspace_root || "-");
  const wsTrimmed = wsRaw.replace(/[\\/]+$/, "");
  const wsBase = (!wsTrimmed || /^[A-Za-z]:$/.test(wsTrimmed))
    ? wsRaw
    : (wsTrimmed.split(/[\\/]/).pop() || wsRaw);
  const hub = normalizeHub(d);
  const enabledHub = hub.servers.filter(s => s.enabled !== false).length;
  const procs = Array.isArray(d.procs) ? d.procs : [];
  const runningProcs = procs.filter(p => p.status === "running").length;
  const jobs = Array.isArray(d.jobs) ? d.jobs : [];
  const activeJobs = jobs.filter(j => j.status === "running" || j.status === "queued").length;

  const glanceData = [
    { view: "workspace", k: L.glanceWs, v: wsBase },
    { view: "hub", k: L.glanceHub, v: L.glanceHubVal(enabledHub, hub.servers.length) },
    { view: "runtime", k: L.glanceRt, v: L.glanceRtVal(runningProcs, activeJobs) }
  ];
  const gSig = currentLang + "|" + JSON.stringify(glanceData);
  if (gSig !== lastSig.glance) {
    lastSig.glance = gSig;
    document.getElementById("ov-glance").innerHTML = glanceData.map(g =>
      '<button type="button" class="glance-tile" data-action="jump-view" data-view="' + esc(g.view) + '">' +
        '<div style="min-width:0"><div class="glance-k">' + esc(g.k) + '</div><div class="glance-v">' + esc(g.v) + '</div></div>' +
        '<span class="fp-chev" aria-hidden="true">›</span>' +
      '</button>'
    ).join("");
  }

  // OAuth clients
  const oc = d.oauth || {};
  const activeToks = oc.active_tokens || 0;
  const clients = oc.clients || [];
  setText("oauth-count-pill", activeToks + " " + L.activeTokUnit);
  const oSig = currentLang + "|" + JSON.stringify(clients);
  if (oSig !== lastSig.oauth) {
    lastSig.oauth = oSig;
    document.getElementById("oauth-wrap").innerHTML = clients.length
      ? '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="oauth-heading"><table class="resp-table"><thead><tr><th>' +
          esc(L.thClient) + '</th><th>' + esc(L.thActiveTok) + '</th></tr></thead><tbody>' +
          clients.map(c => {
            const cid = String(c.client_id || "");
            const shortId = cid.length > 18 ? (cid.slice(0, 10) + "..." + cid.slice(-4)) : cid;
            return '<tr><td><strong>' + esc(c.client_name || "MCP Client") + '</strong>' +
              (shortId ? '<span class="client-sub">' + esc(shortId) + '</span>' : '') +
              '</td><td class="mono" data-label="' + esc(L.thActiveTok) + '">' + esc(c.active_tokens ?? 0) + '</td></tr>';
          }).join("") +
        '</tbody></table></div>'
      : '<div class="empty">' + esc(L.emptyOauth) + '</div>';
  }
}

function renderWorkspace(d) {
  const L = tr();
  setText("ws-root-val", d.workspace_root || "-");
  setText("ws-engine-pill", (d.search_engine || "auto"));

  const broadOn = !!d.allow_broad_roots;
  const broadSw = document.getElementById("ws-broad-switch");
  if (broadSw) broadSw.setAttribute("aria-checked", String(broadOn));
  const broadBar = document.getElementById("ws-broad-bar");
  if (broadBar) broadBar.hidden = !broadOn;

  // Opt-In Desktop Handoff & Clipboard Read
  const isRO = !!d.read_only || effectiveProfile(d) === "readonly";
  const desktopOn = !!d.allow_desktop_handoff;
  const clipReadOn = desktopOn && !!d.allow_clipboard_read;
  const deskSw = document.getElementById("ws-desktop-switch");
  if (deskSw) deskSw.setAttribute("aria-checked", String(desktopOn));
  const deskBadge = document.getElementById("ws-desktop-badge");
  if (deskBadge) {
    if (desktopOn && isRO) {
      deskBadge.className = "pill warn";
      deskBadge.textContent = L.wsDesktopBadgeRO;
    } else if (desktopOn) {
      deskBadge.className = "pill ok";
      deskBadge.textContent = L.wsDesktopBadgeOn;
    } else {
      deskBadge.className = "pill";
      deskBadge.textContent = L.wsDesktopBadgeOff;
    }
  }
  const clipSw = document.getElementById("ws-clip-read-switch");
  const clipRow = document.getElementById("ws-clip-read-row");
  if (clipSw) {
    clipSw.setAttribute("aria-checked", String(clipReadOn));
    clipSw.disabled = !desktopOn;
  }
  if (clipRow) clipRow.classList.toggle("is-muted-row", !desktopOn);

  const mounts = normalizeMounts(d);
  const bWs = document.getElementById("nav-badge-workspace");
  bWs.hidden = mounts.length === 0;
  bWs.textContent = String(mounts.length);

  const mSig = currentLang + "|" + JSON.stringify(mounts);
  if (mSig !== lastSig.mounts) {
    lastSig.mounts = mSig;
    document.getElementById("mounts-wrap").innerHTML = mounts.length
      ? '<div class="mount-list">' + mounts.map(m => {
          const isRo = m.mode === "ro";
          return '<div class="mount-row">' +
            '<div class="mount-info">' +
              '<span class="mount-alias">@' + esc(m.alias) + '</span>' +
              '<span class="mount-path">' + esc(m.path) + '</span>' +
            '</div>' +
            '<div class="mount-acts">' +
              '<button type="button" class="ro-btn" aria-pressed="' + String(isRo) + '" data-action="toggle-mount-mode" data-alias="' + esc(m.alias) + '">' +
                esc(isRo ? L.wsModeRO : L.wsModeRW) +
              '</button>' +
              '<button type="button" class="btn btn-ghost btn-xs" data-action="remove-mount" data-alias="' + esc(m.alias) + '">' + esc(L.wsRemove) + '</button>' +
            '</div>' +
          '</div>';
        }).join("") + '</div>'
      : '<div class="empty">' + esc(L.wsEmptyMounts) + '</div>';
  }
}

// MCP Hub 1-Click Presets
async function loadHubPresets(manual) {
  hubPresetsLoading = true;
  hubPresetsError = "";
  lastSig.hubPresets = "";
  renderHubPresets();
  try {
    const r = await fetch("/_local/api/hub/presets", { cache: "no-store" });
    let data = {};
    try { data = await r.json(); } catch (e) {}
    if (!r.ok || data.ok === false) {
      throw new Error(data.error || ("HTTP " + r.status));
    }
    hubPresets = Array.isArray(data.presets) ? data.presets : [];
    if (manual) showToast(tr().toastPresetsRefreshed);
  } catch (e) {
    hubPresetsError = (e && e.message) ? e.message : tr().hubPresetsUnavailable;
    if (manual) showToast(tr().toastErr(hubPresetsError));
  } finally {
    hubPresetsLoading = false;
    lastSig.hubPresets = "";
    renderHubPresets();
  }
}

function renderHubPresets() {
  const grid = document.getElementById("hub-presets-grid");
  if (!grid) return;
  const L = tr();
  const existingNames = new Set(
    (latestData ? normalizeHub(latestData).servers : []).map(s => String(s.name || ""))
  );
  const sig = currentLang + "|" + String(hubPresetsLoading) + "|" + hubPresetsError + "|" +
    Array.from(addingPresets).sort().join(",") + "|" +
    Array.from(existingNames).sort().join(",") + "|" +
    JSON.stringify(hubPresets || []);
  if (sig === lastSig.hubPresets) return;
  lastSig.hubPresets = sig;

  if (hubPresetsLoading && !hubPresets) {
    grid.innerHTML = '<div class="preset-empty">' + esc(L.hubPresetsLoading) + '</div>';
    return;
  }
  if (hubPresetsError && (!hubPresets || !hubPresets.length)) {
    grid.innerHTML = '<div class="preset-empty">' + esc(hubPresetsError) + '</div>';
    return;
  }
  if (!Array.isArray(hubPresets) || !hubPresets.length) {
    grid.innerHTML = '<div class="preset-empty">' + esc(L.hubPresetsLoading) + '</div>';
    return;
  }

  const metaMap = L.hubPresetMeta || {};
  grid.innerHTML = hubPresets.map(p => {
    const pid = String(p.id || "");
    const m = metaMap[pid] || {};
    const label = m.label || p.label || pid;
    const desc = m.desc || p.description || "";
    const isAdded = !!p.already_added || existingNames.has(String(p.name || pid));
    const isAdding = addingPresets.has(pid);
    const hasCdp = !!p.detected_cdp;
    const hasCli = !!p.detected_binary;
    const modeLbl = (p.mode === "direct") ? L.hubDirect : L.hubCatalog;
    const badgeHtml = hasCdp
      ? '<span class="preset-badge-cdp">' + esc(L.hubPresetCdpBadge) + '</span>'
      : (hasCli ? '<span class="preset-badge-cdp">' + esc(L.hubPresetCliBadge) + '</span>' : '');
    const footTag = p.available === false
      ? '<span class="meta-tag err" title="' + esc(L.hubPresetNoNpx) + '">' + esc(L.hubPresetNoNpx) + '</span>'
      : '<span class="meta-tag">' + esc(modeLbl) + '</span>';

    const btnHtml = isAdded
      ? '<button type="button" class="btn btn-xs" disabled>' + esc(L.hubPresetAdded) + '</button>'
      : '<button type="button" class="btn btn-primary btn-xs" data-action="hub-add-preset" data-preset-id="' + esc(pid) + '"' + (isAdding ? ' disabled' : '') + '>' +
          esc(isAdding ? L.hubPresetAdding : L.hubPresetAdd) +
        '</button>';

    return '<article class="preset-card">' +
      '<div>' +
        '<div class="preset-top">' +
          '<span class="preset-name">' + esc(label) + '</span>' +
          badgeHtml +
        '</div>' +
        '<p class="preset-desc">' + esc(desc) + '</p>' +
      '</div>' +
      '<div class="preset-foot">' +
        footTag +
        btnHtml +
      '</div>' +
    '</article>';
  }).join("");
}

function renderHub(d) {
  const L = tr();
  const hub = normalizeHub(d);
  const servers = hub.servers;
  const enabledCnt = servers.filter(s => s.enabled !== false).length;
  const directTools = servers.reduce((acc, s) => acc + ((s.enabled !== false && (s.mode || "direct") === "direct") ? (s.tool_count ?? (s.cached_tools || []).length) : 0), 0);

  const bHub = document.getElementById("nav-badge-hub");
  bHub.hidden = servers.length === 0;
  bHub.textContent = String(enabledCnt);

  renderHubPresets();

  const hSig = currentLang + "|" + JSON.stringify(hub);
  if (hSig === lastSig.hub) return;
  lastSig.hub = hSig;

  const sumEl = document.getElementById("hub-summary-bar");
  const totalExposed = typeof d.mcp_tools_count === "number" ? d.mcp_tools_count : (directTools + (servers.some(s => s.enabled !== false && s.mode === "catalog") ? 2 : 0));
  sumEl.innerHTML = servers.length
    ? '<div class="hub-stats">' +
        '<span class="mono">' + esc(L.hubSummary(enabledCnt, servers.length, totalExposed, hub.total_bridged_tools)) + '</span>' +
        (directTools > 40 ? '<span class="pill warn">' + esc(L.hubTooManyWarn) + '</span>' : '') +
      '</div>' +
      '<div class="hub-batch-acts">' +
        '<button type="button" class="btn ' + (directTools > 40 ? 'btn-primary' : '') + ' btn-xs" data-action="hub-batch" data-batch="optimize_smart">' + esc(L.hubOptimizeBtn) + '</button>' +
        '<button type="button" class="btn btn-xs" data-action="hub-batch" data-batch="all_catalog">' + esc(L.hubAllCatalogBtn) + '</button>' +
        '<button type="button" class="btn btn-xs" data-action="hub-batch" data-batch="refresh_all">' + esc(L.hubRefreshAllBtn) + '</button>' +
      '</div>'
    : "";

  const wrap = document.getElementById("hub-wrap");
  if (!servers.length) {
    wrap.innerHTML = '<div class="panel"><div class="empty">' + esc(L.hubEmpty) + '</div></div>';
    return;
  }

  wrap.innerHTML = '<div class="hub-list">' + servers.map(s => {
    const enabled = s.enabled !== false;
    const mode = (s.mode === "catalog") ? "catalog" : "direct";
    const isRo = !!s.read_only;
    const tools = Array.isArray(s.cached_tools) ? s.cached_tools : [];
    const tCount = s.tool_count ?? tools.length;
    const st = !enabled ? "stopped" : (s.last_error || s.status === "error" || s.status === "circuit_open" ? "error" : (s.status === "running" ? "running" : "idle"));
    const stText = st === "running" ? L.hubStRunning : (st === "error" ? L.hubStError : (st === "stopped" ? L.hubStStopped : L.hubStIdle));
    const stCls = st === "running" ? "ok" : (st === "error" ? "danger" : "idle");
    const cmdLine = [s.command || "", ...(Array.isArray(s.args) ? s.args : [])].filter(Boolean).join(" ");
    const envKeys = Array.isArray(s.env_keys) ? s.env_keys : [];
    const lastErr = String(s.last_error || "").trim();
    const stderrTail = String(s.stderr_tail || "").trim();
    const isErr = st === "error" || !!lastErr;
    const errHeadline = lastErr || (isErr ? stderrTail.split("\n")[0] : "");
    const errDetail = [lastErr, stderrTail].filter(Boolean).join("\n").trim();

    return '<article class="hub-row' + (enabled ? '' : ' is-disabled') + '">' +
      '<div class="hub-row-main">' +
        '<div class="hub-row-id">' +
          '<span class="dot ' + stCls + '" aria-hidden="true"></span>' +
          '<span class="hub-srv-name">' + esc(s.name) + '</span>' +
          '<span class="meta-tag' + (st === "error" ? ' err' : (st === "running" ? ' ok' : '')) + '">' + esc(stText) + '</span>' +
          '<span class="meta-tag">' + esc(tCount) + ' ' + esc(L.toolsUnit) + '</span>' +
        '</div>' +
        '<div class="hub-row-acts">' +
          '<div class="seg" role="group">' +
            '<button type="button" aria-pressed="' + String(mode === "direct") + '" data-action="hub-set-mode" data-name="' + esc(s.name) + '" data-mode="direct">' + esc(L.hubDirect) + '</button>' +
            '<button type="button" aria-pressed="' + String(mode === "catalog") + '" data-action="hub-set-mode" data-name="' + esc(s.name) + '" data-mode="catalog">' + esc(L.hubCatalog) + '</button>' +
          '</div>' +
          '<button type="button" class="ro-btn" aria-pressed="' + String(isRo) + '" data-action="hub-toggle-ro" data-name="' + esc(s.name) + '" data-next="' + String(!isRo) + '">' + esc(L.hubRO) + '</button>' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="hub-refresh" data-name="' + esc(s.name) + '">' + esc(L.hubRefresh) + '</button>' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="hub-delete" data-name="' + esc(s.name) + '">' + esc(L.hubDelete) + '</button>' +
          '<button type="button" class="switch sm" role="switch" aria-checked="' + String(enabled) + '" aria-label="' + esc(s.name) + '" data-action="hub-toggle-enable" data-name="' + esc(s.name) + '" data-next="' + String(!enabled) + '"></button>' +
        '</div>' +
      '</div>' +
      '<div class="hub-row-sub">' +
        '<span class="hub-cmd" title="' + esc(cmdLine) + '">' + esc(cmdLine || "-") + '</span>' +
        (envKeys.length ? '<span class="hub-env-inline">ENV: ' + esc(envKeys.join(", ")) + '</span>' : '') +
        (tools.length ? '<details class="raw-details"><summary>' + esc(L.hubToolsDrawer(tools.length)) + '</summary><div class="chip-row" style="margin-top:6px">' + tools.slice(0, 40).map(t => '<span class="chip">' + esc(typeof t === "string" ? t : (t.name || "")) + '</span>').join("") + '</div></details>' : '') +
        (!isErr && stderrTail ? '<details class="raw-details"><summary>' + esc(L.hubLogDrawer) + '</summary><pre>' + esc(stderrTail) + '</pre></details>' : '') +
      '</div>' +
      (isErr && errDetail ? '<div class="hub-err-line">' + esc(errHeadline.slice(0, 200)) + '</div><div style="padding-left:15px"><details class="raw-details"><summary style="color:var(--danger-text)">' + esc(L.hubErrDrawer) + '</summary><pre>' + esc(errDetail) + '</pre></details></div>' : '') +
    '</article>';
  }).join("") + '</div>';
}

function renderRuntime(d) {
  const L = tr();
  const procs = Array.isArray(d.procs) ? d.procs : [];
  const jobs = Array.isArray(d.jobs) ? d.jobs : [];
  const runningProcs = procs.filter(p => p.status === "running").length;
  const activeJobs = jobs.filter(j => j.status === "running" || j.status === "queued").length;

  // Prune tracked state against current snapshot to keep long-open tabs bounded
  pruneMapTo(procDrafts, new Set(procs.map(p => String(p.proc_id || p.id || "")).filter(Boolean)), MAX_PROC_DRAFTS);
  pruneSetTo(openJobIds, new Set(jobs.map(j => String(j.job_id || "")).filter(Boolean)), MAX_OPEN_JOBS);

  const bRt = document.getElementById("nav-badge-runtime");
  const totalActive = runningProcs + activeJobs;
  bRt.hidden = totalActive === 0;
  bRt.textContent = String(totalActive);

  setText("procs-count-pill", procs.length + " " + L.procsUnit);
  setText("jobs-count-pill", jobs.length + " " + L.jobsUnit);

  // Keyed reconciliation for procs so stdin input focus & drafts survive 2s polls
  const pWrap = document.getElementById("procs-wrap");
  const structSig = currentLang + "|" + procs.map(p => (p.proc_id || p.id) + ":" + p.status + ":" + (p.exit_code ?? "")).join(",");
  if (structSig !== lastSig.procsList) {
    lastSig.procsList = structSig;
    if (!procs.length) {
      pWrap.innerHTML = '<div class="empty">' + esc(L.procsEmpty) + '</div>';
    } else {
      pWrap.innerHTML = procs.map(p => {
        const pidId = String(p.proc_id || p.id || "");
        const running = p.status === "running";
        const cmdStr = Array.isArray(p.command) ? p.command.join(" ") : String(p.command || p.label || pidId);
        const cwdStr = String(p.display_cwd || p.cwd || ".");
        const stCls = running ? "info" : (p.status === "exited" && p.exit_code === 0 ? "ok" : "warn");
        const stTxt = running ? L.procRunning : (p.status === "stopped" ? L.procStopped : (L.procExited + (p.exit_code !== null && p.exit_code !== undefined ? " (" + p.exit_code + ")" : "")));
        const draft = procDrafts.get(pidId) || "";
        return '<div class="proc-card" data-proc-card="' + esc(pidId) + '">' +
          '<div class="proc-head">' +
            '<div class="proc-meta">' +
              '<span class="pill ' + stCls + '">' + esc(stTxt) + '</span>' +
              (p.pid ? '<span class="pill mono">PID ' + esc(p.pid) + '</span>' : '') +
              '<span class="pill mono">' + esc(cwdStr) + '</span>' +
            '</div>' +
            (running ? '<div class="view-actions">' +
              '<button type="button" class="btn btn-xs" data-action="proc-ctrlc" data-id="' + esc(pidId) + '">' + esc(L.procCtrlC) + '</button>' +
              '<button type="button" class="btn btn-danger btn-xs" data-action="proc-stop" data-id="' + esc(pidId) + '">' + esc(L.procStop) + '</button>' +
            '</div>' : '') +
          '</div>' +
          '<div class="proc-cmd">' + esc(cmdStr) + '</div>' +
          '<pre class="terminal-pre" data-proc-pre="' + esc(pidId) + '">' + esc(p.tail ?? p.output ?? "") + '</pre>' +
          (running ? '<form class="stdin-form" data-proc-form="' + esc(pidId) + '">' +
            '<input type="text" class="input mono full" data-proc-input="' + esc(pidId) + '" value="' + esc(draft) + '" placeholder="' + esc(L.procStdinPh) + '">' +
            '<button type="submit" class="btn btn-primary btn-sm">' + esc(L.procSend) + '</button>' +
          '</form>' : '') +
        '</div>';
      }).join("");
    }
  } else {
    // Update output tails in place without touching focused stdin input
    procs.forEach(p => {
      const pidId = String(p.proc_id || p.id || "");
      const pre = pWrap.querySelector('[data-proc-pre="' + CSS.escape(pidId) + '"]');
      if (!pre) return;
      const nextText = String(p.tail ?? p.output ?? "");
      if (pre.textContent !== nextText) {
        const atBottom = (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 32;
        pre.textContent = nextText;
        if (atBottom) pre.scrollTop = pre.scrollHeight;
      }
    });
  }

  // Collapsible Jobs
  const jSig = currentLang + "|" + JSON.stringify(jobs);
  if (jSig !== lastSig.jobs) {
    lastSig.jobs = jSig;
    const jWrap = document.getElementById("jobs-wrap");
    if (!jobs.length) {
      jWrap.innerHTML = '<div class="empty">' + esc(L.jobsEmpty) + '</div>';
    } else {
      jWrap.innerHTML = jobs.map(j => {
        const jid = String(j.job_id || "");
        const openAttr = openJobIds.has(jid) ? " open" : "";
        const active = j.status === "running" || j.status === "queued";
        const out = [j.stdout, j.stderr, j.error].filter(Boolean).join("\n--- stderr ---\n").slice(-1600);
        return '<details class="job-item" data-job-id="' + esc(jid) + '"' + openAttr + '>' +
          '<summary>' +
            '<div class="job-sum-left">' +
              statusPillHtml(j.status, j.exit_code) +
              '<span class="pill mono">' + esc(j.tool || "-") + '</span>' +
              '<span class="mono" style="font-size:0.78rem;color:var(--muted)">' + esc(jid.slice(0, 12)) + '</span>' +
              (j.cwd ? '<span class="mono" style="font-size:0.76rem;color:var(--muted)">' + esc(j.cwd) + '</span>' : '') +
            '</div>' +
            '<div class="job-sum-right">' +
              '<span class="mono" style="font-size:0.77rem;color:var(--muted)">' + esc(fmtTime(j.started_at || j.created_at)) + '</span>' +
              '<button type="button" class="btn btn-xs" data-action="job-log" data-id="' + esc(jid) + '">' + esc(L.jobLogBtn) + '</button>' +
              (active ? '<button type="button" class="btn btn-danger btn-xs" data-action="cancel-job" data-id="' + esc(jid) + '">' + esc(L.cancelJob) + '</button>' : '') +
            '</div>' +
          '</summary>' +
          '<div class="job-body">' +
            (out ? '<pre class="terminal-pre">' + esc(out) + '</pre>' : '<span style="font-size:0.8rem;color:var(--muted)">' + esc(L.none) + '</span>') +
          '</div>' +
        '</details>';
      }).join("");
    }
  }
}

function renderCheckpoints(d) {
  const L = tr();
  const cps = Array.isArray(d.checkpoints) ? d.checkpoints : [];
  setText("cp-count-pill", cps.length + " " + L.cpUnit);
  const bAct = document.getElementById("nav-badge-activity");
  bAct.hidden = cps.length === 0;
  bAct.textContent = String(cps.length);

  const sig = currentLang + "|" + JSON.stringify(cps);
  if (sig === lastSig.checkpoints) return;
  lastSig.checkpoints = sig;

  const wrap = document.getElementById("cp-wrap");
  if (!cps.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.cpEmpty) + '</div>';
    return;
  }
  wrap.innerHTML = cps.map(cp => {
    const id = String(cp.cp_id || cp.id || "");
    const files = Array.isArray(cp.files) ? cp.files.map(f => typeof f === "string" ? f : (f.path || f.rel_path || "")) : [];
    const shown = files.slice(0, 4);
    const more = files.length - shown.length;
    return '<div class="cp-item">' +
      '<div class="cp-main">' +
        '<div class="cp-top">' +
          '<span class="mono" style="font-size:0.78rem;color:var(--muted)">' + esc(fmtDateTime(cp.created_at || cp.ts)) + '</span>' +
          '<span class="cp-title">' + esc(cp.summary || humanizeCheckpointAction(cp.action)) + '</span>' +
          (cp.restored ? '<span class="pill ok">' + esc(L.cpRestoredTag) + '</span>' : '') +
        '</div>' +
        (shown.length ? '<div class="chip-row">' + shown.map(f => '<span class="chip">' + esc(f) + '</span>').join("") + (more > 0 ? '<span class="chip">+' + more + '</span>' : '') + '</div>' : '') +
      '</div>' +
      '<div class="cp-acts">' +
        '<button type="button" class="btn btn-sm" data-action="cp-diff" data-id="' + esc(id) + '">' + esc(L.cpDiffBtn) + '</button>' +
        '<button type="button" class="btn btn-danger btn-sm" data-action="cp-restore" data-id="' + esc(id) + '">' + esc(L.cpRestoreBtn) + '</button>' +
      '</div>' +
    '</div>';
  }).join("");
}

function renderAuditOnly() {
  if (!latestData) return;
  const L = tr();
  const q = (document.getElementById("audit-search").value || "").trim().toLowerCase();
  const mutPaths = [
    "/v1/files/patch", "/v1/files/write", "/v1/files/move", "/v1/files/delete",
    "/v1/shell", "/v1/exec", "/v1/procs", "/v1/desktop/handoff", "/jobs", "/v1/retro/write",
    "/_local/api/pause", "/_local/api/config", "/_local/api/runtime-url",
    "/_local/api/oauth/revoke", "/_local/api/oauth/pairing-code",
    "/_local/api/checkpoints", "/_local/api/hub", "/_local/api/procs"
  ];
  const all = Array.isArray(latestData.audit) ? latestData.audit : [];

  // Compute stable keys for all current audit events and prune stale open keys
  const allSeen = new Map();
  const allKeys = new Set();
  const keyedAll = all.map(a => {
    const base = auditEventKey(a);
    const dup = allSeen.get(base) || 0;
    allSeen.set(base, dup + 1);
    const evKey = dup > 0 ? (base + "#" + dup) : base;
    allKeys.add(evKey);
    return { a, evKey };
  });
  pruneSetTo(openAuditKeys, allKeys, MAX_OPEN_AUDIT);

  const list = keyedAll.filter(({ a }) => {
    const p = String(a.path || "");
    const st = Number(a.status) || 0;
    const summary = humanizeAuditEvent(a);
    if (auditFilter === "err" && st < 400) return false;
    if (auditFilter === "mut" && !mutPaths.some(mp => p.startsWith(mp))) return false;
    if (q) {
      const hay = (String(a.ts || "") + " " + st + " " + (a.method || "") + " " + p + " " + summary + " " + JSON.stringify(a.detail || {})).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const wrap = document.getElementById("audit-wrap");
  const sig = currentLang + "|" + auditFilter + "|" + q + "|" + JSON.stringify(list);
  if (sig === lastSig.audit) return;
  lastSig.audit = sig;

  const prevBox = wrap.querySelector(".table-wrapper");
  const prevTop = prevBox ? prevBox.scrollTop : 0;
  if (!list.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.emptyAudit) + '</div>';
    return;
  }

  wrap.innerHTML =
    '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="audit-title">' +
    '<table class="resp-table"><thead><tr>' +
      '<th>' + esc(L.thTime) + '</th>' +
      '<th>' + esc(L.thCode) + '</th>' +
      '<th>' + esc(L.thSummary) + '</th>' +
    '</tr></thead><tbody>' +
    list.map(({ a, evKey }) => {
      const openAttr = openAuditKeys.has(evKey) ? " open" : "";
      const summary = humanizeAuditEvent(a);
      const rawObj = { method: a.method, path: a.path, status: a.status, detail: a.detail || {} };
      return '<tr>' +
        '<th class="mono" style="white-space:nowrap">' + esc(fmtTime(a.ts)) + '</th>' +
        '<td data-label="' + esc(L.thCode) + '">' + httpStatusPill(a.status) + '</td>' +
        '<td class="stack-val" data-label="' + esc(L.thSummary) + '">' +
          '<div style="font-weight:500">' + esc(summary) + '</div>' +
          '<details class="raw-details" data-audit-key="' + esc(evKey) + '"' + openAttr + '>' +
            '<summary>' + esc(L.rawDetails) + '</summary>' +
            '<pre>' + esc(JSON.stringify(rawObj, null, 2)) + '</pre>' +
          '</details>' +
        '</td>' +
      '</tr>';
    }).join("") +
    '</tbody></table></div>';

  const nextBox = wrap.querySelector(".table-wrapper");
  if (nextBox && prevTop > 0) nextBox.scrollTop = prevTop;
}

function render(d) {
  latestData = d;
  const fallbackVer = (typeof DEFAULT_VERSION === "string" && DEFAULT_VERSION) ? DEFAULT_VERSION : "0.7.1";
  const fullVer = "v" + (d.version || fallbackVer);
  const shortVer = fullVer.split("-")[0];
  const verEl = document.getElementById("rail-ver");
  if (verEl) {
    verEl.textContent = shortVer;
    verEl.title = fullVer;
  }
  setText("rail-port", "127.0.0.1:" + (d.port || ""));
  setText("rail-sync", fmtTime(Date.now() / 1000));
  syncVisibleView();

  if (d.setup_required) {
    renderOnboardingModes();
    const obIn = document.getElementById("ob-ws-input");
    if (obIn && !obIn.value && d.workspace_root) obIn.value = d.workspace_root;
    return;
  }

  renderOverview(d);
  renderWorkspace(d);
  renderHub(d);
  renderRuntime(d);
  renderCheckpoints(d);
  renderAuditOnly();
}

async function refresh(manual) {
  try {
    const r = await fetch("/_local/api/overview", { cache: "no-store" });
    if (!r.ok) {
      throw new Error("HTTP " + r.status);
    }
    let data;
    try {
      data = await r.json();
    } catch (parseErr) {
      throw new Error("Invalid JSON response");
    }
    consecutiveFetchFailures = 0;
    setConnectionState(false);
    render(data);
    if (manual) {
      showToast(tr().toastRefreshed);
      if (currentView === "hub") loadHubPresets(false);
    }
  } catch (e) {
    consecutiveFetchFailures += 1;
    if (consecutiveFetchFailures >= 2 || manual) {
      setConnectionState(true);
    }
    if (manual) {
      showToast(tr().toastRefreshErr((e && e.message) ? e.message : "Network error"));
    }
  }
}

// Folder Picker Controller
async function openFolderPicker(target, initialPath) {
  folderTarget = target;
  const L = tr();
  setText("fp-title", target === "mount" ? L.fpTitleMount : (target === "hub-cwd" ? L.fpTitleCwd : L.fpTitleWs));
  setDlgErr("fp-err", "");
  document.getElementById("fp-filter-input").value = "";
  openModal("folder-dialog");
  const startPath = initialPath !== undefined
    ? initialPath
    : (target === "workspace" ? (latestData && latestData.workspace_root || "") : "");
  await loadFolderPath(startPath);
}

async function loadFolderPath(pathStr) {
  const L = tr();
  setDlgErr("fp-err", "");
  document.getElementById("fp-list").innerHTML = '<div class="empty">' + esc(L.fpLoading) + '</div>';
  try {
    const res = await apiPost("/_local/api/fs/browse", { path: pathStr || "" });
    fpState = {
      current: String(res.current || ""),
      parent: String(res.parent || ""),
      is_drives: !!res.is_drives,
      dirs: Array.isArray(res.dirs) ? res.dirs : []
    };
    document.getElementById("fp-path-input").value = fpState.current;
    setText("fp-up-btn", (!fpState.current || fpState.is_drives) ? L.fpDrives : L.fpUp);
    document.getElementById("fp-up-btn").disabled = !!fpState.is_drives && !fpState.current;
    document.getElementById("fp-select-btn").disabled = !!fpState.is_drives || !fpState.current;
    setText("fp-selected-preview", fpState.is_drives ? L.fpPickDriveHint : fpState.current);
    renderFolderList();
  } catch (e) {
    setDlgErr("fp-err", e.message);
    document.getElementById("fp-list").innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
  }
}

function renderFolderList() {
  const L = tr();
  const q = (document.getElementById("fp-filter-input").value || "").trim().toLowerCase();
  const dirs = fpState.dirs.filter(d => !q || String(d.name || "").toLowerCase().includes(q));
  const box = document.getElementById("fp-list");
  if (!dirs.length) {
    box.innerHTML = '<div class="empty">' + esc(L.fpEmpty) + '</div>';
    return;
  }
  box.innerHTML = dirs.map(d =>
    '<button type="button" class="fp-item" data-action="fp-enter" data-path="' + esc(d.path) + '">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>' +
      '<span class="fp-item-name">' + esc(d.name) + '</span>' +
      '<span class="fp-chev" aria-hidden="true">›</span>' +
    '</button>'
  ).join("");
}

async function selectCurrentFolder() {
  const chosen = fpState.current;
  if (!chosen || fpState.is_drives) return;
  if (folderTarget === "workspace") {
    try {
      await apiPost("/_local/api/config", { workspace_root: chosen });
      closeModal("folder-dialog");
      showToast(tr().toastWsUpdated);
      refresh(false);
    } catch (e) { setDlgErr("fp-err", e.message); }
  } else if (folderTarget === "onboarding") {
    document.getElementById("ob-ws-input").value = chosen;
    closeModal("folder-dialog");
  } else if (folderTarget === "mount") {
    document.getElementById("mdlg-path").value = chosen;
    const aliasEl = document.getElementById("mdlg-alias");
    if (!aliasEl.value.trim()) {
      const base = chosen.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "";
      aliasEl.value = base.toLowerCase().replace(/[^a-z0-9_-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 24);
    }
    closeModal("folder-dialog");
  } else if (folderTarget === "hub-cwd") {
    document.getElementById("ha-cwd").value = chosen;
    closeModal("folder-dialog");
  }
}

// Hub Discover Controller
async function openHubDiscover() {
  const L = tr();
  setDlgErr("hd-err", "");
  discoveredSources = [];
  document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(L.hdScanning) + '</div>';
  openModal("hub-discover-dialog");
  try {
    const res = await apiPost("/_local/api/hub/discover", {});
    const list = Array.isArray(res) ? res : (res.sources || res.discovered || []);
    discoveredSources = list.filter(g => g && Array.isArray(g.servers) && g.servers.length > 0);
    if (!discoveredSources.length) {
      document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(L.hdEmpty) + '</div>';
      return;
    }
    document.getElementById("hd-list").innerHTML = discoveredSources.map((g, gi) =>
      '<div class="disc-group">' +
        '<div class="disc-source"><span>' + esc(g.source || "Local Client") + '</span><span class="mono" style="font-weight:400;color:var(--muted);font-size:0.74rem">' + esc(g.path || "") + '</span></div>' +
        g.servers.map((s, si) => {
          const added = !!s.already_added;
          const cmdStr = [s.command || "", ...(Array.isArray(s.args) ? s.args : [])].filter(Boolean).join(" ");
          const keys = Array.isArray(s.env_keys) ? s.env_keys : [];
          return '<label class="disc-row">' +
            '<input type="checkbox" data-disc-pick="' + gi + ':' + si + '"' + (added ? ' disabled' : ' checked') + ' style="margin-top:3px">' +
            '<div class="disc-info">' +
              '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap"><strong>' + esc(s.name) + '</strong>' +
              (added ? '<span class="pill ok">' + esc(L.hdAlready) + '</span>' : '') + '</div>' +
              '<div class="mono" style="font-size:0.75rem;color:var(--muted);word-break:break-all">' + esc(cmdStr) + '</div>' +
              (keys.length ? '<div class="chip-row">' + keys.map(k => '<span class="chip">ENV: ' + esc(k) + '</span>').join("") + '</div>' : '') +
            '</div>' +
          '</label>';
        }).join("") +
      '</div>'
    ).join("");
  } catch (e) {
    setDlgErr("hd-err", e.message);
    document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
  }
}

async function doHubImport() {
  setDlgErr("hd-err", "");
  const picks = Array.from(document.querySelectorAll('[data-disc-pick]:checked:not(:disabled)'));
  if (!picks.length) {
    setDlgErr("hd-err", tr().hdNeedPick);
    return;
  }
  const bySource = new Map();
  picks.forEach(cb => {
    const [gi, si] = cb.dataset.discPick.split(":").map(Number);
    const g = discoveredSources[gi];
    const s = g && g.servers && g.servers[si];
    if (!g || !s) return;
    if (!bySource.has(g.path)) bySource.set(g.path, []);
    bySource.get(g.path).push(s.name);
  });
  let totalImported = 0;
  try {
    for (const [source_path, names] of bySource.entries()) {
      await apiPost("/_local/api/hub/import", { source_path, names, mode: hdImportMode });
      totalImported += names.length;
    }
    closeModal("hub-discover-dialog");
    showToast(tr().toastHubImported(totalImported));
    refresh(false);
    loadHubPresets(false);
    setTimeout(() => refresh(false), 3000);
  } catch (e) {
    setDlgErr("hd-err", e.message);
  }
}

function parseSimpleArgs(raw) {
  const s = String(raw || "").trim();
  if (!s) return [];
  if (s.includes("\n")) return s.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(s)) !== null) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

async function doHubUpsert() {
  const L = tr();
  setDlgErr("ha-err", "");
  const mode = document.getElementById("ha-mode").value === "catalog" ? "catalog" : "direct";
  const read_only = !!document.getElementById("ha-ro").checked;

  let payload;
  if (haTab === "form") {
    const name = document.getElementById("ha-name").value.trim();
    const command = document.getElementById("ha-cmd").value.trim();
    if (!name || !command) { setDlgErr("ha-err", L.haNeedNameCmd); return; }
    const args = parseSimpleArgs(document.getElementById("ha-args").value);
    const cwd = document.getElementById("ha-cwd").value.trim();
    const env = {};
    document.getElementById("ha-env").value.split(/\r?\n/).forEach(line => {
      const idx = line.indexOf("=");
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k) env[k] = v;
      }
    });
    payload = { name, command, args, cwd, env, mode, read_only, enabled: true };
  } else {
    const rawJson = (document.getElementById("ha-json").value || "").trim();
    if (!rawJson) { setDlgErr("ha-err", L.haBadJson); return; }
    payload = { raw_json: rawJson, mode, read_only };
  }

  try {
    await apiPost("/_local/api/hub/upsert", payload);
    closeModal("hub-add-dialog");
    showToast(L.toastHubUpdated);
    refresh(false);
    loadHubPresets(false);
  } catch (e) {
    setDlgErr("ha-err", e.message);
  }
}

function renderDiffTextHtml(diffText) {
  return String(diffText || "").split(/\r?\n/).map(line => {
    let cls = "diff-line";
    if (line.startsWith("+") && !line.startsWith("+++")) cls += " diff-add";
    else if (line.startsWith("-") && !line.startsWith("---")) cls += " diff-del";
    else if (line.startsWith("@@")) cls += " diff-hunk";
    return '<div class="' + cls + '">' + esc(line || " ") + '</div>';
  }).join("");
}

async function openCheckpointDiff(cpId) {
  const L = tr();
  activeDiffCpId = cpId;
  setDlgErr("diff-err", "");
  setText("diff-sub", cpId);
  document.getElementById("diff-content").innerHTML = '<div style="color:var(--muted)">' + esc(L.diffLoading) + '</div>';
  openModal("diff-dialog");
  try {
    const res = await apiPost("/_local/api/checkpoints/" + encodeURIComponent(cpId) + "/diff", {});
    const diffs = Array.isArray(res.diffs) ? res.diffs : [];
    const box = document.getElementById("diff-content");
    if (diffs.length) {
      box.innerHTML = diffs.map(item =>
        '<div class="diff-file-hdr">' + esc(item.path || "") + (item.status ? (' (' + esc(item.status) + ')') : '') + '</div>' +
        (item.diff ? renderDiffTextHtml(item.diff) : '<div style="color:var(--muted)">' + esc(L.diffEmpty) + '</div>')
      ).join("");
    } else if (res.diff) {
      box.innerHTML = renderDiffTextHtml(res.diff);
    } else {
      box.innerHTML = '<div style="color:var(--muted)">' + esc(L.diffEmpty) + '</div>';
    }
  } catch (e) {
    setDlgErr("diff-err", e.message);
    document.getElementById("diff-content").innerHTML = "";
  }
}

async function triggerCheckpointRestore(cpId) {
  const L = tr();
  openConfirm(L.cpRestoreConfirmTitle, L.cpRestoreConfirmDesc, L.cpRestoreBtn, async () => {
    await apiPost("/_local/api/checkpoints/" + encodeURIComponent(cpId) + "/restore", {});
    closeModal("diff-dialog");
    showToast(L.toastRestored);
    refresh(false);
  });
}

let connectTab = "web";
function buildConnectSnippet(tab) {
  const url = (latestData && (latestData.mcp_url || ("http://127.0.0.1:" + latestData.port + "/mcp"))) || "http://127.0.0.1:8787/mcp";
  if (tab === "web") {
    return (currentLang === "zh"
      ? "# 在 Gemini 网页端 / Claude 网页端添加自定义 MCP：\n"
      : "# Add Custom MCP in Gemini Web / Claude Web:\n") +
      "URL: " + url + "\n" +
      (currentLang === "zh"
        ? "# 首次弹出 OAuth 授权页时，可生成 2 分钟配对码或点击「复制令牌」粘贴验证。"
        : "# On the OAuth consent prompt, use a 2-min pairing code or paste your access token.");
  }
  if (tab === "cli") {
    return 'claude mcp add --transport http gembridge "' + url + '" \\\n  --header "Authorization: Bearer <YOUR_TASK_GATEWAY_TOKEN>"';
  }
  return JSON.stringify({
    mcpServers: {
      gembridge: {
        url: url,
        headers: {
          Authorization: "Bearer <YOUR_TASK_GATEWAY_TOKEN>"
        }
      }
    }
  }, null, 2);
}

function renderConnectSnippet() {
  const pre = document.getElementById("connect-snippet");
  if (!pre) return;
  document.querySelectorAll("[data-conn-tab]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.connTab === connectTab));
  });
  pre.textContent = buildConnectSnippet(connectTab);
}

let activeJobLogId = "";
let jobLogTimer = null;

function stopJobLogPoll() {
  if (jobLogTimer) { clearInterval(jobLogTimer); jobLogTimer = null; }
}

async function fetchJobLogOnce(jid, initial) {
  const L = tr();
  const pre = document.getElementById("job-log-pre");
  const meta = document.getElementById("job-log-meta");
  const cmdEl = document.getElementById("job-log-cmd");
  const cancelBtn = document.getElementById("job-log-cancel");
  try {
    const r = await fetch("/_local/api/jobs/" + encodeURIComponent(jid) + "/output", { cache: "no-store" });
    let d = {};
    try { d = await r.json(); } catch (e) {}
    if (!r.ok || d.ok === false || !d.job) {
      throw new Error(d.error || ("HTTP " + r.status));
    }
    const j = d.job;
    setDlgErr("job-log-err", "");
    setText("job-log-sub", jid + (j.cwd ? (" · " + j.cwd) : ""));
    const active = j.status === "running" || j.status === "queued";
    cancelBtn.hidden = !active;
    meta.innerHTML = statusPillHtml(j.status, j.exit_code) +
      '<span class="pill mono">' + esc(j.tool || "-") + '</span>' +
      (j.elapsed_sec !== undefined && j.elapsed_sec !== null ? '<span class="pill mono">' + esc(j.elapsed_sec + "s") + '</span>' : '');
    const argStr = Array.isArray(j.args) && j.args.length ? (j.tool + " " + j.args.join(" ")) : "";
    cmdEl.hidden = !argStr;
    cmdEl.textContent = argStr;
    const combined = [j.stdout, j.stderr ? ("--- stderr ---\n" + j.stderr) : "", j.error ? ("--- error ---\n" + j.error) : ""].filter(Boolean).join("\n");
    const nextText = combined || L.jobLogEmpty;
    const atBottom = initial || (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 36;
    if (pre.textContent !== nextText) {
      pre.textContent = nextText;
      if (atBottom) pre.scrollTop = pre.scrollHeight;
    }
    if (!active) stopJobLogPoll();
  } catch (e) {
    setDlgErr("job-log-err", e.message);
    stopJobLogPoll();
  }
}

async function openJobLog(jid) {
  const L = tr();
  activeJobLogId = jid;
  stopJobLogPoll();
  setText("job-log-title", L.jobLogTitle);
  setText("job-log-sub", jid);
  document.getElementById("job-log-meta").innerHTML = "";
  document.getElementById("job-log-cmd").hidden = true;
  document.getElementById("job-log-cancel").hidden = true;
  setDlgErr("job-log-err", "");
  document.getElementById("job-log-pre").textContent = L.jobLogLoading;
  openModal("job-log-dialog");
  await fetchJobLogOnce(jid, true);
  const dlg = document.getElementById("job-log-dialog");
  if (dlg && dlg.open && !document.getElementById("job-log-cancel").hidden) {
    jobLogTimer = setInterval(() => {
      if (!dlg.open || activeJobLogId !== jid) { stopJobLogPoll(); return; }
      fetchJobLogOnce(jid, false);
    }, 1500);
  }
}
document.getElementById("job-log-dialog").addEventListener("close", () => {
  stopJobLogPoll();
  activeJobLogId = "";
});

// Central Event Delegation
document.addEventListener("click", async (ev) => {
  const themeBtn = ev.target.closest("[data-theme-btn]");
  if (themeBtn) { applyTheme(themeBtn.dataset.themeBtn, true); return; }

  const langBtn = ev.target.closest("[data-lang-btn]");
  if (langBtn) { setLang(langBtn.dataset.langBtn); return; }

  const navBtn = ev.target.closest(".nav-btn");
  if (navBtn && !navBtn.disabled) { setView(navBtn.dataset.view); return; }

  const filterBtn = ev.target.closest("[data-filter]");
  if (filterBtn) {
    auditFilter = filterBtn.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.filter === auditFilter)));
    renderAuditOnly();
    return;
  }

  const hdModeBtn = ev.target.closest("[data-hd-mode]");
  if (hdModeBtn) {
    const m = hdModeBtn.dataset.hdMode;
    hdImportMode = (m === "catalog" || m === "direct") ? m : "auto";
    document.querySelectorAll("[data-hd-mode]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.hdMode === hdImportMode)));
    return;
  }

  const haTabBtn = ev.target.closest("[data-ha-tab]");
  if (haTabBtn) {
    haTab = haTabBtn.dataset.haTab === "json" ? "json" : "form";
    document.querySelectorAll("[data-ha-tab]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.haTab === haTab)));
    document.getElementById("ha-panel-form").hidden = haTab !== "form";
    document.getElementById("ha-panel-json").hidden = haTab !== "json";
    setDlgErr("ha-err", "");
    return;
  }

  const connTabBtn = ev.target.closest("[data-conn-tab]");
  if (connTabBtn) {
    connectTab = connTabBtn.dataset.connTab;
    renderConnectSnippet();
    return;
  }

  const actEl = ev.target.closest("[data-action]");
  if (!actEl) return;
  const act = actEl.dataset.action;
  const L = tr();

  if (act === "cancel-job" || act === "job-log") { ev.preventDefault(); ev.stopPropagation(); }

  try {
    if (act === "hide-toast") { hideToast(); return; }
    if (act === "close-dialog") { closeModal(actEl.dataset.dialog); return; }
    if (act === "manual-refresh") { await refresh(true); return; }
    if (act === "jump-view") { setView(actEl.dataset.view); return; }
    if (act === "open-revoke") { openModal("revoke-dialog"); return; }

    if (act === "copy-mcp") {
      if (!latestData) return;
      const u = latestData.mcp_url || ("http://127.0.0.1:" + latestData.port + "/mcp");
      await copyText(u);
      showToast(L.toastCopiedUrl(u));
      return;
    }

    if (act === "copy-token") {
      const d = await apiPost("/_local/api/token", {});
      await copyText(d.token);
      showToast(L.toastCopiedTok);
      return;
    }

    if (act === "gen-pairing-code") {
      await generatePairingCode(actEl);
      return;
    }

    if (act === "copy-pairing-code") {
      if (!pairingState.code) return;
      if (Date.now() >= pairingState.expiresAtMs) {
        renderPairingState();
        return;
      }
      await copyText(pairingState.code);
      showToast(L.toastPairCopied);
      return;
    }

    if (act === "toggle-pause") {
      if (!latestData || latestData.read_only) return;
      const next = !latestData.writes_paused;
      await apiPost("/_local/api/pause", { paused: next });
      showToast(next ? L.toastPaused : L.toastResumed);
      refresh(false);
      return;
    }

    if (act === "switch-mode") {
      const mode = actEl.dataset.mode;
      await apiPost("/_local/api/config", { security_profile: mode });
      const mObj = L.modes.find(x => x.id === mode);
      showToast(L.toastModeSwitched(mObj ? mObj.name : mode));
      refresh(false);
      return;
    }

    if (act === "select-ob-mode") {
      obSelectedMode = actEl.dataset.mode;
      renderOnboardingModes();
      return;
    }

    if (act === "complete-onboarding") {
      setDlgErr("ob-err", "");
      const ws = (document.getElementById("ob-ws-input").value || "").trim();
      if (!ws) { setDlgErr("ob-err", L.obNeedWs); return; }
      await apiPost("/_local/api/config", { workspace_root: ws, security_profile: obSelectedMode, complete_setup: true });
      showToast(L.obDone);
      await refresh(false);
      setView("overview");
      return;
    }

    if (act === "open-folder") {
      const target = actEl.dataset.target || "workspace";
      const initP = target === "onboarding"
        ? document.getElementById("ob-ws-input").value.trim()
        : (target === "mount" ? document.getElementById("mdlg-path").value.trim()
        : (target === "hub-cwd" ? document.getElementById("ha-cwd").value.trim() : undefined));
      await openFolderPicker(target, initP);
      return;
    }
    if (act === "fp-up") { await loadFolderPath(fpState.parent); return; }
    if (act === "fp-go") { await loadFolderPath(document.getElementById("fp-path-input").value.trim()); return; }
    if (act === "fp-enter") { await loadFolderPath(actEl.dataset.path); return; }
    if (act === "fp-select") { await selectCurrentFolder(); return; }

    if (act === "toggle-broad-roots") {
      const next = !(latestData && latestData.allow_broad_roots);
      await apiPost("/_local/api/config", { allow_broad_roots: next });
      showToast(next ? L.toastBroadOn : L.toastBroadOff);
      refresh(false);
      return;
    }
    if (act === "mount-all-drives") {
      await apiPost("/_local/api/config", { mount_all_drives: true });
      showToast(L.toastDrivesMounted);
      refresh(false);
      return;
    }
    if (act === "toggle-desktop-handoff") {
      const next = !(latestData && latestData.allow_desktop_handoff);
      const body = next
        ? { allow_desktop_handoff: true }
        : { allow_desktop_handoff: false, allow_clipboard_read: false };
      await apiPost("/_local/api/config", body);
      showToast(next ? L.toastDesktopOn : L.toastDesktopOff);
      refresh(false);
      return;
    }
    if (act === "toggle-clipboard-read") {
      if (!latestData || !latestData.allow_desktop_handoff) return;
      const next = !latestData.allow_clipboard_read;
      await apiPost("/_local/api/config", { allow_clipboard_read: next });
      showToast(next ? L.toastClipReadOn : L.toastClipReadOff);
      refresh(false);
      return;
    }

    if (act === "open-add-mount") {
      setDlgErr("mdlg-err", "");
      document.getElementById("mdlg-path").value = "";
      document.getElementById("mdlg-alias").value = "";
      document.getElementById("mdlg-mode").value = "rw";
      openModal("mount-dialog");
      return;
    }

    if (act === "save-mount") {
      setDlgErr("mdlg-err", "");
      const path = document.getElementById("mdlg-path").value.trim();
      const alias = document.getElementById("mdlg-alias").value.trim();
      const mode = document.getElementById("mdlg-mode").value === "ro" ? "ro" : "rw";
      if (!path || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$/.test(alias)) {
        setDlgErr("mdlg-err", L.mdlgNeedBoth);
        return;
      }
      const mounts = normalizeMounts(latestData);
      if (mounts.some(m => m.alias.toLowerCase() === alias.toLowerCase())) {
        setDlgErr("mdlg-err", L.mdlgDupAlias);
        return;
      }
      mounts.push({ alias, path, mode });
      try {
        await apiPost("/_local/api/config", { extra_mounts: mounts });
        closeModal("mount-dialog");
        showToast(L.toastMountsUpdated);
        refresh(false);
      } catch (e) { setDlgErr("mdlg-err", e.message); }
      return;
    }

    if (act === "toggle-mount-mode") {
      const alias = actEl.dataset.alias;
      const mounts = normalizeMounts(latestData).map(m =>
        m.alias === alias ? { ...m, mode: (m.mode === "ro" ? "rw" : "ro") } : m
      );
      await apiPost("/_local/api/config", { extra_mounts: mounts });
      showToast(L.toastMountsUpdated);
      refresh(false);
      return;
    }

    if (act === "remove-mount") {
      const alias = actEl.dataset.alias;
      const mounts = normalizeMounts(latestData).filter(m => m.alias !== alias);
      await apiPost("/_local/api/config", { extra_mounts: mounts });
      showToast(L.toastMountsUpdated);
      refresh(false);
      return;
    }

    if (act === "hub-refresh-presets") {
      await loadHubPresets(true);
      return;
    }

    if (act === "hub-add-preset") {
      const presetId = actEl.dataset.presetId;
      if (!presetId || addingPresets.has(presetId)) return;
      addingPresets.add(presetId);
      lastSig.hubPresets = "";
      renderHubPresets();
      try {
        await apiPost("/_local/api/hub/preset", { preset_id: presetId, probe: true });
        const meta = (L.hubPresetMeta && L.hubPresetMeta[presetId]) || {};
        showToast(L.toastPresetAdded(meta.label || presetId));
        await Promise.all([refresh(false), loadHubPresets(false)]);
        setTimeout(() => refresh(false), 3000);
      } finally {
        addingPresets.delete(presetId);
        lastSig.hubPresets = "";
        renderHubPresets();
      }
      return;
    }

    if (act === "open-hub-discover") { await openHubDiscover(); return; }
    if (act === "hub-do-import") { await doHubImport(); return; }

    if (act === "open-hub-add") {
      setDlgErr("ha-err", "");
      document.getElementById("ha-name").value = "";
      document.getElementById("ha-cmd").value = "";
      document.getElementById("ha-args").value = "";
      document.getElementById("ha-cwd").value = "";
      document.getElementById("ha-env").value = "";
      document.getElementById("ha-json").value = "";
      document.getElementById("ha-mode").value = "direct";
      document.getElementById("ha-ro").checked = false;
      openModal("hub-add-dialog");
      return;
    }
    if (act === "hub-do-upsert") { await doHubUpsert(); return; }

    if (act === "hub-toggle-enable") {
      const name = actEl.dataset.name;
      const enabled = actEl.dataset.next === "true";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { enabled });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-set-mode") {
      const name = actEl.dataset.name;
      const mode = actEl.dataset.mode === "catalog" ? "catalog" : "direct";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { mode });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-toggle-ro") {
      const name = actEl.dataset.name;
      const read_only = actEl.dataset.next === "true";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { read_only });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-batch") {
      const batchAct = actEl.dataset.batch || "optimize_smart";
      actEl.disabled = true;
      try {
        const res = await apiPost("/_local/api/hub/batch", { action: batchAct });
        if (batchAct === "refresh_all") {
          showToast(L.toastHubRefreshAll(res.succeeded ?? 0, res.total ?? 0));
        } else {
          showToast(L.toastHubOptimized(res.changed_count ?? 0));
        }
        refresh(false);
      } finally {
        actEl.disabled = false;
      }
      return;
    }
    if (act === "hub-refresh") {
      const name = actEl.dataset.name;
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/refresh", {});
      showToast(L.toastHubRefreshed(name));
      refresh(false);
      return;
    }
    if (act === "hub-delete") {
      const name = actEl.dataset.name;
      openConfirm(L.hubDelConfirmTitle(name), L.hubDelConfirmDesc, L.hubDelete, async () => {
        await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/delete", {});
        showToast(L.toastHubDeleted(name));
        await refresh(false);
        loadHubPresets(false);
      });
      return;
    }

    if (act === "proc-ctrlc") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/write", { input: "", send_ctrl_c: true });
      showToast(L.toastProcCtrlC);
      refresh(false);
      return;
    }
    if (act === "proc-stop") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/stop", {});
      showToast(L.toastProcStopped);
      refresh(false);
      return;
    }
    if (act === "copy-snippet") {
      await copyText(buildConnectSnippet(connectTab));
      showToast(L.toastCopiedSnippet);
      return;
    }

    if (act === "job-log") {
      await openJobLog(actEl.dataset.id);
      return;
    }

    if (act === "job-log-copy") {
      const txt = document.getElementById("job-log-pre").textContent || "";
      await copyText(txt);
      showToast(L.toastCopiedLog);
      return;
    }

    if (act === "job-log-cancel" && activeJobLogId) {
      await apiPost("/_local/api/jobs/" + encodeURIComponent(activeJobLogId) + "/cancel", {});
      showToast(L.toastCancelled(activeJobLogId));
      await fetchJobLogOnce(activeJobLogId, false);
      refresh(false);
      return;
    }

    if (act === "cancel-job") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/jobs/" + encodeURIComponent(id) + "/cancel", {});
      showToast(L.toastCancelled(id));
      refresh(false);
      return;
    }
    if (act === "cp-diff") { await openCheckpointDiff(actEl.dataset.id); return; }
    if (act === "cp-restore") { await triggerCheckpointRestore(actEl.dataset.id); return; }
    if (act === "diff-trigger-restore" && activeDiffCpId) { await triggerCheckpointRestore(activeDiffCpId); return; }
  } catch (e) {
    if (act === "complete-onboarding") setDlgErr("ob-err", e.message);
    else showToast(L.toastErr(e.message));
  }
});

// Input & Form Handlers
document.getElementById("audit-search").addEventListener("input", renderAuditOnly);
document.getElementById("fp-filter-input").addEventListener("input", renderFolderList);
document.getElementById("fp-path-input").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    ev.preventDefault();
    loadFolderPath(ev.target.value.trim());
  }
});

document.addEventListener("input", (ev) => {
  const inp = ev.target.closest("[data-proc-input]");
  if (inp) setCappedMap(procDrafts, inp.dataset.procInput, inp.value, MAX_PROC_DRAFTS);
});

document.addEventListener("submit", async (ev) => {
  const form = ev.target.closest("[data-proc-form]");
  if (!form) return;
  ev.preventDefault();
  const id = form.dataset.procForm;
  const inp = form.querySelector("[data-proc-input]");
  if (!inp) return;
  const val = inp.value;
  try {
    await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/write", { input: val + "\n", send_ctrl_c: false });
    inp.value = "";
    setCappedMap(procDrafts, id, "", MAX_PROC_DRAFTS);
    showToast(tr().toastProcSent);
    refresh(false);
  } catch (e) {
    showToast(tr().toastErr(e.message));
  }
});

// Track <details> open states across polls (bounded)
document.addEventListener("toggle", (ev) => {
  const el = ev.target;
  if (!(el instanceof HTMLDetailsElement)) return;
  if (el.dataset.jobId) {
    if (el.open) addCappedSet(openJobIds, el.dataset.jobId, MAX_OPEN_JOBS);
    else openJobIds.delete(el.dataset.jobId);
  }
  if (el.dataset.auditKey) {
    if (el.open) addCappedSet(openAuditKeys, el.dataset.auditKey, MAX_OPEN_AUDIT);
    else openAuditKeys.delete(el.dataset.auditKey);
  }
}, true);

// Cross-tab Sync & Smart Visibility/Dialog-Aware Polling
window.addEventListener("storage", (ev) => {
  if (ev.key === "gembridge-theme") applyTheme(ev.newValue || "light", false);
  if (ev.key === "gembridge-lang") {
    currentLang = (ev.newValue === "en") ? "en" : "zh";
    resetSigs();
    applyStaticLabels();
    if (latestData) render(latestData);
    renderHubPresets();
  }
});

document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !document.querySelector("dialog[open]")) {
    refresh(false);
  }
});

wireAllDialogs();
applyTheme(document.documentElement.dataset.theme || "light", false);
applyStaticLabels();
syncVisibleView();
refresh(false);
if (currentView === "hub") {
  loadHubPresets(false);
}
setInterval(() => {
  if (document.hidden || document.querySelector("dialog[open]")) return;
  refresh(false);
}, 2000);
