const state = {
  hotstrings: [],
  hotkeys: [],
  selectedHs: null,
  selectedHk: null,
  config: {},
};

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  if (!res.ok) {
    const msg = data?.detail?.errors
      ? data.detail.errors.map((e) => e.message).join("; ")
      : (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || data));
    throw new Error(msg || res.statusText);
  }
  return data;
}

function toast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.hidden = false;
  el.textContent = msg;
  el.style.borderColor = isError ? "var(--danger)" : "var(--ok)";
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.hidden = true; }, 3200);
}

function switchTab(name) {
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
  if (name === "conflicts") refreshConflicts();
  if (name === "ai") refreshAiStatus();
}

document.getElementById("tabs").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-tab]");
  if (btn) switchTab(btn.dataset.tab);
});

/* ---- Hotstrings ---- */
async function loadHotstrings() {
  const data = await api("/api/hotstrings");
  state.hotstrings = data.hotstrings || [];
  renderHsList();
}

function renderHsList() {
  const list = document.getElementById("hs-list");
  list.innerHTML = "";
  state.hotstrings.forEach((hs) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = state.selectedHs === hs.id ? "active" : "";
    btn.innerHTML = `<strong>${escapeHtml(hs.trigger || "")}</strong><span class="meta">${escapeHtml(hs.id)} · ${escapeHtml(hs.type || "")}${hs.enabled === false ? " · disabled" : ""}</span>`;
    btn.onclick = () => selectHs(hs.id);
    list.appendChild(btn);
  });
}

function selectHs(id) {
  state.selectedHs = id;
  const hs = state.hotstrings.find((h) => h.id === id);
  renderHsList();
  const form = document.getElementById("hs-form");
  if (!hs) return;
  form.id.value = hs.id || "";
  form.trigger.value = hs.trigger || "";
  form.description.value = hs.description || "";
  form.type.value = hs.type || "static";
  form.enabled.checked = hs.enabled !== false;
  form.template.value = hs.fallback_template || hs.template || "";
  form.ai_enabled.checked = !!(hs.ai && hs.ai.enabled);
  form.ai_system.value = (hs.ai && hs.ai.system) || "";
  form.ai_user.value = (hs.ai && hs.ai.user) || "";
  form.image_url.value = hs.image_url || "";
  form.cache_name.value = hs.cache_name || "";
}

document.getElementById("hs-new").onclick = () => {
  const id = `custom_${Date.now()}`;
  state.hotstrings.push({
    id,
    trigger: ":new",
    enabled: true,
    type: "static",
    description: "New hotstring",
    template: "",
  });
  selectHs(id);
};

document.getElementById("hs-reload").onclick = () => loadHotstrings().then(() => toast("Reloaded")).catch((e) => toast(e.message, true));

document.getElementById("hs-form").onsubmit = async (e) => {
  e.preventDefault();
  const form = e.target;
  const existing = state.hotstrings.find((h) => h.id === state.selectedHs) || {};
  const rule = {
    ...existing,
    id: form.id.value.trim(),
    trigger: form.trigger.value,
    description: form.description.value,
    type: form.type.value,
    enabled: form.enabled.checked,
  };
  if (rule.type === "ai") {
    rule.ai = {
      enabled: form.ai_enabled.checked,
      system: form.ai_system.value,
      user: form.ai_user.value,
    };
    rule.fallback_template = form.template.value;
    delete rule.template;
  } else if (rule.type === "image") {
    rule.image_url = form.image_url.value;
    rule.cache_name = form.cache_name.value;
  } else {
    rule.template = form.template.value;
  }
  try {
    await api("/api/hotstrings", { method: "POST", body: JSON.stringify({ rule }) });
    toast("Hotstring saved");
    await loadHotstrings();
    selectHs(rule.id);
  } catch (err) {
    toast(err.message, true);
  }
};

document.getElementById("hs-delete").onclick = async () => {
  if (!state.selectedHs) return;
  if (!confirm(`Delete ${state.selectedHs}?`)) return;
  try {
    await api(`/api/hotstrings/${encodeURIComponent(state.selectedHs)}`, { method: "DELETE" });
    state.selectedHs = null;
    toast("Deleted");
    await loadHotstrings();
  } catch (err) {
    toast(err.message, true);
  }
};

/* ---- Hotkeys ---- */
async function loadHotkeys() {
  const data = await api("/api/hotkeys");
  state.hotkeys = data.hotkeys || [];
  renderHkList();
}

function renderHkList() {
  const list = document.getElementById("hk-list");
  list.innerHTML = "";
  state.hotkeys.forEach((hk) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = state.selectedHk === hk.id ? "active" : "";
    btn.innerHTML = `<strong>${escapeHtml(hk.combo || "")}</strong><span class="meta">${escapeHtml(hk.id)} · ${escapeHtml(hk.action || "")}</span>`;
    btn.onclick = () => selectHk(hk.id);
    list.appendChild(btn);
  });
}

function selectHk(id) {
  state.selectedHk = id;
  const hk = state.hotkeys.find((h) => h.id === id);
  renderHkList();
  const form = document.getElementById("hk-form");
  if (!hk) return;
  form.id.value = hk.id || "";
  form.combo.value = hk.combo || "";
  form.description.value = hk.description || "";
  form.action.value = hk.action || "show_help";
  form.enabled.checked = hk.enabled !== false;
}

document.getElementById("hk-new").onclick = () => {
  const id = `hk_${Date.now()}`;
  state.hotkeys.push({ id, combo: "ctrl+shift+x", enabled: true, description: "New hotkey", action: "show_help" });
  selectHk(id);
};
document.getElementById("hk-reload").onclick = () => loadHotkeys().then(() => toast("Reloaded")).catch((e) => toast(e.message, true));

document.getElementById("hk-form").onsubmit = async (e) => {
  e.preventDefault();
  const form = e.target;
  const rule = {
    id: form.id.value.trim(),
    combo: form.combo.value.trim().toLowerCase(),
    description: form.description.value,
    action: form.action.value,
    enabled: form.enabled.checked,
  };
  try {
    await api("/api/hotkeys", { method: "POST", body: JSON.stringify({ rule }) });
    toast("Hotkey saved");
    await loadHotkeys();
    selectHk(rule.id);
  } catch (err) {
    toast(err.message, true);
  }
};

document.getElementById("hk-delete").onclick = async () => {
  if (!state.selectedHk) return;
  if (!confirm(`Delete ${state.selectedHk}?`)) return;
  try {
    await api(`/api/hotkeys/${encodeURIComponent(state.selectedHk)}`, { method: "DELETE" });
    state.selectedHk = null;
    toast("Deleted");
    await loadHotkeys();
  } catch (err) {
    toast(err.message, true);
  }
};

/* ---- Phrase banks ---- */
async function loadPhrases() {
  const data = await api("/api/phrase-banks");
  document.getElementById("pb-json").value = JSON.stringify(data.banks || {}, null, 2);
}
document.getElementById("pb-reload").onclick = () => loadPhrases().then(() => toast("Reloaded")).catch((e) => toast(e.message, true));
document.getElementById("pb-save").onclick = async () => {
  try {
    const banks = JSON.parse(document.getElementById("pb-json").value);
    await api("/api/phrase-banks", { method: "PUT", body: JSON.stringify({ banks }) });
    toast("Phrase banks saved");
  } catch (err) {
    toast(err.message, true);
  }
};

/* ---- Config ---- */
async function loadConfig() {
  const data = await api("/api/config");
  state.config = data.data || {};
  document.getElementById("cfg-path").textContent = data.path || "";
  const root = document.getElementById("cfg-editor");
  root.innerHTML = "";
  Object.entries(state.config).forEach(([section, values]) => {
    const box = document.createElement("div");
    box.className = "cfg-section";
    box.innerHTML = `<h3>${escapeHtml(section)}</h3>`;
    const grid = document.createElement("div");
    grid.className = "cfg-grid";
    Object.entries(values).forEach(([key, val]) => {
      const label = document.createElement("label");
      label.textContent = key;
      const input = document.createElement("input");
      input.dataset.section = section;
      input.dataset.key = key;
      input.value = val;
      label.appendChild(input);
      grid.appendChild(label);
    });
    box.appendChild(grid);
    root.appendChild(box);
  });
}

document.getElementById("cfg-reload").onclick = () => loadConfig().then(() => toast("Reloaded")).catch((e) => toast(e.message, true));
document.getElementById("cfg-save").onclick = async () => {
  const data = {};
  document.querySelectorAll("#cfg-editor input").forEach((input) => {
    const s = input.dataset.section;
    const k = input.dataset.key;
    data[s] = data[s] || {};
    data[s][k] = input.value;
  });
  try {
    await api("/api/config", { method: "PUT", body: JSON.stringify({ data }) });
    toast("config.ini saved");
  } catch (err) {
    toast(err.message, true);
  }
};

/* ---- AI ---- */
async function refreshAiStatus() {
  const data = await api("/api/ai/status");
  document.getElementById("ai-status").textContent = data.configured
    ? "A key is stored in the OS keyring."
    : "No API key configured yet.";
}
document.getElementById("ai-save").onclick = async () => {
  const api_key = document.getElementById("ai-key").value.trim();
  if (!api_key) return toast("Enter a key first", true);
  try {
    await api("/api/ai/key", { method: "POST", body: JSON.stringify({ api_key }) });
    document.getElementById("ai-key").value = "";
    toast("Key saved to keyring");
    refreshAiStatus();
  } catch (err) {
    toast(err.message, true);
  }
};
document.getElementById("ai-clear").onclick = async () => {
  try {
    await api("/api/ai/key", { method: "DELETE" });
    toast("Key cleared");
    refreshAiStatus();
  } catch (err) {
    toast(err.message, true);
  }
};
document.getElementById("ai-test").onclick = async () => {
  const api_key = document.getElementById("ai-key").value.trim();
  const body = api_key ? { api_key } : undefined;
  try {
    const result = await api("/api/ai/test", { method: "POST", body: body ? JSON.stringify(body) : "{}" });
    document.getElementById("ai-result").textContent = JSON.stringify(result, null, 2);
    toast(result.ok ? "API key works" : "API test failed", !result.ok);
  } catch (err) {
    toast(err.message, true);
  }
};

/* ---- Conflicts ---- */
async function refreshConflicts() {
  const data = await api("/api/conflicts");
  const errBox = document.getElementById("cf-errors");
  const warnBox = document.getElementById("cf-warnings");
  errBox.innerHTML = "<h3>Errors</h3>";
  warnBox.innerHTML = "<h3>Warnings (incl. KDE global shortcuts)</h3>";
  if (!(data.errors || []).length) {
    errBox.innerHTML += `<div class="issue ok">No self-conflicts.</div>`;
  } else {
    data.errors.forEach((i) => {
      errBox.innerHTML += `<div class="issue error"><strong>${escapeHtml(i.id)}</strong> — ${escapeHtml(i.message)}</div>`;
    });
  }
  if (!(data.warnings || []).length) {
    warnBox.innerHTML += `<div class="issue ok">No KDE conflicts detected.</div>`;
  } else {
    data.warnings.forEach((i) => {
      warnBox.innerHTML += `<div class="issue"><strong>${escapeHtml(i.id)}</strong> — ${escapeHtml(i.message)}</div>`;
    });
  }
}
document.getElementById("cf-refresh").onclick = () => refreshConflicts().then(() => toast("Refreshed")).catch((e) => toast(e.message, true));

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

(async function init() {
  try {
    await Promise.all([loadHotstrings(), loadHotkeys(), loadPhrases(), loadConfig(), refreshAiStatus()]);
    if (state.hotstrings[0]) selectHs(state.hotstrings[0].id);
    if (state.hotkeys[0]) selectHk(state.hotkeys[0].id);
  } catch (err) {
    toast(err.message, true);
  }
})();
