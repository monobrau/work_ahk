const state = {
  hotstrings: [],
  hotkeys: [],
  banks: {},
  meta: { builtins: [], categories: [], config_keys: {}, platform: "" },
  issues: {},
  selectedHs: null,   // id of the saved hotstring in the editor; null while editing a new one
  builtin: null,
  base: null,         // rule as opened, so keys the editor doesn't know about survive a save
  bankEdits: {},      // phrase bank name -> edited variants, saved together with the hotstring
  clean: "",
  autoId: false,
  variantKey: null,
  selectedHk: null,
  hkBase: null,       // hotkey as opened, so keys the editor doesn't know about survive a save
  hkClean: "",
  hkPersisted: new Set(),
  selectedBank: null,
  bankDraft: null,
  bankClean: "",
  newBank: false,
  config: {},
};

const FORM_ANSWERS = {
  scan: ["chkdsk_status", "sfc_status", "dism_status"],
  schedule: ["urgency", "hours", "remote_onsite", "engineer", "participants", "confirm", "downtime", "todo"],
};
const BANK_REF = /\{\{\s*random:\s*([^{}\s]+)\s*\}\}/g;
const BANK_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/;
const MANAGED = new Set(["id", "trigger", "enabled", "category", "type", "description", "template", "fallback_template",
  "ai", "prompt", "image_url", "cache_name", "action", "output"]);
const SIGNATURE = "\n\n{{random:signoff}}\n\n{{user_name}}";
const STARTERS = {
  note: { rule: { template: `{{greeting}},\n\n${SIGNATURE}`, category: "Ticket notes" }, cursor: "{{greeting}},\n\n".length },
  soc: { rule: { template: `{{greeting}} SOC Team,\n\n${SIGNATURE}`, category: "SOC replies" }, cursor: "{{greeting}} SOC Team,\n\n".length },
  variants: { rule: { template: `{{greeting}},\n\n{{random:@_text}}${SIGNATURE}`, category: "Ticket notes" }, banks: { "@_text": [""] } },
  ask: {
    rule: {
      template: `{{greeting}},\n\n{{input.notes}}${SIGNATURE}`,
      category: "Ticket notes",
      prompt: { fields: [{ id: "notes", label: "Notes", type: "text", multiline: true }] },
    },
  },
  text: { rule: { template: "" }, cursor: 0 },
  script: { rule: { template: "", output: "paste_lf", category: "ScreenConnect scripts" }, cursor: 0 },
  image: { rule: { type: "image", image_url: "", category: "Images & fun" } },
};

const $ = (id) => document.getElementById(id);
const hsForm = $("hs-form");
const F = (name) => hsForm.elements.namedItem(name);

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
  toast._t = setTimeout(() => { el.hidden = true; }, isError ? 6000 : 3200);
}

function switchTab(name) {
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
  if (name === "conflicts") refreshConflicts();
  if (name === "ai") refreshAiStatus();
  if (name === "config") loadSuggestions().catch((e) => toast(e.message, true));
}

document.getElementById("tabs").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-tab]");
  if (btn) switchTab(btn.dataset.tab);
});

function el(tag, className, html) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (html !== undefined) node.innerHTML = html;
  return node;
}

function slug(text) {
  return String(text).toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "");
}

/** Keep a saved value that the dropdown doesn't list, so opening and saving it doesn't change it. */
function ensureOption(select, value) {
  [...select.querySelectorAll("option[data-extra]")].forEach((opt) => opt.remove());
  if (value && ![...select.options].some((opt) => opt.value === value)) {
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = value;
    opt.dataset.extra = "1";
    select.appendChild(opt);
  }
  select.value = value || select.options[0]?.value || "";
}

function autoGrow(ta) {
  ta.style.height = "auto";
  ta.style.height = `${ta.scrollHeight + 2}px`;
}

const sortKey = (trigger) => String(trigger || "").replace(/^[:@]+/, "").toLowerCase();
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/* ---- Shared helpers for hotstrings and phrase banks ---- */
function bankRefs(text) {
  return [...new Set([...String(text || "").matchAll(BANK_REF)].map((m) => m[1]))];
}

function ruleTexts(rule) {
  return [rule.template, rule.fallback_template, rule.ai?.system, rule.ai?.user].filter(Boolean);
}

function refsOfRule(rule) {
  return [...new Set(ruleTexts(rule).flatMap(bankRefs))];
}

function hotstringsUsingBank(name, exceptId) {
  return state.hotstrings.filter((h) => h.id !== exceptId && refsOfRule(h).includes(name));
}

function banksUsingBank(name) {
  return Object.entries(state.banks).filter(([n, phrases]) => n !== name && phrases.some((p) => bankRefs(p).includes(name))).map(([n]) => n);
}

function uniqueBankName(base) {
  let name = base;
  for (let n = 2; name in state.banks || name in state.bankEdits; n++) name = `${base}_${n}`;
  return name;
}

/** Editable list of variants; calls onChange with the current list after every edit. */
function phraseList(phrases, onChange) {
  const wrap = el("div", "phrases");
  const rows = el("div");
  const emit = () => onChange([...rows.querySelectorAll("textarea")].map((t) => t.value));
  const addRow = (text, focus) => {
    const row = el("div", "phrase-row");
    const ta = document.createElement("textarea");
    ta.rows = 1;
    ta.value = text;
    ta.placeholder = "One way of saying it…";
    const rm = el("button", "danger icon", "✕");
    rm.type = "button";
    rm.title = "Remove this variant";
    rm.onclick = () => { row.remove(); emit(); };
    row.append(ta, rm);
    rows.appendChild(row);
    requestAnimationFrame(() => autoGrow(ta));
    if (focus) ta.focus();
  };
  phrases.forEach((p) => addRow(p));
  const add = el("button", "secondary small", "+ Add variant");
  add.type = "button";
  add.onclick = () => { addRow("", true); emit(); };
  wrap.addEventListener("input", (e) => {
    e.stopPropagation();
    if (e.target.tagName === "TEXTAREA") autoGrow(e.target);
    emit();
  });
  wrap.append(rows, add);
  return wrap;
}

/* ---- Hotstrings: list ---- */
async function loadHotstrings() {
  const data = await api("/api/hotstrings");
  state.hotstrings = data.hotstrings || [];
  renderHsList();
}

async function loadBanks() {
  const data = await api("/api/phrase-banks");
  state.banks = data.banks || {};
  refreshBankPicker();
  renderPbList();
}

async function loadMeta() {
  state.meta = await api("/api/meta");
  $("hs-categories").innerHTML = state.meta.categories.map((c) => `<option value="${escapeHtml(c)}">`).join("");
  const cfg = $("hs-insert-config");
  cfg.innerHTML = `<option value="">Config value…</option>` + Object.entries(state.meta.config_keys || {})
    .map(([section, keys]) => `<optgroup label="${escapeHtml(section)}">${keys
      .map((k) => `<option value="${escapeHtml(`${section}.${k}`)}">${escapeHtml(k)}</option>`).join("")}</optgroup>`)
    .join("");
  renderHsList();
}

async function loadIssues() {
  const data = await api("/api/conflicts");
  state.issues = {};
  [...(data.errors || []), ...(data.warnings || [])].forEach((i) => {
    (state.issues[i.id] = state.issues[i.id] || []).push(i.message);
  });
  renderHsList();
}

function collapsedGroups() {
  try { return new Set(JSON.parse(localStorage.getItem("hs-collapsed") || "[]")); } catch { return new Set(); }
}

function hsItem(rule) {
  const btn = el("button", `item${rule.enabled === false ? " off" : ""}${state.selectedHs === rule.id ? " active" : ""}`);
  btn.type = "button";
  const badges = [];
  if (rule.enabled === false) badges.push(`<em class="badge">off</em>`);
  if (rule.type === "ai") badges.push(`<em class="badge">AI</em>`);
  if (rule.type === "image") badges.push(`<em class="badge">image</em>`);
  if (rule.type === "action") badges.push(`<em class="badge">action</em>`);
  if (rule.prompt) badges.push(`<em class="badge">asks</em>`);
  const issues = state.issues[rule.id];
  if (issues) badges.push(`<em class="badge warn" title="${escapeHtml(issues.join("\n"))}">⚠</em>`);
  btn.innerHTML = `<strong>${escapeHtml(rule.trigger || "")}</strong>${badges.join("")}<span class="meta">${escapeHtml(rule.description || rule.id)}</span>`;
  btn.onclick = () => guardHs(() => openHs(rule.id));
  return btn;
}

function hsGroup(list, name, items, collapsed, searching) {
  const group = el("div", "group");
  const isCollapsed = !searching && collapsed.has(name);
  const head = el("button", "group-head", `<span class="caret">${isCollapsed ? "▸" : "▾"}</span>${escapeHtml(name)}<span class="count">${items.length}</span>`);
  head.type = "button";
  head.onclick = () => {
    if (searching) return;
    const set = collapsedGroups();
    if (set.has(name)) set.delete(name); else set.add(name);
    localStorage.setItem("hs-collapsed", JSON.stringify([...set]));
    renderHsList();
  };
  group.appendChild(head);
  if (!isCollapsed) items.forEach((item) => group.appendChild(item));
  list.appendChild(group);
}

function triggerCharacter() {
  const section = state.config.Hotstrings || {};
  const symbol = String(section.trigger || ":").trim();
  return symbol.length === 1 ? symbol : ":";
}

function showTriggerCharacter() {
  const input = $("hs-trigger-char");
  if (input && document.activeElement !== input) input.value = triggerCharacter();
}

function hotstringTriggerNote() {
  const symbol = triggerCharacter();
  const now = symbol === ":" ? "" : ` Right now that character is “${symbol}”.`;
  return `A trigger that starts with : is typed with that character, or with the one character in Trigger character above.${now} @iso and ntpconfig are not changed.`;
}

function renderHsList() {
  const list = $("hs-list");
  const terms = $("hs-search").value.toLowerCase().split(/\s+/).filter(Boolean);
  const searching = terms.length > 0;
  const matches = (parts) => {
    const hay = parts.filter(Boolean).join("\n").toLowerCase();
    return terms.every((t) => hay.includes(t));
  };
  const groups = new Map();
  let shown = 0;
  state.hotstrings
    .filter((h) => matches([h.trigger, h.id, h.description, h.category, ...ruleTexts(h)]))
    .sort((a, b) => sortKey(a.trigger).localeCompare(sortKey(b.trigger)))
    .forEach((h) => {
      const cat = h.category || "Uncategorized";
      if (!groups.has(cat)) groups.set(cat, []);
      groups.get(cat).push(h);
      shown++;
    });
  const collapsed = collapsedGroups();
  list.innerHTML = "";
  const note = el("p", "hint pad");
  note.textContent = hotstringTriggerNote();
  list.appendChild(note);
  if (state.selectedHs === null && !hsForm.hidden) {
    const draft = el("button", "item active draft", `<strong>${escapeHtml(F("trigger").value || ":")}</strong><em class="badge">new, unsaved</em>`);
    draft.type = "button";
    list.appendChild(draft);
  }
  [...groups.keys()]
    .sort((a, b) => (a === "Uncategorized") - (b === "Uncategorized") || a.localeCompare(b))
    .forEach((cat) => hsGroup(list, cat, groups.get(cat).map(hsItem), collapsed, searching));
  let builtinShown = 0;
  if ($("hs-show-builtins").checked) {
    const builtins = (state.meta.builtins || [])
      .filter((b) => matches([b.trigger, b.description, b.file]))
      .sort((a, b) => sortKey(a.trigger).localeCompare(sortKey(b.trigger)))
      .map((b) => {
        const btn = el("button", `item readonly${state.builtin === b ? " active" : ""}`,
          `<strong>${escapeHtml(b.trigger)}</strong><em class="badge">AHK</em><span class="meta">${escapeHtml(b.description || `${b.file}:${b.line}`)}</span>`);
        btn.type = "button";
        btn.onclick = () => guardHs(() => openBuiltin(b));
        return btn;
      });
    if (builtins.length) {
      builtinShown = builtins.length;
      hsGroup(list, "AutoHotkey code (read-only)", builtins, collapsed, searching);
    }
  }
  const drafting = state.selectedHs === null && !hsForm.hidden;
  if (!shown && !builtinShown && !drafting) list.appendChild(el("p", "hint pad", "Nothing matches."));
  $("hs-count").textContent = `${state.hotstrings.length} hotstrings${searching ? `, ${shown} shown` : ""}`;
}

/* ---- Hotstrings: editor ---- */
function showPane(which) {
  $("hs-empty").hidden = which !== "empty";
  $("hs-builtin").hidden = which !== "builtin";
  hsForm.hidden = which !== "form";
  $("hs-preview").hidden = which !== "form";
}

function closeEditor() {
  state.selectedHs = null;
  state.builtin = null;
  state.bankEdits = {};
  showPane("empty");
  renderHsList();
}

function openBuiltin(b) {
  state.selectedHs = null;
  state.builtin = b;
  const shared = state.hotstrings.find((h) => h.trigger === b.trigger);
  $("hs-builtin").innerHTML = `
    <div class="editor-head"><h2>${escapeHtml(b.trigger)}</h2><em class="badge">AutoHotkey code</em></div>
    <p>${escapeHtml(b.description || "No description comment above it.")}</p>
    <p class="hint">This one is written as AutoHotkey code in <code>${escapeHtml(b.file)}:${b.line}</code> because it drives
      other windows or needs custom logic. It only runs on Windows. Saving a normal hotstring with this trigger replaces it there.</p>
    ${shared ? `<p class="issue">The shared hotstring <strong>${escapeHtml(shared.id)}</strong> uses the same trigger and replaces it on Windows.</p>` : ""}
    <div class="toolbar"><button type="button" id="hs-builtin-edit">${shared ? "Edit the shared hotstring" : "Edit as a hotstring"}</button></div>`;
  $("hs-builtin-edit").onclick = () => editBuiltinAsHotstring(b);
  showPane("builtin");
  renderHsList();
}

function editBuiltinAsHotstring(b) {
  const shared = state.hotstrings.find((h) => h.trigger === b.trigger);
  if (shared) {
    openHs(shared.id);
    return;
  }
  state.selectedHs = null;
  loadEditor({
    id: idFromTrigger(b.trigger),
    trigger: b.trigger,
    enabled: true,
    type: "template",
    description: b.description || "",
    template: "",
  }, true);
  toast("Save to use this instead of the AutoHotkey version.");
}

function openHs(id) {
  const rule = state.hotstrings.find((h) => h.id === id);
  if (!rule) return closeEditor();
  state.selectedHs = id;
  loadEditor(structuredClone(rule), false);
}

function kindOf(rule) {
  return ["ai", "image", "action"].includes(rule.type) ? rule.type : "text";
}

function loadEditor(rule, isNew, bankEdits = {}) {
  state.builtin = null;
  state.base = rule;
  state.bankEdits = bankEdits;
  state.autoId = isNew;
  const prompt = rule.prompt || {};
  F("trigger").value = rule.trigger || "";
  F("category").value = rule.category || "";
  F("enabled").checked = rule.enabled !== false;
  F("description").value = rule.description || "";
  F("kind").value = kindOf(rule);
  F("asks").value = FORM_ANSWERS[prompt.form] ? prompt.form : (prompt.fields || []).length ? "fields" : "none";
  F("output").value = rule.output || "";
  F("ai_enabled").checked = !!rule.ai?.enabled;
  F("ai_system").value = rule.ai?.system || "";
  F("ai_user").value = rule.ai?.user || "";
  F("text").value = (rule.type === "ai" ? rule.fallback_template ?? rule.template : rule.template) || "";
  F("image_url").value = rule.image_url || "";
  F("cache_name").value = rule.cache_name || "";
  ensureOption(F("action"), rule.action || "fetch_ip");
  F("id").value = rule.id || "";
  hsForm.querySelector("details.advanced").open = false;
  renderFields(prompt.fields || []);
  showPane("form");
  updateVisibility();
  renderVariants(true);
  state.clean = isNew ? "" : snapshot();
  $("hs-title").textContent = isNew ? "New hotstring" : rule.trigger;
  updateDirty();
  renderHsList();
  schedulePreview(0);
}

function collectFields() {
  return [...$("hs-fields").querySelectorAll(".field-row")].map((row) => {
    const extra = JSON.parse(row.dataset.extra || "{}");
    const value = (k) => row.querySelector(`[data-k="${k}"]`);
    const field = { id: value("id").value.trim(), label: value("label").value.trim(), type: extra.type || "text" };
    if (value("optional").checked) field.optional = true;
    if (value("multiline").checked) field.multiline = true;
    for (const [k, v] of Object.entries(extra)) if (!["id", "label", "type", "optional", "multiline"].includes(k)) field[k] = v;
    return field;
  });
}

function collectDraft() {
  const kind = F("kind").value;
  const asks = F("asks").value;
  const text = F("text").value;
  const rule = { id: F("id").value.trim(), trigger: F("trigger").value.trim(), enabled: F("enabled").checked };
  const category = F("category").value.trim();
  if (category) rule.category = category;
  const textType = ["static", "template"].includes(state.base?.type) ? state.base.type : "template";
  rule.type = kind !== "text" ? kind : asks !== "none" ? "prompt" : textType;
  rule.description = F("description").value.trim();
  if (kind === "text") rule.template = text;
  if (kind === "ai") {
    rule.ai = { ...(state.base?.ai || {}), enabled: F("ai_enabled").checked, system: F("ai_system").value, user: F("ai_user").value };
    rule.fallback_template = text;
  }
  if (kind === "text" || kind === "ai") {
    if (asks === "fields") rule.prompt = { fields: collectFields() };
    else if (asks !== "none") rule.prompt = { form: asks };
    if (F("output").value) rule.output = F("output").value;
  }
  if (kind === "image") {
    rule.image_url = F("image_url").value.trim();
    if (F("cache_name").value.trim()) rule.cache_name = F("cache_name").value.trim();
  }
  if (kind === "action") rule.action = F("action").value;
  for (const [k, v] of Object.entries(state.base || {})) if (!MANAGED.has(k)) rule[k] = v;
  return rule;
}

/** Phrase banks edited in this editor that differ from what's saved, with blank variants dropped. */
function changedBanks() {
  const out = {};
  for (const [name, phrases] of Object.entries(state.bankEdits)) {
    const list = phrases.filter((p) => p.trim() !== "");
    if (!same(list, state.banks[name])) out[name] = list;
  }
  return out;
}

function snapshot() {
  return JSON.stringify([collectDraft(), changedBanks()]);
}

function isHsDirty() {
  return !hsForm.hidden && snapshot() !== state.clean;
}

function updateDirty() {
  $("hs-dirty").hidden = !isHsDirty();
}

function guardHs(fn) {
  if (isHsDirty()) {
    const name = state.selectedHs === null ? "the new hotstring" : state.selectedHs;
    if (!confirm(`Discard unsaved changes to ${name}?`)) return;
  }
  fn();
}

function updateVisibility() {
  const kind = F("kind").value;
  const asks = F("asks").value;
  hsForm.querySelectorAll("[data-for]").forEach((node) => {
    let show = node.dataset.for.split(" ").includes(kind);
    if (show && node.dataset.asks) show = node.dataset.asks === asks;
    node.hidden = !show;
  });
  $("hs-text-label").textContent = kind === "ai" ? "Text typed on Windows, and on Linux when live AI is off" : "Text";
  $("hs-preview").hidden = hsForm.hidden || !["text", "ai"].includes(kind);
  const img = $("hs-image-preview");
  const url = F("image_url").value.trim();
  img.hidden = kind !== "image" || !url;
  if (!img.hidden && img.getAttribute("src") !== url) img.src = url;
  refreshAnswerPicker();
}

function markChanged() {
  updateDirty();
  schedulePreview();
  if (state.selectedHs === null) renderHsList();
}

/* Questions asked before typing */
function fieldRow(field = {}) {
  const row = el("div", "field-row");
  const { id = "", label = "", optional, multiline, ...extra } = field;
  row.dataset.extra = JSON.stringify(extra);
  row.dataset.autoId = id ? "" : "1";
  row.innerHTML = `
    <input data-k="label" placeholder="Question shown in the box" value="${escapeHtml(label)}" />
    <input data-k="id" placeholder="answer_name" spellcheck="false" value="${escapeHtml(id)}" />
    <label class="row small"><input type="checkbox" data-k="multiline" ${multiline ? "checked" : ""} /> Several lines</label>
    <label class="row small"><input type="checkbox" data-k="optional" ${optional ? "checked" : ""} /> Optional</label>
    <button type="button" class="secondary small" data-act="insert" title="Put this answer into the text at the cursor">Insert</button>
    <button type="button" class="danger icon" data-act="remove" title="Remove this question">✕</button>`;
  return row;
}

function renderFields(fields) {
  const box = $("hs-fields");
  box.innerHTML = "";
  fields.forEach((f) => box.appendChild(fieldRow(f)));
}

$("hs-fields").addEventListener("input", (e) => {
  e.stopPropagation();
  const row = e.target.closest(".field-row");
  if (e.target.dataset.k === "id") row.dataset.autoId = "";
  if (e.target.dataset.k === "label" && row.dataset.autoId) row.querySelector('[data-k="id"]').value = slug(e.target.value);
  refreshAnswerPicker();
  markChanged();
});
$("hs-fields").addEventListener("change", (e) => e.stopPropagation());
$("hs-fields").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  const row = btn.closest(".field-row");
  if (btn.dataset.act === "remove") {
    row.remove();
    refreshAnswerPicker();
    markChanged();
  } else {
    const id = row.querySelector('[data-k="id"]').value.trim();
    if (id) insertToken(`{{input.${id}}}`);
  }
});
$("hs-add-field").onclick = () => {
  const row = fieldRow({ type: "text" });
  $("hs-fields").appendChild(row);
  row.querySelector("input").focus();
  markChanged();
};

/* Token toolbar */
let lastTextBox = null;
hsForm.addEventListener("focusin", (e) => {
  if (["text", "ai_system", "ai_user"].includes(e.target.name)) lastTextBox = e.target;
});

function insertToken(token) {
  const ta = lastTextBox && !lastTextBox.closest("[hidden]") ? lastTextBox : F("text");
  const { selectionStart: start, selectionEnd: end } = ta;
  ta.focus();
  ta.setRangeText(token, start, end, "end");
  ta.dispatchEvent(new Event("input", { bubbles: true }));
}

function refreshAnswerPicker() {
  const asks = F("asks").value;
  const ids = asks === "fields" ? collectFields().map((f) => f.id).filter(Boolean) : FORM_ANSWERS[asks] || [];
  const picker = $("hs-insert-answer");
  picker.hidden = !ids.length;
  picker.innerHTML = `<option value="">Answer…</option>` + ids.map((id) => `<option>${escapeHtml(id)}</option>`).join("");
}

function refreshBankPicker() {
  $("hs-insert-bank").innerHTML = `<option value="">Phrase bank…</option>` + Object.keys(state.banks).sort()
    .map((n) => `<option>${escapeHtml(n)}</option>`).join("");
}

$("hs-tokens").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-token]");
  if (btn) insertToken(btn.dataset.token);
});
for (const [id, wrap] of [["hs-insert-answer", (v) => `{{input.${v}}}`], ["hs-insert-bank", (v) => `{{random:${v}}}`], ["hs-insert-config", (v) => `{{config.${v}}}`]]) {
  $(id).addEventListener("change", (e) => {
    e.stopPropagation();
    const value = e.target.value;
    e.target.value = "";
    if (value) insertToken(wrap(value));
  });
  $(id).addEventListener("input", (e) => e.stopPropagation());
}

/* Variant groups (phrase banks referenced by this hotstring) */
function bankPhrases(name) {
  return state.bankEdits[name] ?? state.banks[name];
}

function replaceBankRef(oldName, newName) {
  for (const name of ["text", "ai_system", "ai_user"]) {
    F(name).value = F(name).value.replace(BANK_REF, (m, ref) => (ref === oldName ? `{{random:${newName}}}` : m));
  }
}

function variantCard(name) {
  const phrases = bankPhrases(name);
  const others = hotstringsUsingBank(name, state.selectedHs);
  const card = el(others.length ? "details" : "div", "bank-card");
  card.dataset.bank = name;
  const info = !phrases ? "doesn't exist yet"
    : `${phrases.length} variant${phrases.length === 1 ? "" : "s"}${others.length ? ` · shared with ${others.length} other hotstring${others.length === 1 ? "" : "s"}` : ""}`;
  const head = el(others.length ? "summary" : "div", "bank-head", `<code>${escapeHtml(name)}</code><span class="hint">${escapeHtml(info)}</span>`);
  card.appendChild(head);
  if (!phrases) {
    const create = el("button", "secondary small", "Create it");
    create.type = "button";
    create.onclick = () => { state.bankEdits[name] = [""]; renderVariants(true); markChanged(); };
    head.appendChild(create);
    return card;
  }
  if (others.length) {
    const note = el("p", "hint", `Edits here change ${others.map((h) => escapeHtml(h.trigger)).join(", ")} too. `);
    const fork = el("button", "secondary small", "Make a separate copy for this hotstring");
    fork.type = "button";
    fork.onclick = () => {
      const copy = uniqueBankName(`${F("id").value.trim() || "hotstring"}_${name}`);
      state.bankEdits[copy] = [...bankPhrases(name)];
      replaceBankRef(name, copy);
      renderVariants(true);
      markChanged();
    };
    note.appendChild(fork);
    card.appendChild(note);
  }
  card.appendChild(phraseList(phrases, (list) => { state.bankEdits[name] = list; markChanged(); }));
  card.addEventListener("toggle", () => card.querySelectorAll("textarea").forEach(autoGrow));
  return card;
}

function renderVariants(force = false) {
  const refs = refsOfRule(collectDraft());
  const key = refs.join("|");
  if (!force && key === state.variantKey) return;
  state.variantKey = key;
  const box = $("hs-variants");
  box.innerHTML = "";
  if (!refs.length) return;
  box.appendChild(el("h3", "sub-head", `Variant groups <span class="hint">one line is picked at random each time</span>`));
  refs.forEach((name) => box.appendChild(variantCard(name)));
}

$("hs-new-variants").onclick = () => {
  const suffix = prompt("Short name for this group of alternative wordings (e.g. intro, finding, closing):", "text");
  if (!suffix || !slug(suffix)) return;
  const name = uniqueBankName(`${F("id").value.trim() || "hotstring"}_${slug(suffix)}`);
  state.bankEdits[name] = [""];
  insertToken(`{{random:${name}}}`);
  $("hs-variants").querySelector(`[data-bank="${CSS.escape(name)}"] textarea`)?.focus();
};

/* Edits */
hsForm.addEventListener("input", (e) => {
  const name = e.target.name;
  if (name === "trigger" && state.autoId) {
    const oldId = F("id").value;
    const newId = idFromTrigger(e.target.value);
    F("id").value = newId;
    renameDraftBanks(oldId, newId);
  }
  if (name === "id") state.autoId = false;
  if (name === "trigger" && state.selectedHs === null) $("hs-title").textContent = e.target.value || "New hotstring";
  if (["text", "ai_system", "ai_user"].includes(name)) renderVariants();
  if (name === "image_url") updateVisibility();
  markChanged();
});
hsForm.addEventListener("change", (e) => {
  if (["kind", "asks"].includes(e.target.name)) {
    if (e.target.name === "asks" && e.target.value === "fields" && !$("hs-fields").children.length) {
      $("hs-fields").appendChild(fieldRow({ id: "notes", label: "Notes", type: "text", multiline: true }));
    }
    updateVisibility();
    renderVariants();
  }
  markChanged();
});

function idFromTrigger(trigger) {
  const base = slug(String(trigger).trim().replace(/^:+/, "").replace(/^@/, "at_")) || "hotstring";
  let id = base;
  for (let n = 2; state.hotstrings.some((h) => h.id === id); n++) id = `${base}_${n}`;
  return id;
}

/** Keep new, not-yet-saved variant groups named after the hotstring while its ID follows the trigger. */
function renameDraftBanks(oldId, newId) {
  if (!oldId || oldId === newId) return;
  let renamed = false;
  for (const name of Object.keys(state.bankEdits)) {
    if (name in state.banks || !name.startsWith(`${oldId}_`)) continue;
    const next = newId + name.slice(oldId.length);
    if (next in state.banks || next in state.bankEdits) continue;
    state.bankEdits[next] = state.bankEdits[name];
    delete state.bankEdits[name];
    replaceBankRef(name, next);
    renamed = true;
  }
  if (renamed) renderVariants(true);
}

/* Preview */
let previewTimer;
let previewSeq = 0;
function schedulePreview(delay = 350) {
  clearTimeout(previewTimer);
  previewTimer = setTimeout(runPreview, delay);
}

async function runPreview() {
  if (hsForm.hidden || !["text", "ai"].includes(F("kind").value)) return;
  const seq = ++previewSeq;
  const banks = {};
  for (const [name, phrases] of Object.entries(state.bankEdits)) banks[name] = phrases.filter((p) => p.trim() !== "");
  try {
    const data = await api("/api/preview", { method: "POST", body: JSON.stringify({ rule: collectDraft(), banks }) });
    if (seq !== previewSeq) return;
    $("hs-preview-text").textContent = data.text || "(nothing)";
    const notes = [
      ...(data.missing_banks || []).map((n) => `Phrase bank “${n}” doesn't exist or has no variants.`),
      ...(data.warnings || []),
    ];
    $("hs-preview-warnings").innerHTML = notes.map((n) => `<div class="issue">${escapeHtml(n)}</div>`).join("");
  } catch (err) {
    if (seq === previewSeq) $("hs-preview-text").textContent = `Preview failed: ${err.message}`;
  }
}
$("hs-reroll").onclick = () => runPreview();

/* Save, delete, create */
async function saveHs() {
  const rule = collectDraft();
  if (!rule.trigger) return toast("Enter a trigger first", true);
  if (!rule.id) {
    rule.id = idFromTrigger(rule.trigger);
    F("id").value = rule.id;
  }
  if (state.selectedHs === null && state.hotstrings.some((h) => h.id === rule.id)) {
    return toast(`Another hotstring already has the ID ${rule.id} (see Advanced)`, true);
  }
  const banks = changedBanks();
  const empty = refsOfRule(rule).filter((n) => n in banks && !banks[n].length);
  if (empty.length) return toast(`Variant group ${empty.join(", ")} has no text yet`, true);
  try {
    const res = await api("/api/hotstrings", {
      method: "POST",
      body: JSON.stringify({ rule, original_id: state.selectedHs, banks }),
    });
    await Promise.all([loadHotstrings(), loadBanks(), loadMeta(), loadIssues()]);
    openHs(rule.id);
    const warnings = res.warnings || [];
    toast(warnings.length ? `Saved, but: ${warnings.join(" ")}` : `Saved ${rule.trigger}`, warnings.length > 0);
  } catch (err) {
    toast(err.message, true);
  }
}

hsForm.onsubmit = (e) => {
  e.preventDefault();
  saveHs();
};

$("hs-revert").onclick = () => guardHs(() => (state.selectedHs === null ? closeEditor() : openHs(state.selectedHs)));

$("hs-delete").onclick = async () => {
  if (state.selectedHs === null) return guardHs(closeEditor);
  const rule = state.hotstrings.find((h) => h.id === state.selectedHs);
  if (!rule) return;
  const own = refsOfRule(rule).filter((n) => n in state.banks && !hotstringsUsingBank(n, rule.id).length && !banksUsingBank(n).length);
  let msg = `Delete ${rule.trigger} (${rule.description || rule.id})?`;
  if (own.length) msg += `\n\nIts variant groups ${own.join(", ")} aren't used anywhere else and will be deleted too.`;
  if (!confirm(msg)) return;
  try {
    await api(`/api/hotstrings/${encodeURIComponent(rule.id)}`, { method: "DELETE" });
    for (const name of own) await api(`/api/phrase-banks/${encodeURIComponent(name)}`, { method: "DELETE" }).catch(() => {});
    closeEditor();
    await Promise.all([loadHotstrings(), loadBanks(), loadMeta(), loadIssues()]);
    toast(`Deleted ${rule.trigger}`);
  } catch (err) {
    toast(err.message, true);
  }
};

$("hs-duplicate").onclick = () => {
  if (isHsDirty()) return toast("Save or revert your changes before duplicating", true);
  const source = collectDraft();
  const copy = structuredClone(source);
  copy.trigger = `${source.trigger}2`;
  copy.id = idFromTrigger(copy.trigger);
  const bankEdits = {};
  // Variant groups only this hotstring uses get their own copy, so editing the duplicate leaves the original alone.
  for (const name of refsOfRule(source)) {
    if (!state.banks[name] || hotstringsUsingBank(name, source.id).length) continue;
    const next = uniqueBankName(name.startsWith(`${source.id}_`) ? copy.id + name.slice(source.id.length) : `${copy.id}_${name}`);
    bankEdits[next] = [...state.banks[name]];
    for (const key of ["template", "fallback_template"]) {
      if (copy[key]) copy[key] = copy[key].replace(BANK_REF, (m, ref) => (ref === name ? `{{random:${next}}}` : m));
    }
  }
  state.selectedHs = null;
  loadEditor(copy, true, bankEdits);
  F("trigger").focus();
  F("trigger").select();
  toast("Copy created. Change the trigger, edit, then Save.");
};

function newHotstring(kind) {
  const starter = STARTERS[kind];
  const id = idFromTrigger(":");
  const bankEdits = {};
  const rule = structuredClone(starter.rule);
  for (const [placeholder, phrases] of Object.entries(starter.banks || {})) {
    const name = uniqueBankName(placeholder.replace("@", id));
    bankEdits[name] = [...phrases];
    rule.template = rule.template.replaceAll(`{{random:${placeholder}}}`, `{{random:${name}}}`);
  }
  state.selectedHs = null;
  loadEditor({ id, trigger: ":", enabled: true, type: rule.type || "template", description: "", ...rule }, true, bankEdits);
  state.clean = snapshot();
  updateDirty();
  if (starter.cursor !== undefined) {
    const text = F("text");
    text.setSelectionRange(starter.cursor, starter.cursor);
  }
  F("trigger").focus();
  F("trigger").setSelectionRange(1, 1);
}

$("hs-new").onclick = (e) => {
  e.stopPropagation();
  $("hs-new-menu").hidden = !$("hs-new-menu").hidden;
};
$("hs-new-menu").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-starter]");
  if (!btn) return;
  $("hs-new-menu").hidden = true;
  guardHs(() => newHotstring(btn.dataset.starter));
});
document.addEventListener("click", (e) => {
  if (!e.target.closest(".menu-wrap")) $("hs-new-menu").hidden = true;
});

$("hs-search").addEventListener("input", renderHsList);
$("hs-show-builtins").addEventListener("change", renderHsList);
$("hs-reload").onclick = () => guardHs(async () => {
  try {
    await Promise.all([loadHotstrings(), loadBanks(), loadMeta(), loadIssues()]);
    if (state.selectedHs !== null) openHs(state.selectedHs);
    toast("Reloaded");
  } catch (err) {
    toast(err.message, true);
  }
});

/* ---- Hotkeys ---- */
const hkForm = document.getElementById("hk-form");
const HK_MANAGED = new Set(["id", "combo", "description", "action", "enabled", "template"]);

async function loadHotkeys() {
  const data = await api("/api/hotkeys");
  const drafts = state.hotkeys.filter((h) => state.hkPersisted && !state.hkPersisted.has(h.id));
  state.hotkeys = data.hotkeys || [];
  state.hkPersisted = new Set(state.hotkeys.map((h) => h.id));
  drafts.forEach((draft) => {
    if (!state.hkPersisted.has(draft.id)) state.hotkeys.push(draft);
  });
  renderHkList();
}

function renderHkList() {
  const list = document.getElementById("hk-list");
  list.innerHTML = "";
  state.hotkeys.forEach((hk) => {
    const badges = [];
    if (hk.enabled === false) badges.push(`<em class="badge">off</em>`);
    if (hk.action === "paste_text") badges.push(`<em class="badge">text</em>`);
    if (!state.hkPersisted.has(hk.id)) badges.push(`<em class="badge">new</em>`);
    const btn = el("button", `item${hk.enabled === false ? " off" : ""}${state.selectedHk === hk.id ? " active" : ""}`,
      `<strong>${escapeHtml(hk.combo || "")}</strong>${badges.join("")}<span class="meta">${escapeHtml(hk.description || hk.id)} · ${escapeHtml(hk.action || "")}</span>`);
    btn.type = "button";
    btn.onclick = () => guardHk(() => selectHk(hk.id));
    list.appendChild(btn);
  });
  if (!list.children.length) list.appendChild(el("p", "hint pad", "No hotkeys yet."));
}

function showHkForm(show) {
  hkForm.hidden = !show;
  $("hk-empty").hidden = show;
}

function updateHkFields() {
  $("hk-template-field").hidden = hkForm.action.value !== "paste_text";
}

function collectHk() {
  const rule = {
    id: hkForm.id.value.trim(),
    combo: hkForm.combo.value.trim().toLowerCase(),
    description: hkForm.description.value,
    action: hkForm.action.value,
    enabled: hkForm.enabled.checked,
  };
  if (rule.action === "paste_text") rule.template = hkForm.template.value;
  for (const [k, v] of Object.entries(state.hkBase || {})) if (!HK_MANAGED.has(k)) rule[k] = v;
  return rule;
}

function isHkDirty() {
  return state.selectedHk !== null && !hkForm.hidden && JSON.stringify(collectHk()) !== state.hkClean;
}

function updateHkDirty() {
  $("hk-dirty").hidden = !isHkDirty();
}

function guardHk(fn) {
  if (isHkDirty() && !confirm(`Discard unsaved changes to ${state.selectedHk}?`)) return;
  fn();
}

function selectHk(id) {
  const hk = state.hotkeys.find((h) => h.id === id);
  if (!hk) {
    state.selectedHk = null;
    state.hkBase = null;
    state.hkClean = "";
    showHkForm(false);
    renderHkList();
    return;
  }
  state.selectedHk = id;
  state.hkBase = structuredClone(hk);
  hkForm.id.value = hk.id || "";
  hkForm.combo.value = hk.combo || "";
  hkForm.description.value = hk.description || "";
  ensureOption(hkForm.action, hk.action || "show_help");
  hkForm.template.value = hk.template || "";
  hkForm.enabled.checked = hk.enabled !== false;
  updateHkFields();
  showHkForm(true);
  state.hkClean = JSON.stringify(collectHk());
  updateHkDirty();
  renderHkList();
}

function closeHk() {
  state.selectedHk = null;
  state.hkBase = null;
  state.hkClean = "";
  showHkForm(false);
  updateHkDirty();
  renderHkList();
}

document.getElementById("hk-new").onclick = () => guardHk(() => {
  const id = `hk_${Date.now()}`;
  state.hotkeys.push({ id, combo: "ctrl+shift+x", enabled: true, description: "New hotkey", action: "show_help" });
  selectHk(id);
  hkForm.combo.focus();
  hkForm.combo.select();
});
document.getElementById("hk-reload").onclick = () => guardHk(() => loadHotkeys()
  .then(() => (state.selectedHk && state.hotkeys.some((h) => h.id === state.selectedHk) ? selectHk(state.selectedHk) : closeHk()))
  .then(() => toast("Reloaded"))
  .catch((e) => toast(e.message, true)));

hkForm.addEventListener("input", updateHkDirty);
hkForm.addEventListener("change", (e) => {
  if (e.target.name === "action") updateHkFields();
  updateHkDirty();
});

hkForm.onsubmit = async (e) => {
  e.preventDefault();
  const rule = collectHk();
  if (!rule.id || !rule.combo) return toast("Enter an ID and a combo", true);
  if (state.selectedHk !== rule.id && state.hotkeys.some((h) => h.id === rule.id && h.id !== state.selectedHk)) {
    return toast(`Another hotkey already has the ID ${rule.id}`, true);
  }
  const original = state.selectedHk;
  try {
    await api("/api/hotkeys", { method: "POST", body: JSON.stringify({ rule, original_id: original }) });
    state.hotkeys = state.hotkeys.filter((h) => h.id !== original);
    toast(rule.action === "paste_text" && !String(rule.template || "").trim() ? "Saved, but it has no text yet" : "Hotkey saved", rule.action === "paste_text" && !String(rule.template || "").trim());
    await loadHotkeys();
    selectHk(rule.id);
  } catch (err) {
    toast(err.message, true);
  }
};

document.getElementById("hk-delete").onclick = async () => {
  if (!state.selectedHk) return;
  const id = state.selectedHk;
  const label = state.hotkeys.find((h) => h.id === id)?.combo || id;
  if (!confirm(`Delete ${label}?`)) return;
  if (!state.hkPersisted.has(id)) {
    state.hotkeys = state.hotkeys.filter((h) => h.id !== id);
    closeHk();
    toast("Deleted");
    return;
  }
  try {
    await api(`/api/hotkeys/${encodeURIComponent(id)}`, { method: "DELETE" });
    closeHk();
    toast("Deleted");
    await loadHotkeys();
  } catch (err) {
    toast(err.message, true);
  }
};

/* ---- Phrase banks ---- */
function isBankDirty() {
  return state.selectedBank !== null && JSON.stringify(state.bankDraft) !== state.bankClean;
}

function guardBank(fn) {
  if (isBankDirty() && !confirm(`Discard unsaved changes to phrase bank ${state.selectedBank}?`)) return;
  fn();
}

function renderPbList() {
  const list = $("pb-list");
  const terms = $("pb-search").value.toLowerCase().split(/\s+/).filter(Boolean);
  list.innerHTML = "";
  const names = Object.keys(state.banks).sort();
  if (state.newBank) names.unshift(state.selectedBank);
  names
    .filter((n) => terms.every((t) => [n, ...(state.banks[n] || [])].join("\n").toLowerCase().includes(t)))
    .forEach((name) => {
      const users = hotstringsUsingBank(name).map((h) => h.trigger).concat(banksUsingBank(name));
      const count = (state.banks[name] || []).length;
      const btn = el("button", `item${name === state.selectedBank ? " active" : ""}`,
        `<strong>${escapeHtml(name)}</strong><span class="meta">${count} variant${count === 1 ? "" : "s"} · ${users.length ? `used by ${escapeHtml(users.join(", "))}` : "not used"}</span>`);
      btn.type = "button";
      btn.onclick = () => guardBank(() => openBank(name));
      list.appendChild(btn);
    });
  if (!list.children.length) list.appendChild(el("p", "hint pad", "Nothing matches."));
}

function openBank(name, isNew = false) {
  state.newBank = isNew;
  state.selectedBank = name;
  state.bankDraft = [...(state.banks[name] || [""])];
  state.bankClean = isNew ? "" : JSON.stringify(state.bankDraft);
  const users = hotstringsUsingBank(name);
  const inBanks = banksUsingBank(name);
  const box = $("pb-editor");
  box.innerHTML = `
    <div class="editor-head">
      <h2>${escapeHtml(name)}</h2>
      <span class="dirty" id="pb-dirty" hidden>Unsaved changes</span>
      <div class="toolbar tight">
        <button type="button" id="pb-save" title="Ctrl+S">Save</button>
        <button type="button" id="pb-rename" class="secondary" ${isNew ? "disabled" : ""}>Rename</button>
        <button type="button" id="pb-delete" class="danger">Delete</button>
      </div>
    </div>
    <p class="hint">Insert with <code>{{random:${escapeHtml(name)}}}</code>. One variant is picked at random each time.</p>
    <div class="used-by"><span class="hint">Used by:</span> ${users.length || inBanks.length ? "" : `<span class="hint">nothing yet</span>`}</div>`;
  const usedBy = box.querySelector(".used-by");
  users.forEach((h) => {
    const chip = el("button", "chip", escapeHtml(h.trigger));
    chip.type = "button";
    chip.title = h.description || h.id;
    chip.onclick = () => guardBank(() => guardHs(() => { switchTab("hotstrings"); openHs(h.id); }));
    usedBy.appendChild(chip);
  });
  inBanks.forEach((n) => {
    const chip = el("button", "chip", `bank ${escapeHtml(n)}`);
    chip.type = "button";
    chip.onclick = () => guardBank(() => openBank(n));
    usedBy.appendChild(chip);
  });
  box.appendChild(phraseList(state.bankDraft, (list) => {
    state.bankDraft = list;
    $("pb-dirty").hidden = !isBankDirty();
  }));
  $("pb-dirty").hidden = !isBankDirty();
  $("pb-save").onclick = saveBank;
  $("pb-rename").onclick = renameBank;
  $("pb-delete").onclick = deleteBank;
  renderPbList();
}

function closeBank() {
  state.selectedBank = null;
  state.newBank = false;
  state.bankDraft = null;
  $("pb-editor").innerHTML = `<p class="hint">Pick a phrase bank on the left.</p>`;
  renderPbList();
}

async function saveBank() {
  const name = state.selectedBank;
  const list = state.bankDraft.filter((p) => p.trim() !== "");
  if (!list.length) return toast("Add at least one variant", true);
  try {
    const { banks } = await api("/api/phrase-banks");
    banks[name] = list;
    await api("/api/phrase-banks", { method: "PUT", body: JSON.stringify({ banks }) });
    await loadBanks();
    openBank(name);
    renderVariants(true);
    toast(`Saved ${name}`);
  } catch (err) {
    toast(err.message, true);
  }
}

async function renameBank() {
  const old = state.selectedBank;
  if (isBankDirty()) return toast("Save or discard your changes before renaming", true);
  const name = prompt(`New name for phrase bank ${old} (letters, digits, _ . -):`, old);
  if (!name || name === old) return;
  if (!BANK_NAME.test(name)) return toast("Use only letters, digits, _ . -", true);
  try {
    const res = await api("/api/phrase-banks/rename", { method: "POST", body: JSON.stringify({ old, new: name }) });
    await Promise.all([loadHotstrings(), loadBanks()]);
    openBank(name);
    if (state.selectedHs !== null && !isHsDirty()) openHs(state.selectedHs);
    toast(`Renamed to ${name}; updated ${res.hotstrings_updated} hotstring${res.hotstrings_updated === 1 ? "" : "s"}`);
  } catch (err) {
    toast(err.message, true);
  }
}

async function deleteBank() {
  const name = state.selectedBank;
  if (state.newBank) return closeBank();
  const users = hotstringsUsingBank(name).map((h) => h.trigger).concat(banksUsingBank(name));
  let msg = `Delete phrase bank ${name}?`;
  if (users.length) msg += `\n\nIt is still used by ${users.join(", ")}; they will show “[missing phrase bank]” until you edit them.`;
  if (!confirm(msg)) return;
  try {
    await api(`/api/phrase-banks/${encodeURIComponent(name)}`, { method: "DELETE" });
    closeBank();
    await loadBanks();
    toast(`Deleted ${name}`);
  } catch (err) {
    toast(err.message, true);
  }
}

$("pb-new").onclick = () => guardBank(() => {
  const name = prompt("Name for the new phrase bank (letters, digits, _ . -):", "");
  if (!name) return;
  if (!BANK_NAME.test(name)) return toast("Use only letters, digits, _ . -", true);
  if (name in state.banks) return toast(`A phrase bank named ${name} already exists`, true);
  openBank(name, true);
  $("pb-editor").querySelector(".phrases textarea")?.focus();
});
$("pb-search").addEventListener("input", renderPbList);
$("pb-reload").onclick = () => guardBank(() => loadBanks()
  .then(() => (state.selectedBank && state.banks[state.selectedBank] ? openBank(state.selectedBank) : closeBank()))
  .then(() => toast("Reloaded"))
  .catch((e) => toast(e.message, true)));

/* ---- Keyboard and leaving the page ---- */
document.addEventListener("keydown", (e) => {
  const tab = document.querySelector(".panel.active")?.id;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
    if (tab === "tab-hotstrings" && !hsForm.hidden) { e.preventDefault(); saveHs(); }
    if (tab === "tab-hotkeys" && !hkForm.hidden) { e.preventDefault(); hkForm.requestSubmit(); }
    if (tab === "tab-phrases" && state.selectedBank !== null) { e.preventDefault(); saveBank(); }
  }
  if (e.key === "/" && tab === "tab-hotstrings" && !e.target.closest("input, textarea, select")) {
    e.preventDefault();
    $("hs-search").focus();
  }
});

window.addEventListener("beforeunload", (e) => {
  if (isHsDirty() || isHkDirty() || isBankDirty()) {
    e.preventDefault();
    e.returnValue = "";
  }
});

/* ---- Profiles ---- */
async function loadProfiles() {
  const data = await api("/api/profiles");
  const select = $("profile-select");
  const chosen = select.value;
  select.innerHTML = "";
  for (const profile of data.profiles || []) {
    const option = document.createElement("option");
    option.value = profile.name;
    option.textContent = profile.builtin ? profile.name : `${profile.name} (yours)`;
    if (profile.name === (chosen || data.active)) option.selected = true;
    select.appendChild(option);
  }
}

$("profile-use").onclick = () => api("/api/profiles/select", {
  method: "POST",
  body: JSON.stringify({ name: $("profile-select").value }),
}).then(() => Promise.all([loadHotstrings(), loadHotkeys(), loadBanks(), loadProfiles(), loadSuggestions()]))
  .then(() => toast("That profile is in use"))
  .catch((e) => toast(e.message, true));

$("profile-copy").onclick = () => {
  const name = $("profile-copy-name").value.trim();
  if (!/^[A-Za-z][A-Za-z0-9_-]{0,40}$/.test(name)) return toast("Start the name with a letter. Use letters, digits, _ and -", true);
  return api("/api/profiles/copy", {
    method: "POST",
    body: JSON.stringify({ source: $("profile-select").value, name }),
  }).then(() => loadProfiles())
    .then(() => { $("profile-copy-name").value = ""; toast(`Copied to ${name}`); })
    .catch((e) => toast(e.message, true));
};

async function loadSuggestions() {
  const data = await api("/api/profiles/suggestions");
  const list = $("suggest-list");
  const rows = data.suggestions || [];
  list.innerHTML = "";
  if (!rows.length) {
    list.append(el("div", "suggest-row", "Nothing to add from the other profiles."));
    return;
  }
  for (const row of rows) {
    const line = el("div", "suggest-row");
    const label = el("label", "row");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.value = row.key;
    const text = document.createElement("span");
    const title = document.createElement("strong");
    title.textContent = row.label;
    const meta = document.createElement("span");
    meta.className = "meta";
    let detail = `from ${row.source}`;
    if (row.original && row.original !== row.label) detail += `, was ${row.original}`;
    if (row.description && row.description !== row.label && row.description !== row.original) {
      detail += ` — ${row.description}`;
    }
    meta.textContent = detail;
    text.append(title, meta);
    label.append(box, text);
    const add = el("button", "secondary", "Add");
    add.type = "button";
    add.onclick = () => addSuggestions([row.key]);
    line.append(label, add);
    list.append(line);
  }
}

function addSuggestions(keys) {
  const body = keys ? { keys } : { all: true };
  return api("/api/profiles/suggestions", { method: "POST", body: JSON.stringify(body) })
    .then((result) => Promise.all([loadHotstrings(), loadHotkeys(), loadBanks(), loadSuggestions()]).then(() => result))
    .then((result) => {
      const added = (result.added || []).length;
      const skipped = (result.skipped || []).length;
      if (!added) return toast(skipped ? "Nothing was added. Those shortcuts clash with this profile." : "Nothing to add", true);
      const noun = added === 1 ? "shortcut" : "shortcuts";
      const left = skipped ? ` ${skipped} clashed and ${skipped === 1 ? "was" : "were"} left out.` : "";
      toast(`Added ${added} ${noun}.${left}`);
    })
    .catch((e) => toast(e.message, true));
}

$("suggest-selected").onclick = () => {
  const keys = [...document.querySelectorAll("#suggest-list input:checked")].map((box) => box.value);
  if (!keys.length) return toast("Select one or more shortcuts", true);
  return addSuggestions(keys);
};

$("suggest-all").onclick = () => addSuggestions(null);

/* ---- Config ---- */
async function loadConfig() {
  const data = await api("/api/config");
  state.config = data.data || {};
  document.getElementById("cfg-path").textContent = data.path || "";
  const root = document.getElementById("cfg-editor");
  root.innerHTML = "";
  showTriggerCharacter();
  const sections = Object.entries(state.config);
  sections.sort((a, b) => (b[0] === "Hotstrings") - (a[0] === "Hotstrings"));
  sections.forEach(([section, values]) => {
    const box = document.createElement("div");
    box.className = "cfg-section";
    box.innerHTML = `<h3>${escapeHtml(section)}</h3>`;
    const grid = document.createElement("div");
    grid.className = "cfg-grid";
    Object.entries(values).forEach(([key, val]) => {
      const label = document.createElement("label");
      label.textContent = section === "Hotstrings" && key === "trigger"
        ? "trigger — character typed instead of a leading :"
        : key;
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
  renderHsList();
}

function listed(items, empty) {
  if (!items.length) return empty;
  const shown = items.slice(0, 40).join(", ");
  return items.length > 40 ? `${shown}, and ${items.length - 40} more` : shown;
}

function importReport(plan) {
  const lines = [];
  const reviewing = plan.mode === "preview";
  lines.push(`Reviewed ${plan.scanned_lines || 0} lines.`);
  if (plan.symbol && plan.symbol !== ":") lines.push(`The pasted script uses “${plan.symbol}” as its trigger character.`);
  const hs = plan.added_hotstrings || [];
  const hk = plan.added_hotkeys || [];
  if (plan.replaced_hotstrings) lines.push(`Replaced the hotstring list with ${hs.length}: ${listed(hs, "none")}.`);
  else lines.push(`${reviewing ? "Would add" : "Added"} ${hs.length} hotstring${hs.length === 1 ? "" : "s"}: ${listed(hs, "none")}.`);
  if (plan.replaced_hotkeys) lines.push(`Replaced the hotkey list with ${hk.length}: ${listed(hk, "none")}.`);
  else if (hk.length || reviewing) lines.push(`${reviewing ? "Would add" : "Added"} ${hk.length} hotkey${hk.length === 1 ? "" : "s"}: ${listed(hk, "none")}.`);
  const skipped = plan.skipped || [];
  if (skipped.length) {
    lines.push(`Left out ${skipped.length} that run AutoHotkey code or repeat one already kept.`);
    skipped.slice(0, 12).forEach((item) => lines.push(`  ${item.source || item.kind}: ${item.reason}.`));
    if (skipped.length > 12) lines.push(`  And ${skipped.length - 12} more.`);
  }
  return lines.join("\n");
}

async function importAhk(mode) {
  const text = $("hs-import-text").value;
  if (!text.trim()) return toast("Paste a script first", true);
  if (mode === "replace" && !confirm("Replace the saved hotstrings with the ones in this script? Hotkeys change only when the script itself has hotkeys.")) return;
  const report = $("hs-import-report");
  try {
    const plan = await api("/api/import", { method: "POST", body: JSON.stringify({ text, mode }) });
    report.hidden = false;
    report.textContent = importReport(plan);
    if (mode === "preview") {
      toast("Review ready");
      return;
    }
    await Promise.all([loadHotstrings(), loadHotkeys(), loadIssues()]);
    toast(plan.added_hotstrings.length || plan.added_hotkeys.length ? "Imported" : "Nothing new to add");
  } catch (err) {
    report.hidden = false;
    report.textContent = err.message;
    toast(err.message, true);
  }
}

document.getElementById("hs-import-review").onclick = () => importAhk("preview");
document.getElementById("hs-import-add").onclick = () => importAhk("add");
document.getElementById("hs-import-replace").onclick = () => importAhk("replace");

document.getElementById("hs-trigger-save").onclick = async () => {
  const symbol = String($("hs-trigger-char").value || "").trim();
  if (symbol.length !== 1) return toast("Enter one character", true);
  try {
    if (!state.config.Emails) {
      const data = await api("/api/config");
      state.config = data.data || {};
    }
    state.config.Hotstrings = { ...(state.config.Hotstrings || {}), trigger: symbol };
    await api("/api/config", { method: "PUT", body: JSON.stringify({ data: state.config }) });
    showTriggerCharacter();
    renderHsList();
    toast(`Hotstrings that start with : are typed with ${symbol}`);
  } catch (err) {
    toast(err.message, true);
  }
};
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
    state.config = data;
    renderHsList();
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
    await Promise.all([loadHotstrings(), loadBanks(), loadMeta(), loadIssues(), loadHotkeys(), loadConfig(), loadProfiles(), refreshAiStatus()]);
    if (state.hotkeys[0]) selectHk(state.hotkeys[0].id);
  } catch (err) {
    toast(err.message, true);
  }
})();
