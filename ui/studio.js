// Policy Studio: forms over the policy JSON. Every check, test, signature and file write happens in Rust
// (src-tauri/src/studio.rs); this page only edits the draft and shows results.
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

let view = null; // last StudioView from the backend
let draft = null; // the policy being edited (same shape as the policy JSON)
let checkTimer = null;
let testTimer = null;
let checking = 0;

const TYPES = [
  { v: "literal", label: "Word or phrase", ph: "Project Falcon", help: "Whole words, anywhere in the text" },
  { v: "domain", label: "Domain", ph: "corp.contoso.com", help: "The domain and all of its sub-domains" },
  { v: "key_value", label: "Setting value", ph: "employee_id", help: "The value in employee_id=..., employee_id: ..., \"employee_id\": \"...\"" },
  { v: "field", label: "JSON / XML field", ph: "customerName", help: "The value of a JSON key or an XML element" },
  { v: "regex", label: "Pattern (regex)", ph: "EMP-\\d{6}", help: "Regular expression - advanced" },
];
const typeOf = (t) => (t === "literal_ci" ? "literal" : t);
const typeLabel = (t) => (TYPES.find((x) => x.v === typeOf(t)) || TYPES[0]).label;
const HIDDEN_WARNINGS = new Set(["W_NO_EXAMPLES"]); // the Test panel replaces per-rule examples

// ---------------------------------------------------------------- helpers

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v;
    else if (k in e) e[k] = v;
    else e.setAttribute(k, v);
  }
  e.append(...children);
  return e;
}

function msg(text, kind = "") {
  const m = $("publish-msg");
  m.textContent = text;
  m.className = "msg " + kind;
}

function nextId(prefix, rules) {
  let n = rules.length + 1;
  const ids = new Set(rules.map((r) => r.id));
  while (ids.has(`${prefix}-${n}`)) n++;
  return `${prefix}-${n}`;
}

// "Customer Name" -> <CUSTOMER_NAME> (the only placeholder format the engine accepts)
function placeholder(text) {
  let t = text.trim().replace(/^<|>$/g, "").toUpperCase().replace(/[^A-Z0-9_:]+/g, "_").replace(/^_+|_+$/g, "");
  if (!t) return "";
  if (!/^[A-Z]/.test(t)) t = "X_" + t;
  return `<${t.slice(0, 60)}>`;
}

// The draft exactly as it will be sent: rule labels filled in, empty optional fields removed.
function clean() {
  const p = JSON.parse(JSON.stringify(draft));
  p.include_rules.forEach((r, i) => { if (!r.name || !r.name.trim()) r.name = `${typeLabel(r.type)} ${i + 1}`; });
  p.exclude_rules.forEach((r, i) => { if (!r.name || !r.name.trim()) r.name = `Exception ${i + 1}`; });
  for (const k of ["valid_from", "valid_until", "min_agent_version"]) if (!p[k]) delete p[k];
  return p;
}

function changed({ test = true } = {}) {
  $("draft-state").textContent = "Checking...";
  clearTimeout(checkTimer);
  checkTimer = setTimeout(runCheck, 500);
  if (test) {
    clearTimeout(testTimer);
    testTimer = setTimeout(runTest, 400);
  }
}

// ---------------------------------------------------------------- check & test

function friendlyPath(path) {
  let m;
  if ((m = path.match(/^include_rules\[(\d+)\](?:\.(\w+))?/))) return `Always hide, row ${+m[1] + 1}` + (m[2] === "replacement" ? " (replace with)" : "");
  if ((m = path.match(/^exclude_rules\[(\d+)\]/))) return `Never hide, row ${+m[1] + 1}`;
  if ((m = path.match(/^support\.(\w+)/))) return `IT support: ${m[1]}`;
  const map = {
    organization: "Organization name", name: "Policy name", policy_id: "Policy ID",
    "user_preferences.hotkey.default": "Hotkey", "security.max_input_bytes": "Largest text accepted",
    valid_until: "Expires on", valid_from: "Valid from", min_agent_version: "Requires agent version",
  };
  if (map[path]) return map[path];
  if (path.startsWith("sanitization")) return "Built-in protection";
  if (path.startsWith("mandatory_rules")) return "Mandatory rules";
  return path || "Policy";
}

function friendlyMessage(i) {
  if (i.message === "must be 1-200 characters") return "required (up to 200 characters)";
  if (i.message === "expression is empty") return "enter the value";
  return i.message;
}

function renderProblems(report) {
  const list = $("problems");
  list.replaceChildren();
  const warnings = report.warnings.filter((w) => !HIDDEN_WARNINGS.has(w.code));
  for (const i of report.errors) list.append(el("li", { class: "error" }, `${friendlyPath(i.path)}: ${friendlyMessage(i)}`));
  for (const i of warnings) list.append(el("li", { class: "warning" }, `${friendlyPath(i.path)}: ${i.message}`));
  if (!report.errors.length) list.append(el("li", { class: "ok" }, "No problems - ready to build"));
  const n = report.errors.length;
  $("draft-state").textContent = `Draft saved on this computer · ${n ? `${n} problem${n === 1 ? "" : "s"} to fix` : "no problems"}`;
  $("build").disabled = n > 0 || !!(view && view.msi_problem);
}

async function runCheck() {
  const ticket = ++checking;
  try {
    const r = await invoke("studio_check", { draft: clean() });
    if (ticket !== checking) return; // a newer check is on its way
    view.report = r.report;
    $("policy-id").textContent = r.policy_id;
    renderProblems(r.report);
  } catch (e) {
    $("draft-state").textContent = String(e);
  }
}

async function runTest() {
  const text = $("test-input").value;
  const out = $("test-output");
  if (!text.trim()) {
    out.replaceChildren();
    $("test-summary").textContent = "Paste sample text to see what users would get.";
    return;
  }
  try {
    const r = await invoke("studio_test", { draft: clean(), text });
    out.replaceChildren();
    for (const seg of r.segments) {
      out.append(seg.hit ? el("mark", { title: seg.hit }, seg.text) : document.createTextNode(seg.text));
    }
    // Organization rules are counted by id; show the label the administrator gave them.
    const rules = clean();
    const label = (id) => [...rules.include_rules, ...rules.exclude_rules].find((x) => x.id === id)?.name || id;
    const top = r.counts.slice(0, 6).map(([n, c]) => `${label(n)} ${c}`).join(" · ");
    $("test-summary").textContent = r.total ? `${r.total} replacement${r.total === 1 ? "" : "s"} - ${top}` : "Nothing would be hidden";
    if (r.warnings.length) $("test-summary").textContent += ` | ${r.warnings.join("; ")}`;
  } catch (e) {
    out.replaceChildren();
    $("test-summary").textContent = String(e);
  }
}

// ---------------------------------------------------------------- rendering

function bindText(id, get, set) {
  const input = $(id);
  input.value = get() || "";
  input.oninput = () => { set(input.value); changed(); };
}

function renderOrganization() {
  draft.support = draft.support || {};
  bindText("organization", () => draft.organization, (v) => (draft.organization = v));
  bindText("name", () => draft.name, (v) => (draft.name = v));
  for (const f of ["contact", "email", "phone", "url", "message"]) {
    bindText(`s-${f}`, () => draft.support[f], (v) => (draft.support[f] = v.trim() ? v : ""));
  }
  $("policy-id").textContent = draft.policy_id || "(from the organization name)";
  $("revision").textContent = draft.revision ? `${draft.revision} built, next package ${draft.revision + 1}` : "1 (first package)";
}

function renderBuiltins() {
  $("mode").value = draft.sanitization.mode;
  $("mode").onchange = () => { draft.sanitization.mode = $("mode").value; changed(); };
  const q = $("rule-filter").value.trim().toLowerCase();
  const box = $("builtin");
  box.replaceChildren();
  const disabled = new Set(draft.sanitization.disabled_builtin_rules || []);
  for (const r of view.builtin_rules) {
    if (q && !r.name.toLowerCase().includes(q) && !r.description.toLowerCase().includes(q)) continue;
    const locked = r.mandatory || (draft.mandatory_rules || []).includes(r.name);
    const cb = el("input", { type: "checkbox", checked: locked || !disabled.has(r.name), disabled: locked });
    const label = el("label", { title: r.description + (locked ? "\nAlways on: credentials cannot be turned off." : "") },
      cb, el("span", { class: "n" }, r.name));
    if (locked) label.append(el("span", { class: "tag lock" }, "always on"));
    if (r.strict_only) label.append(el("span", { class: "tag" }, "strict"));
    if (r.machine_dependent) label.append(el("span", { class: "tag" }, "per computer"));
    label.classList.toggle("off", !cb.checked);
    cb.onchange = () => {
      const set = new Set(draft.sanitization.disabled_builtin_rules || []);
      if (cb.checked) set.delete(r.name); else set.add(r.name);
      draft.sanitization.disabled_builtin_rules = view.builtin_rules.map((b) => b.name).filter((n) => set.has(n));
      label.classList.toggle("off", !cb.checked);
      changed();
    };
    box.append(label);
  }
}

function typeSelect(rule, onChange) {
  const s = el("select");
  for (const t of TYPES) s.append(el("option", { value: t.v }, t.label));
  s.value = typeOf(rule.type);
  s.onchange = () => {
    const literal = s.value === "literal";
    rule.type = literal ? (rule.case_sensitive ? "literal" : "literal_ci") : s.value;
    if (!literal) delete rule.case_sensitive;
    onChange();
  };
  return s;
}

function valueCell(rule, rerender) {
  const t = TYPES.find((x) => x.v === typeOf(rule.type)) || TYPES[0];
  const input = el("input", { value: rule.expression || "", placeholder: t.ph, spellcheck: false });
  input.oninput = () => { rule.expression = input.value; changed(); };
  const help = el("span", { class: "help" }, t.help);
  if (t.v === "literal") {
    const mc = el("input", { type: "checkbox", checked: rule.type === "literal" });
    mc.onchange = () => {
      rule.type = mc.checked ? "literal" : "literal_ci";
      if (mc.checked) rule.case_sensitive = true; else delete rule.case_sensitive;
      changed();
    };
    help.append(" · ", el("label", { class: "mc" }, mc, "match case"));
  }
  return el("td", {}, input, help);
}

function labelCell(rule) {
  const input = el("input", { value: rule.name || "", placeholder: "e.g. Project names", maxLength: 200 });
  input.oninput = () => { rule.name = input.value; changed({ test: false }); };
  return el("td", {}, input);
}

function removeButton(list, rule, rerender) {
  const b = el("button", { class: "x", title: "Remove" }, "×");
  b.onclick = () => { list.splice(list.indexOf(rule), 1); rerender(); changed(); };
  return el("td", { class: "c" }, b);
}

function enabledCell(rule) {
  const cb = el("input", { type: "checkbox", checked: rule.enabled !== false, title: "Turn this rule on or off" });
  cb.onchange = () => { rule.enabled = cb.checked; changed(); };
  return el("td", { class: "c" }, cb);
}

function renderIncludes() {
  const body = $("include-table").querySelector("tbody");
  body.replaceChildren();
  for (const rule of draft.include_rules) {
    const rep = el("input", { value: rule.replacement || "", placeholder: "<REDACTED>", disabled: !!rule.hash, spellcheck: false });
    rep.onchange = () => {
      const p = placeholder(rep.value);
      rep.value = p;
      if (p) rule.replacement = p; else delete rule.replacement;
      changed();
    };
    const hash = el("input", { type: "checkbox", checked: !!rule.hash, title: "Replace with a stable token such as <HASHED_RULE_1A2B3C4D5E6F>: the same value gives the same token within one copy" });
    hash.onchange = () => { rule.hash = hash.checked; rep.disabled = hash.checked; changed(); };
    body.append(el("tr", {},
      el("td", {}, typeSelect(rule, () => { renderIncludes(); changed(); })),
      valueCell(rule),
      labelCell(rule),
      el("td", {}, rep),
      el("td", { class: "c" }, hash),
      enabledCell(rule),
      removeButton(draft.include_rules, rule, renderIncludes)));
  }
}

function renderExcludes() {
  const body = $("exclude-table").querySelector("tbody");
  body.replaceChildren();
  for (const rule of draft.exclude_rules) {
    body.append(el("tr", {},
      el("td", {}, typeSelect(rule, () => { renderExcludes(); changed(); })),
      valueCell(rule),
      labelCell(rule),
      enabledCell(rule),
      removeButton(draft.exclude_rules, rule, renderExcludes)));
  }
}

function renderPrefs() {
  const up = draft.user_preferences;
  const sec = draft.security;
  const pairs = [
    ["p-hotkey-user", () => up.hotkey.user_configurable, (v) => (up.hotkey.user_configurable = v)],
    ["p-paste", () => up.paste_after.default, (v) => (up.paste_after.default = v)],
    ["p-paste-user", () => up.paste_after.user_configurable, (v) => (up.paste_after.user_configurable = v)],
    ["p-toast", () => up.show_notifications.default, (v) => (up.show_notifications.default = v)],
    ["p-toast-user", () => up.show_notifications.user_configurable, (v) => (up.show_notifications.user_configurable = v)],
    ["p-pause", () => sec.allow_pause, (v) => (sec.allow_pause = v)],
    ["p-fallback", () => sec.allow_clipboard_fallback, (v) => (sec.allow_clipboard_fallback = v)],
  ];
  const states = () => {
    $("p-paste-state").textContent = up.paste_after.default ? "on" : "off";
    $("p-toast-state").textContent = up.show_notifications.default ? "on" : "off";
  };
  for (const [id, get, set] of pairs) {
    $(id).checked = !!get();
    $(id).onchange = () => { set($(id).checked); states(); changed({ test: false }); };
  }
  states();
  $("p-hotkey").value = up.hotkey.default;
  $("p-max").value = Math.max(1, Math.round(sec.max_input_bytes / 1048576));
  $("p-max").onchange = () => {
    const mb = Math.min(256, Math.max(1, Math.round(+$("p-max").value || 8)));
    $("p-max").value = mb;
    sec.max_input_bytes = mb * 1048576;
    changed({ test: false });
  };
  $("valid-until").value = (draft.valid_until || "").slice(0, 10);
  $("valid-until").onchange = () => {
    const d = $("valid-until").value;
    if (d) draft.valid_until = `${d}T00:00:00Z`; else delete draft.valid_until;
    changed({ test: false });
  };
  bindText("min-agent", () => draft.min_agent_version, (v) => { if (v.trim()) draft.min_agent_version = v.trim(); else delete draft.min_agent_version; });
}

function renderPublish() {
  const k = view.key;
  $("key-state").textContent = k
    ? `Key ${k.key_id}, kept in your Windows profile`
    : view.key_error || "No signing key yet. Create one once, then back it up.";
  $("key-state").className = k ? "" : "warn-text";
  $("key-create").textContent = k ? "Replace key..." : "Create key";
  $("key-backup").disabled = !k;
  $("msi-state").textContent = view.msi_path
    ? `${view.msi_path}${view.msi_version ? ` (agent ${view.msi_version})` : ""}`
    : "Not selected: choose ClipSanitizer-Enterprise-x64.msi";
  $("msi-state").className = "path" + (view.msi_path && !view.msi_problem ? "" : " warn-text");
  if (view.msi_problem) $("msi-state").textContent = view.msi_problem;
  $("out-state").textContent = view.out_dir;
  $("sign-state").textContent = view.signing_subject
    ? `Scripts signed by ${view.signing_subject}`
    : "Optional. The .msi and Vicarius-Install.cmd need no signing, even under an AllSigned GPO. Only the PowerShell scripts in Advanced need it there.";
  $("sign-state").className = view.signing_subject ? "" : "muted";
  $("ts-url").value = view.timestamp_url || "";
  const b = view.last_build;
  $("build-result").hidden = !b;
  if (b) $("build-text").textContent = `Revision ${b.revision} built ${b.built.replace("T", " ").replace("Z", " UTC")} in ${b.dir}`;
}

function renderAll() {
  $("version").textContent = `v${view.agent_version}`;
  draft.include_rules = draft.include_rules || [];
  draft.exclude_rules = draft.exclude_rules || [];
  renderOrganization();
  renderBuiltins();
  renderIncludes();
  renderExcludes();
  renderPrefs();
  renderPublish();
  renderProblems(view.report);
  runCheck();
}

function apply(v) {
  if (!v) return; // dialog cancelled
  view = v;
  draft = v.draft;
  renderAll();
  runTest();
}

async function act(button, command, args, after) {
  button.disabled = true;
  msg("");
  try {
    const r = await invoke(command, args);
    if (after) after(r); else apply(r);
  } catch (e) {
    msg(String(e), "error");
  } finally {
    button.disabled = false;
    if (view) $("build").disabled = view.report.errors.length > 0 || !!view.msi_problem;
  }
}

// ---------------------------------------------------------------- events

$("rule-filter").addEventListener("input", renderBuiltins);
$("test-input").addEventListener("input", () => { clearTimeout(testTimer); testTimer = setTimeout(runTest, 300); });
$("add-include").onclick = () => {
  draft.include_rules.push({ id: nextId("hide", draft.include_rules), name: "", description: "", enabled: true, type: "literal_ci", expression: "", hash: false, examples: [] });
  renderIncludes();
  $("include-table").querySelector("tbody tr:last-child td:nth-child(2) input").focus();
  changed();
};
$("add-exclude").onclick = () => {
  draft.exclude_rules.push({ id: nextId("keep", draft.exclude_rules), name: "", description: "", enabled: true, type: "literal", case_sensitive: true, expression: "", examples: [] });
  renderExcludes();
  $("exclude-table").querySelector("tbody tr:last-child td:nth-child(2) input").focus();
  changed();
};
$("p-hotkey").addEventListener("keydown", (e) => {
  e.preventDefault();
  if (["Control", "Alt", "Shift", "Meta"].includes(e.key)) return;
  const mods = [e.ctrlKey && "Ctrl", e.altKey && "Alt", e.shiftKey && "Shift", e.metaKey && "Super"].filter(Boolean);
  if (!mods.length) return;
  $("p-hotkey").value = [...mods, e.code.replace(/^Key/, "").replace(/^Digit/, "")].join("+");
  draft.user_preferences.hotkey.default = $("p-hotkey").value;
  changed({ test: false });
});

$("new").onclick = () => act($("new"), "studio_new", {});
$("import").onclick = () => act($("import"), "studio_import", {});
$("key-create").onclick = () => act($("key-create"), "studio_key_create", {}, (v) => {
  if (!v) return;
  apply(v);
  msg("Signing key ready. Back it up now (Back up...) and keep the file somewhere safe: every computer will trust only this key.", "ok");
});
$("key-import").onclick = () => act($("key-import"), "studio_key_import", {}, (v) => { if (v) { apply(v); msg("Signing key imported", "ok"); } });
$("key-backup").onclick = () => act($("key-backup"), "studio_key_backup", {}, (path) => {
  if (path) msg(`Key saved to ${path}. Move it to a password manager or offline storage - anyone with this file can sign policies.`, "ok");
});
$("pick-msi").onclick = () => act($("pick-msi"), "studio_pick_msi", {});
$("sign-choose").onclick = () => act($("sign-choose"), "studio_list_certs", {}, (certs) => {
  const sel = $("sign-cert");
  sel.replaceChildren(el("option", { value: "" }, "Do not sign"));
  for (const c of certs) sel.append(el("option", { value: c.thumbprint }, `${c.subject} (expires ${c.expires})`));
  sel.value = view.signing_thumbprint || "";
  sel.hidden = false;
  if (!certs.length) msg("No code-signing certificate with a private key was found in your certificate store (Current User > Personal). See docs/enterprise/code-signing.md.", "error");
});
$("sign-cert").onchange = () => act($("sign-cert"), "studio_set_signing", { thumbprint: $("sign-cert").value, timestampUrl: $("ts-url").value });
$("ts-url").onchange = () => act($("ts-url"), "studio_set_signing", { thumbprint: view.signing_thumbprint || "", timestampUrl: $("ts-url").value });
$("pick-out").onclick = () => act($("pick-out"), "studio_pick_out", {});
$("build").onclick = () => act($("build"), "studio_build", { draft: clean() }, (v) => {
  apply(v);
  const b = v.last_build || {};
  const signed = b.signed_by ? ` Scripts signed by ${b.signed_by}.` : "";
  msg("Package ready: deploy the .msi in the new folder like any MSI (GPO, Intune, double-click). README.txt explains every option." + signed +
      (b.warnings && b.warnings.length ? "\n" + b.warnings.join("\n") : ""), b.warnings && b.warnings.length ? "" : "ok");
});
$("show-package").onclick = () => act($("show-package"), "studio_show_package", {}, () => {});
$("install-here").onclick = () => act($("install-here"), "studio_install_here", {}, () =>
  msg("The installer is running. When it finishes, this computer's agent uses the new policy.", "ok"));

(async function load(attempt = 0) {
  try {
    apply(await invoke("studio_get"));
  } catch (e) {
    if (attempt < 20) setTimeout(() => load(attempt + 1), 250);
    else $("draft-state").textContent = "Could not load: " + e;
  }
})();
