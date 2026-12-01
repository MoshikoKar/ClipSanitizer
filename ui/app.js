const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

let state = null;
let lastResult = null;
let lastCounts = {};

const isEnterprise = () => state && state.edition === "enterprise";
const MANAGED = "Managed by your organization";

// ---------------------------------------------------------------- rendering

function renderState(s) {
  state = s;
  const enterprise = isEnterprise();
  const m = s.managed;
  $("brand-name").textContent = enterprise ? "ClipSanitizer Enterprise" : "Clip Sanitizer";
  document.title = $("brand-name").textContent;
  $("version").textContent = s.version ? `v${s.version}` : "";
  $("edition-badge").hidden = !enterprise;

  $("hint-key").textContent = s.hotkey;
  const disabled = enterprise && !m.operational;
  $("hint").classList.toggle("paused", s.paused || disabled || !s.hotkey_registered);
  $("hint").firstChild.textContent = disabled
    ? (m.protection === "error" ? "Sanitizing disabled - organization policy problem · hotkey " : "Starting... · hotkey ")
    : !s.hotkey_registered
      ? "Hotkey not registered (used by another app?) · "
      : s.paused ? "Hotkey paused (tray menu) - " : "Select text anywhere and press ";

  $("hotkey").value = s.hotkey;
  $("paste-after").checked = s.paste_after;
  $("show-toast").checked = s.show_toast;
  $("autostart").checked = s.autostart;
  $("check-updates").checked = s.check_updates;
  $("update-channel").value = s.update_channel === "beta" ? "beta" : "stable";
  $("mode").value = s.mode === "strict" ? "strict" : "standard";
  $("patterns-file").value = s.patterns_file;
  $("patterns-file").placeholder = s.patterns_path;
  $("load-msg").textContent = enterprise ? "" : s.load_message;
  renderEditionControls();
  renderManaged();
  renderPatterns();
}

// Personal: everything editable. Enterprise: security settings hidden or read-only, harmless preferences
// editable only where the policy allows it. (The backend enforces the same rules; this only mirrors them.)
function renderEditionControls() {
  const enterprise = isEnterprise();
  const m = state.managed || {};
  for (const id of ["patterns-file-row", "check-updates-row", "update-channel-row", "open-patterns"]) {
    $(id).hidden = enterprise;
  }
  $("reload").textContent = enterprise ? "Reload policy" : "Reload patterns";
  $("settings-managed-note").hidden = !enterprise;
  $("mode").disabled = enterprise;
  $("mode-note").hidden = !enterprise;
  $("autostart").disabled = enterprise;
  $("autostart-label").textContent = enterprise ? "Starts at sign-in (managed)" : "Start with Windows";
  const lock = (id, configurable) => {
    const el = $(id);
    el.disabled = enterprise && !configurable;
    const label = el.closest("label");
    if (label) label.title = el.disabled ? MANAGED : "";
  };
  lock("hotkey", m.hotkey_configurable);
  lock("paste-after", m.paste_after_configurable);
  lock("show-toast", m.notifications_configurable);
  $("hotkey-note").textContent = enterprise && !m.hotkey_configurable
    ? MANAGED
    : "Click the box and press the new combination.";
  const canSave = !enterprise || (m.operational && (m.hotkey_configurable || m.paste_after_configurable || m.notifications_configurable));
  $("save-settings").disabled = !canSave;
  $("sanitize").disabled = enterprise && !m.operational;
}

const STATUS_TEXT = {
  starting: "Checking",
  valid: "Policy valid",
  update_rejected: "Policy valid · update rejected",
  missing: "No organization policy installed",
  invalid: "Organization policy not usable",
  expired: "Organization policy expired",
};

// "IT Service Desk · help@example.com · +1 555 0100 · https://..." (plain text: links would navigate this window).
function contactText(c) {
  const parts = [c.contact, c.email, c.phone, c.url].filter(Boolean);
  return parts.length ? parts.join(" · ") : "";
}

function renderManaged() {
  const box = $("managed");
  if (!isEnterprise()) {
    box.hidden = true;
    return;
  }
  const m = state.managed;
  box.hidden = false;
  const ok = m.operational;
  const org = m.protection === "organization";
  const builtin = m.protection === "builtin";
  const failed = m.protection === "error";
  // Missing policy is a normal state (fresh install); a broken or expired one needs IT's attention.
  const problem = builtin && m.status !== "missing";
  box.classList.toggle("bad", !ok);
  box.classList.toggle("warn", problem || (org && m.status === "update_rejected"));
  box.classList.toggle("neutral", builtin && !problem);
  $("m-pill").textContent = failed ? "Sanitizing disabled" : !ok ? "Starting"
    : builtin ? "Built-in protection"
    : m.status === "update_rejected" ? STATUS_TEXT.update_rejected : "Organization policy active";
  $("m-policy").textContent = org ? m.policy_name : STATUS_TEXT[m.status] || m.status;
  $("m-meta").textContent = org
    ? `revision ${m.revision}${m.revision_epoch ? ` (epoch ${m.revision_epoch})` : ""} · ${m.mode} mode · ${m.organization}`
    : builtin ? "standard rules · credentials always protected" : "";
  const contact = contactText(m.support);
  $("m-studio-box").hidden = !m.studio_available;
  const msg = $("m-message");
  const showMsg = !ok || builtin || m.status === "update_rejected" || m.personal_running || m.pending_version;
  msg.hidden = !showMsg;
  msg.textContent = failed
    ? `${m.message}. This computer is managed by your organization, so nothing is sanitized until its policy can be enforced again${contact ? "" : " - contact your IT department"}.`
    : !ok
    ? m.message
    : builtin && !problem
      ? "No organization policy is installed yet. Passwords, keys, tokens and personal data are protected by the built-in rules; your IT department can add organization rules."
    : problem
      ? `The organization policy could not be used (${m.message}). Built-in protection stays active until IT fixes it${contact ? "" : " - contact your IT department"}.`
    : m.pending_version
      ? `Version ${m.pending_version} has been installed by your IT department. It becomes active when you sign out and back in (or restart); this window is still running v${state.version}.`
      : m.personal_running
        ? "ClipSanitizer Personal is also running in this session. Quit it from its tray icon to avoid duplicate hotkeys."
        : m.message;
  const c = $("m-contact");
  c.hidden = !contact || !(problem || failed || m.status === "update_rejected" || !$("m-details-box").hidden);
  c.textContent = contact ? `IT support: ${contact}${m.support.message ? ` - ${m.support.message}` : ""}` : "";

  const rows = [
    ["Edition", "Enterprise (organization-managed)"],
    ["Application", `running · v${state.version} (build ${state.build_id})` + (m.pending_version ? ` · v${m.pending_version} installed, active after restart` : "")],
    ["Policy validation", STATUS_TEXT[m.status] || m.status],
    ["Protection", org ? "managed: organization policy" : builtin ? "built-in rules (computer not managed yet)"
      : failed ? "policy error: sanitizing disabled (managed computer, fail closed)" : "starting"],
    ["Managed computer", m.enrolled ? "yes (provisioned by an administrator)" : "no"],
    ["Hotkey", state.hotkey_registered ? `${state.hotkey} available` : `${state.hotkey} NOT available`],
    ["Policy", m.policy_name ? `${m.policy_name} (${m.policy_id})` : "-"],
    ["Revision", m.policy_name ? `${m.revision}${m.revision_epoch ? ` · epoch ${m.revision_epoch}` : ""}` : "-"],
    ["Mode", m.mode || "-"],
    ["Valid until", m.valid_until || (m.policy_name ? "no expiry" : "-")],
    ["Last successful load", m.last_load || "-"],
    ["Last check", m.last_attempt || "-"],
    ["Signing key", m.key_id || "-"],
    ["Trusted keys", m.trusted_key_ids.length ? m.trusted_key_ids.join(", ") + (m.pinned_keys ? " (built-in)" : "") : "none provisioned"],
    ["Policy file", m.policy_path || "-"],
    ["Audit log", m.audit_log || "-"],
    ["IT support", contact || "not configured"],
  ];
  if (m.warnings.length) rows.push(["Policy warnings", m.warnings.join("; ")]);
  const dl = $("m-details");
  dl.replaceChildren();
  for (const [k, v] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v;
    dl.append(dt, dd);
  }
}

// Built-in vs custom rules, and how many actually run (enabled, and Strict-only rules only in Strict mode).
function renderRuleSummary() {
  const ps = state.patterns;
  if (isEnterprise() && !state.managed.operational) {
    $("rule-summary").textContent = state.managed.protection === "error" ? "No rules active - sanitizing is disabled" : "Loading rules...";
    return;
  }
  const builtin = ps.filter((p) => p.builtin).length;
  const disabled = ps.filter((p) => !p.enabled).length;
  const active = ps.filter((p) => p.enabled && (!p.strict_only || state.mode === "strict")).length;
  if (isEnterprise()) {
    const mandatory = ps.filter((p) => p.tier === "mandatory").length;
    const org = ps.filter((p) => !p.builtin).length;
    $("rule-summary").textContent = state.managed.protection === "builtin"
      ? `${active} active · ${mandatory} mandatory · built-in protection`
      : `${active} active · ${mandatory} mandatory · ${org} organization rules` + (disabled ? ` · ${disabled} off by policy` : "");
    return;
  }
  $("rule-summary").textContent =
    `${builtin} built-in + ${ps.length - builtin} custom rules · ${active} active` + (disabled ? ` · ${disabled} disabled` : "");
}

function badgeFor(p) {
  if (isEnterprise()) {
    if (p.tier === "mandatory") return "mandatory";
    if (p.tier === "include") return "organization";
    return "";
  }
  return p.builtin ? "" : "custom";
}

function renderPatterns() {
  if (!state) return;
  renderRuleSummary();
  const enterprise = isEnterprise();
  const q = $("filter").value.trim().toLowerCase();
  const list = $("pattern-list");
  list.replaceChildren();
  for (const p of state.patterns) {
    if (q && !p.name.toLowerCase().includes(q)) continue;
    const li = document.createElement("li");
    li.className = p.enabled ? "" : "off";
    const source = enterprise ? (p.builtin ? "built-in" : "organization policy") : (p.builtin ? "built-in" : "from patterns file");
    li.title = `${p.comment || ""}\npriority ${p.priority}${p.hash ? " · hashed" : ""} · ${source}` +
      (enterprise ? `\n${MANAGED}` : `\n${p.regex}`);
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = p.enabled;
    box.disabled = enterprise;
    box.setAttribute("aria-label", enterprise ? `${p.name} (${MANAGED})` : `Enable ${p.name}`);
    box.addEventListener("change", async () => {
      try {
        await invoke("set_pattern_enabled", { name: p.name, enabled: box.checked });
        p.enabled = box.checked;
      } catch (e) {
        box.checked = p.enabled;
        $("summary").textContent = String(e);
      }
      li.className = p.enabled ? "" : "off";
      renderRuleSummary();
    });
    const name = document.createElement("span");
    name.className = "name";
    name.textContent = p.name;
    const badge = document.createElement("span");
    const b = badgeFor(p);
    badge.className = "badge" + (b === "mandatory" ? " lock" : "");
    badge.textContent = b;
    const hits = document.createElement("span");
    hits.className = "hits";
    hits.textContent = lastCounts[p.name] || "";
    li.append(box, name, badge, hits);
    list.append(li);
  }
}

function renderResult(r) {
  lastResult = r;
  lastCounts = Object.fromEntries(r.counts);
  const out = $("output");
  out.replaceChildren();
  for (const seg of r.segments) {
    if (seg.hit) {
      const m = document.createElement("mark");
      m.textContent = seg.text;
      m.title = seg.hit;
      out.append(m);
    } else {
      out.append(document.createTextNode(seg.text));
    }
  }
  $("copy").disabled = !r.text;
  const top = r.counts.slice(0, 5).map(([n, c]) => `${n} ${c}`).join(" · ");
  $("summary").textContent = r.total
    ? `${r.total} replacement${r.total === 1 ? "" : "s"}${top ? " - " + top : ""}`
    : "Nothing sensitive found";
  if (r.warnings.length) $("summary").textContent += ` | ${r.warnings.join("; ")}`;
  renderPatterns();
}

function clearResult(message) {
  lastResult = null;
  $("output").replaceChildren();
  $("copy").disabled = true;
  $("summary").textContent = message || "";
}

function settingsMsg(text, kind = "") {
  const el = $("settings-msg");
  el.textContent = text;
  el.className = "msg " + kind;
}

// ---------------------------------------------------------------- actions

async function sanitize() {
  const text = $("input").value;
  if (!text.trim()) {
    $("summary").textContent = "Paste or type some text first";
    return;
  }
  try {
    renderResult(await invoke("sanitize_text", { text }));
  } catch (e) {
    // Never show (or allow copying) anything as "sanitized" when the backend refused.
    clearResult(String(e));
  }
}

async function copyOutput() {
  if (!lastResult) return;
  try {
    await invoke("copy_text", { text: lastResult.text });
    $("summary").textContent = "Copied - ready to paste";
  } catch (e) {
    $("summary").textContent = String(e);
  }
}

async function reload() {
  try {
    renderState(await invoke("reload_patterns"));
    if (isEnterprise()) {
      const org = state.managed.protection === "organization";
      settingsMsg(org ? "Policy reloaded" : `Built-in protection: ${state.managed.message}`, org ? "ok" : "error");
    } else {
      settingsMsg(state.load_message, state.load_message.includes("not loaded") ? "error" : "ok");
    }
  } catch (e) {
    settingsMsg(String(e), "error");
  }
}

$("sanitize").addEventListener("click", sanitize);
$("copy").addEventListener("click", copyOutput);
$("clear").addEventListener("click", () => {
  $("input").value = "";
  clearResult("");
  lastCounts = {};
  renderPatterns();
  $("input").focus();
});
$("paste").addEventListener("click", async () => {
  try {
    $("input").value = await invoke("paste_text");
    await sanitize();
  } catch (e) {
    $("summary").textContent = String(e);
  }
});
$("filter").addEventListener("input", renderPatterns);
document.addEventListener("keydown", (e) => {
  if (e.ctrlKey && e.key === "Enter") { e.preventDefault(); sanitize(); }
});

// settings drawer
$("settings-btn").addEventListener("click", () => {
  const panel = $("settings");
  panel.hidden = !panel.hidden;
  $("settings-btn").setAttribute("aria-expanded", String(!panel.hidden));
  settingsMsg("");
});

// enterprise status details
$("m-more").addEventListener("click", () => {
  const d = $("m-details-box");
  d.hidden = !d.hidden;
  $("m-more").setAttribute("aria-expanded", String(!d.hidden));
  renderManaged();
});
$("m-studio").addEventListener("click", () => invoke("studio_open").catch((e) => settingsMsg(String(e), "error")));
$("m-reload").addEventListener("click", reload);

// hotkey recorder: uses physical key codes, so it works with any keyboard layout
$("hotkey").addEventListener("keydown", (e) => {
  e.preventDefault();
  if ($("hotkey").disabled) return;
  if (["Control", "Alt", "Shift", "Meta"].includes(e.key)) return;
  const mods = [e.ctrlKey && "Ctrl", e.altKey && "Alt", e.shiftKey && "Shift", e.metaKey && "Super"].filter(Boolean);
  let key = e.code.replace(/^Key/, "").replace(/^Digit/, "");
  if (!mods.length) {
    settingsMsg("Use at least one modifier (Ctrl / Alt / Shift / Win)", "error");
    return;
  }
  $("hotkey").value = [...mods, key].join("+");
  settingsMsg("Press Save settings to apply");
});

$("save-settings").addEventListener("click", async () => {
  try {
    const s = await invoke("save_settings", {
      input: {
        hotkey: $("hotkey").value,
        paste_after: $("paste-after").checked,
        show_toast: $("show-toast").checked,
        patterns_file: $("patterns-file").value,
        autostart: $("autostart").checked,
        check_updates: $("check-updates").checked,
        update_channel: $("update-channel").value,
        mode: $("mode").value,
      },
    });
    renderState(s);
    settingsMsg("Saved", "ok");
  } catch (e) {
    settingsMsg(String(e), "error");
    renderState(await invoke("get_state"));
  }
});
$("open-patterns").addEventListener("click", () => invoke("open_patterns_file").catch((e) => settingsMsg(String(e), "error")));
$("reload").addEventListener("click", reload);

// ---------------------------------------------------------------- events from the hotkey / tray

listen("sanitized", (e) => renderResult(e.payload));
listen("state-changed", async () => renderState(await invoke("get_state")));

// The page can load before the app has finished starting; retry until its state is available.
async function loadState(attempt = 0) {
  try {
    renderState(await invoke("get_state"));
  } catch (e) {
    if (attempt < 40) setTimeout(() => loadState(attempt + 1), 250);
    else $("load-msg").textContent = "Could not load app state: " + e;
  }
}
loadState();
