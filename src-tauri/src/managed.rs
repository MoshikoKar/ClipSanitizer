//! Enterprise edition: organisation policy lifecycle, managed settings and policy change detection.
//!
//! Security model (docs/enterprise/security-model.md):
//! - The engine comes from a signed, validated policy. What happens without one depends on enrollment
//!   (`MachineConfig::enrolled`, HKLM only):
//!   * never provisioned (bare MSI install): the compiled-in baseline (`policy::builtin_baseline`: every
//!     default rule, credentials mandatory) - "Built-in protection";
//!   * enrolled (an administrator provisioned trust / policy): fail closed - no engine, every sanitize
//!     path refuses ("Policy error"). A managed computer never silently drops to weaker rules because
//!     its policy was deleted, expired, failed its signature or was rolled back.
//! - A rejected replacement never displaces a valid active policy (atomic activation); the active
//!   policy is still dropped when it expires.
//! - Every Tauri command that could change security-relevant state is authorised here, in Rust;
//!   the UI merely mirrors these decisions.

use crate::audit::{format_utc, Audit, Event, Level};
use crate::{AppState, Settings, SettingsInput};
use clipsan_core::engine::Engine;
use clipsan_core::policy::{self, LoadContext, LoadErrorKind, Policy, RevisionMark, RevisionState, Support, UserPreferences};
use clipsan_core::signing::MAX_ENVELOPE_BYTES;
use clipsan_core::trust::{self, MachineConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Emitter, Manager};

pub const MANAGED: &str = "Managed by your organization";
/// Serialises policy (re)loads and settings saves.
static RELOAD: std::sync::Mutex<()> = std::sync::Mutex::new(());
const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Summary of the active policy (the compiled engine itself lives in `AppState.engine`).
#[derive(Clone)]
pub struct Active {
    pub policy: Policy,
    pub key_id: String,
    pub mark: RevisionMark,
    pub payload_sha256: String,
    pub valid_until: Option<i64>,
    pub loaded_at: i64,
    pub warnings: Vec<String>,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Not checked yet.
    Starting,
    Valid,
    /// Active policy still enforced, but the replacement on disk was rejected.
    UpdateRejected,
    Missing,
    Invalid,
    Expired,
}

pub struct Managed {
    pub active: Option<Active>,
    pub status: Status,
    /// Human-readable reason for the current status (no secrets, no rule expressions).
    pub message: String,
    pub error_kind: Option<LoadErrorKind>,
    pub last_attempt: Option<i64>,
    /// SHA-256 of the policy file bytes last evaluated (skip re-processing identical content).
    pub last_seen: String,
    pub machine: MachineConfig,
    /// Last text produced by the backend sanitizer; `copy_text` only copies this.
    pub last_output: Option<String>,
    pub personal_running: bool,
    /// The compiled-in baseline is the active engine (no valid organisation policy, not enrolled).
    pub baseline: bool,
    /// A refused sanitize was already audited for the current state (one event, not one per keypress).
    pub refusal_logged: bool,
    pub audit: Audit,
}

/// What an agent does when no valid organisation policy is active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    /// Never provisioned: enforce the compiled-in baseline.
    Builtin,
    /// Enrolled: refuse to sanitize until a valid policy is back (fail closed).
    Disabled,
}

pub fn fallback_for(enrolled: bool) -> Fallback {
    if enrolled { Fallback::Disabled } else { Fallback::Builtin }
}

/// Engine for the built-in baseline on this machine.
pub fn baseline_engine() -> Engine {
    policy::build_engine(&policy::builtin_baseline(), Engine::default()).expect("the built-in baseline always compiles")
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct UserPrefs {
    pub hotkey: Option<String>,
    pub paste_after: Option<bool>,
    pub show_toast: Option<bool>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct LocalState {
    accepted: Option<RevisionState>,
    last_version: String,
}

// ----------------------------------------------------------------------------- paths & persistence

fn local_dir(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_local_data_dir().ok().inspect(|d| {
        let _ = std::fs::create_dir_all(d);
    })
}

fn state_path(app: &AppHandle) -> Option<PathBuf> {
    local_dir(app).map(|d| d.join("policy-state.json"))
}

fn prefs_path(app: &AppHandle) -> PathBuf {
    crate::config_dir(app).join("preferences.json")
}

fn read_local_state(app: &AppHandle) -> LocalState {
    state_path(app).and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn write_local_state(app: &AppHandle, s: &LocalState) {
    if let (Some(p), Ok(json)) = (state_path(app), serde_json::to_string_pretty(s)) {
        let tmp = p.with_extension("tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, &p);
        }
    }
}

pub fn read_prefs(app: &AppHandle) -> UserPrefs {
    std::fs::read_to_string(prefs_path(app)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn write_prefs(app: &AppHandle, p: &UserPrefs) -> Result<(), String> {
    let json = serde_json::to_string_pretty(p).map_err(|e| e.to_string())?;
    std::fs::write(prefs_path(app), json).map_err(|e| format!("Could not save preferences: {e}"))
}

// ----------------------------------------------------------------------------- effective settings

/// Settings actually in force: organisation defaults, overridden by the user's choice only where the
/// policy marks a preference `user_configurable`. Security settings come from the policy alone.
pub fn effective_settings(prefs: &UserPreferences, user: &UserPrefs, mode: &str) -> Settings {
    let pick = |configurable: bool, user: &Option<bool>, default: bool| if configurable { user.unwrap_or(default) } else { default };
    Settings {
        hotkey: match (&user.hotkey, prefs.hotkey.user_configurable) {
            (Some(h), true) if !h.trim().is_empty() => h.clone(),
            _ => prefs.hotkey.default.clone(),
        },
        paste_after: pick(prefs.paste_after.user_configurable, &user.paste_after, prefs.paste_after.default),
        show_toast: pick(prefs.show_notifications.user_configurable, &user.show_toast, prefs.show_notifications.default),
        patterns_file: String::new(),
        disabled: vec![],
        check_updates: false,
        update_channel: String::new(),
        dismissed_update_version: String::new(),
        mode: mode.to_string(),
    }
}

/// Decide whether a settings change from the UI is allowed. `prefs` are the active policy's preferences
/// (the baseline's when no organisation policy is active). Returns the user preference file to persist.
pub fn authorize_settings(prefs: &UserPreferences, current: &Settings, current_autostart: bool, stored: &UserPrefs,
                          input: &SettingsInput) -> Result<UserPrefs, String> {
    let denied = |what: &str| Err(format!("{what}: {MANAGED}"));
    if !input.patterns_file.trim().is_empty() {
        return denied("Patterns file");
    }
    if !input.mode.trim().eq_ignore_ascii_case(&current.mode) {
        return denied("Sanitizing mode");
    }
    if input.check_updates {
        return denied("Updates");
    }
    if input.autostart != current_autostart {
        return denied("Start with Windows");
    }
    let mut out = stored.clone();
    if input.hotkey != current.hotkey {
        if !prefs.hotkey.user_configurable {
            return denied("Hotkey");
        }
        out.hotkey = Some(input.hotkey.clone());
    }
    if input.paste_after != current.paste_after {
        if !prefs.paste_after.user_configurable {
            return denied("Paste over the selection");
        }
        out.paste_after = Some(input.paste_after);
    }
    if input.show_toast != current.show_toast {
        if !prefs.show_notifications.user_configurable {
            return denied("Notifications");
        }
        out.show_toast = Some(input.show_toast);
    }
    Ok(out)
}

// ----------------------------------------------------------------------------- loading

fn audit_event_for(kind: LoadErrorKind) -> (Event, Level) {
    match kind {
        // A bare install (built-in protection) is a supported state, not an error.
        LoadErrorKind::NotFound => (Event::PolicyMissing, Level::Warning),
        LoadErrorKind::Signature | LoadErrorKind::NoTrustedKeys => (Event::SignatureInvalid, Level::Error),
        LoadErrorKind::UnsupportedSchema => (Event::UnsupportedSchema, Level::Error),
        LoadErrorKind::Rollback => (Event::RevisionRejected, Level::Error),
        LoadErrorKind::NotYetValid | LoadErrorKind::Expired | LoadErrorKind::AgentTooOld => (Event::PolicyNotUsable, Level::Error),
        LoadErrorKind::Invalid | LoadErrorKind::Rules | LoadErrorKind::Unreadable => (Event::PolicyValidationFailed, Level::Error),
        LoadErrorKind::Engine => (Event::EngineInitFailed, Level::Error),
        LoadErrorKind::InsecureLocation => (Event::PolicyNotUsable, Level::Error),
    }
}

fn read_policy_file(path: &Path) -> Result<Vec<u8>, policy::LoadError> {
    // A replacement written with rename is atomic; retry briefly for sharing violations.
    let mut last = String::new();
    for _ in 0..5 {
        match std::fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(policy::LoadError::new(LoadErrorKind::NotFound, format!("No organization policy at {}", path.display())))
            }
            Ok(m) if m.len() as usize > MAX_ENVELOPE_BYTES => {
                return Err(policy::LoadError::new(LoadErrorKind::Unreadable, "Policy file is too large"))
            }
            _ => {}
        }
        match std::fs::read(path) {
            Ok(b) => return Ok(b),
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(policy::LoadError::new(LoadErrorKind::Unreadable, format!("Could not read the policy file: {last}")))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    Startup,
    FileChanged,
    UserRequest,
    /// The active policy reached `valid_until` while running.
    Expired,
}

/// Initial state before the first load.
pub fn new_managed(app: &AppHandle) -> Managed {
    Managed {
        active: None,
        status: Status::Starting,
        message: "Checking organization policy...".into(),
        error_kind: None,
        last_attempt: None,
        last_seen: String::new(),
        machine: MachineConfig::default(),
        last_output: None,
        personal_running: false,
        baseline: false,
        refusal_logged: false,
        audit: Audit::new(local_dir(app).map(|d| d.join("logs"))),
    }
}

/// (Re)load the machine policy. On success the new engine is swapped in atomically; on failure an
/// existing valid policy stays active (status `UpdateRejected`), otherwise the built-in baseline is enforced.
pub fn reload(app: &AppHandle, reason: Reason) {
    // Watcher, --reload-policy and the UI can call this concurrently: one load at a time, so a slow load
    // of an older file can never finish after (and overwrite) a newer one.
    let _serial = RELOAD.lock().unwrap_or_else(|e| e.into_inner());
    let state = app.state::<AppState>();
    let machine = trust::read_machine_config();
    let mut local = read_local_state(app);
    // The signature says who wrote the policy; the location check says this user cannot swap it.
    let read = clipsan_core::location::check_policy_location(&machine.policy_path)
        .map_err(|e| policy::LoadError::new(LoadErrorKind::InsecureLocation, e))
        .and_then(|()| read_policy_file(&machine.policy_path));
    let file_hash = read.as_ref().map(|b| hex::encode(Sha256::digest(b))).unwrap_or_default();

    {
        let m = state.managed.lock().unwrap();
        // Change notifications also fire for unrelated writes; identical bytes need no work.
        if reason == Reason::FileChanged && !file_hash.is_empty() && file_hash == m.last_seen && m.status != Status::Starting {
            return;
        }
    }
    for r in &machine.rejected_keys {
        state.managed.lock().unwrap().audit.log(Level::Warning, Event::ConfigurationConflict, r);
    }

    let result = read.and_then(|bytes| {
        let ctx = LoadContext {
            agent_version: AGENT_VERSION,
            now_unix: policy::now_unix(),
            recorded: local.accepted.as_ref(),
            machine_floor: machine.floor,
            required_policy_id: machine.required_policy_id.as_deref(),
        };
        // The base engine includes this machine's user / host / DNS-domain rules.
        policy::load_signed(&bytes, &machine.trusted_keys, &ctx, Engine::default())
    });

    let now = policy::now_unix();
    // Scoped so the managed lock is always released before refresh_tray(), which locks it again.
    {
        let mut m = state.managed.lock().unwrap();
        m.machine = machine;
        m.last_attempt = Some(now);
        m.last_seen = file_hash;
        m.refusal_logged = false;
        // Belt and braces: even if the persisted state was reset, never go below the active revision.
        let result = result.and_then(|loaded| match &m.active {
            Some(a) if loaded.mark < a.mark => Err(policy::LoadError::new(LoadErrorKind::Rollback, format!(
                "policy revision {}.{} is older than the active revision {}.{} (rollback refused)",
                loaded.mark.epoch, loaded.mark.revision, a.mark.epoch, a.mark.revision))),
            _ => Ok(loaded),
        });
        match result {
            Ok(loaded) => {
                let previous = m.active.as_ref().map(|a| (a.policy.policy_id.clone(), a.mark, a.payload_sha256.clone()));
                let same = previous.as_ref().is_some_and(|(_, _, sha)| *sha == loaded.payload_sha256);
                let p = &loaded.policy;
                let summary = format!("'{}' ({}) revision {} epoch {} signed by key {}", p.name, p.policy_id, p.revision,
                                      p.revision_epoch, loaded.key_id);
                if !same {
                    let (event, verb) = if previous.is_some() { (Event::PolicyUpdated, "updated") } else { (Event::PolicyLoaded, "loaded") };
                    m.audit.log(Level::Info, event, &format!("Policy {verb}: {summary}"));
                }
                for w in &loaded.warnings {
                    m.audit.log(Level::Warning, Event::ConfigurationConflict, &format!("Policy warning: {w}"));
                }
                // Record the high-water mark for rollback protection.
                if local.accepted.as_ref().is_none_or(|a| loaded.mark > a.mark) {
                    local.accepted = Some(loaded.state());
                    write_local_state(app, &local);
                }
                let policy::LoadedPolicy { policy, key_id, payload_sha256, mark, valid_until, engine, warnings } = loaded;
                let mode = policy.sanitization.mode.as_str().to_string();
                let prefs = policy.user_preferences.clone();
                if !policy.security.allow_pause {
                    state.paused.store(false, std::sync::atomic::Ordering::SeqCst);
                }
                m.active = Some(Active { policy, key_id, mark, payload_sha256, valid_until, loaded_at: now, warnings });
                m.status = Status::Valid;
                m.message = format!("Policy {summary} is valid");
                m.error_kind = None;
                m.baseline = false;
                // Swap the engine and the effective settings while holding the managed lock: no sanitize
                // call can observe the new engine with the old policy summary or vice versa.
                *state.engine.lock().unwrap() = Some(engine);
                let new_settings = effective_settings(&prefs, &read_prefs(app), &mode);
                let old_hotkey = std::mem::replace(&mut *state.settings.lock().unwrap(), new_settings.clone()).hotkey;
                drop(m);
                if old_hotkey != new_settings.hotkey || reason == Reason::Startup {
                    let ok = crate::register_hotkey(app, &new_settings.hotkey).is_ok();
                    state.hotkey_ok.store(ok, std::sync::atomic::Ordering::SeqCst);
                }
                if reason == Reason::UserRequest {
                    crate::toast(app, "info", "Organization policy reloaded", format!("{} revision {}", prefs_name(app), mark.revision));
                } else if reason == Reason::FileChanged && !same {
                    crate::toast(app, "info", "Organization policy updated", format!("{} revision {}", prefs_name(app), mark.revision));
                }
            }
            Err(e) => {
                let (event, level) = audit_event_for(e.kind);
                m.audit.log(level, event, &e.message);
                let expired_active = m.active.as_ref().is_some_and(|a| a.valid_until.is_some_and(|u| now >= u));
                if m.active.is_some() && !expired_active {
                    // Keep enforcing the verified policy; the replacement is not activated.
                    m.status = Status::UpdateRejected;
                    m.message = format!("A new policy file was rejected ({}); the previous valid policy is still enforced", e.message);
                    m.error_kind = Some(e.kind);
                    m.audit.log(Level::Warning, Event::PolicyUpdateRejected, "Previous valid policy remains active");
                } else {
                    let was = (m.status, m.baseline, m.active.is_some());
                    m.active = None;
                    m.status = m_status_of(e.kind);
                    m.message = e.message.clone();
                    m.error_kind = Some(e.kind);
                    let fallback = fallback_for(m.machine.enrolled);
                    match fallback {
                        // Rejected policies are never partially applied: the compiled-in rules take over.
                        Fallback::Builtin if !m.baseline => {
                            *state.engine.lock().unwrap() = Some(baseline_engine());
                            m.baseline = true;
                            m.audit.log(Level::Warning, Event::BuiltinProtectionActive,
                                        "No valid organization policy: built-in protection is enforced");
                        }
                        Fallback::Builtin => {}
                        Fallback::Disabled => {
                            *state.engine.lock().unwrap() = None;
                            m.baseline = false;
                            if was != (m.status, false, false) {
                                m.audit.log(Level::Error, Event::ManagedPolicyUnavailable,
                                            "Managed computer without a valid organization policy: sanitizing disabled (fail closed)");
                            }
                        }
                    }
                    let contact = contact_hint(&m.machine.support);
                    let new_settings = effective_settings(&UserPreferences::default(), &read_prefs(app), "standard");
                    let old_hotkey = std::mem::replace(&mut *state.settings.lock().unwrap(), new_settings.clone()).hotkey;
                    drop(m);
                    if old_hotkey != new_settings.hotkey || reason == Reason::Startup {
                        let ok = crate::register_hotkey(app, &new_settings.hotkey).is_ok();
                        state.hotkey_ok.store(ok, std::sync::atomic::Ordering::SeqCst);
                    }
                    let changed = was != (m_status_of(e.kind), fallback == Fallback::Builtin, false);
                    let notify = changed || matches!(reason, Reason::UserRequest | Reason::Expired);
                    match fallback {
                        Fallback::Disabled if notify => crate::toast(app, "error", "Sanitizing disabled",
                            format!("This computer's organization policy cannot be enforced: {}. {contact}", e.message)),
                        // Missing policy is the normal state of a new installation: no error toast for it.
                        Fallback::Builtin if notify && e.kind != LoadErrorKind::NotFound => crate::toast(app, "error",
                            "Organization policy problem", format!("Built-in protection is active. {contact}")),
                        _ => {}
                    }
                }
            }
        }
    }
    crate::refresh_tray(app);
    let _ = app.emit_to("main", "state-changed", ());
}

fn m_status_of(kind: LoadErrorKind) -> Status {
    match kind {
        LoadErrorKind::NotFound => Status::Missing,
        LoadErrorKind::Expired => Status::Expired,
        _ => Status::Invalid,
    }
}

/// One line telling the user whom to contact ("Contact IT Service Desk - help@x - +1 555").
pub fn contact_hint(s: &Support) -> String {
    let parts: Vec<&str> = [s.contact.as_str(), s.email.as_str(), s.phone.as_str(), s.url.as_str()]
        .into_iter().filter(|p| !p.is_empty()).collect();
    if parts.is_empty() { "Contact your IT department.".into() } else { format!("Contact {}.", parts.join(" - ")) }
}

fn prefs_name(app: &AppHandle) -> String {
    let state = app.state::<AppState>();
    let m = state.managed.lock().unwrap();
    m.active.as_ref().map(|a| a.policy.name.clone()).unwrap_or_default()
}

/// Gate for every sanitize path: an engine (organisation policy, or the baseline on a never-provisioned
/// computer) and input within the size limit.
pub fn check_can_sanitize(app: &AppHandle, len: usize) -> Result<(), String> {
    let state = app.state::<AppState>();
    let mut m = state.managed.lock().unwrap();
    let now = policy::now_unix();
    if let Some(active) = &m.active {
        if active.valid_until.is_some_and(|u| now >= u) {
            let until = active.policy.valid_until.clone().unwrap_or_default();
            m.audit.log(Level::Error, Event::PolicyExpiredAtRuntime, &format!("Active policy expired at {until}"));
            m.active = None;
            m.status = Status::Expired;
            m.message = format!("The organization policy expired at {until}");
            m.error_kind = Some(LoadErrorKind::Expired);
            if fallback_for(m.machine.enrolled) == Fallback::Builtin {
                m.audit.log(Level::Warning, Event::BuiltinProtectionActive, "No valid organization policy: built-in protection is enforced");
                m.baseline = true;
                *state.engine.lock().unwrap() = Some(baseline_engine());
            } else {
                m.audit.log(Level::Error, Event::ManagedPolicyUnavailable,
                            "Managed computer without a valid organization policy: sanitizing disabled (fail closed)");
                m.baseline = false;
                *state.engine.lock().unwrap() = None;
            }
            // Re-evaluate in the background (preferences, hotkey, tray, UI).
            let app = app.clone();
            std::thread::spawn(move || reload(&app, Reason::Expired));
        }
    }
    if !m.baseline && m.active.is_none() {
        if m.status == Status::Starting {
            return Err("ClipSanitizer is still starting; try again in a moment".into());
        }
        if !m.refusal_logged {
            m.refusal_logged = true;
            m.audit.log(Level::Warning, Event::SanitizeRefused, "Sanitize request refused: no valid organization policy (managed computer)");
        }
        return Err(format!("Sanitizing is disabled: {}. {}", m.message, contact_hint(&m.machine.support)));
    }
    let max = m.active.as_ref().map_or(policy::DEFAULT_MAX_INPUT_BYTES, |a| a.policy.security.max_input_bytes);
    if len as u64 > max {
        m.audit.log(Level::Warning, Event::SanitizeRefused, &format!("Sanitize request refused: input larger than {max} bytes"));
        return Err(format!("Text is larger than the {} KB limit set by your organization; nothing was copied", max / 1024));
    }
    Ok(())
}

pub fn clipboard_fallback_allowed(app: &AppHandle) -> bool {
    let state = app.state::<AppState>();
    let m = state.managed.lock().unwrap();
    m.active.as_ref().is_none_or(|a| a.policy.security.allow_clipboard_fallback)
}

pub fn pause_allowed(app: &AppHandle) -> bool {
    let state = app.state::<AppState>();
    let m = state.managed.lock().unwrap();
    m.active.as_ref().is_none_or(|a| a.policy.security.allow_pause)
}

pub fn deny(app: &AppHandle, what: &str) -> String {
    let state = app.state::<AppState>();
    state.managed.lock().unwrap().audit.log(Level::Warning, Event::ManagedSettingDenied, &format!("Blocked change: {what}"));
    format!("{what}: {MANAGED}")
}

pub fn remember_output(app: &AppHandle, text: &str) {
    app.state::<AppState>().managed.lock().unwrap().last_output = Some(text.to_string());
}

/// `copy_text` may only put backend-sanitized output on the clipboard.
pub fn check_copy(app: &AppHandle, text: &str) -> Result<(), String> {
    let state = app.state::<AppState>();
    let m = state.managed.lock().unwrap();
    if m.last_output.as_deref() == Some(text) {
        Ok(())
    } else {
        Err("Only sanitized output can be copied".into())
    }
}

pub fn save_settings(app: &AppHandle, input: SettingsInput) -> Result<crate::StateView, String> {
    // No policy reload may interleave with the read-authorize-write below.
    let _serial = RELOAD.lock().unwrap_or_else(|e| e.into_inner());
    let state = app.state::<AppState>();
    let prefs = state.managed.lock().unwrap().active.as_ref().map(|a| a.policy.user_preferences.clone()).unwrap_or_default();
    let current = state.settings.lock().unwrap().clone();
    let stored = read_prefs(app);
    let new_prefs = match authorize_settings(&prefs, &current, trust::machine_autostart_registered(), &stored, &input) {
        Ok(p) => p,
        Err(e) => {
            state.managed.lock().unwrap().audit.log(Level::Warning, Event::ManagedSettingDenied, &e);
            return Err(e);
        }
    };
    let new = effective_settings(&prefs, &new_prefs, &current.mode);
    if new.hotkey != current.hotkey {
        if let Err(e) = crate::register_hotkey(app, &new.hotkey) {
            let _ = crate::register_hotkey(app, &current.hotkey);
            return Err(e);
        }
    }
    write_prefs(app, &new_prefs)?;
    *state.settings.lock().unwrap() = new.clone();
    if let Some(tray) = app.tray_by_id("tray") {
        let _ = tray.set_tooltip(Some(format!("ClipSanitizer Enterprise - select text and press {}", new.hotkey)));
    }
    Ok(crate::view(app, &state))
}

// ----------------------------------------------------------------------------- status for the UI

#[derive(Serialize)]
pub struct ManagedView {
    pub status: Status,
    pub operational: bool,
    /// `organization` (signed policy enforced), `builtin` (baseline, never-provisioned computer),
    /// `error` (enrolled computer without a valid policy: sanitizing disabled) or `starting`.
    pub protection: &'static str,
    pub enrolled: bool,
    /// The Policy Studio may be opened by this user on this computer (enabled by an administrator).
    pub studio_available: bool,
    /// IT contact: the active policy's, completed from the machine's registry values.
    pub support: Support,
    pub message: String,
    pub policy_name: String,
    pub policy_id: String,
    pub organization: String,
    pub revision: u64,
    pub revision_epoch: u32,
    pub mode: String,
    pub key_id: String,
    pub valid_until: Option<String>,
    pub last_load: Option<String>,
    pub last_attempt: Option<String>,
    pub trusted_key_ids: Vec<String>,
    pub pinned_keys: bool,
    pub policy_path: String,
    pub warnings: Vec<String>,
    pub hotkey_configurable: bool,
    pub paste_after_configurable: bool,
    pub notifications_configurable: bool,
    pub allow_pause: bool,
    pub personal_running: bool,
    pub audit_log: String,
    /// A newer version was installed (MSI) while this instance kept running: active after restart.
    pub pending_version: Option<String>,
}

pub fn view(app: &AppHandle) -> ManagedView {
    let state = app.state::<AppState>();
    let m = state.managed.lock().unwrap();
    let a = m.active.as_ref();
    let now = policy::now_unix();
    let org_valid = a.is_some_and(|a| a.valid_until.is_none_or(|u| now < u));
    // An expired policy is dropped on the next sanitize request; show what will apply then.
    let protection = if org_valid {
        "organization"
    } else if m.baseline || (a.is_some() && !m.machine.enrolled) {
        "builtin"
    } else if m.status == Status::Starting {
        "starting"
    } else {
        "error"
    };
    let prefs = a.filter(|_| org_valid).map(|a| a.policy.user_preferences.clone()).unwrap_or_default();
    ManagedView {
        status: if a.is_some() && !org_valid { Status::Expired } else { m.status },
        operational: matches!(protection, "organization" | "builtin"),
        protection,
        enrolled: m.machine.enrolled,
        studio_available: crate::studio::authorize(&m.machine).is_ok(),
        support: a.map(|a| a.policy.support.clone()).unwrap_or_default().or(&m.machine.support),
        message: m.message.clone(),
        policy_name: a.map(|a| a.policy.name.clone()).unwrap_or_default(),
        policy_id: a.map(|a| a.policy.policy_id.clone()).unwrap_or_default(),
        organization: a.map(|a| a.policy.organization.clone()).unwrap_or_default(),
        revision: a.map(|a| a.mark.revision).unwrap_or(0),
        revision_epoch: a.map(|a| a.mark.epoch).unwrap_or(0),
        mode: a.map(|a| a.policy.sanitization.mode.as_str().to_string()).unwrap_or_default(),
        key_id: a.map(|a| a.key_id.clone()).unwrap_or_default(),
        valid_until: a.and_then(|a| a.policy.valid_until.clone()),
        last_load: a.map(|a| format_utc(a.loaded_at)),
        last_attempt: m.last_attempt.map(format_utc),
        trusted_key_ids: m.machine.trusted_keys.iter().map(|k| k.key_id.clone()).collect(),
        pinned_keys: m.machine.pinned,
        policy_path: m.machine.policy_path.display().to_string(),
        warnings: a.map(|a| a.warnings.clone()).unwrap_or_default(),
        hotkey_configurable: prefs.hotkey.user_configurable,
        paste_after_configurable: prefs.paste_after.user_configurable,
        notifications_configurable: prefs.show_notifications.user_configurable,
        allow_pause: a.filter(|_| org_valid).is_none_or(|a| a.policy.security.allow_pause),
        personal_running: m.personal_running,
        audit_log: m.audit.path().map(|p| p.display().to_string()).unwrap_or_default(),
        pending_version: trust::installed_enterprise_version()
            .filter(|v| matches!((policy::parse_version(v), policy::parse_version(AGENT_VERSION)), (Some(i), Some(me)) if i > me)),
    }
}

// ----------------------------------------------------------------------------- startup helpers

pub fn startup(app: &AppHandle) {
    let state = app.state::<AppState>();
    let mut local = read_local_state(app);
    {
        let m = state.managed.lock().unwrap();
        m.audit.log(Level::Info, Event::AppStarted, &format!("ClipSanitizer Enterprise {AGENT_VERSION} started"));
        if !local.last_version.is_empty() && local.last_version != AGENT_VERSION {
            m.audit.log(Level::Info, Event::VersionChanged, &format!("Version changed from {} to {AGENT_VERSION}", local.last_version));
        }
    }
    if local.last_version != AGENT_VERSION {
        local.last_version = AGENT_VERSION.into();
        write_local_state(app, &local);
    }
    reload(app, Reason::Startup);
    if personal_running_in_session() {
        let mut m = state.managed.lock().unwrap();
        m.personal_running = true;
        m.audit.log(Level::Warning, Event::ConfigurationConflict, "ClipSanitizer Personal is also running in this session");
        drop(m);
        crate::toast(app, "error", "ClipSanitizer Personal is also running",
                     "Quit it from its tray icon: your organization manages sanitizing on this computer.");
    }
    let dir = state.managed.lock().unwrap().machine.policy_path.parent().map(Path::to_path_buf);
    if let Some(dir) = dir {
        start_watcher(app.clone(), dir);
    }
}

/// Wait for change notifications on the policy folder (no polling; the thread sleeps in the kernel).
fn start_watcher(app: AppHandle, dir: PathBuf) {
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::{
        FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification, FILE_NOTIFY_CHANGE_FILE_NAME,
        FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    };
    use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};
    let wide: Vec<u16> = dir.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    std::thread::spawn(move || unsafe {
        let h = FindFirstChangeNotificationW(
            wide.as_ptr(),
            0,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
        );
        if h == INVALID_HANDLE_VALUE {
            let state = app.state::<AppState>();
            state.managed.lock().unwrap().audit.log(Level::Warning, Event::ConfigurationConflict,
                &format!("Cannot watch {} for policy updates; use Reload policy or restart", dir.display()));
            return;
        }
        loop {
            if WaitForSingleObject(h, INFINITE) != WAIT_OBJECT_0 {
                break;
            }
            // Coalesce the burst of notifications a copy / rename produces.
            std::thread::sleep(std::time::Duration::from_millis(750));
            if FindNextChangeNotification(h) == 0 {
                break;
            }
            reload(&app, Reason::FileChanged);
        }
        FindCloseChangeNotification(h);
    });
}

/// Is a Personal edition process running in the current Windows session?
fn personal_running_in_session() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    const NAMES: [&str; 3] = ["clip-sanitizer.exe", "clip sanitizer.exe", "clipsanitizer.exe"];
    unsafe {
        let mut mine = 0u32;
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut mine) == 0 {
            return false;
        }
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = false;
        let me = GetCurrentProcessId();
        let mut ok = Process32FirstW(snap, &mut entry) != 0;
        while ok {
            let len = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
            if NAMES.contains(&name.as_str()) && entry.th32ProcessID != me {
                let mut session = u32::MAX;
                if ProcessIdToSessionId(entry.th32ProcessID, &mut session) != 0 && session == mine {
                    found = true;
                    break;
                }
            }
            ok = Process32NextW(snap, &mut entry) != 0;
        }
        CloseHandle(snap);
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefs(configurable: bool) -> UserPreferences {
        let mut p = UserPreferences::default();
        p.hotkey.user_configurable = configurable;
        p.paste_after.user_configurable = configurable;
        p.show_notifications.user_configurable = configurable;
        p
    }

    fn input_from(s: &Settings, autostart: bool) -> SettingsInput {
        SettingsInput {
            hotkey: s.hotkey.clone(),
            paste_after: s.paste_after,
            show_toast: s.show_toast,
            patterns_file: String::new(),
            autostart,
            check_updates: false,
            update_channel: "stable".into(),
            mode: s.mode.clone(),
        }
    }

    #[test]
    fn security_settings_can_never_be_changed() {
        let p = prefs(true);
        let cur = effective_settings(&p, &UserPrefs::default(), "strict");
        let base = input_from(&cur, true);
        let attempts: Vec<(&str, SettingsInput)> = vec![
            ("patterns file", SettingsInput { patterns_file: r"C:\Users\me\lenient.json".into(), ..base.clone() }),
            ("mode", SettingsInput { mode: "standard".into(), ..base.clone() }),
            ("updates", SettingsInput { check_updates: true, ..base.clone() }),
            ("autostart", SettingsInput { autostart: false, ..base.clone() }),
        ];
        for (what, input) in attempts {
            let r = authorize_settings(&p, &cur, true, &UserPrefs::default(), &input);
            assert!(r.is_err(), "{what} change was allowed");
            assert!(r.unwrap_err().contains(MANAGED));
        }
        // Unchanged security fields + an allowed preference change pass.
        let ok = SettingsInput { show_toast: !cur.show_toast, ..base };
        assert_eq!(authorize_settings(&p, &cur, true, &UserPrefs::default(), &ok).unwrap().show_toast, Some(!cur.show_toast));
    }

    #[test]
    fn preferences_follow_the_policy() {
        let locked = prefs(false);
        let cur = effective_settings(&locked, &UserPrefs::default(), "standard");
        let base = input_from(&cur, false);
        for input in [
            SettingsInput { hotkey: "Ctrl+Shift+X".into(), ..base.clone() },
            SettingsInput { paste_after: !cur.paste_after, ..base.clone() },
            SettingsInput { show_toast: !cur.show_toast, ..base.clone() },
        ] {
            assert!(authorize_settings(&locked, &cur, false, &UserPrefs::default(), &input).is_err());
        }
        let open = prefs(true);
        let r = authorize_settings(&open, &cur, false, &UserPrefs::default(),
                                   &SettingsInput { hotkey: "Ctrl+Shift+X".into(), ..base }).unwrap();
        assert_eq!(r.hotkey.as_deref(), Some("Ctrl+Shift+X"));
    }

    #[test]
    fn builtin_protection_allows_preferences_but_never_security_settings() {
        // No valid organisation policy: the baseline's preferences (user-configurable) apply.
        let baseline = policy::builtin_baseline().user_preferences;
        let cur = effective_settings(&baseline, &UserPrefs::default(), "standard");
        let base = input_from(&cur, false);
        let r = authorize_settings(&baseline, &cur, false, &UserPrefs::default(),
                                   &SettingsInput { hotkey: "Ctrl+Shift+X".into(), ..base.clone() }).unwrap();
        assert_eq!(r.hotkey.as_deref(), Some("Ctrl+Shift+X"));
        for input in [
            SettingsInput { mode: "strict".into(), ..base.clone() },
            SettingsInput { patterns_file: r"C:\Users\me\rules.json".into(), ..base.clone() },
            SettingsInput { check_updates: true, ..base.clone() },
        ] {
            assert!(authorize_settings(&baseline, &cur, false, &UserPrefs::default(), &input).is_err());
        }
    }

    #[test]
    fn only_never_provisioned_computers_fall_back_to_builtin_rules() {
        assert_eq!(fallback_for(false), Fallback::Builtin);
        assert_eq!(fallback_for(true), Fallback::Disabled);
    }

    #[test]
    fn contact_hint_lists_what_it_has() {
        assert_eq!(contact_hint(&Support::default()), "Contact your IT department.");
        let s = Support { contact: "IT Service Desk".into(), phone: "ext. 4357".into(), ..Default::default() };
        assert_eq!(contact_hint(&s), "Contact IT Service Desk - ext. 4357.");
    }

    #[test]
    fn stored_user_values_cannot_override_locked_preferences() {
        // A user edits preferences.json by hand; locked preferences still use the policy default.
        let tampered = UserPrefs { hotkey: Some("Ctrl+Q".into()), paste_after: Some(true), show_toast: Some(false) };
        let mut p = prefs(false);
        p.hotkey.default = "Ctrl+Alt+S".into();
        let s = effective_settings(&p, &tampered, "strict");
        assert_eq!((s.hotkey.as_str(), s.paste_after, s.show_toast), ("Ctrl+Alt+S", false, true));
        assert!(!s.check_updates && s.patterns_file.is_empty() && s.disabled.is_empty());
        assert_eq!(s.mode, "strict");
        // Where allowed, the user's choice applies.
        let s = effective_settings(&prefs(true), &tampered, "standard");
        assert_eq!((s.hotkey.as_str(), s.paste_after, s.show_toast), ("Ctrl+Q", true, false));
    }
}
