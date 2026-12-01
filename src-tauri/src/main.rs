// Release builds are GUI-only (no console window).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! ClipSanitizer tray app. One code base, two editions selected at compile time, both using the
//! sanitizing engine from `clipsan-core`:
//!
//! - Personal (default): user-managed settings, custom pattern files, GitHub Releases updater.
//! - Enterprise (`--features enterprise`): signed organisation policy, locked settings, no updater.

#[cfg(feature = "enterprise")]
mod audit;
#[cfg(feature = "enterprise")]
mod managed;
#[cfg(feature = "enterprise")]
mod studio;
#[cfg(not(feature = "enterprise"))]
mod update;
mod flow;
mod win;

use clipsan_core::engine::{Engine, PatternInfo, SanitizeResult};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent, Wry};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};
#[cfg(not(feature = "enterprise"))]
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};
#[cfg(not(feature = "enterprise"))]
use update::{auto_check_delay, current_version, run_auto_check, run_manual_check, UpdateChannel};

const TOAST_MS: u64 = 2800;

#[cfg(feature = "enterprise")]
const EDITION: &str = "enterprise";
#[cfg(not(feature = "enterprise"))]
const EDITION: &str = "personal";
#[cfg(feature = "enterprise")]
const APP_TITLE: &str = "ClipSanitizer Enterprise";
#[cfg(not(feature = "enterprise"))]
const APP_TITLE: &str = "Clip Sanitizer";

// ----------------------------------------------------------------------------- settings

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
struct Settings {
    hotkey: String,
    /// After sanitizing, also press Ctrl+V so the selection is replaced in place.
    paste_after: bool,
    show_toast: bool,
    /// Pattern config in Log Sanitizer format; empty = patterns.json in the app config folder.
    patterns_file: String,
    /// Patterns switched off in the UI.
    disabled: Vec<String>,
    /// Automatic GitHub Releases update checks (manual tray check always works).
    check_updates: bool,
    /// `stable` (releases/latest) or `beta` (newest non-draft, including prereleases).
    update_channel: String,
    /// Last update version the user dismissed (skip auto-prompt until a different version).
    dismissed_update_version: String,
    /// `standard` or `strict` (also hides every URL host, system / Windows paths and the organisation name).
    mode: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            hotkey: "Ctrl+Alt+C".into(),
            paste_after: false,
            show_toast: true,
            patterns_file: String::new(),
            disabled: vec![],
            check_updates: true,
            update_channel: "stable".into(),
            dismissed_update_version: String::new(),
            mode: "standard".into(),
        }
    }
}

struct AppState {
    /// `None` only while Enterprise is starting (before the policy / baseline is loaded). Personal always has one.
    engine: Mutex<Option<Engine>>,
    settings: Mutex<Settings>,
    load_message: Mutex<String>,
    toast_gen: AtomicU64,
    busy: AtomicBool,
    paused: AtomicBool,
    hotkey_ok: AtomicBool,
    #[cfg(feature = "enterprise")]
    managed: Mutex<managed::Managed>,
}

struct TrayItems {
    pause: Option<CheckMenuItem<Wry>>,
    #[cfg(not(feature = "enterprise"))]
    autostart: CheckMenuItem<Wry>,
    #[cfg(feature = "enterprise")]
    policy_info: MenuItem<Wry>,
}

fn config_dir(app: &AppHandle) -> PathBuf {
    let dir = app.path().app_config_dir().unwrap_or_else(|_| PathBuf::from("."));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[cfg(not(feature = "enterprise"))]
fn settings_path(app: &AppHandle) -> PathBuf {
    config_dir(app).join("settings.json")
}

#[cfg(not(feature = "enterprise"))]
fn patterns_path(app: &AppHandle, s: &Settings) -> PathBuf {
    if s.patterns_file.trim().is_empty() {
        config_dir(app).join("patterns.json")
    } else {
        PathBuf::from(s.patterns_file.trim())
    }
}

#[cfg(not(feature = "enterprise"))]
fn load_settings(app: &AppHandle) -> Settings {
    std::fs::read_to_string(settings_path(app)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

#[cfg(not(feature = "enterprise"))]
fn save_settings_file(app: &AppHandle, s: &Settings) -> Result<(), String> {
    let json = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
    std::fs::write(settings_path(app), json).map_err(|e| format!("Could not save settings: {e}"))
}

/// Built-ins + the patterns file + the UI's disabled list (Personal edition).
#[cfg(not(feature = "enterprise"))]
fn build_engine(app: &AppHandle, s: &Settings) -> (Engine, String) {
    let mut engine = Engine::default();
    engine.set_strict(s.mode == "strict");
    let path = patterns_path(app, s);
    if !path.exists() && s.patterns_file.trim().is_empty() {
        let starter = "{\n  \"patterns\": []\n}\n";
        let _ = std::fs::write(&path, starter);
    }
    let msg = match std::fs::read_to_string(&path) {
        Ok(json) => match engine.load_config_str(&json) {
            Ok(m) => format!("{m} from {}", path.display()),
            Err(e) => format!("Patterns file not loaded: {e}"),
        },
        Err(e) => format!("Patterns file not loaded ({}): {e}", path.display()),
    };
    for name in &s.disabled {
        engine.set_enabled(name, false);
    }
    (engine, msg)
}

// ----------------------------------------------------------------------------- clipboard

/// Read clipboard text, retrying while the clipboard is locked or (right after a copy)
/// the source app has not finished providing the text yet.
fn read_clipboard_text() -> Result<String, String> {
    let mut last = String::new();
    for _ in 0..12 {
        match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
            Ok(t) => return Ok(t),
            Err(arboard::Error::ContentNotAvailable) => last = "The clipboard has no text".into(),
            Err(e) => last = format!("Could not read the clipboard: {e}"),
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Err(last)
}

/// Write text that is kept out of Win+V clipboard history and cloud clipboard sync.
fn write_clipboard_text(text: &str) -> Result<(), String> {
    use arboard::SetExtWindows;
    let mut last = String::new();
    for _ in 0..8 {
        match arboard::Clipboard::new().and_then(|mut c| c.set().exclude_from_history().exclude_from_cloud().text(text)) {
            Ok(()) => return Ok(()),
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Err(format!("Could not write the clipboard: {last}"))
}

/// Opt-in troubleshooting log (set CLIP_SANITIZER_DEBUG=1). Never records clipboard contents.
fn debug_log(app: &AppHandle, msg: &str) {
    if std::env::var_os("CLIP_SANITIZER_DEBUG").is_none() {
        return;
    }
    use std::io::Write;
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(config_dir(app).join("debug.log")) {
        let _ = writeln!(f, "{ms} {msg}");
    }
}

fn fresh_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    getrandom::getrandom(&mut salt).expect("OS random generator");
    salt
}

/// The single sanitize path used by the hotkey, the tray and the window. Enterprise: refuses over the size
/// limit or when a rule could not finish (fail closed); without a valid policy the built-in baseline applies.
fn sanitize_checked(app: &AppHandle, text: &str) -> Result<SanitizeResult, String> {
    #[cfg(feature = "enterprise")]
    managed::check_can_sanitize(app, text.len())?;
    let state = app.state::<AppState>();
    let result = {
        let guard = state.engine.lock().unwrap();
        let engine = guard.as_ref().ok_or("ClipSanitizer is still starting; try again in a moment")?;
        engine.sanitize(text, &fresh_salt())
    };
    #[cfg(feature = "enterprise")]
    {
        if result.incomplete {
            return Err("A detection rule could not finish on this text, so it was not copied. Split the text and try again.".into());
        }
        managed::remember_output(app, &result.text);
    }
    Ok(result)
}

// ----------------------------------------------------------------------------- toast

#[derive(Serialize, Clone)]
struct Toast {
    kind: &'static str, // "ok" | "info" | "error"
    title: String,
    body: String,
}

fn toast(app: &AppHandle, kind: &'static str, title: impl Into<String>, body: impl Into<String>) {
    let state = app.state::<AppState>();
    if !state.settings.lock().unwrap().show_toast && kind != "error" {
        return;
    }
    let Some(win) = app.get_webview_window("toast") else { return };
    let _ = app.emit_to("toast", "toast", Toast { kind, title: title.into(), body: body.into() });
    let generation = state.toast_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let (Ok(hwnd), Ok(size)) = (win.hwnd(), win.outer_size()) else { return };
    let hwnd = hwnd.0 as isize;
    win::show_toast_window(hwnd, size.width as i32, size.height as i32);
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(TOAST_MS));
        if app.state::<AppState>().toast_gen.load(Ordering::SeqCst) == generation {
            win::hide_window(hwnd);
        }
    });
}

fn summary(result: &SanitizeResult) -> String {
    if result.total == 0 {
        return "Nothing sensitive found - text copied unchanged".into();
    }
    let top: Vec<String> = result.counts.iter().take(4).map(|(n, c)| format!("{n} {c}")).collect();
    top.join(" · ")
}

// ----------------------------------------------------------------------------- hotkey flow

/// Copy the current selection (Ctrl+C in the active app), sanitize it and put the result on the
/// clipboard. If nothing gets copied, the existing clipboard text is sanitized instead (Enterprise:
/// only when the policy allows that fallback).
fn sanitize_flow(app: &AppHandle, copy_selection: bool) {
    let state = app.state::<AppState>();
    if state.busy.swap(true, Ordering::SeqCst) {
        return;
    }
    let outcome = sanitize_flow_inner(app, &state, copy_selection);
    state.busy.store(false, Ordering::SeqCst);

    match outcome {
        Ok((result, from_selection)) => {
            let title = match (result.total, from_selection || !copy_selection) {
                (0, _) => "Copied - nothing to redact".to_string(),
                (n, true) => format!("Sanitized {n} value{} · ready to paste", if n == 1 { "" } else { "s" }),
                (n, false) => format!("No selection - sanitized clipboard ({n})"),
            };
            let mut body = summary(&result);
            if !result.warnings.is_empty() {
                body = format!("{body} | {}", result.warnings.join("; "));
            }
            toast(app, if result.total > 0 { "ok" } else { "info" }, title, body);
            let _ = app.emit_to("main", "sanitized", &result);
        }
        Err(e) => toast(app, "error", APP_TITLE, e),
    }
}

/// Returns the result and whether the text came from the selection (vs the existing clipboard).
fn sanitize_flow_inner(app: &AppHandle, state: &State<AppState>, copy_selection: bool)
    -> Result<(SanitizeResult, bool), String> {
    // Enterprise waits longer for the source app (RDP, Citrix, large Excel ranges): a copy that lands after
    // the wait would be treated as "nothing selected" and could stay on the clipboard unsanitized.
    const COPY_WAIT_MS: u64 = if cfg!(feature = "enterprise") { 2000 } else { 700 };
    struct SystemClipboard<'a> {
        app: &'a AppHandle,
        vk: u16,
    }
    impl flow::ClipboardIo for SystemClipboard<'_> {
        fn copy_selection(&mut self) -> bool {
            debug_log(self.app, &format!("hotkey: held at start {:?}", win::held_keys(Some(self.vk))));
            win::wait_keys_released(Some(self.vk), Duration::from_millis(1500));
            let before = win::clipboard_seq();
            win::send_ctrl(b'C');
            let changed = win::wait_clipboard_change(before, Duration::from_millis(COPY_WAIT_MS));
            debug_log(self.app, &format!("hotkey: keys released, ctrl+c sent, clipboard changed={changed}"));
            std::thread::sleep(Duration::from_millis(30)); // let the source app finish writing
            changed
        }
        fn read_text(&mut self) -> Result<String, String> {
            read_clipboard_text()
        }
        fn write_text(&mut self, text: &str) -> Result<(), String> {
            write_clipboard_text(text)
        }
        fn has_text(&mut self) -> bool {
            win::clipboard_has_text()
        }
        fn clear(&mut self) -> bool {
            (0..8).any(|i| {
                if i > 0 {
                    std::thread::sleep(Duration::from_millis(25)); // another app may hold the clipboard open
                }
                arboard::Clipboard::new().and_then(|mut c| c.clear()).is_ok()
            })
        }
    }

    // Enterprise: the policy is checked BEFORE copying (see flow.rs for the fail-closed rules).
    let enterprise = cfg!(feature = "enterprise");
    let precheck = || -> Result<(), String> {
        #[cfg(feature = "enterprise")]
        managed::check_can_sanitize(app, 0)?;
        Ok(())
    };
    let fallback_allowed = || -> bool {
        #[cfg(feature = "enterprise")]
        return managed::clipboard_fallback_allowed(app);
        #[cfg(not(feature = "enterprise"))]
        true
    };
    let sanitize = |text: &str| sanitize_checked(app, text);
    let rules = flow::Rules { precheck: &precheck, fallback_allowed: &fallback_allowed, sanitize: &sanitize, clear_on_failure: enterprise };
    let mut io = SystemClipboard { app, vk: if copy_selection { hotkey_vk(state) } else { 0 } };
    let (result, from_selection) = flow::run(&mut io, &rules, copy_selection)?;
    if copy_selection && from_selection && state.settings.lock().unwrap().paste_after {
        std::thread::sleep(Duration::from_millis(30));
        win::send_ctrl(b'V');
        debug_log(app, "hotkey: ctrl+v sent");
    }
    Ok((result, from_selection))
}

/// Virtual-key code of the hotkey's main key (so we can wait for it to be released).
fn hotkey_vk(state: &State<AppState>) -> u16 {
    let hk = state.settings.lock().unwrap().hotkey.clone();
    let last = hk.rsplit('+').next().unwrap_or("").trim().to_uppercase();
    let last = last.trim_start_matches("KEY").trim_start_matches("DIGIT");
    match last.as_bytes() {
        [c] if c.is_ascii_alphanumeric() => *c as u16,
        _ => 0,
    }
}

fn register_hotkey(app: &AppHandle, hotkey: &str) -> Result<(), String> {
    let shortcut: Shortcut = hotkey.parse().map_err(|e| format!("Invalid hotkey '{hotkey}': {e}"))?;
    let gs = app.global_shortcut();
    let _ = gs.unregister_all();
    gs.register(shortcut).map_err(|e| format!("Could not register {hotkey} (maybe used by another app): {e}"))
}

// ----------------------------------------------------------------------------- windows & tray

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        let _ = app.emit_to("main", "state-changed", ()); // refresh hotkey, patterns, autostart state
    }
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let hotkey = app.state::<AppState>().settings.lock().unwrap().hotkey.clone();
    let open = MenuItem::with_id(app, "open", format!("Open {APP_TITLE}"), true, None::<&str>)?;
    let clipboard = MenuItem::with_id(app, "clipboard", "Sanitize clipboard now", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;

    #[cfg(not(feature = "enterprise"))]
    let (menu, items) = {
        let autostart_on = app.autolaunch().is_enabled().unwrap_or(false);
        let pause = CheckMenuItem::with_id(app, "pause", "Pause hotkey", true, false, None::<&str>)?;
        let autostart = CheckMenuItem::with_id(app, "autostart", "Start with Windows", true, autostart_on, None::<&str>)?;
        let patterns = MenuItem::with_id(app, "patterns", "Edit patterns file…", true, None::<&str>)?;
        let reload = MenuItem::with_id(app, "reload", "Reload patterns", true, None::<&str>)?;
        let updates = MenuItem::with_id(app, "check_updates", format!("Check for updates (v{})", current_version().display()), true,
                                        None::<&str>)?;
        let menu = Menu::with_items(app, &[&open, &clipboard, &sep1, &pause, &autostart, &patterns, &reload, &updates, &sep2, &quit])?;
        (menu, TrayItems { pause: Some(pause), autostart })
    };

    #[cfg(feature = "enterprise")]
    let (menu, items) = {
        let info = MenuItem::with_id(app, "policy_info", policy_label(app), false, None::<&str>)?;
        let reload = MenuItem::with_id(app, "reload", "Reload organization policy", true, None::<&str>)?;
        let version = MenuItem::with_id(app, "version", format!("Version {} · managed by your organization", env!("CARGO_PKG_VERSION")),
                                        false, None::<&str>)?;
        if managed::pause_allowed(app) {
            let pause = CheckMenuItem::with_id(app, "pause", "Pause hotkey", true, false, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &clipboard, &sep1, &pause, &reload, &info, &version, &sep2, &quit])?;
            (menu, TrayItems { pause: Some(pause), policy_info: info })
        } else {
            let menu = Menu::with_items(app, &[&open, &clipboard, &sep1, &reload, &info, &version, &sep2, &quit])?;
            (menu, TrayItems { pause: None, policy_info: info })
        }
    };
    app.manage(items);

    TrayIconBuilder::with_id("tray")
        .icon(app.default_window_icon().cloned().expect("app icon"))
        .tooltip(format!("{APP_TITLE} - select text and press {hotkey}"))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main(app),
            "clipboard" => {
                let app = app.clone();
                std::thread::spawn(move || sanitize_flow(&app, false));
            }
            "pause" => {
                let items = app.state::<TrayItems>();
                let paused = items.pause.as_ref().and_then(|p| p.is_checked().ok()).unwrap_or(false);
                #[cfg(feature = "enterprise")]
                let paused = paused && managed::pause_allowed(app);
                app.state::<AppState>().paused.store(paused, Ordering::SeqCst);
                let _ = app.emit_to("main", "state-changed", ());
            }
            #[cfg(not(feature = "enterprise"))]
            "autostart" => {
                let on = app.state::<TrayItems>().autostart.is_checked().unwrap_or(false);
                let _ = if on { app.autolaunch().enable() } else { app.autolaunch().disable() };
                let _ = app.emit_to("main", "state-changed", ());
            }
            #[cfg(not(feature = "enterprise"))]
            "patterns" => {
                let _ = open_patterns_file(app.clone(), app.state::<AppState>());
            }
            "reload" => {
                if let Ok(view) = reload_patterns(app.clone(), app.state::<AppState>()) {
                    if EDITION == "personal" {
                        toast(app, "info", "Patterns reloaded", view.load_message);
                    }
                    let _ = app.emit_to("main", "state-changed", ());
                }
            }
            #[cfg(not(feature = "enterprise"))]
            "check_updates" => {
                let app = app.clone();
                std::thread::spawn(move || run_update_check(&app, true));
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

#[cfg(feature = "enterprise")]
fn policy_label(app: &AppHandle) -> String {
    let v = managed::view(app);
    match v.protection {
        "organization" => format!("Policy: {} (rev {})", v.policy_name, v.revision),
        "builtin" => "Policy: none - built-in protection".into(),
        "error" => "Policy: NOT VALID - sanitizing disabled".into(),
        _ => "Policy: checking...".into(),
    }
}

/// Enterprise: refresh the tray's policy line and tooltip after a (re)load.
#[cfg(feature = "enterprise")]
fn refresh_tray(app: &AppHandle) {
    if let Some(items) = app.try_state::<TrayItems>() {
        let _ = items.policy_info.set_text(policy_label(app));
        if let Some(p) = &items.pause {
            // A newly activated policy may have reset the pause (allow_pause: false).
            let _ = p.set_checked(app.state::<AppState>().paused.load(Ordering::SeqCst));
            let _ = p.set_enabled(managed::pause_allowed(app));
        }
    }
    if let Some(tray) = app.tray_by_id("tray") {
        let v = managed::view(app);
        let hk = app.state::<AppState>().settings.lock().unwrap().hotkey.clone();
        let tip = match v.protection {
            "organization" => format!("{APP_TITLE} - select text and press {hk}"),
            "error" => format!("{APP_TITLE} - sanitizing disabled (organization policy problem)"),
            _ => format!("{APP_TITLE} (built-in protection) - select text and press {hk}"),
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

// ----------------------------------------------------------------------------- commands (UI)

#[derive(Serialize)]
struct StateView {
    edition: &'static str,
    hotkey: String,
    hotkey_registered: bool,
    paste_after: bool,
    show_toast: bool,
    patterns_file: String,
    patterns_path: String,
    autostart: bool,
    paused: bool,
    check_updates: bool,
    update_channel: String,
    mode: String,
    load_message: String,
    /// Version embedded in the running executable (from Cargo.toml via the Tauri package info).
    version: String,
    /// Source commit the executable was built from.
    build_id: &'static str,
    patterns: Vec<PatternInfo>,
    #[cfg(feature = "enterprise")]
    managed: managed::ManagedView,
}

fn view(app: &AppHandle, state: &State<AppState>) -> StateView {
    let s = state.settings.lock().unwrap().clone();
    #[cfg(not(feature = "enterprise"))]
    let (patterns_path, autostart) = (patterns_path(app, &s).display().to_string(), app.autolaunch().is_enabled().unwrap_or(false));
    #[cfg(feature = "enterprise")]
    let (patterns_path, autostart) = (String::new(), clipsan_core::trust::machine_autostart_registered());
    // Separate statement: a guard taken inside the struct literal would live until the end of it and be
    // held while managed::view() locks the managed state (lock order is always managed -> engine).
    #[allow(unused_mut)]
    let mut patterns = state.engine.lock().unwrap().as_ref().map(Engine::patterns).unwrap_or_default();
    // Enterprise: rule expressions (which may name internal projects or hosts) are not sent to the UI.
    #[cfg(feature = "enterprise")]
    patterns.iter_mut().for_each(|p| p.regex.clear());
    StateView {
        edition: EDITION,
        patterns_path,
        hotkey: s.hotkey,
        hotkey_registered: state.hotkey_ok.load(Ordering::SeqCst),
        paste_after: s.paste_after,
        show_toast: s.show_toast,
        patterns_file: s.patterns_file,
        autostart,
        paused: state.paused.load(Ordering::SeqCst),
        check_updates: s.check_updates,
        update_channel: s.update_channel,
        mode: s.mode,
        load_message: state.load_message.lock().unwrap().clone(),
        version: app.package_info().version.to_string(),
        build_id: env!("CLIPSAN_BUILD_ID"),
        patterns,
        #[cfg(feature = "enterprise")]
        managed: managed::view(app),
    }
}

#[tauri::command]
fn get_state(app: AppHandle, state: State<AppState>) -> StateView {
    view(&app, &state)
}

#[tauri::command]
fn sanitize_text(text: String, app: AppHandle) -> Result<SanitizeResult, String> {
    sanitize_checked(&app, &text)
}

#[tauri::command]
fn copy_text(text: String, app: AppHandle) -> Result<(), String> {
    #[cfg(feature = "enterprise")]
    managed::check_copy(&app, &text)?;
    let _ = &app;
    write_clipboard_text(&text)
}

#[tauri::command]
fn paste_text() -> Result<String, String> {
    read_clipboard_text()
}

#[tauri::command]
fn set_pattern_enabled(name: String, enabled: bool, app: AppHandle, state: State<AppState>) -> Result<(), String> {
    #[cfg(feature = "enterprise")]
    {
        let _ = (&state, enabled);
        Err(managed::deny(&app, &format!("Pattern '{name}'")))
    }
    #[cfg(not(feature = "enterprise"))]
    {
        if let Some(e) = state.engine.lock().unwrap().as_mut() {
            e.set_enabled(&name, enabled);
        }
        let mut s = state.settings.lock().unwrap();
        s.disabled.retain(|n| n != &name);
        if !enabled {
            s.disabled.push(name);
        }
        save_settings_file(&app, &s)
    }
}

#[derive(Deserialize, Clone)]
struct SettingsInput {
    hotkey: String,
    paste_after: bool,
    show_toast: bool,
    patterns_file: String,
    autostart: bool,
    check_updates: bool,
    /// Personal only. Enterprise ignores it: updates are deployed by IT and `check_updates` is refused.
    #[cfg_attr(feature = "enterprise", allow(dead_code))]
    update_channel: String,
    mode: String,
}

#[tauri::command]
fn save_settings(input: SettingsInput, app: AppHandle, state: State<AppState>) -> Result<StateView, String> {
    #[cfg(feature = "enterprise")]
    {
        let _ = &state;
        managed::save_settings(&app, input)
    }
    #[cfg(not(feature = "enterprise"))]
    {
        let old = state.settings.lock().unwrap().clone();
        if input.hotkey != old.hotkey {
            if let Err(e) = register_hotkey(&app, &input.hotkey) {
                let _ = register_hotkey(&app, &old.hotkey);
                return Err(e);
            }
            state.hotkey_ok.store(true, Ordering::SeqCst);
        }
        let mut new = old.clone();
        new.hotkey = input.hotkey;
        new.paste_after = input.paste_after;
        new.show_toast = input.show_toast;
        new.patterns_file = input.patterns_file.trim().to_string();
        new.check_updates = input.check_updates;
        new.update_channel = match input.update_channel.trim().to_ascii_lowercase().as_str() {
            "beta" => "beta".into(),
            _ => "stable".into(),
        };
        new.mode = if input.mode.trim().eq_ignore_ascii_case("strict") { "strict".into() } else { "standard".into() };
        save_settings_file(&app, &new)?;
        if let Some(e) = state.engine.lock().unwrap().as_mut() {
            e.set_strict(new.mode == "strict");
        }
        let reload = new.patterns_file != old.patterns_file;
        *state.settings.lock().unwrap() = new.clone();
        if reload {
            let (engine, msg) = build_engine(&app, &new);
            *state.engine.lock().unwrap() = Some(engine);
            *state.load_message.lock().unwrap() = msg;
        }
        let _ = if input.autostart { app.autolaunch().enable() } else { app.autolaunch().disable() };
        if let Some(items) = app.try_state::<TrayItems>() {
            let _ = items.autostart.set_checked(input.autostart);
        }
        if let Some(tray) = app.tray_by_id("tray") {
            let _ = tray.set_tooltip(Some(format!("{APP_TITLE} - select text and press {}", new.hotkey)));
        }
        Ok(view(&app, &state))
    }
}

#[cfg(not(feature = "enterprise"))]
fn run_update_check(app: &AppHandle, manual: bool) {
    let state = app.state::<AppState>();
    let (channel, dismissed, enabled) = {
        let s = state.settings.lock().unwrap();
        (UpdateChannel::parse(&s.update_channel), s.dismissed_update_version.clone(), s.check_updates)
    };
    if !manual && !enabled {
        return;
    }
    let app_for_progress = app.clone();
    let on_progress = move |msg: &str| {
        toast(&app_for_progress, "info", "Updating Clip Sanitizer", msg);
    };
    let outcome = if manual { run_manual_check(channel, on_progress) } else { run_auto_check(channel, &dismissed, on_progress) };
    if let Some(ver) = outcome.dismissed_version {
        let mut s = state.settings.lock().unwrap();
        s.dismissed_update_version = ver;
        let _ = save_settings_file(app, &s);
    }
    if outcome.should_exit {
        // Give the helper a moment to attach Wait-Process before we disappear.
        std::thread::sleep(Duration::from_millis(400));
        app.exit(0);
    }
}

/// Personal: rebuild from the patterns file. Enterprise: re-read and re-verify the managed policy.
#[tauri::command]
fn reload_patterns(app: AppHandle, state: State<AppState>) -> Result<StateView, String> {
    #[cfg(feature = "enterprise")]
    {
        managed::reload(&app, managed::Reason::UserRequest);
    }
    #[cfg(not(feature = "enterprise"))]
    {
        let s = state.settings.lock().unwrap().clone();
        let (engine, msg) = build_engine(&app, &s);
        *state.engine.lock().unwrap() = Some(engine);
        *state.load_message.lock().unwrap() = msg;
    }
    Ok(view(&app, &state))
}

#[tauri::command]
fn open_patterns_file(app: AppHandle, state: State<AppState>) -> Result<(), String> {
    #[cfg(feature = "enterprise")]
    {
        let _ = &state;
        Err(managed::deny(&app, "Patterns file"))
    }
    #[cfg(not(feature = "enterprise"))]
    {
        let path = patterns_path(&app, &state.settings.lock().unwrap());
        // notepad always exists and handles .json; explorer would depend on file associations
        std::process::Command::new("notepad.exe").arg(path).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
}

#[tauri::command]
fn show_main_window(app: AppHandle) {
    show_main(&app);
}

// ----------------------------------------------------------------------------- main

/// Arguments forwarded by a second launch (single-instance) or given at first launch.
fn handle_control_args(app: &AppHandle, args: &[String]) -> bool {
    if args.iter().any(|a| a == "--shutdown") {
        // Graceful exit requested by an administrator / upgrade script (nothing to save).
        app.exit(0);
        return true;
    }
    #[cfg(feature = "enterprise")]
    if args.iter().any(|a| a == "--reload-policy") {
        let app = app.clone();
        std::thread::spawn(move || managed::reload(&app, managed::Reason::UserRequest));
        return true;
    }
    #[cfg(feature = "enterprise")]
    if args.iter().any(|a| a == "--studio") {
        // Off the event-loop thread: creating a window there can deadlock on Windows.
        let app = app.clone();
        std::thread::spawn(move || studio::open(&app));
        return true;
    }
    false
}

fn main() {
    let builder = tauri::Builder::default().plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
        if !handle_control_args(app, &args) && !args.iter().any(|a| a == "--background") {
            show_main(app);
        }
    }));
    #[cfg(not(feature = "enterprise"))]
    let builder = builder.plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, Some(vec!["--background"])));
    #[cfg(feature = "enterprise")]
    let builder = builder.plugin(tauri_plugin_dialog::init());
    let builder = builder
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    // Enterprise: a pause set earlier no longer applies once a policy forbids pausing.
                    #[cfg(feature = "enterprise")]
                    let paused = app.state::<AppState>().paused.load(Ordering::SeqCst) && managed::pause_allowed(app);
                    #[cfg(not(feature = "enterprise"))]
                    let paused = app.state::<AppState>().paused.load(Ordering::SeqCst);
                    if event.state == ShortcutState::Pressed && !paused {
                        debug_log(app, "hotkey: event received");
                        let app = app.clone();
                        std::thread::spawn(move || sanitize_flow(&app, true));
                    }
                })
                .build(),
        )
        .setup(|app| {
            let handle = app.handle().clone();
            let args: Vec<String> = std::env::args().collect();
            if args.iter().any(|a| a == "--shutdown") {
                // Nothing running to shut down: exit without starting.
                std::process::exit(0);
            }
            for label in ["main", "toast"] {
                if let Some(w) = handle.get_webview_window(label) {
                    let _ = w.set_title(APP_TITLE);
                }
            }

            #[cfg(not(feature = "enterprise"))]
            {
                let settings = load_settings(&handle);
                let (engine, msg) = build_engine(&handle, &settings);
                let hotkey = settings.hotkey.clone();
                app.manage(AppState {
                    engine: Mutex::new(Some(engine)),
                    settings: Mutex::new(settings),
                    load_message: Mutex::new(msg),
                    toast_gen: AtomicU64::new(0),
                    busy: AtomicBool::new(false),
                    paused: AtomicBool::new(false),
                    hotkey_ok: AtomicBool::new(false),
                });
                if clipsan_core::trust::enterprise_installed() {
                    // The organisation's managed edition owns the hotkey on this computer.
                    toast(&handle, "info", "ClipSanitizer Enterprise is installed",
                          "This computer is managed by your organization. The Personal edition will close.");
                    let h = handle.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(TOAST_MS + 500));
                        h.exit(0);
                    });
                    return Ok(());
                }
                build_tray(&handle)?;
                match register_hotkey(&handle, &hotkey) {
                    Ok(()) => {
                        app.state::<AppState>().hotkey_ok.store(true, Ordering::SeqCst);
                        toast(&handle, "info", "Clip Sanitizer is running", format!("Select text anywhere and press {hotkey}"))
                    }
                    Err(e) => {
                        toast(&handle, "error", "Hotkey not available", e);
                        show_main(&handle);
                    }
                }
                let app = handle.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(auto_check_delay());
                    run_update_check(&app, false);
                });
            }

            #[cfg(feature = "enterprise")]
            {
                // Defence in depth: an Enterprise binary must never run under the Personal identity
                // (shared settings folder and single-instance channel). build.rs normally guarantees this.
                if handle.config().identifier != "app.clipsanitizer.enterprise" {
                    return Err(format!("misbuilt Enterprise binary: identifier is '{}'", handle.config().identifier).into());
                }
                let defaults = managed::effective_settings(&Default::default(), &managed::read_prefs(&handle), "");
                app.manage(AppState {
                    engine: Mutex::new(None),
                    settings: Mutex::new(defaults),
                    load_message: Mutex::new(String::new()),
                    toast_gen: AtomicU64::new(0),
                    busy: AtomicBool::new(false),
                    paused: AtomicBool::new(false),
                    hotkey_ok: AtomicBool::new(false),
                    managed: Mutex::new(managed::new_managed(&handle)),
                });
                // Verify + activate the policy (registers the hotkey it specifies).
                managed::startup(&handle);
                build_tray(&handle)?;
                let state = app.state::<AppState>();
                if !state.hotkey_ok.load(Ordering::SeqCst) {
                    let hk = state.settings.lock().unwrap().hotkey.clone();
                    match register_hotkey(&handle, &hk) {
                        Ok(()) => state.hotkey_ok.store(true, Ordering::SeqCst),
                        Err(e) => toast(&handle, "error", "Hotkey not available", e),
                    }
                }
                let v = managed::view(&handle);
                let hk = state.settings.lock().unwrap().hotkey.clone();
                if v.protection == "organization" {
                    toast(&handle, "info", "ClipSanitizer Enterprise is running",
                          format!("Policy '{}' rev {} · press {hk}", v.policy_name, v.revision));
                } else if v.protection == "builtin" && v.status == managed::Status::Missing {
                    toast(&handle, "info", "ClipSanitizer Enterprise is running",
                          format!("Built-in protection (no organization policy yet) · press {hk}"));
                } else if v.protection == "error" {
                    show_main(&handle);
                }
                // Any other state already raised an "Organization policy problem" notification.
                if args.iter().any(|a| a == "--studio") {
                    studio::open(&handle);
                }
            }

            if !args.iter().any(|a| a == "--background") && cfg!(debug_assertions) {
                show_main(&handle);
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the main window only hides it; the app keeps running in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        ;
    #[cfg(not(feature = "enterprise"))]
    let builder = builder.invoke_handler(tauri::generate_handler![
        get_state, sanitize_text, copy_text, paste_text, set_pattern_enabled, save_settings,
        reload_patterns, open_patterns_file, show_main_window
    ]);
    #[cfg(feature = "enterprise")]
    let builder = builder.invoke_handler(tauri::generate_handler![
        get_state, sanitize_text, copy_text, paste_text, set_pattern_enabled, save_settings,
        reload_patterns, open_patterns_file, show_main_window,
        studio::studio_open, studio::studio_get, studio::studio_check, studio::studio_test, studio::studio_new,
        studio::studio_import, studio::studio_key_create, studio::studio_key_import, studio::studio_key_backup,
        studio::studio_pick_msi, studio::studio_pick_out, studio::studio_build, studio::studio_show_package,
        studio::studio_install_here, studio::studio_list_certs, studio::studio_set_signing
    ]);
    builder
        .run(tauri::generate_context!())
        .expect("error while running ClipSanitizer");
}
