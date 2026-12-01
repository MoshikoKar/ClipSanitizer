//! Policy Studio (Enterprise, for IT administrators).
//!
//! The administrator installs the agent on their own computer, opens the Studio (`--studio`, or Details >
//! Policy Studio), sets up the rules, support contact and user options in forms, tests them on sample text,
//! and builds a deployment folder: the MSI, the signed `policy.json`, the public key and ready-made
//! Install / Update-Policy / Uninstall scripts for Intune, Configuration Manager, GPO or an RMM tool.
//!
//! Security:
//! - Administrative function, separated from the end-user agent in Rust (not only in the UI): every
//!   command checks that it was invoked from the Studio window, that an administrator enabled the Studio
//!   on this computer (HKLM `PolicyStudio` = 1) and that the user belongs to the local Administrators group.
//!   `--studio` on an ordinary endpoint opens nothing.
//! - The signing key is created here and stored only in this Windows user's profile, encrypted with DPAPI
//!   (CurrentUser scope) in a folder whose ACL admits only this user and SYSTEM. DPAPI protects the stored
//!   key from other users and other computers; it does NOT protect it from code running as this same user.
//!   It is never written to the deployment folder; "Back up" is the only export.
//! - A policy only becomes active on a computer when an administrator runs the package's script there,
//!   and agents only accept it if they trust the key.
//! - Every package is verified exactly as an agent would load it before it is written, and only built
//!   with an Enterprise MSI at least as new as this Studio (so it understands every policy field).

use crate::audit::format_utc;
use clipsan_core::engine::{Engine, SanitizeResult, MACHINE_DEPENDENT_RULES};
use clipsan_core::policy::{self, LoadContext, LoadErrorKind, Policy, Report, RevisionMark, ValidationOptions, MANDATORY_BUILTINS};
use clipsan_core::signing::{self, SigningKey, TrustedKey};
use clipsan_core::trust::{self, MachineConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const WINDOW: &str = "studio";
const UPGRADE_CODE: &str = "{3E0FDAC5-EE62-4B4B-871D-D2A03A2E1E4A}";
pub const MSI_NAME: &str = "ClipSanitizer-Enterprise-x64.msi";
const PUBLIC_KEY_NAME: &str = "signing-key.public.json";
const DEPLOY_SCRIPT: &str = include_str!("../../deploy/Deploy-ClipSanitizerEnterprise.ps1");
const DETECT_SCRIPT: &str = include_str!("../../deploy/Detect-ClipSanitizerEnterprise.ps1");
/// DPAPI entropy: another application running as the same user cannot decrypt the key by accident.
const KEY_ENTROPY: &[u8] = b"ClipSanitizer Policy Studio signing key v1";

// ----------------------------------------------------------------------------- authorization

pub const NOT_ENABLED: &str = "The Policy Studio is not enabled on this computer. It is meant for the IT administrator's \
    workstation: enable it there with Deploy-ClipSanitizerEnterprise.ps1 -Action EnableStudio (as administrator), then run \
    ClipSanitizerEnterprise.exe --studio.";

/// May the current user use the Studio on this computer? Enabled by an administrator (HKLM, which
/// standard users cannot write) and limited to members of the local Administrators group.
pub fn authorize(machine: &MachineConfig) -> Result<(), String> {
    if !machine.policy_studio {
        return Err(NOT_ENABLED.into());
    }
    if !user_is_administrator() {
        return Err("The Policy Studio is available only to members of the local Administrators group.".into());
    }
    Ok(())
}

/// Gate for every Studio command: from the Studio window only (not the end-user window, not the toast),
/// and only for an authorised user. Re-evaluated on every call: disabling takes effect immediately.
fn guard(window: &tauri::WebviewWindow) -> Result<(), String> {
    if window.label() != WINDOW {
        return Err("Policy Studio commands are only available in the Policy Studio window".into());
    }
    authorize(&trust::read_machine_config())
}

/// Member of BUILTIN\Administrators, elevated or not (UAC keeps the group as deny-only in the filtered
/// token). Standard users are never members.
#[cfg(windows)]
pub fn user_is_administrator() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, TokenGroups, WinBuiltinAdministratorsSid, TOKEN_GROUPS, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    const SE_GROUP_ENABLED: u32 = 0x4;
    const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
    // SAFETY: buffers are sized by the API and outlive every pointer into them; the token is closed.
    unsafe {
        let mut admins = [0u8; 68];
        let mut len = admins.len() as u32;
        if CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut len) == 0 {
            return false;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut need = 0u32;
        GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut need);
        let mut buf = vec![0u64; (need as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(token, TokenGroups, buf.as_mut_ptr().cast(), need, &mut need) != 0;
        CloseHandle(token);
        if !ok {
            return false;
        }
        let groups = &*(buf.as_ptr() as *const TOKEN_GROUPS);
        let list = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        list.iter().any(|g| {
            g.Attributes & (SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY) != 0 && EqualSid(g.Sid, admins.as_mut_ptr().cast()) != 0
        })
    }
}

/// Limit a folder to the current user and SYSTEM (protected DACL, inherited by its files). The profile
/// folder is normally private already; this also covers redirected or loosened profiles.
#[cfg(windows)]
fn restrict_to_current_user(dir: &Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let fail = |what: &str| Err(format!("Cannot restrict access to {} ({what}: {})", dir.display(), std::io::Error::last_os_error()));
    // SAFETY: Win32 calls with API-sized buffers; every allocation returned by Windows is freed.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return fail("token");
        }
        let mut need = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut need);
        let mut buf = vec![0u64; (need as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), need, &mut need) != 0;
        CloseHandle(token);
        if !ok {
            return fail("user");
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_text: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_text) == 0 {
            return fail("sid");
        }
        let n = (0..).take_while(|&i| *sid_text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text, n));
        LocalFree(sid_text.cast());
        let sddl: Vec<u16> = format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)").encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, std::ptr::null_mut()) == 0 {
            return fail("descriptor");
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let got = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) != 0 && present != 0;
        let path: Vec<u16> = dir.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
        let rc = if got {
            SetNamedSecurityInfoW(path.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                  std::ptr::null_mut(), std::ptr::null_mut(), dacl, std::ptr::null())
        } else {
            1
        };
        LocalFree(sd.cast());
        if rc != 0 {
            return Err(format!("Cannot restrict access to {} (error {rc})", dir.display()));
        }
        Ok(())
    }
}

// ----------------------------------------------------------------------------- window

/// Show the Studio window (created on first use; closing it destroys it, the agent keeps running).
/// Refused unless the user is authorised; the reason is shown as a notification.
pub fn open(app: &AppHandle) {
    if let Err(e) = authorize(&trust::read_machine_config()) {
        crate::toast(app, "error", "Policy Studio", e);
        return;
    }
    if let Some(w) = app.get_webview_window(WINDOW) {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let _ = tauri::WebviewWindowBuilder::new(app, WINDOW, tauri::WebviewUrl::App("studio.html".into()))
        .title("ClipSanitizer Policy Studio")
        .inner_size(1200.0, 860.0)
        .min_inner_size(900.0, 600.0)
        .center()
        .build();
}

// ----------------------------------------------------------------------------- persistence

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
struct StudioSettings {
    msi_path: String,
    out_dir: String,
    last_build: Option<BuildInfo>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct BuildInfo {
    pub dir: String,
    pub policy_id: String,
    pub revision: u64,
    pub key_id: String,
    pub fingerprint: String,
    pub msi_version: String,
    pub msi_sha256: String,
    pub files: Vec<String>,
    pub built: String,
}

fn studio_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let d = app.path().app_local_data_dir().map_err(|e| e.to_string())?.join("studio");
    if !d.is_dir() {
        std::fs::create_dir_all(&d).map_err(|e| format!("Cannot create {}: {e}", d.display()))?;
    }
    if std::fs::symlink_metadata(&d).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
        return Err(format!("{} is a link; refusing to store the signing key there", d.display()));
    }
    restrict_to_current_user(&d)?;
    Ok(d)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("Cannot write {}: {e}", path.display()))
}

fn read_settings(app: &AppHandle) -> StudioSettings {
    studio_dir(app).ok().and_then(|d| std::fs::read_to_string(d.join("studio.json")).ok())
        .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn write_settings(app: &AppHandle, s: &StudioSettings) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?;
    write_atomic(&studio_dir(app)?.join("studio.json"), &json)
}

fn read_draft(app: &AppHandle) -> Policy {
    studio_dir(app).ok().and_then(|d| std::fs::read(d.join("draft.json")).ok())
        .and_then(|b| policy::parse(&b).ok()).unwrap_or_else(new_draft)
}

fn write_draft(app: &AppHandle, p: &Policy) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(p).map_err(|e| e.to_string())?;
    write_atomic(&studio_dir(app)?.join("draft.json"), &json)
}

/// A new policy: the built-in protection, ready to be adjusted.
pub fn new_draft() -> Policy {
    let mut p = policy::builtin_baseline();
    p.policy_id = String::new();
    p.name = "Clipboard sanitization policy".into();
    p.organization = String::new();
    p.created = format_utc(policy::now_unix());
    p
}

/// Fill what the forms do not ask for (policy id from the organization name).
pub fn prepare(mut p: Policy) -> Policy {
    if p.policy_id.trim().is_empty() {
        p.policy_id = policy_id_for(&p.organization);
    }
    p.schema_uri = None;
    if policy::parse_utc(&p.created).is_none() {
        p.created = format_utc(policy::now_unix());
    }
    p
}

pub fn policy_id_for(organization: &str) -> String {
    let mut slug = String::new();
    for c in organization.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if c.is_alphanumeric() {
            continue; // letters outside a-z are dropped (policy ids are ASCII)
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug: String = slug.trim_end_matches('-').chars().take(40).collect();
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() { "organization-policy".into() } else { format!("{slug}-policy") }
}

// ----------------------------------------------------------------------------- signing key (DPAPI)

fn wipe(mut v: Vec<u8>) {
    v.iter_mut().for_each(|b| *b = 0);
    std::hint::black_box(&v);
}

#[cfg(windows)]
fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let entropy = CRYPT_INTEGER_BLOB { cbData: KEY_ENTROPY.len() as u32, pbData: KEY_ENTROPY.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: the input blobs point at live slices for the duration of the call; the output buffer is
    // allocated by Windows, copied, wiped and released with LocalFree.
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 || out.pbData.is_null() {
            return Err(format!("Windows Data Protection failed: {}", std::io::Error::last_os_error()));
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(out.pbData as _);
        Ok(v)
    }
}

fn key_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(studio_dir(app)?.join("signing-key.dpapi"))
}

fn load_key(app: &AppHandle) -> Result<Option<SigningKey>, String> {
    let path = key_path(app)?;
    let Ok(sealed) = std::fs::read(&path) else { return Ok(None) };
    let clear = dpapi(&sealed, false).map_err(|e| format!("The signing key in {} cannot be opened by this Windows user ({e}). \
        Import your key backup to continue.", path.display()))?;
    let key = std::str::from_utf8(&clear).map_err(|_| "The stored signing key is damaged".to_string()).and_then(signing::read_private_key);
    wipe(clear);
    key.map(Some)
}

fn store_key(app: &AppHandle, key: &SigningKey) -> Result<(), String> {
    let path = key_path(app)?;
    if let Ok(Some(old)) = load_key(app) {
        if old.verifying_key() != key.verifying_key() {
            // Never lose a key silently: agents may still trust it.
            let id = signing::key_id(&old.verifying_key());
            let _ = std::fs::copy(&path, path.with_file_name(format!("signing-key.{id}.replaced.dpapi")));
        }
    }
    let clear = signing::private_key_file(key, "ClipSanitizer Policy Studio").into_bytes();
    let sealed = dpapi(&clear, true);
    wipe(clear);
    write_atomic(&path, &sealed?)
}

#[derive(Serialize, Clone)]
pub struct KeyInfo {
    pub key_id: String,
    pub fingerprint: String,
}

fn key_info(key: &SigningKey) -> KeyInfo {
    let t = TrustedKey::from_bytes(key.verifying_key().as_bytes()).expect("a verifying key is 32 bytes");
    KeyInfo { key_id: t.key_id.clone(), fingerprint: t.fingerprint() }
}

// ----------------------------------------------------------------------------- MSI

#[cfg(windows)]
fn msi_properties(path: &Path) -> Result<(String, String), String> {
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
        MsiCloseHandle, MsiDatabaseOpenViewW, MsiOpenDatabaseW, MsiRecordGetStringW, MsiViewExecute, MsiViewFetch, MSIDBOPEN_READONLY,
    };
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let file = wide(&path.display().to_string());
    // SAFETY: plain msi.dll calls on handles owned here and closed before returning.
    unsafe {
        let mut db = 0u32;
        if MsiOpenDatabaseW(file.as_ptr(), MSIDBOPEN_READONLY, &mut db) != 0 {
            return Err(format!("{} is not a Windows Installer package", path.display()));
        }
        let property = |name: &str| -> Option<String> {
            let q = wide(&format!("SELECT `Value` FROM `Property` WHERE `Property`='{name}'"));
            let mut view = 0u32;
            if MsiDatabaseOpenViewW(db, q.as_ptr(), &mut view) != 0 {
                return None;
            }
            let mut rec = 0u32;
            let mut value = None;
            if MsiViewExecute(view, 0) == 0 && MsiViewFetch(view, &mut rec) == 0 {
                let mut buf = vec![0u16; 256];
                let mut len = buf.len() as u32;
                if MsiRecordGetStringW(rec, 1, buf.as_mut_ptr(), &mut len) == 0 {
                    value = Some(String::from_utf16_lossy(&buf[..len as usize]));
                }
                MsiCloseHandle(rec);
            }
            MsiCloseHandle(view);
            value
        };
        let version = property("ProductVersion");
        let upgrade = property("UpgradeCode");
        MsiCloseHandle(db);
        match (version, upgrade) {
            (Some(v), Some(u)) if u.eq_ignore_ascii_case(UPGRADE_CODE) => Ok((v, u)),
            _ => Err(format!("{} is not the ClipSanitizer Enterprise installer ({MSI_NAME})", path.display())),
        }
    }
}

fn sha256_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode_upper(h.finalize()))
}

/// Look for the MSI where administrators usually keep downloads.
fn find_msi(app: &AppHandle) -> Option<PathBuf> {
    let dirs = [app.path().download_dir().ok(), app.path().desktop_dir().ok(), app.path().document_dir().ok()];
    dirs.into_iter().flatten().map(|d| d.join(MSI_NAME)).find(|p| {
        p.is_file() && msi_properties(p).is_ok_and(|(v, _)| policy::parse_version(&v) >= policy::parse_version(AGENT_VERSION))
    })
}

// ----------------------------------------------------------------------------- package

fn crlf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// Text that is safe inside a batch-file `rem` line (no % ^ & | < > ").
fn cmd_safe(s: &str) -> String {
    s.chars().map(|c| if c.is_alphanumeric() || " .,_-()'@+:/".contains(c) { c } else { '_' }).take(120).collect()
}

/// Build a deployment folder under `out_root`. Returns the policy as signed (revision bumped) and a summary.
/// `floor` is this computer's rollback floor: the new revision is always above it and above the draft's.
pub fn build_package(draft: &Policy, key: &SigningKey, msi: &Path, msi_version: &str, out_root: &Path, floor: RevisionMark, now: i64)
    -> Result<(Policy, BuildInfo), String> {
    let mut p = prepare(draft.clone());
    check_msi_compatible(msi_version, &p)?;
    // Older agents reject fields they do not know; say so explicitly in the signed policy.
    let needed = policy::required_agent_version(&p);
    if p.min_agent_version.as_deref().and_then(policy::parse_version) < policy::parse_version(needed) {
        p.min_agent_version = Some(needed.to_string());
    }
    let base = if floor.epoch == p.revision_epoch { p.revision.max(floor.revision) } else { p.revision };
    p.revision = base + 1;
    p.created = format_utc(now);
    let report = policy::validate(&p, &ValidationOptions { agent_version: Some(AGENT_VERSION), check_examples: true });
    if !report.ok() {
        return Err(format!("Fix these problems first:\n{}", report.lines().into_iter().filter(|l| l.starts_with("ERROR")).collect::<Vec<_>>().join("\n")));
    }
    let payload = serde_json::to_vec_pretty(&p).map_err(|e| e.to_string())?;
    let signed = signing::sign(&payload, key);
    let info = key_info(key);
    let trusted = TrustedKey::from_bytes(key.verifying_key().as_bytes())?;
    // Load it exactly as an agent will (signature, schema, rules, engine) before anything is written.
    let ctx = LoadContext { agent_version: AGENT_VERSION, now_unix: now, recorded: None, machine_floor: RevisionMark::default(),
                            required_policy_id: Some(&p.policy_id) };
    match policy::load_signed(signed.as_bytes(), &[trusted], &ctx, policy::reference_engine()) {
        Ok(_) => {}
        Err(e) if e.kind == LoadErrorKind::NotYetValid => {} // valid_from in the future is intended
        Err(e) => return Err(format!("The signed policy failed its self-check: {}", e.message)),
    }
    if !msi.is_file() {
        return Err(format!("MSI not found: {}", msi.display()));
    }
    let msi_sha256 = sha256_file(msi)?;

    std::fs::create_dir_all(out_root).map_err(|e| format!("Cannot create {}: {e}", out_root.display()))?;
    let name = format!("ClipSanitizer-{}-rev{}", p.policy_id, p.revision);
    let mut dir = out_root.join(&name);
    let mut n = 2;
    while dir.exists() {
        dir = out_root.join(format!("{name}-{n}"));
        n += 1;
    }
    let partial = out_root.join(format!(".{name}.partial"));
    let _ = std::fs::remove_dir_all(&partial);
    std::fs::create_dir_all(&partial).map_err(|e| format!("Cannot create {}: {e}", partial.display()))?;
    let result = write_package_files(&partial, &p, &signed, key, msi, &msi_sha256, msi_version, &info, now);
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&partial);
        return Err(e);
    }
    std::fs::rename(&partial, &dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    let mut files: Vec<String> = std::fs::read_dir(&dir).map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned())).collect();
    files.sort();
    Ok((p.clone(), BuildInfo {
        dir: dir.display().to_string(),
        policy_id: p.policy_id.clone(),
        revision: p.revision,
        key_id: info.key_id,
        fingerprint: info.fingerprint,
        msi_version: msi_version.to_string(),
        msi_sha256,
        files,
        built: format_utc(now),
    }))
}

/// The MSI must be at least as new as this Studio (it then understands every field the Studio can write)
/// and as new as the policy's own requirement. A stale installer would install agents that refuse the policy.
pub fn check_msi_compatible(msi_version: &str, p: &Policy) -> Result<(), String> {
    let msi = policy::parse_version(msi_version).ok_or_else(|| format!("The installer reports an invalid version '{msi_version}'"))?;
    let studio = policy::parse_version(AGENT_VERSION).expect("own version parses");
    if msi < studio {
        return Err(format!("The selected installer is version {msi_version}, older than this Policy Studio ({AGENT_VERSION}). \
            Choose the {AGENT_VERSION} (or newer) {MSI_NAME}: older agents would refuse this policy."));
    }
    let required = [Some(policy::required_agent_version(p)), p.min_agent_version.as_deref()]
        .into_iter().flatten().filter_map(policy::parse_version).max();
    if required.is_some_and(|r| msi < r) {
        return Err(format!("The policy requires agent {} or newer, but the selected installer is {msi_version}",
            p.min_agent_version.as_deref().unwrap_or(policy::required_agent_version(p))));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_package_files(dir: &Path, p: &Policy, signed: &str, key: &SigningKey, msi: &Path, msi_sha256: &str, msi_version: &str,
                       info: &KeyInfo, now: i64) -> Result<(), String> {
    let put = |name: &str, text: &str| std::fs::write(dir.join(name), text).map_err(|e| format!("Cannot write {name}: {e}"));
    std::fs::copy(msi, dir.join(MSI_NAME)).map_err(|e| format!("Cannot copy the MSI: {e}"))?;
    if sha256_file(&dir.join(MSI_NAME))? != msi_sha256 {
        return Err("The MSI changed while it was being copied; try again".into());
    }
    put("policy.json", signed)?;
    put(PUBLIC_KEY_NAME, &signing::public_key_file(&key.verifying_key(), &format!("{} policy signing key", p.organization)))?;
    put("Deploy-ClipSanitizerEnterprise.ps1", &crlf(DEPLOY_SCRIPT))?;
    put("Detect-ClipSanitizerEnterprise.ps1", &crlf(&set_detect_version(DETECT_SCRIPT, msi_version)))?;

    let header = format!(
        "@echo off\r\nrem Generated by ClipSanitizer Policy Studio {AGENT_VERSION} on {} for {} - policy {} revision {}.\r\n",
        format_utc(now), cmd_safe(&p.organization), p.policy_id, p.revision);
    let ps = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%~dp0Deploy-ClipSanitizerEnterprise.ps1\"";
    let footer = |what: &str| format!(
        "set RC=%ERRORLEVEL%\r\nif /i \"%~1\"==\"/pause\" (echo. & echo ClipSanitizer {what} finished with exit code %RC% - see README.txt. & pause)\r\nexit /b %RC%\r\n");
    put("Install.cmd", &format!(
        "{header}rem Installs or upgrades the agent, trusts the signing key and activates policy.json. Safe to run again.\r\n\
         rem Run as Administrator or as SYSTEM (Intune, Configuration Manager, RMM, GPO startup script).\r\n\
         {ps} -Action Install -MsiPath \"%~dp0{MSI_NAME}\" -ExpectedMsiSha256 {msi_sha256} ^\r\n\
         \x20 -PublicKeyFile \"%~dp0{PUBLIC_KEY_NAME}\" -ExpectedFingerprint {} ^\r\n\
         \x20 -PolicyFile \"%~dp0policy.json\" -SetRevisionFloor -RequiredPolicyId {} -RestartRunning\r\n{}",
        info.fingerprint, p.policy_id, footer("setup")))?;
    put("Update-Policy.cmd", &format!(
        "{header}rem Activates policy.json on a computer where Install.cmd already ran (agents pick it up within seconds).\r\n\
         rem Run as Administrator or as SYSTEM. Install.cmd does the same and more, and is also safe to re-run.\r\n\
         {ps} -Action SetPolicy -PolicyFile \"%~dp0policy.json\" -SetRevisionFloor\r\n{}", footer("policy update")))?;
    put("Uninstall.cmd", &format!(
        "{header}rem Removes the agent, the policy and the trusted signing key from this computer.\r\n\
         rem Run as Administrator or as SYSTEM.\r\n\
         {ps} -Action Uninstall -RemovePolicy -RemoveTrust\r\n{}", footer("removal")))?;
    put("README.txt", &crlf(&readme(p, msi_sha256, msi_version, info, now)))?;
    Ok(())
}

fn set_detect_version(script: &str, version: &str) -> String {
    let marker = "$MinimumVersion = \"";
    match script.find(marker) {
        Some(i) => {
            let start = i + marker.len();
            match script[start..].find('"') {
                Some(len) => format!("{}{}{}", &script[..start], version, &script[start + len..]),
                None => script.to_string(),
            }
        }
        None => script.to_string(),
    }
}

fn readme(p: &Policy, msi_sha256: &str, msi_version: &str, info: &KeyInfo, now: i64) -> String {
    let contact = crate::managed::contact_hint(&p.support);
    let next = p.revision + 1;
    format!("ClipSanitizer Enterprise deployment package
==========================================

Organization : {org}
Policy       : {name} ({id}), revision {rev}, {mode} mode
Agent (MSI)  : {msi_version}   SHA-256 {msi_sha256}
Signing key  : {key_id}   fingerprint {fp}
Built        : {built} with Policy Studio {agent}
User contact : {contact}

This folder installs the ClipSanitizer Enterprise agent and activates the signed policy above.
Everything in it is safe to copy to a file share or a deployment tool: it contains no secrets.


1. WHAT IS IN THIS FOLDER
-------------------------
  Install.cmd                          Install or upgrade the agent, trust the signing key, activate
                                       the policy. Use it for new computers, agent upgrades AND policy
                                       updates. Safe to run again.
  Update-Policy.cmd                    Only activate policy.json (computers that already ran Install.cmd).
  Uninstall.cmd                        Remove the agent, the policy and the trusted key.
  {msi_name}     The agent installer (do not rename: Install.cmd checks its SHA-256).
  policy.json                          The signed policy. Agents refuse it if a single byte changes.
  signing-key.public.json              Public half of your signing key (safe to share).
  Deploy-ClipSanitizerEnterprise.ps1   The engine behind the .cmd files (exit codes listed inside).
  Detect-ClipSanitizerEnterprise.ps1   Detection script for Intune / Configuration Manager.

The PRIVATE signing key is NOT in this folder. It stays, encrypted, in the Policy Studio of the
administrator who built the package. Keep a backup of it (Policy Studio > Publish > Back up...):
every computer trusts only this key, so without it you cannot publish policy updates.


2. FIRST DEPLOYMENT
-------------------
  One computer (test)      Right-click Install.cmd > Run as administrator.
  Intune (Win32 app)       Wrap this folder with IntuneWinAppUtil (setup file: Install.cmd).
                           Install command:   Install.cmd
                           Uninstall command: Uninstall.cmd
                           Install behavior:  System.  Detection: Detect-ClipSanitizerEnterprise.ps1
                           Return codes: 0 success, 3010 soft reboot, 1618 retry.
  Configuration Manager    Application, deployment type Script Installer: Install.cmd / Uninstall.cmd,
                           detection script Detect-ClipSanitizerEnterprise.ps1, run as System.
  GPO                      Copy the folder to a share readable by Domain Computers and add
                           \\\\server\\share\\<folder>\\Install.cmd as a computer Startup script.
  RMM (NinjaOne, Datto, Vicarius ...)  Copy the folder to the computer and run Install.cmd as SYSTEM.

After Install.cmd the computer is MANAGED. The agent starts for every user at sign-in and shows
\"Organization policy active - {name}, revision {rev}\".


3. UPDATING LATER
-----------------
You never uninstall first and never edit files in this folder. Every change starts the same way:

  a) Open the Policy Studio on the IT computer that holds the signing key (see section 4).
  b) Change the draft (it is still there from last time).
  c) Click \"Build deployment package\". You get a NEW folder, revision {next}, {next_plus} ...
     (the revision goes up by itself).
  d) Deploy the new folder:

     What changed                         Run on the computers         What happens
     -----------------------------------  ---------------------------  ---------------------------------
     Only the policy (rules, contact,     Update-Policy.cmd            policy.json is activated; running
     user options), same agent version    (or Install.cmd)             agents switch within seconds - no
                                                                       restart, no reinstall, no sign-out
     New agent version (with or without   Install.cmd                  the MSI upgrades in place (no
     policy changes)                                                   uninstall), then the policy is
                                                                       activated; agents restart by
                                                                       themselves

     Simplest rule: always run Install.cmd from the newest folder - it handles both cases.

  New agent version: first install the new MSI on the IT computer itself, then in the Studio click
  \"Choose MSI...\" and select the new {msi_name}. The Studio refuses an MSI older than itself, so a
  stale installer can never end up in a package.


4. OPENING THE POLICY STUDIO (IT computer only)
-----------------------------------------------
  Once, in an elevated PowerShell in the AdminKit folder (enables the Studio on THIS computer only;
  never deploy this to other computers):
      .\\deploy\\Deploy-ClipSanitizerEnterprise.ps1 -Action EnableStudio

  Then, as a local administrator, either:
      Tray icon > open the window > Details > Policy Studio
  or, in PowerShell:
      & \"C:\\Program Files\\ClipSanitizer Enterprise\\ClipSanitizerEnterprise.exe\" --studio
  or, in cmd.exe:
      \"C:\\Program Files\\ClipSanitizer Enterprise\\ClipSanitizerEnterprise.exe\" --studio

  On other computers --studio only shows \"The Policy Studio is not enabled on this computer\".


5. RULES TO REMEMBER
--------------------
  - Always build from the same Studio with the same signing key ({key_id}). Computers trust only it.
  - Never edit policy.json by hand: any change breaks the signature and managed computers stop
    sanitizing until a valid policy is deployed.
  - Old packages cannot be re-applied: once revision {next} is active, revision {rev} is refused
    (rollback protection). Always deploy the newest folder.
  - Managed computers never fall back to weaker rules. If their policy is missing, expired, damaged
    or rolled back they stop sanitizing (\"Policy Error\") and show the user whom to contact, until
    a valid policy is deployed. Fix it by running the newest Install.cmd or Update-Policy.cmd.
  - Computers that never received a package are not managed: they use the built-in rules.
  - The signing key is protected by Windows (DPAPI) against other users and other computers, but
    not against programs running as the administrator who owns it. Use a dedicated, clean admin
    account for the Studio and keep the key backup offline.


6. CHECKING A COMPUTER
----------------------
  Status (JSON; exit 0 = installed and policy valid):
      powershell -ExecutionPolicy Bypass -File Deploy-ClipSanitizerEnterprise.ps1 -Action Status
  Logs: C:\\Windows\\Logs\\ClipSanitizer   Agent audit log: in the agent window, Details.


EXIT CODES (Install.cmd / Update-Policy.cmd / Uninstall.cmd)
  0 success   3010 success, restart needed   1618 another installation running, retry
  5 not elevated   10 MSI hash mismatch   11 msiexec failed (log in C:\\Windows\\Logs\\ClipSanitizer)
  12 newer version installed   20 key fingerprint mismatch   30 policy rejected   40 not installed
",
        org = p.organization, name = p.name, id = p.policy_id, rev = p.revision, mode = p.sanitization.mode.as_str(),
        key_id = info.key_id, fp = info.fingerprint, built = format_utc(now), agent = AGENT_VERSION, msi_name = MSI_NAME,
        next_plus = next + 1)
}

// ----------------------------------------------------------------------------- view

#[derive(Serialize)]
pub struct BuiltinRule {
    name: String,
    description: String,
    mandatory: bool,
    strict_only: bool,
    machine_dependent: bool,
}

#[derive(Serialize)]
pub struct StudioView {
    draft: Policy,
    report: Report,
    key: Option<KeyInfo>,
    key_error: String,
    builtin_rules: Vec<BuiltinRule>,
    msi_path: String,
    msi_version: String,
    /// Why the selected MSI cannot be used (empty = fine).
    msi_problem: String,
    out_dir: String,
    last_build: Option<BuildInfo>,
    agent_version: &'static str,
}

fn builtin_rules() -> Vec<BuiltinRule> {
    policy::reference_engine().patterns().into_iter().filter(|p| p.builtin).map(|p| BuiltinRule {
        mandatory: MANDATORY_BUILTINS.contains(&p.name.as_str()),
        machine_dependent: MACHINE_DEPENDENT_RULES.contains(&p.name.as_str()),
        strict_only: p.strict_only,
        description: p.comment,
        name: p.name,
    }).collect()
}

fn check(p: &Policy) -> Report {
    policy::validate(p, &ValidationOptions { agent_version: Some(AGENT_VERSION), check_examples: true })
}

fn default_out_dir(app: &AppHandle) -> String {
    app.path().document_dir().map(|d| d.join("ClipSanitizer Deployment").display().to_string()).unwrap_or_default()
}

fn view(app: &AppHandle, draft: Policy) -> StudioView {
    let mut settings = read_settings(app);
    if settings.msi_path.is_empty() || !Path::new(&settings.msi_path).is_file() {
        if let Some(found) = find_msi(app) {
            settings.msi_path = found.display().to_string();
            let _ = write_settings(app, &settings);
        }
    }
    let msi_version = Some(&settings.msi_path).filter(|p| !p.is_empty())
        .and_then(|p| msi_properties(Path::new(p)).ok()).map(|(v, _)| v).unwrap_or_default();
    let msi_problem = if settings.msi_path.is_empty() {
        String::new()
    } else if msi_version.is_empty() {
        format!("{} is missing or is not the ClipSanitizer Enterprise installer", settings.msi_path)
    } else {
        check_msi_compatible(&msi_version, &prepare(draft.clone())).err().unwrap_or_default()
    };
    let (key, key_error) = match load_key(app) {
        Ok(k) => (k.as_ref().map(key_info), String::new()),
        Err(e) => (None, e),
    };
    StudioView {
        report: check(&prepare(draft.clone())),
        draft,
        key,
        key_error,
        builtin_rules: builtin_rules(),
        msi_version,
        msi_problem,
        msi_path: settings.msi_path,
        out_dir: if settings.out_dir.is_empty() { default_out_dir(app) } else { settings.out_dir },
        last_build: settings.last_build,
        agent_version: AGENT_VERSION,
    }
}

fn parent(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    app.get_webview_window(WINDOW)
}

fn confirm(app: &AppHandle, title: &str, text: &str) -> bool {
    let mut d = app.dialog().message(text).title(title).kind(MessageDialogKind::Warning).buttons(MessageDialogButtons::OkCancel);
    if let Some(w) = parent(app) {
        d = d.parent(&w);
    }
    d.blocking_show()
}

// ----------------------------------------------------------------------------- commands
// All async: they run off the main thread, so native dialogs and validation never freeze the windows.

#[tauri::command]
pub async fn studio_open(app: AppHandle) -> Result<(), String> {
    // Authorised here too, so the end-user window gets the reason instead of a silent no-op.
    authorize(&trust::read_machine_config())?;
    open(&app);
    Ok(())
}

#[tauri::command]
pub async fn studio_get(window: tauri::WebviewWindow, app: AppHandle) -> Result<StudioView, String> {
    guard(&window)?;
    let draft = read_draft(&app);
    Ok(view(&app, draft))
}

#[derive(Serialize)]
pub struct Checked {
    /// The id the next build will use (derived from the organization name until the first build).
    policy_id: String,
    report: Report,
}

/// Keep the draft as edited and validate it (including rule examples).
#[tauri::command]
pub async fn studio_check(window: tauri::WebviewWindow, app: AppHandle, draft: Policy) -> Result<Checked, String> {
    guard(&window)?;
    write_draft(&app, &draft)?;
    let p = prepare(draft);
    Ok(Checked { report: check(&p), policy_id: p.policy_id })
}

/// Sanitize sample text with the draft (this computer's built-ins), without saving or signing anything.
#[tauri::command]
pub async fn studio_test(window: tauri::WebviewWindow, draft: Policy, text: String) -> Result<SanitizeResult, String> {
    guard(&window)?;
    let draft = prepare(draft);
    let report = policy::validate_static(&draft, &ValidationOptions { agent_version: None, check_examples: false });
    if let Some(e) = report.errors.first() {
        return Err(format!("Fix the policy first: {} ({})", e.message, e.path));
    }
    let engine = policy::build_engine(&draft, Engine::default())?;
    let mut salt = [0u8; 32];
    getrandom::getrandom(&mut salt).map_err(|e| e.to_string())?;
    Ok(engine.sanitize(&text, &salt))
}

#[tauri::command]
pub async fn studio_new(window: tauri::WebviewWindow, app: AppHandle) -> Result<Option<StudioView>, String> {
    guard(&window)?;
    if !confirm(&app, "Start a new policy", "Discard the current draft and start from the built-in protection?") {
        return Ok(None);
    }
    let d = new_draft();
    write_draft(&app, &d)?;
    Ok(Some(view(&app, d)))
}

/// Continue from an existing policy file (signed or unsigned), e.g. the one deployed today.
#[tauri::command]
pub async fn studio_import(window: tauri::WebviewWindow, app: AppHandle) -> Result<Option<StudioView>, String> {
    guard(&window)?;
    let mut d = app.dialog().file().set_title("Open a ClipSanitizer policy (policy.json or an unsigned draft)").add_filter("Policy", &["json"]);
    if let Some(w) = parent(&app) {
        d = d.set_parent(&w);
    }
    let Some(path) = d.blocking_pick_file().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    let bytes = std::fs::read(&path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if bytes.len() > signing::MAX_ENVELOPE_BYTES {
        return Err("That file is too large to be a policy".into());
    }
    let payload = match signing::parse_envelope(&bytes) {
        // Editing only: the signature is checked by agents, and the next build re-signs with your key.
        Ok(env) => signing::unverified_payload(&env).map_err(|e| e.to_string())?,
        Err(_) => bytes,
    };
    let p = policy::parse(&payload).map_err(|e| e.message)?;
    write_draft(&app, &p)?;
    Ok(Some(view(&app, p)))
}

#[tauri::command]
pub async fn studio_key_create(window: tauri::WebviewWindow, app: AppHandle) -> Result<Option<StudioView>, String> {
    guard(&window)?;
    if load_key(&app).ok().flatten().is_some()
        && !confirm(&app, "Replace the signing key", "Computers trust only your current key. After replacing it, every computer \
            needs the new package's Install.cmd before it accepts policies signed with the new key.\n\nReplace the key?") {
        return Ok(None);
    }
    let key = signing::generate_signing_key()?;
    store_key(&app, &key)?;
    Ok(Some(view(&app, read_draft(&app))))
}

#[tauri::command]
pub async fn studio_key_import(window: tauri::WebviewWindow, app: AppHandle) -> Result<Option<StudioView>, String> {
    guard(&window)?;
    let mut d = app.dialog().file().set_title("Import a signing key backup (*.private.json)").add_filter("Private key", &["json"]);
    if let Some(w) = parent(&app) {
        d = d.set_parent(&w);
    }
    let Some(path) = d.blocking_pick_file().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    let key = signing::read_private_key(&text);
    wipe(text.into_bytes());
    let key = key?;
    if let Ok(Some(old)) = load_key(&app) {
        if old.verifying_key() != key.verifying_key()
            && !confirm(&app, "Replace the signing key", "This replaces the key the Studio uses now (a copy of the old one is kept). Continue?") {
            return Ok(None);
        }
    }
    store_key(&app, &key)?;
    Ok(Some(view(&app, read_draft(&app))))
}

/// Export the private key so it can be stored safely (password manager, offline media).
#[tauri::command]
pub async fn studio_key_backup(window: tauri::WebviewWindow, app: AppHandle) -> Result<Option<String>, String> {
    guard(&window)?;
    let key = load_key(&app)?.ok_or("There is no signing key yet")?;
    let id = signing::key_id(&key.verifying_key());
    let mut d = app.dialog().file().set_title("Save the signing key backup - store it somewhere safe, never on a share")
        .set_file_name(format!("clipsanitizer-signing-{id}.private.json")).add_filter("Private key", &["json"]);
    if let Some(w) = parent(&app) {
        d = d.set_parent(&w);
    }
    let Some(path) = d.blocking_save_file().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    let text = signing::private_key_file(&key, "ClipSanitizer Policy Studio backup - keep secret");
    let r = std::fs::write(&path, &text).map_err(|e| format!("Cannot write {}: {e}", path.display()));
    wipe(text.into_bytes());
    r?;
    Ok(Some(path.display().to_string()))
}

#[tauri::command]
pub async fn studio_pick_msi(window: tauri::WebviewWindow, app: AppHandle) -> Result<Option<StudioView>, String> {
    guard(&window)?;
    let mut d = app.dialog().file().set_title(format!("Select {MSI_NAME}")).add_filter("Windows Installer", &["msi"]);
    if let Some(w) = parent(&app) {
        d = d.set_parent(&w);
    }
    let Some(path) = d.blocking_pick_file().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    let (version, _) = msi_properties(&path)?;
    check_msi_compatible(&version, &prepare(read_draft(&app)))?;
    let mut s = read_settings(&app);
    s.msi_path = path.display().to_string();
    write_settings(&app, &s)?;
    Ok(Some(view(&app, read_draft(&app))))
}

#[tauri::command]
pub async fn studio_pick_out(window: tauri::WebviewWindow, app: AppHandle) -> Result<Option<StudioView>, String> {
    guard(&window)?;
    let mut d = app.dialog().file().set_title("Where should deployment packages be created?");
    if let Some(w) = parent(&app) {
        d = d.set_parent(&w);
    }
    let Some(path) = d.blocking_pick_folder().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    let mut s = read_settings(&app);
    s.out_dir = path.display().to_string();
    write_settings(&app, &s)?;
    Ok(Some(view(&app, read_draft(&app))))
}

#[tauri::command]
pub async fn studio_build(window: tauri::WebviewWindow, app: AppHandle, draft: Policy) -> Result<StudioView, String> {
    guard(&window)?;
    let mut settings = read_settings(&app);
    if settings.msi_path.is_empty() {
        return Err(format!("Select the installer ({MSI_NAME}) first"));
    }
    let msi = PathBuf::from(&settings.msi_path);
    let (msi_version, _) = msi_properties(&msi)?;
    let key = load_key(&app)?.ok_or("Create or import a signing key first")?;
    let out = if settings.out_dir.is_empty() { default_out_dir(&app) } else { settings.out_dir.clone() };
    let floor = trust::read_machine_config().floor;
    let (built, info) = build_package(&draft, &key, &msi, &msi_version, Path::new(&out), floor, policy::now_unix())?;
    write_draft(&app, &built)?;
    settings.last_build = Some(info);
    write_settings(&app, &settings)?;
    Ok(view(&app, built))
}

/// Open the last package folder in Explorer.
#[tauri::command]
pub async fn studio_show_package(window: tauri::WebviewWindow, app: AppHandle) -> Result<(), String> {
    guard(&window)?;
    let dir = read_settings(&app).last_build.map(|b| b.dir).filter(|d| Path::new(d).is_dir()).ok_or("No package has been built yet")?;
    std::process::Command::new("explorer.exe").arg(&dir).spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// Run the last package's Install.cmd elevated on this computer (Windows asks for consent).
#[tauri::command]
pub async fn studio_install_here(window: tauri::WebviewWindow, app: AppHandle) -> Result<(), String> {
    guard(&window)?;
    let dir = read_settings(&app).last_build.map(|b| b.dir).filter(|d| Path::new(d).is_dir()).ok_or("No package has been built yet")?;
    let script = Path::new(&dir).join("Install.cmd");
    if !script.is_file() {
        return Err(format!("{} is missing", script.display()));
    }
    run_elevated(&script, &dir)
}

#[cfg(windows)]
fn run_elevated(script: &Path, dir: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (verb, file) = (wide("runas"), wide("cmd.exe"));
    let params = wide(&format!("/d /c \"\"{}\" /pause\"", script.display()));
    let cwd = wide(dir);
    // SAFETY: all strings are NUL-terminated and outlive the call.
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), params.as_ptr(), cwd.as_ptr(), SW_SHOWNORMAL) };
    if (r as isize) > 32 {
        Ok(())
    } else {
        Err("Installation was not started (administrator consent was refused or is not available)".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("clipsan-studio-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn draft() -> Policy {
        let mut p = new_draft();
        p.organization = "Contoso Ltd.".into();
        p.support.contact = "IT Service Desk".into();
        p.support.email = "help@contoso.example".into();
        p
    }

    #[test]
    fn policy_ids_are_derived_from_the_organization() {
        assert_eq!(policy_id_for("Contoso Ltd."), "contoso-ltd-policy");
        assert_eq!(policy_id_for("  ACME & Söhne GmbH "), "acme-shne-gmbh-policy");
        assert_eq!(policy_id_for("***"), "organization-policy");
        assert!(policy::validate_static(&prepare(draft()), &ValidationOptions { agent_version: None, check_examples: false }).ok());
    }

    #[test]
    fn package_is_signed_verified_complete_and_has_no_private_key() {
        let root = temp("pkg");
        let msi = root.join("source.msi");
        std::fs::write(&msi, b"not really an msi").unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let floor = RevisionMark { epoch: 0, revision: 4 };
        let (built, info) = build_package(&draft(), &key, &msi, AGENT_VERSION, &root.join("out"), floor, 1_796_083_200).unwrap();
        // Revision goes above the draft and above this machine's floor.
        assert_eq!((built.revision, info.revision), (5, 5));
        assert_eq!(built.policy_id, "contoso-ltd-policy");
        let dir = PathBuf::from(&info.dir);
        for f in ["Install.cmd", "Update-Policy.cmd", "Uninstall.cmd", "README.txt", "policy.json", PUBLIC_KEY_NAME, MSI_NAME,
                  "Deploy-ClipSanitizerEnterprise.ps1", "Detect-ClipSanitizerEnterprise.ps1"] {
            assert!(dir.join(f).is_file(), "{f} missing");
        }
        // The signed policy loads with the public key from the package.
        let public = signing::read_public_key(&std::fs::read_to_string(dir.join(PUBLIC_KEY_NAME)).unwrap()).unwrap();
        assert_eq!(public.fingerprint(), info.fingerprint);
        let ctx = LoadContext { agent_version: AGENT_VERSION, now_unix: 1_796_083_300, recorded: None, machine_floor: floor,
                                required_policy_id: Some("contoso-ltd-policy") };
        let loaded = policy::load_signed(&std::fs::read(dir.join("policy.json")).unwrap(), &[public], &ctx, policy::reference_engine()).unwrap();
        assert_eq!(loaded.policy.support.contact, "IT Service Desk");
        // The install script pins exactly this MSI and key.
        let install = std::fs::read_to_string(dir.join("Install.cmd")).unwrap();
        assert!(install.contains(&info.msi_sha256) && install.contains(&info.fingerprint) && install.contains("-RequiredPolicyId contoso-ltd-policy"));
        assert!(install.contains("\r\n") && !install.replace("\r\n", "").contains('\n'), "batch files must use CRLF");
        assert!(std::fs::read_to_string(dir.join("Detect-ClipSanitizerEnterprise.ps1")).unwrap().contains(&format!("$MinimumVersion = \"{AGENT_VERSION}\"")));
        // The README explains first deployment, updates and how to open the Studio.
        let readme = std::fs::read_to_string(dir.join("README.txt")).unwrap();
        for needle in ["FIRST DEPLOYMENT", "UPDATING LATER", "Update-Policy.cmd", "-Action EnableStudio",
                       "ClipSanitizerEnterprise.exe\" --studio", "revision 6", "IT Service Desk"] {
            assert!(readme.contains(needle), "README lacks {needle}");
        }
        // Nothing in the package contains the private key.
        let secret = signing::private_key_file(&key, "");
        let seed_line = secret.lines().find(|l| l.contains("private_key")).unwrap().split('"').nth(3).unwrap().to_string();
        for e in std::fs::read_dir(&dir).unwrap() {
            let bytes = std::fs::read(e.unwrap().path()).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains(&seed_line) && !text.contains("ed25519-private"));
        }
        // A second build never overwrites the first and moves the revision up again.
        let (again, info2) = build_package(&built, &key, &msi, AGENT_VERSION, &root.join("out"), floor, 1_796_083_400).unwrap();
        assert_eq!(again.revision, 6);
        assert_ne!(info2.dir, info.dir);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn invalid_drafts_produce_no_package() {
        let root = temp("bad");
        let msi = root.join("source.msi");
        std::fs::write(&msi, b"x").unwrap();
        let mut p = draft();
        p.support.url = "javascript:alert(1)".into();
        let err = build_package(&p, &SigningKey::from_bytes(&[3; 32]), &msi, AGENT_VERSION, &root.join("out"), RevisionMark::default(), 1_796_083_200)
            .unwrap_err();
        assert!(err.contains("support.url"), "{err}");
        assert!(!root.join("out").exists() || std::fs::read_dir(root.join("out")).unwrap().next().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_or_mismatched_installers_are_refused() {
        let root = temp("stale");
        let msi = root.join("source.msi");
        std::fs::write(&msi, b"x").unwrap();
        let key = SigningKey::from_bytes(&[5; 32]);
        // An older MSI (e.g. 0.3.0) cannot carry a policy written by this Studio.
        let err = build_package(&draft(), &key, &msi, "0.3.0", &root.join("out"), RevisionMark::default(), 1_796_083_200).unwrap_err();
        assert!(err.contains("older than this Policy Studio"), "{err}");
        assert!(!root.join("out").exists() || std::fs::read_dir(root.join("out")).unwrap().next().is_none());
        // A policy that demands a newer agent than the MSI is refused too.
        let mut p = draft();
        p.min_agent_version = Some("9.0.0".into());
        assert!(check_msi_compatible(AGENT_VERSION, &p).unwrap_err().contains("9.0.0"));
        // Same or newer MSI is fine, and the support section pins min_agent_version to 0.3.1.
        assert!(check_msi_compatible("9.9.9", &draft()).is_ok());
        let (built, _) = build_package(&draft(), &key, &msi, AGENT_VERSION, &root.join("out"), RevisionMark::default(), 1_796_083_200).unwrap();
        assert_eq!(built.min_agent_version.as_deref(), Some("0.3.1"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn studio_is_closed_unless_an_administrator_enabled_it() {
        let off = MachineConfig::default();
        assert_eq!(authorize(&off).unwrap_err(), NOT_ENABLED);
        let on = MachineConfig { policy_studio: true, ..Default::default() };
        // Enabled: the answer then depends only on the user's group membership.
        assert_eq!(authorize(&on).is_ok(), user_is_administrator());
    }

    #[cfg(windows)]
    #[test]
    fn studio_folder_is_private() {
        let d = temp("acl");
        restrict_to_current_user(&d).unwrap();
        let out = std::process::Command::new("icacls").arg(&d).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("BUILTIN\\Users") && !text.contains("Everyone") && !text.contains("Authenticated Users"), "{text}");
        std::fs::write(d.join("k"), b"x").unwrap();
        let out = std::process::Command::new("icacls").arg(d.join("k")).output().unwrap();
        assert!(!String::from_utf8_lossy(&out.stdout).contains("BUILTIN\\Users"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_round_trip() {
        let sealed = dpapi(b"secret seed", true).unwrap();
        assert!(!sealed.windows(11).any(|w| w == b"secret seed"));
        assert_eq!(dpapi(&sealed, false).unwrap(), b"secret seed");
    }
}
