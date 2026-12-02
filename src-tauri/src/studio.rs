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
const VICARIUS_SCRIPT: &str = include_str!("../../deploy/vicarius/Install-ClipSanitizerPackage.ps1");
pub const VICARIUS_NAME: &str = "Vicarius-Install.ps1";
/// Top-level CMD vScript for Vicarius: install and update, no signing needed even under an AllSigned GPO,
/// and nothing package-specific in it (it installs whichever .msi is attached), so one vScript serves
/// every future package.
pub const VICARIUS_CMD_NAME: &str = "Vicarius-Install.cmd";
const VICARIUS_CMD: &str = include_str!("../../deploy/vicarius/Vicarius-Install.cmd");
/// Package scripts that run as PowerShell files on endpoints (signed when a certificate is selected).
const SIGNED_SCRIPTS: [&str; 3] = ["Deploy-ClipSanitizerEnterprise.ps1", "Detect-ClipSanitizerEnterprise.ps1", VICARIUS_NAME];
/// Sub-folder for scripts and raw files; the package root holds only the organisation MSI and README.txt.
pub const ADVANCED: &str = "Advanced";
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
    /// Authenticode certificate (CurrentUser\My thumbprint) used to sign the package's PowerShell scripts.
    signing_thumbprint: String,
    signing_subject: String,
    /// Optional RFC 3161 timestamp server; keeps signatures valid after the certificate expires.
    timestamp_url: String,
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
    /// Subject of the certificate that signed the package scripts ("" = not signed).
    pub signed_by: String,
    pub warnings: Vec<String>,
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
    let base_name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let msi_sha256 = match write_package_files(&partial, &p, &signed, key, msi, msi_version, &info, now, &base_name) {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&partial);
            return Err(e);
        }
    };
    std::fs::rename(&partial, &dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    let mut files: Vec<String> = std::fs::read_dir(&dir).map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned())).collect();
    files.extend(std::fs::read_dir(dir.join(ADVANCED)).map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|e| format!("{ADVANCED}\\{}", e.file_name().to_string_lossy()))));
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
        ..Default::default()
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

/// Writes the package and returns the SHA-256 of its organisation MSI.
/// Layout: `<name>.msi` + `README.txt` at the top (all most people need), scripts and raw files in `Advanced\`.
#[allow(clippy::too_many_arguments)]
fn write_package_files(dir: &Path, p: &Policy, signed: &str, key: &SigningKey, msi: &Path, msi_version: &str,
                       info: &KeyInfo, now: i64, base_name: &str) -> Result<String, String> {
    let msi_file = format!("{base_name}.msi");
    let bundle = clipsan_core::provision::Bundle {
        format: 1,
        policy: signed.to_string(),
        public_key: TrustedKey::from_bytes(key.verifying_key().as_bytes())?.public_base64(),
    };
    clipsan_core::provision::build_msi(msi, &dir.join(&msi_file), &bundle)?;
    let msi_sha256 = sha256_file(&dir.join(&msi_file))?;
    put(dir, "README.txt", &crlf(&readme(p, &msi_file, &msi_sha256, msi_version, info, now)))?;
    put(dir, VICARIUS_CMD_NAME, &crlf(VICARIUS_CMD))?;

    let adv = dir.join(ADVANCED);
    std::fs::create_dir(&adv).map_err(|e| format!("Cannot create {}: {e}", adv.display()))?;
    put(&adv, "policy.json", signed)?;
    put(&adv, PUBLIC_KEY_NAME, &signing::public_key_file(&key.verifying_key(), &format!("{} policy signing key", p.organization)))?;
    put(&adv, "Deploy-ClipSanitizerEnterprise.ps1", &crlf(DEPLOY_SCRIPT))?;
    put(&adv, "Detect-ClipSanitizerEnterprise.ps1", &crlf(&set_ps_string(DETECT_SCRIPT, "$MinimumVersion = \"", msi_version)))?;
    put(&adv, VICARIUS_NAME, &crlf(&set_ps_string(VICARIUS_SCRIPT, "$ZipName  = \"", &format!("{base_name}.zip"))))?;

    let header = format!(
        "@echo off\r\nrem Generated by ClipSanitizer Policy Studio {AGENT_VERSION} on {} for {} - policy {} revision {}.\r\n\
         rem Optional: the {msi_file} one folder up does all of this by itself when installed.\r\n",
        format_utc(now), cmd_safe(&p.organization), p.policy_id, p.revision);
    let ps = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%~dp0Deploy-ClipSanitizerEnterprise.ps1\"";
    let footer = |what: &str| format!(
        "set RC=%ERRORLEVEL%\r\nif /i \"%~1\"==\"/pause\" (echo. & echo ClipSanitizer {what} finished with exit code %RC% - see README.txt. & pause)\r\nexit /b %RC%\r\n");
    put(&adv, "Install.cmd", &format!(
        "{header}rem Installs or upgrades the agent, trusts the signing key and activates policy.json. Safe to run again.\r\n\
         rem Run as Administrator or as SYSTEM.\r\n\
         {ps} -Action Install -MsiPath \"%~dp0..\\{msi_file}\" -ExpectedMsiSha256 {msi_sha256} ^\r\n\
         \x20 -PublicKeyFile \"%~dp0{PUBLIC_KEY_NAME}\" -ExpectedFingerprint {} ^\r\n\
         \x20 -PolicyFile \"%~dp0policy.json\" -SetRevisionFloor -RequiredPolicyId {} -RestartRunning\r\n{}",
        info.fingerprint, p.policy_id, footer("setup")))?;
    put(&adv, "Update-Policy.cmd", &format!(
        "{header}rem Activates policy.json on a computer that already has the agent (agents pick it up within seconds).\r\n\
         rem Run as Administrator or as SYSTEM.\r\n\
         {ps} -Action SetPolicy -PolicyFile \"%~dp0policy.json\" -SetRevisionFloor\r\n{}", footer("policy update")))?;
    put(&adv, "Uninstall.cmd", &format!(
        "{header}rem Removes the agent, the policy and the trusted signing key from this computer.\r\n\
         rem Run as Administrator or as SYSTEM.\r\n\
         {ps} -Action Uninstall -RemovePolicy -RemoveTrust\r\n{}", footer("removal")))?;
    Ok(msi_sha256)
}

fn put(dir: &Path, name: &str, text: &str) -> Result<(), String> {
    std::fs::write(dir.join(name), text).map_err(|e| format!("Cannot write {name}: {e}"))
}

/// Replace the string literal that follows `marker` (e.g. `$ZipName  = "`) with `value`.
fn set_ps_string(script: &str, marker: &str, value: &str) -> String {
    match script.find(marker) {
        Some(i) => {
            let start = i + marker.len();
            match script[start..].find('"') {
                Some(len) => format!("{}{}{}", &script[..start], value, &script[start + len..]),
                None => script.to_string(),
            }
        }
        None => script.to_string(),
    }
}

// ----------------------------------------------------------------------------- Authenticode signing
// For networks whose GPO enforces AllSigned: the package's PowerShell scripts are signed with the
// organisation's code-signing certificate (Windows certificate store; the Studio never sees its private key).

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CertInfo {
    pub thumbprint: String,
    pub subject: String,
    pub expires: String,
}

/// Run a PowerShell command (passed encoded: no quoting issues, and no script FILE, so it works under AllSigned).
#[cfg(windows)]
fn run_powershell(command: &str) -> Result<String, String> {
    use base64::Engine as _;
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let utf16: Vec<u8> = command.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let out = std::process::Command::new(system.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        // Started from PowerShell 7, the child would inherit its module path and load PowerShell 7's
        // incompatible security module (no Cert: drive). Windows PowerShell then uses its own defaults.
        .env_remove("PSModulePath")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Cannot start PowerShell: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(format!("PowerShell failed: {} {}", String::from_utf8_lossy(&out.stderr).trim(), stdout))
    }
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn valid_thumbprint(t: &str) -> bool {
    t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit())
}

fn valid_timestamp_url(u: &str) -> bool {
    let l = u.to_ascii_lowercase();
    u.is_empty() || ((l.starts_with("http://") || l.starts_with("https://")) && u.len() <= 200
        && !u.chars().any(|c| c.is_whitespace() || c == '\'' || c == '"' || c.is_control()))
}

/// Unexpired code-signing certificates with a private key in the current user's store.
pub fn list_signing_certs() -> Result<Vec<CertInfo>, String> {
    let out = run_powershell(
        "$ErrorActionPreference = 'Stop'; \
         $c = @(Get-ChildItem Cert:\\CurrentUser\\My -CodeSigningCert | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } | \
         ForEach-Object { [pscustomobject]@{ thumbprint = $_.Thumbprint; subject = $_.Subject; expires = $_.NotAfter.ToString('yyyy-MM-dd') } }); \
         ConvertTo-Json -Compress -InputObject $c")?;
    if out.is_empty() {
        return Ok(vec![]);
    }
    serde_json::from_str(&out).map_err(|e| format!("Unexpected certificate list: {e}"))
}

#[derive(Deserialize)]
struct SignResult {
    path: String,
    status: String,
    #[serde(default)]
    message: String,
}

/// Sign `files` with the certificate. Returns warnings (e.g. certificate not trusted on THIS computer).
pub fn sign_files(files: &[PathBuf], thumbprint: &str, timestamp_url: &str) -> Result<Vec<String>, String> {
    if !valid_thumbprint(thumbprint) {
        return Err("Invalid certificate thumbprint".into());
    }
    if !valid_timestamp_url(timestamp_url) {
        return Err("The timestamp server must be an http(s) URL".into());
    }
    let list = files.iter().map(|f| ps_quote(&f.display().to_string())).collect::<Vec<_>>().join(", ");
    let ts = if timestamp_url.is_empty() { String::new() } else { format!(" -TimestampServer {}", ps_quote(timestamp_url)) };
    let out = run_powershell(&format!(
        "$ErrorActionPreference = 'Stop'; \
         $cert = Get-Item -LiteralPath 'Cert:\\CurrentUser\\My\\{thumbprint}'; \
         $r = foreach ($f in @({list})) {{ Set-AuthenticodeSignature -LiteralPath $f -Certificate $cert -HashAlgorithm SHA256{ts} }}; \
         ConvertTo-Json -Compress -InputObject @($r | ForEach-Object {{ [pscustomobject]@{{ path = $_.Path; status = [string]$_.Status; message = $_.StatusMessage }} }})"))
        .map_err(|e| format!("Signing failed: {e}"))?;
    let results: Vec<SignResult> = serde_json::from_str(&out).map_err(|e| format!("Unexpected signing result: {e} ({out})"))?;
    if results.len() != files.len() {
        return Err(format!("Signing returned {} results for {} files", results.len(), files.len()));
    }
    let mut warnings = Vec::new();
    for r in results {
        match r.status.as_str() {
            "Valid" => {}
            // Signed, but this computer does not trust the chain yet: endpoints will, once the GPO deploys it.
            "UnknownError" | "NotTrusted" => warnings.push(format!(
                "{} is signed, but this computer does not trust the certificate ({}). Endpoints must have it in Trusted Root \
                 Certification Authorities and Trusted Publishers.", Path::new(&r.path).file_name().map(|n| n.to_string_lossy()).unwrap_or_default(), r.message)),
            other => return Err(format!("Could not sign {}: {other} {}", r.path, r.message)),
        }
    }
    Ok(warnings)
}

fn readme(p: &Policy, msi_file: &str, msi_sha256: &str, msi_version: &str, info: &KeyInfo, now: i64) -> String {
    let contact = crate::managed::contact_hint(&p.support);
    format!("ClipSanitizer Enterprise - deployment package
=============================================

Organization : {org}
Policy       : {name} ({id}), revision {rev}
Agent        : {msi_version}
Built        : {built} (Policy Studio {agent})
User contact : {contact}


THE ONLY FILE YOU NEED: {msi_file}
------------------------------------------------------------
It installs ClipSanitizer AND applies your organization's policy.
No scripts, no PowerShell, no certificates - it works on every computer,
including where Group Policy only allows signed PowerShell scripts.

REQUIREMENT: the Microsoft Edge WebView2 Runtime. Windows 10/11 and Windows
Server 2022+ have it. Windows Server 2016/2019 usually do not - install it
first (\"Evergreen Standalone Installer\", x64, from
https://developer.microsoft.com/microsoft-edge/webview2/ ; silent:
MicrosoftEdgeWebView2RuntimeInstallerX64.exe /silent /install).
Without it ClipSanitizer shows \"Could not find the WebView2 Runtime\".


1. INSTALL ON ONE COMPUTER
   Double-click {msi_file} (you will be asked for administrator rights).
   Silent:  msiexec /i \"{msi_file}\" /qn /norestart


2. INSTALL ON MANY COMPUTERS (pick the tool you use)

   Group Policy (servers and workstations in the domain)
     a. Copy {msi_file} to a share that \"Domain Computers\" can read,
        for example \\\\fileserver\\software\\ClipSanitizer\\
     b. Group Policy Management > right-click the OU with the computers >
        \"Create a GPO in this domain, and Link it here\" > name: ClipSanitizer
     c. Edit > Computer Configuration > Policies > Software Settings >
        Software installation > right-click > New > Package >
        type the UNC path (\\\\fileserver\\...\\{msi_file}, NOT a drive letter) > Assigned
     d. Computers install it at their next restart.

   Intune          Apps > Windows > Add > Line-of-business app > upload {msi_file}
                   > Required, assigned to a device group.
   Configuration   Application > Windows Installer (*.msi file) > {msi_file}
   Manager         > deploy to a device collection.
   Vicarius        Automation > Run Script > Write Script > Windows > select CMD
   (vRx)           (NOT PowerShell - in PowerShell mode it is saved as a .ps1 and an
                   AllSigned GPO blocks it) > paste Vicarius-Install.cmd >
                   attach {msi_file} > run. Exit 0 = success.
                   Exit 2 = WebView2 Runtime missing (see REQUIREMENT): also
                   attach MicrosoftEdgeWebView2RuntimeInstallerX64.exe.
   Any other tool  Install command:   msiexec /i \"{msi_file}\" /qn /norestart
   that installs   Uninstall command: msiexec /x \"{msi_file}\" /qn
   an MSI          Success exit codes: 0 and 3010 (3010 = restart pending).


3. CHECK THAT IT WORKS
   On a computer: open ClipSanitizer from the tray (system clock area).
   It shows \"Organization policy active - {name}, revision {rev}\".


4. UPDATE LATER (new rules, new contact details, or a new ClipSanitizer version)
   a. On the IT computer, open the Policy Studio, change what you need, click
      \"Build deployment package\". You get a NEW folder and a new .msi (next revision).
   b. Deploy the new .msi exactly like the first one. It upgrades in place -
      never uninstall first. Running agents switch to the new rules within seconds.
      Group Policy: add the new package to the same GPO, and on its \"Upgrades\"
      tab add the previous package (\"Package can upgrade over the existing package\").
   c. Always deploy the NEWEST package. An older one is refused (rollback protection).


5. IMPORTANT
   - Keep using the same Policy Studio and signing key ({key_id}) for every update.
     Back up the key once (Policy Studio > Publish > Back up...). Without it you
     cannot publish updates.
   - After this package, a computer is MANAGED: if its policy is ever damaged or
     removed it stops sanitizing and tells the user to contact IT, until a valid
     package is installed again. It never quietly falls back to weaker rules.
   - Removing the app (Apps & features, or msiexec /x) keeps the policy so a
     reinstall works. For a complete removal run Advanced\\Uninstall.cmd as administrator.


ADVANCED (optional): the Advanced folder
------------------------------------------------------------
For scripted deployments and troubleshooting. Not needed for the steps above.
  Install.cmd / Update-Policy.cmd / Uninstall.cmd   scripted install, policy-only update, full removal
  Deploy-ClipSanitizerEnterprise.ps1                 the script behind them (-Action Status for a health check)
  Detect-ClipSanitizerEnterprise.ps1                 Intune / Configuration Manager detection script
  Vicarius-Install.ps1                               PowerShell vScript for a zipped copy (needs signing under AllSigned)
  policy.json, signing-key.public.json               the signed policy and the public key inside the .msi
These are PowerShell scripts: where Group Policy enforces \"AllSigned\", they run only
if they were signed (Policy Studio > Publish > Code signing). The .msi and Vicarius-Install.cmd need none of this.

Policy Studio on the IT computer (enable once, as administrator, in the AdminKit folder):
    .\\deploy\\Deploy-ClipSanitizerEnterprise.ps1 -Action EnableStudio
then:  & \"C:\\Program Files\\ClipSanitizer Enterprise\\ClipSanitizerEnterprise.exe\" --studio

{msi_file} SHA-256: {msi_sha256}
Signing key fingerprint: {fp}
",
        org = p.organization, name = p.name, id = p.policy_id, rev = p.revision,
        key_id = info.key_id, fp = info.fingerprint, built = format_utc(now), agent = AGENT_VERSION)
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
    signing_thumbprint: String,
    signing_subject: String,
    timestamp_url: String,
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
        signing_thumbprint: settings.signing_thumbprint,
        signing_subject: settings.signing_subject,
        timestamp_url: settings.timestamp_url,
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
    let (built, mut info) = build_package(&draft, &key, &msi, &msi_version, Path::new(&out), floor, policy::now_unix())?;
    if !settings.signing_thumbprint.is_empty() {
        let dir = PathBuf::from(&info.dir);
        let files: Vec<PathBuf> = SIGNED_SCRIPTS.iter().map(|n| dir.join(ADVANCED).join(n)).collect();
        match sign_files(&files, &settings.signing_thumbprint, &settings.timestamp_url) {
            Ok(warnings) => {
                info.signed_by = settings.signing_subject.clone();
                info.warnings = warnings;
                let note = format!("\r\nCODE SIGNING\r\n------------\r\n  Advanced\\{} are signed by\r\n  {} ({}).\r\n  \
                    Endpoints that enforce AllSigned must trust this certificate (docs/enterprise/code-signing.md).\r\n",
                    SIGNED_SCRIPTS.join(", "), settings.signing_subject, settings.signing_thumbprint);
                let readme = dir.join("README.txt");
                let text = std::fs::read_to_string(&readme).unwrap_or_default();
                std::fs::write(&readme, text + &note).map_err(|e| format!("Cannot update README.txt: {e}"))?;
            }
            Err(e) => {
                // No half-signed package and no revision used up.
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        }
    }
    write_draft(&app, &built)?;
    settings.last_build = Some(info);
    write_settings(&app, &settings)?;
    Ok(view(&app, built))
}

#[tauri::command]
pub async fn studio_list_certs(window: tauri::WebviewWindow) -> Result<Vec<CertInfo>, String> {
    guard(&window)?;
    list_signing_certs()
}

/// Choose the code-signing certificate ("" = do not sign) and optional timestamp server.
#[tauri::command]
pub async fn studio_set_signing(window: tauri::WebviewWindow, app: AppHandle, thumbprint: String, timestamp_url: String)
    -> Result<StudioView, String> {
    guard(&window)?;
    let timestamp_url = timestamp_url.trim().to_string();
    if !valid_timestamp_url(&timestamp_url) {
        return Err("The timestamp server must be an http(s) URL, e.g. http://timestamp.digicert.com".into());
    }
    let mut s = read_settings(&app);
    if thumbprint.is_empty() {
        s.signing_thumbprint.clear();
        s.signing_subject.clear();
    } else {
        let cert = list_signing_certs()?.into_iter().find(|c| c.thumbprint.eq_ignore_ascii_case(&thumbprint))
            .ok_or("That certificate is not a valid code-signing certificate in your certificate store")?;
        s.signing_thumbprint = cert.thumbprint;
        s.signing_subject = cert.subject;
    }
    s.timestamp_url = timestamp_url;
    write_settings(&app, &s)?;
    Ok(view(&app, read_draft(&app)))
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
    let msi = std::fs::read_dir(&dir).map_err(|e| e.to_string())?.filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("msi")))
        .ok_or_else(|| format!("No .msi in {dir}"))?;
    run_installer(&msi, &dir)
}

/// Start the organisation MSI with the normal Windows Installer UI (it asks for administrator consent).
#[cfg(windows)]
fn run_installer(msi: &Path, dir: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (verb, file) = (wide("open"), wide("msiexec.exe"));
    let params = wide(&format!("/i \"{}\"", msi.display()));
    let cwd = wide(dir);
    // SAFETY: all strings are NUL-terminated and outlive the call.
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), params.as_ptr(), cwd.as_ptr(), SW_SHOWNORMAL) };
    if (r as isize) > 32 {
        Ok(())
    } else {
        Err("The installer could not be started".into())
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
        let msi = test_msi(&root);
        let key = SigningKey::from_bytes(&[9; 32]);
        let floor = RevisionMark { epoch: 0, revision: 4 };
        let (built, info) = build_package(&draft(), &key, &msi, AGENT_VERSION, &root.join("out"), floor, 1_796_083_200).unwrap();
        // Revision goes above the draft and above this machine's floor.
        assert_eq!((built.revision, info.revision), (5, 5));
        assert_eq!(built.policy_id, "contoso-ltd-policy");
        let dir = PathBuf::from(&info.dir);
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let org_msi = dir.join(format!("{name}.msi"));
        // The top level holds only what a help-desk technician needs.
        let mut top: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        top.sort();
        let mut want = vec![ADVANCED.to_string(), "README.txt".to_string(), VICARIUS_CMD_NAME.to_string(), format!("{name}.msi")];
        want.sort();
        assert_eq!(top, want);
        let adv = dir.join(ADVANCED);
        for f in ["Install.cmd", "Update-Policy.cmd", "Uninstall.cmd", "policy.json", PUBLIC_KEY_NAME,
                  "Deploy-ClipSanitizerEnterprise.ps1", "Detect-ClipSanitizerEnterprise.ps1", VICARIUS_NAME] {
            assert!(adv.join(f).is_file(), "{f} missing");
        }
        // The organisation MSI carries exactly the signed policy and the public key, and verifies.
        let data = clipsan_core::provision::msi_property(&org_msi, clipsan_core::provision::PROP_DATA).unwrap().unwrap();
        let bundle = clipsan_core::provision::Bundle::decode(&data).unwrap();
        assert_eq!(bundle.policy, std::fs::read_to_string(adv.join("policy.json")).unwrap());
        let (loaded, _) = clipsan_core::provision::verify_bundle(&bundle, &MachineConfig::default(), AGENT_VERSION, 1_796_083_300).unwrap();
        assert_eq!(loaded.policy.support.contact, "IT Service Desk");
        // The signed policy also loads with the public key from the package.
        let public = signing::read_public_key(&std::fs::read_to_string(adv.join(PUBLIC_KEY_NAME)).unwrap()).unwrap();
        assert_eq!(public.fingerprint(), info.fingerprint);
        let ctx = LoadContext { agent_version: AGENT_VERSION, now_unix: 1_796_083_300, recorded: None, machine_floor: floor,
                                required_policy_id: Some("contoso-ltd-policy") };
        policy::load_signed(&std::fs::read(adv.join("policy.json")).unwrap(), &[public], &ctx, policy::reference_engine()).unwrap();
        // The scripted install pins exactly this MSI and key.
        assert_eq!(info.msi_sha256, sha256_file(&org_msi).unwrap());
        let install = std::fs::read_to_string(adv.join("Install.cmd")).unwrap();
        assert!(install.contains(&info.msi_sha256) && install.contains(&info.fingerprint) && install.contains("-RequiredPolicyId contoso-ltd-policy"));
        assert!(install.contains(&format!("%~dp0..\\{name}.msi")));
        assert!(install.contains("\r\n") && !install.replace("\r\n", "").contains('\n'), "batch files must use CRLF");
        assert!(std::fs::read_to_string(adv.join("Detect-ClipSanitizerEnterprise.ps1")).unwrap().contains(&format!("$MinimumVersion = \"{AGENT_VERSION}\"")));
        let vs = std::fs::read_to_string(adv.join(VICARIUS_NAME)).unwrap();
        assert!(vs.contains(&format!("$ZipName  = \"{name}.zip\"")), "vScript zip name");
        // The CMD vScript installs whichever .msi is attached, runs no PowerShell and uses CRLF.
        let vc = std::fs::read_to_string(dir.join(VICARIUS_CMD_NAME)).unwrap();
        assert!(vc.contains("msiexec.exe /i \"%MSI%\" /qn /norestart") && !vc.contains(&name));
        assert!(!vc.to_lowercase().contains("powershell.exe") && !vc.replace("\r\n", "").contains('\n'));
        // It runs in cmd and stops before msiexec without exactly one attached .msi.
        let lone = root.join("lone");
        std::fs::create_dir_all(&lone).unwrap();
        std::fs::write(lone.join(VICARIUS_CMD_NAME), &vc).unwrap();
        let run = || std::process::Command::new("cmd.exe").arg("/c").arg(lone.join(VICARIUS_CMD_NAME)).current_dir(&lone).output().unwrap();
        let out = run();
        assert_eq!(out.status.code(), Some(1619), "{}", String::from_utf8_lossy(&out.stdout));
        std::fs::write(lone.join("a.msi"), "").unwrap();
        std::fs::write(lone.join("b.msi"), "").unwrap();
        let out = run();
        assert_eq!(out.status.code(), Some(87), "{}", String::from_utf8_lossy(&out.stdout));
        // The README is a help-desk guide around the single MSI.
        let readme = std::fs::read_to_string(dir.join("README.txt")).unwrap();
        for needle in [format!("THE ONLY FILE YOU NEED: {name}.msi"), "Software installation".into(), "Line-of-business app".into(),
                       format!("msiexec /i \"{name}.msi\" /qn /norestart"), "UPDATE LATER".into(), "-Action EnableStudio".into(),
                       "ClipSanitizerEnterprise.exe\" --studio".into(), "revision 5".into(), "IT Service Desk".into()] {
            assert!(readme.contains(&needle), "README lacks {needle}");
        }
        // Nothing in the package contains the private key.
        let secret = signing::private_key_file(&key, "");
        let seed_line = secret.lines().find(|l| l.contains("private_key")).unwrap().split('"').nth(3).unwrap().to_string();
        for f in [dir.join("README.txt"), org_msi.clone()].into_iter()
            .chain(std::fs::read_dir(&adv).unwrap().map(|e| e.unwrap().path())) {
            let text = String::from_utf8_lossy(&std::fs::read(&f).unwrap()).into_owned();
            assert!(!text.contains(&seed_line) && !text.contains("ed25519-private"), "{}", f.display());
        }
        // A second build never overwrites the first and moves the revision up again.
        let (again, info2) = build_package(&built, &key, &msi, AGENT_VERSION, &root.join("out"), floor, 1_796_083_400).unwrap();
        assert_eq!(again.revision, 6);
        assert_ne!(info2.dir, info.dir);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn test_msi(root: &Path) -> PathBuf {
        let msi = root.join("source.msi");
        clipsan_core::provision::create_package(&msi, &[("ProductVersion", AGENT_VERSION), ("UpgradeCode", UPGRADE_CODE),
            ("ProductCode", "{11111111-1111-4111-8111-111111111111}")]).unwrap();
        msi
    }

    #[test]
    fn invalid_drafts_produce_no_package() {
        let root = temp("bad");
        let msi = test_msi(&root);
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
        let msi = test_msi(&root);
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

    #[test]
    fn signing_inputs_are_validated() {
        assert!(valid_thumbprint("0123456789ABCDEF0123456789abcdef01234567"));
        assert!(!valid_thumbprint("0123'; Remove-Item C:\\ -Recurse; '0123456789abcdef"));
        assert!(valid_timestamp_url("") && valid_timestamp_url("http://timestamp.digicert.com"));
        assert!(!valid_timestamp_url("http://x'; calc; '") && !valid_timestamp_url("file://c:/x"));
        assert_eq!(ps_quote("C:\\it's"), "'C:\\it''s'");
    }

    /// Signs a real file with a throw-away self-signed code-signing certificate, then removes it.
    #[cfg(windows)]
    #[test]
    fn package_scripts_can_be_signed() {
        let thumb = run_powershell("(New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=ClipSanitizer test signing' \
            -CertStoreLocation Cert:\\CurrentUser\\My -NotAfter (Get-Date).AddDays(1)).Thumbprint").unwrap();
        assert!(valid_thumbprint(&thumb), "{thumb}");
        let d = temp("sign");
        let f = d.join("t.ps1");
        std::fs::write(&f, "Write-Output 'hello'\r\n").unwrap();
        let r = sign_files(std::slice::from_ref(&f), &thumb, "");
        let listed = list_signing_certs().unwrap().iter().any(|c| c.thumbprint == thumb);
        let _ = run_powershell(&format!("Remove-Item -LiteralPath 'Cert:\\CurrentUser\\My\\{thumb}' -DeleteKey"));
        let warnings = r.unwrap();
        assert!(listed, "test certificate was not listed");
        // Not trusted on this machine (self-signed, not in Trusted Root): signed, with a warning.
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(std::fs::read_to_string(&f).unwrap().contains("# SIG # Begin signature block"));
        assert!(sign_files(&[f], "not-a-thumbprint", "").is_err());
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
