//! Machine-level Enterprise configuration: trusted signing keys, policy location, rollback floor.
//!
//! Trust anchors live under `HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise` (writable only by
//! administrators / SYSTEM, deployable by GPO, Intune, SCCM and RMM tools). Nothing here is read from
//! the user's profile, HKCU or environment variables, so a standard user cannot add a key or redirect
//! the policy. Organisation-pinned builds (`CLIPSAN_PINNED_KEYS` set at compile time) ignore the
//! registry keys entirely.

use crate::policy::{RevisionMark, Support};
use crate::signing::TrustedKey;
use std::path::PathBuf;

pub const REG_KEY: &str = r"SOFTWARE\Policies\ClipSanitizer\Enterprise";
pub const REG_TRUSTED_KEYS: &str = r"SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys";
/// IT contact shown to users, even when no valid policy is installed (written by the deploy script from
/// the policy's `support` section, or set directly by GPO). Values: Contact, Email, Phone, Url, Message.
pub const REG_SUPPORT: &str = r"SOFTWARE\Policies\ClipSanitizer\Enterprise\Support";
pub const POLICY_FILE_NAME: &str = "policy.json";

/// Comma-separated base64 Ed25519 public keys embedded at build time (organisation-specific build).
pub const PINNED_KEYS: Option<&str> = option_env!("CLIPSAN_PINNED_KEYS");

#[derive(Clone, Debug, Default)]
pub struct MachineConfig {
    pub trusted_keys: Vec<TrustedKey>,
    /// Registry entries that were ignored (malformed key, name not matching the key id), as messages.
    pub rejected_keys: Vec<String>,
    /// True when keys come from the executable (registry keys ignored).
    pub pinned: bool,
    pub policy_path: PathBuf,
    pub floor: RevisionMark,
    /// When set, the signed policy's policy_id must equal this value.
    pub required_policy_id: Option<String>,
    /// Machine-level IT contact (fields that fail validation are dropped).
    pub support: Support,
    /// An administrator provisioned this computer for organisation management (trusted keys, the
    /// `Enrolled` marker, a revision floor, a required policy id or a custom policy path - all HKLM, or a
    /// pinned build). An enrolled agent never falls back to the built-in rules: without a valid policy it
    /// refuses to sanitize (fail closed). Only an administrator can un-enroll (deploy `-RemoveTrust`).
    pub enrolled: bool,
    /// HKLM `PolicyStudio` = 1: administrators may use the Policy Studio on this computer.
    pub policy_studio: bool,
}

/// Keep only the support fields that pass validation (a bad registry value must not break the agent).
pub fn sanitize_support(mut s: Support) -> Support {
    for (field, _) in s.problems() {
        match field {
            "contact" => s.contact.clear(),
            "email" => s.email.clear(),
            "phone" => s.phone.clear(),
            "url" => s.url.clear(),
            _ => s.message.clear(),
        }
    }
    s
}

/// Parse the build-time pinned key list.
pub fn pinned_keys(list: &str) -> (Vec<TrustedKey>, Vec<String>) {
    let mut keys = Vec::new();
    let mut rejected = Vec::new();
    for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match TrustedKey::from_base64(item) {
            Ok(k) => keys.push(k),
            Err(e) => rejected.push(format!("pinned key: {e}")),
        }
    }
    (keys, rejected)
}

/// Turn registry (name, data) pairs into trusted keys; the value name must equal the key id.
pub fn keys_from_entries(entries: &[(String, String)]) -> (Vec<TrustedKey>, Vec<String>) {
    let mut keys: Vec<TrustedKey> = Vec::new();
    let mut rejected = Vec::new();
    for (name, data) in entries {
        match TrustedKey::from_base64(data) {
            Ok(k) if k.key_id.eq_ignore_ascii_case(name.trim()) => {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
            Ok(k) => rejected.push(format!("TrustedKeys value '{name}' holds key {} (value name must be the key id)", k.key_id)),
            Err(e) => rejected.push(format!("TrustedKeys value '{name}': {e}")),
        }
    }
    (keys, rejected)
}

#[cfg(windows)]
mod reg {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY,
        REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    pub enum Data {
        Text(String),
        Number(u64),
    }

    pub fn open_hklm(path: &str) -> Option<Key> {
        let mut h: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut h) };
        (rc == ERROR_SUCCESS).then_some(Key(h))
    }

    fn decode(kind: u32, buf: &[u8]) -> Option<Data> {
        match kind {
            REG_SZ | REG_EXPAND_SZ => {
                let units: Vec<u16> = buf.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|u| *u != 0).collect();
                Some(Data::Text(String::from_utf16_lossy(&units)))
            }
            REG_DWORD if buf.len() >= 4 => Some(Data::Number(u32::from_le_bytes(buf[..4].try_into().ok()?) as u64)),
            REG_QWORD if buf.len() >= 8 => Some(Data::Number(u64::from_le_bytes(buf[..8].try_into().ok()?))),
            _ => None,
        }
    }

    impl Key {
        pub fn value(&self, name: &str) -> Option<Data> {
            let name = wide(name);
            let mut kind = 0u32;
            let mut size = 0u32;
            let rc = unsafe { RegQueryValueExW(self.0, name.as_ptr(), std::ptr::null(), &mut kind, std::ptr::null_mut(), &mut size) };
            if rc != ERROR_SUCCESS || size > 64 * 1024 {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            let rc = unsafe { RegQueryValueExW(self.0, name.as_ptr(), std::ptr::null(), &mut kind, buf.as_mut_ptr(), &mut size) };
            if rc != ERROR_SUCCESS {
                return None;
            }
            buf.truncate(size as usize);
            decode(kind, &buf)
        }

        /// All string values (name, data); bounded to 64 entries.
        pub fn string_values(&self) -> Vec<(String, String)> {
            let mut out = Vec::new();
            for index in 0..64u32 {
                let mut name = vec![0u16; 256];
                let mut name_len = name.len() as u32;
                let mut kind = 0u32;
                let mut data = vec![0u8; 4096];
                let mut data_len = data.len() as u32;
                let rc = unsafe {
                    RegEnumValueW(self.0, index, name.as_mut_ptr(), &mut name_len, std::ptr::null(), &mut kind,
                                  data.as_mut_ptr(), &mut data_len)
                };
                if rc != ERROR_SUCCESS {
                    break;
                }
                data.truncate(data_len as usize);
                if let Some(Data::Text(t)) = decode(kind, &data) {
                    out.push((String::from_utf16_lossy(&name[..name_len as usize]), t));
                }
            }
            out
        }
    }

    pub fn program_data() -> Option<std::path::PathBuf> {
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};
        let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut p) };
        if hr != 0 || p.is_null() {
            return None;
        }
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) });
        unsafe { CoTaskMemFree(p as *const _) };
        Some(std::path::PathBuf::from(s))
    }
}

/// Machine-wide Enterprise data folder (`C:\ProgramData\ClipSanitizer\Enterprise`), resolved through
/// the Windows known-folder API (not the user-controllable %ProgramData% variable).
pub fn enterprise_data_dir() -> PathBuf {
    #[cfg(windows)]
    let base = reg::program_data().unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    #[cfg(not(windows))]
    let base = PathBuf::from("/var/lib");
    base.join("ClipSanitizer").join("Enterprise")
}

/// Read the machine configuration. Never fails: missing pieces show up as empty keys / defaults and
/// are reported by the policy loader.
pub fn read_machine_config() -> MachineConfig {
    let mut cfg = MachineConfig { policy_path: enterprise_data_dir().join(POLICY_FILE_NAME), ..Default::default() };
    if let Some(list) = PINNED_KEYS.filter(|s| !s.trim().is_empty()) {
        let (k, r) = pinned_keys(list);
        cfg.trusted_keys = k;
        cfg.rejected_keys = r;
        cfg.pinned = true;
    }
    #[cfg(windows)]
    {
        if !cfg.pinned {
            if let Some(k) = reg::open_hklm(REG_TRUSTED_KEYS) {
                let (keys, rejected) = keys_from_entries(&k.string_values());
                cfg.trusted_keys = keys;
                cfg.rejected_keys = rejected;
            }
        }
        if let Some(k) = reg::open_hklm(REG_KEY) {
            if let Some(reg::Data::Text(p)) = k.value("PolicyPath") {
                if !p.trim().is_empty() {
                    cfg.policy_path = PathBuf::from(p.trim());
                }
            }
            let num = |name: &str| match k.value(name) {
                Some(reg::Data::Number(n)) => Some(n),
                Some(reg::Data::Text(t)) => t.trim().parse().ok(),
                None => None,
            };
            cfg.floor = RevisionMark {
                epoch: num("MinimumPolicyEpoch").unwrap_or(0).min(u32::MAX as u64) as u32,
                revision: num("MinimumPolicyRevision").unwrap_or(0),
            };
            if let Some(reg::Data::Text(id)) = k.value("RequiredPolicyId") {
                if !id.trim().is_empty() {
                    cfg.required_policy_id = Some(id.trim().to_string());
                }
            }
            let custom_path = matches!(k.value("PolicyPath"), Some(reg::Data::Text(p)) if !p.trim().is_empty());
            cfg.enrolled = num("Enrolled").unwrap_or(0) != 0 || custom_path;
            cfg.policy_studio = num("PolicyStudio").unwrap_or(0) == 1;
        }
        if let Some(k) = reg::open_hklm(REG_SUPPORT) {
            let text = |name: &str| match k.value(name) {
                Some(reg::Data::Text(t)) => t.trim().to_string(),
                _ => String::new(),
            };
            cfg.support = sanitize_support(Support {
                contact: text("Contact"),
                email: text("Email"),
                phone: text("Phone"),
                url: text("Url"),
                message: text("Message"),
            });
        }
    }
    cfg.enrolled = cfg.enrolled || has_management_anchor(&cfg);
    cfg
}

/// Any trust anchor (even a malformed one), revision floor or pinned policy id means an administrator set
/// this machine up for organisation management. Deployments made before the `Enrolled` marker existed
/// (0.3.0) are recognised this way.
pub fn has_management_anchor(cfg: &MachineConfig) -> bool {
    cfg.pinned || !cfg.trusted_keys.is_empty() || !cfg.rejected_keys.is_empty() || cfg.required_policy_id.is_some()
        || cfg.floor > RevisionMark::default()
}

/// True if the MSI registered the all-users sign-in entry (HKLM Run).
pub fn machine_autostart_registered() -> bool {
    #[cfg(windows)]
    {
        reg::open_hklm(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
            .and_then(|k| k.value("ClipSanitizer Enterprise"))
            .is_some()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// `ProductVersion` the MSI registered (HKLM\SOFTWARE\ClipSanitizer\Enterprise\Version).
pub fn installed_enterprise_version() -> Option<String> {
    #[cfg(windows)]
    {
        match reg::open_hklm(r"SOFTWARE\ClipSanitizer\Enterprise").and_then(|k| k.value("Version")) {
            Some(reg::Data::Text(v)) if !v.trim().is_empty() => Some(v.trim().to_string()),
            _ => None,
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// True if the Enterprise edition is installed on this machine (used by Personal to step aside).
pub fn enterprise_installed() -> bool {
    #[cfg(windows)]
    {
        reg::open_hklm(r"SOFTWARE\ClipSanitizer\Enterprise")
            .and_then(|k| k.value("InstallDir"))
            .is_some_and(|d| matches!(d, reg::Data::Text(p) if std::path::Path::new(p.trim()).is_dir()))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn registry_entries_must_be_named_by_key_id() {
        let k = TrustedKey::from_bytes(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes()).unwrap();
        let good = (k.key_id.clone(), k.public_base64());
        let wrong_name = ("someotherkey00000".to_string(), k.public_base64());
        let garbage = ("abc".to_string(), "not base64!".to_string());
        let (keys, rejected) = keys_from_entries(&[good.clone(), wrong_name, garbage, good]);
        assert_eq!(keys, vec![k]);
        assert_eq!(rejected.len(), 2);
    }

    #[test]
    fn pinned_list_parses() {
        let a = TrustedKey::from_bytes(SigningKey::from_bytes(&[1; 32]).verifying_key().as_bytes()).unwrap();
        let b = TrustedKey::from_bytes(SigningKey::from_bytes(&[2; 32]).verifying_key().as_bytes()).unwrap();
        let (keys, rejected) = pinned_keys(&format!("{}, {} ,bogus", a.public_base64(), b.public_base64()));
        assert_eq!(keys, vec![a, b]);
        assert_eq!(rejected.len(), 1);
    }

    #[test]
    fn any_management_anchor_means_enrolled() {
        assert!(!has_management_anchor(&MachineConfig::default()), "a bare install is not enrolled");
        let k = TrustedKey::from_bytes(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes()).unwrap();
        for cfg in [
            MachineConfig { trusted_keys: vec![k], ..Default::default() },
            MachineConfig { rejected_keys: vec!["bad entry".into()], ..Default::default() },
            MachineConfig { required_policy_id: Some("contoso".into()), ..Default::default() },
            MachineConfig { floor: RevisionMark { epoch: 0, revision: 3 }, ..Default::default() },
            MachineConfig { pinned: true, ..Default::default() },
        ] {
            assert!(has_management_anchor(&cfg), "{cfg:?}");
        }
    }

    #[test]
    fn invalid_support_fields_are_dropped_individually() {
        let s = sanitize_support(Support {
            contact: "IT Service Desk".into(),
            email: "not an address".into(),
            phone: "+1 555 0100".into(),
            url: "javascript:alert(1)".into(),
            message: "line one\nline two".into(),
        });
        assert_eq!(s, Support { contact: "IT Service Desk".into(), phone: "+1 555 0100".into(), ..Default::default() });
    }

    #[test]
    fn data_dir_is_machine_wide() {
        let d = enterprise_data_dir();
        assert!(d.ends_with(r"ClipSanitizer\Enterprise") || d.ends_with("ClipSanitizer/Enterprise"));
    }
}
