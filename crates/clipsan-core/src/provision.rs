//! Script-free deployment: an organisation MSI that provisions the computer while it installs.
//!
//! The Policy Studio (or `clipsan-policy build-msi`) copies the standard Enterprise MSI and adds two
//! properties: `CS_PROVISION` (base64 JSON: the signed policy envelope + the trusted public key) and
//! `CS_PROVISION_SHA256`. The MSI then runs `clipsan-policy provision` as a deferred custom action (SYSTEM):
//! it re-reads `CS_PROVISION` from the installing package, checks it against the SHA-256 captured when the
//! installation started (so swapping the .msi file mid-install changes nothing), verifies the policy
//! signature, revision and policy id, and only then writes the trust key, enrollment marker, revision floor,
//! support contact and policy file. No PowerShell runs at any point, so an `AllSigned` execution policy
//! does not matter, and the whole deployment is one .msi file.
//!
//! The new MSI gets a new ProductCode and PackageCode (same version): Windows Installer treats it as an
//! in-place upgrade of any earlier Enterprise package (the template allows same-version upgrades).

use crate::policy::{self, LoadContext, RevisionMark};
use crate::signing::TrustedKey;
use crate::trust;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const PROP_DATA: &str = "CS_PROVISION";
pub const PROP_SHA256: &str = "CS_PROVISION_SHA256";
/// Windows command lines and MSI property handling stay comfortable below this.
pub const MAX_BUNDLE_CHARS: usize = 1_000_000;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub format: u32,
    /// The signed policy file (envelope JSON), exactly as `clipsan-policy sign` / the Studio wrote it.
    pub policy: String,
    /// Base64 Ed25519 public key that computers will trust.
    pub public_key: String,
}

impl Bundle {
    pub fn encode(&self) -> String {
        B64.encode(serde_json::to_vec(self).expect("bundle serializes"))
    }

    pub fn decode(text: &str) -> Result<Bundle, String> {
        let bytes = B64.decode(text.trim()).map_err(|e| format!("provisioning data is not base64: {e}"))?;
        let b: Bundle = serde_json::from_slice(&bytes).map_err(|e| format!("provisioning data is not valid: {e}"))?;
        if b.format != 1 {
            return Err(format!("provisioning data format {} is not supported", b.format));
        }
        Ok(b)
    }
}

pub fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Verify a bundle the way an agent will load it: signature by the bundled key (or an already trusted key),
/// schema, rules, validity, agent version. Returns the loaded policy and the key.
pub fn verify_bundle(b: &Bundle, machine: &trust::MachineConfig, agent_version: &str, now: i64)
    -> Result<(policy::LoadedPolicy, TrustedKey), String> {
    let key = TrustedKey::from_base64(&b.public_key).map_err(|e| format!("bundled public key: {e}"))?;
    if machine.pinned && !machine.trusted_keys.contains(&key) {
        return Err(format!("this build only trusts its pinned keys; key {} is not one of them", key.key_id));
    }
    let mut keys = machine.trusted_keys.clone();
    if !keys.contains(&key) {
        keys.push(key.clone());
    }
    let ctx = LoadContext {
        agent_version,
        now_unix: now,
        recorded: None,
        machine_floor: machine.floor,
        required_policy_id: machine.required_policy_id.as_deref(),
    };
    let loaded = policy::load_signed(b.policy.as_bytes(), &keys, &ctx, policy::reference_engine()).map_err(|e| e.message)?;
    if loaded.key_id != key.key_id {
        return Err(format!("the policy is signed by key {}, not by the bundled key {}", loaded.key_id, key.key_id));
    }
    Ok((loaded, key))
}

// ----------------------------------------------------------------------------- Windows implementation

#[cfg(windows)]
pub use win::{build_msi, create_package, msi_property, provision_from_msi};

#[cfg(windows)]
mod win {
    use super::*;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, FILETIME};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, RemoveDirectoryW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
        MsiCloseHandle, MsiCreateRecord, MsiDatabaseCommit, MsiDatabaseOpenViewW, MsiGetSummaryInformationW, MsiOpenDatabaseW,
        MsiRecordGetStringW, MsiRecordSetStringW, MsiSummaryInfoPersist, MsiSummaryInfoSetPropertyW, MsiViewExecute, MsiViewFetch,
        MSIDBOPEN_READONLY, MSIDBOPEN_TRANSACT,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY,
        REG_DWORD, REG_QWORD, REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wpath(p: &Path) -> Vec<u16> {
        wide(&p.display().to_string())
    }

    struct Handle(u32);
    impl Drop for Handle {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe { MsiCloseHandle(self.0) };
            }
        }
    }

    fn open_db(path: &Path, mode: windows_sys::core::PCWSTR) -> Result<Handle, String> {
        let mut db = 0u32;
        // SAFETY: NUL-terminated path; the handle is owned by `Handle`.
        let rc = unsafe { MsiOpenDatabaseW(wpath(path).as_ptr(), mode, &mut db) };
        if rc != 0 {
            return Err(format!("{} is not a readable Windows Installer package (error {rc})", path.display()));
        }
        Ok(Handle(db))
    }

    fn run(db: &Handle, sql: &str, params: &[&str]) -> Result<Handle, String> {
        let mut view = 0u32;
        // SAFETY: plain msi.dll calls on handles owned here.
        unsafe {
            if MsiDatabaseOpenViewW(db.0, wide(sql).as_ptr(), &mut view) != 0 {
                return Err(format!("MSI query failed: {sql}"));
            }
            let view = Handle(view);
            let rec = Handle(if params.is_empty() { 0 } else { MsiCreateRecord(params.len() as u32) });
            for (i, p) in params.iter().enumerate() {
                MsiRecordSetStringW(rec.0, (i + 1) as u32, wide(p).as_ptr());
            }
            let rc = MsiViewExecute(view.0, rec.0);
            if rc != 0 {
                return Err(format!("MSI query failed (error {rc}): {sql}"));
            }
            Ok(view)
        }
    }

    /// Read one Property-table value from an MSI file.
    pub fn msi_property(path: &Path, name: &str) -> Result<Option<String>, String> {
        let db = open_db(path, MSIDBOPEN_READONLY)?;
        let view = run(&db, "SELECT `Value` FROM `Property` WHERE `Property` = ?", &[name])?;
        let mut rec = 0u32;
        // SAFETY: as above; the buffer is sized from the length msi.dll reports.
        unsafe {
            if MsiViewFetch(view.0, &mut rec) != 0 {
                return Ok(None);
            }
            let rec = Handle(rec);
            let mut len = 0u32;
            let mut empty = [0u16; 1];
            MsiRecordGetStringW(rec.0, 1, empty.as_mut_ptr(), &mut len);
            let mut buf = vec![0u16; len as usize + 1];
            let mut cap = buf.len() as u32;
            if MsiRecordGetStringW(rec.0, 1, buf.as_mut_ptr(), &mut cap) != 0 {
                return Err(format!("cannot read property {name}"));
            }
            Ok(Some(String::from_utf16_lossy(&buf[..cap as usize])))
        }
    }

    fn new_guid() -> String {
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).expect("OS random generator");
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        let h = hex::encode_upper(b);
        format!("{{{}-{}-{}-{}-{}}}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
    }

    /// Copy `src` (the standard Enterprise MSI) to `dst` with the provisioning bundle embedded, a new
    /// ProductCode / PackageCode, and Restart Manager disabled (users' running apps are never closed).
    pub fn build_msi(src: &Path, dst: &Path, bundle: &Bundle) -> Result<(), String> {
        let data = bundle.encode();
        if data.len() > MAX_BUNDLE_CHARS {
            return Err("the policy is too large to embed in an MSI".into());
        }
        let tmp = dst.with_extension("msi.tmp");
        std::fs::copy(src, &tmp).map_err(|e| format!("Cannot copy {}: {e}", src.display()))?;
        let result = (|| {
            let db = open_db(&tmp, MSIDBOPEN_TRANSACT)?;
            for (name, value) in [
                (PROP_DATA, data.clone()),
                (PROP_SHA256, sha256_hex(&data)),
                ("MSIRESTARTMANAGERCONTROL", "Disable".to_string()),
                ("ProductCode", new_guid()),
            ] {
                run(&db, "DELETE FROM `Property` WHERE `Property` = ?", &[name])?;
                run(&db, "INSERT INTO `Property` (`Property`, `Value`) VALUES (?, ?)", &[name, &value])?;
            }
            // SAFETY: summary-information handle owned by `Handle`; PID 9 = PackageCode, VT_LPSTR = 30.
            unsafe {
                let mut si = 0u32;
                if MsiGetSummaryInformationW(db.0, std::ptr::null(), 1, &mut si) != 0 {
                    return Err("cannot open the MSI summary information".to_string());
                }
                let si = Handle(si);
                let code = wide(&new_guid());
                if MsiSummaryInfoSetPropertyW(si.0, 9, 30, 0, std::ptr::null_mut::<FILETIME>(), code.as_ptr()) != 0
                    || MsiSummaryInfoPersist(si.0) != 0 {
                    return Err("cannot set the MSI package code".to_string());
                }
            }
            // SAFETY: committing the transaction on our own database handle.
            if unsafe { MsiDatabaseCommit(db.0) } != 0 {
                return Err("cannot save the MSI".to_string());
            }
            Ok(())
        })();
        match result {
            Ok(()) => std::fs::rename(&tmp, dst).map_err(|e| format!("Cannot write {}: {e}", dst.display())),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    /// A minimal, valid MSI database holding only a Property table (tests and tooling; not installable).
    pub fn create_package(path: &Path, props: &[(&str, &str)]) -> Result<(), String> {
        const MSIDBOPEN_CREATE: windows_sys::core::PCWSTR = 3 as _;
        let db = open_db(path, MSIDBOPEN_CREATE)?;
        run(&db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)", &[])?;
        for (name, value) in props {
            run(&db, "INSERT INTO `Property` (`Property`, `Value`) VALUES (?, ?)", &[name, value])?;
        }
        // SAFETY: committing our own database handle.
        if unsafe { MsiDatabaseCommit(db.0) } != 0 {
            return Err("cannot save the MSI".into());
        }
        Ok(())
    }

    // ---- registry (HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise, writable only by administrators)

    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn create_key(path: &str) -> Result<Key, String> {
        let mut h: HKEY = std::ptr::null_mut();
        // SAFETY: NUL-terminated strings; the key is closed by `Key`. Never deletes existing values.
        let rc = unsafe {
            RegCreateKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, std::ptr::null(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
                            std::ptr::null(), &mut h, std::ptr::null_mut())
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot open HKLM\\{path} for writing (error {rc}); run as administrator / SYSTEM"));
        }
        Ok(Key(h))
    }

    impl Key {
        fn set(&self, name: &str, kind: u32, data: &[u8]) -> Result<(), String> {
            // SAFETY: data outlives the call.
            let rc = unsafe { RegSetValueExW(self.0, wide(name).as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) };
            if rc != ERROR_SUCCESS {
                return Err(format!("cannot write registry value {name} (error {rc})"));
            }
            Ok(())
        }
        fn set_text(&self, name: &str, value: &str) -> Result<(), String> {
            let bytes: Vec<u8> = wide(value).iter().flat_map(|u| u.to_le_bytes()).collect();
            self.set(name, REG_SZ, &bytes)
        }
        fn set_dword(&self, name: &str, value: u32) -> Result<(), String> {
            self.set(name, REG_DWORD, &value.to_le_bytes())
        }
        fn set_qword(&self, name: &str, value: u64) -> Result<(), String> {
            self.set(name, REG_QWORD, &value.to_le_bytes())
        }
        fn delete(&self, name: &str) {
            unsafe { RegDeleteValueW(self.0, wide(name).as_ptr()) };
        }
    }

    // ---- policy folder

    /// Owner of `path` is SYSTEM or Administrators?
    fn trusted_owner(path: &Path) -> Result<bool, String> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: the descriptor returned by Windows is freed with LocalFree; `owner` points into it.
        unsafe {
            let rc = GetNamedSecurityInfoW(wpath(path).as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner,
                                           std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd);
            if rc != 0 {
                return Err(format!("cannot read the owner of {} (error {rc})", path.display()));
            }
            let ok = IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0;
            LocalFree(sd.cast());
            Ok(ok)
        }
    }

    /// Owner Administrators; protected DACL: SYSTEM + Administrators full control, Users read (inherited).
    fn protect(path: &Path) -> Result<(), String> {
        let sddl = wide("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)");
        // SAFETY: as above; owner and DACL point into `sd`, freed after the call.
        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, std::ptr::null_mut()) == 0 {
                return Err("cannot build the folder permissions".into());
            }
            let (mut owner, mut defaulted, mut present) = (std::ptr::null_mut(), 0, 0);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted);
            GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
            let rc = SetNamedSecurityInfoW(wpath(path).as_ptr(), SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                owner, std::ptr::null_mut(), dacl, std::ptr::null());
            LocalFree(sd.cast());
            if rc != 0 {
                return Err(format!("cannot set permissions on {} (error {rc})", path.display()));
            }
        }
        Ok(())
    }

    /// Make `path` a real folder owned by SYSTEM / Administrators with the protected ACL. A link is removed
    /// (only the link, never its target); a folder someone else owns is moved aside, never adopted.
    fn trusted_folder(path: &Path, log: &mut Vec<String>) -> Result<(), String> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            use std::os::windows::fs::MetadataExt;
            const REPARSE: u32 = 0x400;
            if meta.file_attributes() & REPARSE != 0 {
                // SAFETY: removes the directory entry of the link itself.
                if unsafe { RemoveDirectoryW(wpath(path).as_ptr()) } == 0 {
                    return Err(format!("{} is a link and could not be removed", path.display()));
                }
                log.push(format!("removed link {}", path.display()));
            } else if !trusted_owner(path)? {
                let aside = PathBuf::from(format!("{}.untrusted-{}", path.display(), &new_guid()[1..9]));
                std::fs::rename(path, &aside).map_err(|e| format!("cannot move untrusted {} aside: {e}", path.display()))?;
                log.push(format!("moved untrusted {} to {}", path.display(), aside.display()));
            }
        }
        if !path.is_dir() {
            std::fs::create_dir(path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        }
        protect(path)
    }

    /// The MSI custom action: provision this computer from the installing package.
    pub fn provision_from_msi(msi: &Path, expected_sha256: &str, agent_version: &str) -> Result<String, String> {
        let data = msi_property(msi, PROP_DATA)?.ok_or("the package contains no provisioning data")?;
        if !sha256_hex(&data).eq_ignore_ascii_case(expected_sha256.trim()) {
            return Err("provisioning data does not match the package that was started (file replaced during installation?)".into());
        }
        let bundle = Bundle::decode(&data)?;
        let machine = trust::read_machine_config();
        let (loaded, key) = verify_bundle(&bundle, &machine, agent_version, policy::now_unix())?;
        let p = &loaded.policy;
        let mut log = Vec::new();

        // Never go back: an older revision than the policy already on this computer is refused.
        let target = machine.policy_path.clone();
        if let Ok(existing) = std::fs::read(&target) {
            let keys: Vec<TrustedKey> = machine.trusted_keys.iter().cloned().chain(std::iter::once(key.clone())).collect();
            let ctx = LoadContext { agent_version, now_unix: policy::now_unix(), recorded: None,
                                    machine_floor: RevisionMark::default(), required_policy_id: None };
            if let Ok(cur) = policy::load_signed(&existing, &keys, &ctx, policy::reference_engine()) {
                if cur.policy.policy_id == p.policy_id && cur.mark > loaded.mark {
                    return Err(format!("this computer already has revision {}.{} of '{}'; refusing older revision {}.{}",
                        cur.mark.epoch, cur.mark.revision, p.policy_id, loaded.mark.epoch, loaded.mark.revision));
                }
            }
        }

        // 1. trust + enrollment (before the file, so agents accept it the moment it appears)
        let base = create_key(trust::REG_KEY)?;
        create_key(trust::REG_TRUSTED_KEYS)?.set_text(&key.key_id, &key.public_base64())?;
        base.set_dword("Enrolled", 1)?;
        base.set_text("RequiredPolicyId", &p.policy_id)?;
        if p.support.is_empty() {
            log.push("policy has no support contact (existing values kept)".into());
        } else {
            let s = create_key(trust::REG_SUPPORT)?;
            for (name, value) in [("Contact", &p.support.contact), ("Email", &p.support.email), ("Phone", &p.support.phone),
                                  ("Url", &p.support.url), ("Message", &p.support.message)] {
                if value.is_empty() { s.delete(name) } else { s.set_text(name, value)? }
            }
        }

        // 2. policy file in a trusted folder, replaced atomically
        let dir = target.parent().ok_or("invalid policy path")?.to_path_buf();
        if let Some(root) = dir.parent().filter(|r| r.file_name().is_some_and(|n| n == "ClipSanitizer")) {
            trusted_folder(root, &mut log)?;
        }
        trusted_folder(&dir, &mut log)?;
        let staged = dir.join(".policy.json.staged");
        std::fs::write(&staged, bundle.policy.as_bytes()).map_err(|e| format!("cannot write {}: {e}", staged.display()))?;
        // SAFETY: NUL-terminated paths.
        if unsafe { MoveFileExW(wpath(&staged).as_ptr(), wpath(&target).as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) } == 0 {
            let _ = std::fs::remove_file(&staged);
            return Err(format!("cannot activate {}: {}", target.display(), std::io::Error::last_os_error()));
        }

        // 3. rollback floor = this revision (raised, never lowered)
        let floor = machine.floor.max(loaded.mark);
        base.set_dword("MinimumPolicyEpoch", floor.epoch)?;
        base.set_qword("MinimumPolicyRevision", floor.revision)?;

        log.insert(0, format!("policy '{}' ({}) revision {}.{} active, signed by trusted key {}",
                              p.name, p.policy_id, loaded.mark.epoch, loaded.mark.revision, key.key_id));
        Ok(log.join("; "))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn organisation_msi_carries_the_bundle_and_new_codes() {
            let d = std::env::temp_dir().join(format!("clipsan-msi-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            let (src, dst) = (d.join("base.msi"), d.join("org.msi"));
            create_package(&src, &[("ProductVersion", "0.3.1"), ("ProductCode", "{11111111-1111-4111-8111-111111111111}")]).unwrap();
            let b = Bundle { format: 1, policy: "{\"x\":1}".into(), public_key: "AAAA".into() };
            build_msi(&src, &dst, &b).unwrap();
            let data = msi_property(&dst, PROP_DATA).unwrap().unwrap();
            assert_eq!(Bundle::decode(&data).unwrap(), b);
            assert_eq!(msi_property(&dst, PROP_SHA256).unwrap().unwrap(), sha256_hex(&data));
            assert_eq!(msi_property(&dst, "ProductVersion").unwrap().as_deref(), Some("0.3.1"));
            assert_ne!(msi_property(&dst, "ProductCode").unwrap().as_deref(), Some("{11111111-1111-4111-8111-111111111111}"));
            assert_eq!(msi_property(&dst, "MSIRESTARTMANAGERCONTROL").unwrap().as_deref(), Some("Disable"));
            // The source is untouched, and a second build replaces the property instead of duplicating it.
            assert!(msi_property(&src, PROP_DATA).unwrap().is_none());
            build_msi(&dst.clone(), &d.join("again.msi"), &b).unwrap();
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn guids_are_well_formed_and_unique() {
            let (a, b) = (new_guid(), new_guid());
            assert_ne!(a, b);
            assert_eq!(a.len(), 38);
            assert!(a.starts_with('{') && a.ends_with('}') && a.chars().nth(15) == Some('4'));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing;
    use ed25519_dalek::SigningKey;

    fn bundle(seed: u8, revision: u64) -> (Bundle, TrustedKey) {
        let k = SigningKey::from_bytes(&[seed; 32]);
        let t = TrustedKey::from_bytes(k.verifying_key().as_bytes()).unwrap();
        let mut p = policy::builtin_baseline();
        p.policy_id = "contoso-policy".into();
        p.organization = "Contoso".into();
        p.revision = revision;
        p.min_agent_version = Some("0.3.1".into());
        let env = signing::sign(&serde_json::to_vec_pretty(&p).unwrap(), &k);
        (Bundle { format: 1, policy: env, public_key: t.public_base64() }, t)
    }

    #[test]
    fn bundle_round_trips_and_is_hashed() {
        let (b, _) = bundle(1, 1);
        let text = b.encode();
        assert!(text.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)), "MSI-safe characters only");
        assert_eq!(Bundle::decode(&text).unwrap(), b);
        assert_eq!(sha256_hex(&text).len(), 64);
        assert!(Bundle::decode("not base64!").is_err());
    }

    #[test]
    fn verification_needs_the_bundled_key_and_respects_the_machine() {
        let (b, key) = bundle(2, 3);
        let machine = trust::MachineConfig::default();
        let (loaded, k) = verify_bundle(&b, &machine, "0.3.1", policy::now_unix()).unwrap();
        assert_eq!((loaded.policy.revision, k), (3, key));
        // Signed by another key than the one bundled: refused.
        let (other, _) = bundle(3, 3);
        let mixed = Bundle { public_key: b.public_key.clone(), ..other };
        assert!(verify_bundle(&mixed, &machine, "0.3.1", policy::now_unix()).is_err());
        // Below the machine floor: refused (rollback).
        let floor = trust::MachineConfig { floor: RevisionMark { epoch: 0, revision: 9 }, ..Default::default() };
        assert!(verify_bundle(&b, &floor, "0.3.1", policy::now_unix()).err().unwrap().contains("minimum revision"));
        // Machine pinned to another policy lineage: refused.
        let pinned = trust::MachineConfig { required_policy_id: Some("other".into()), ..Default::default() };
        assert!(verify_bundle(&b, &pinned, "0.3.1", policy::now_unix()).is_err());
        // Too old an agent for the policy: refused.
        assert!(verify_bundle(&b, &machine, "0.3.0", policy::now_unix()).is_err());
    }
}
