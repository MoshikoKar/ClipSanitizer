//! Is the policy location protected from the user the agent runs as?
//!
//! The signature proves who wrote a policy, not which policy is in place: a user who can write, replace
//! or rename the policy file or its folder can swap in another organisation-signed policy, roll back to
//! the machine floor, or delete it. That happens when the folder was pre-created by the user before the
//! installer ran (owners keep the right to change the ACL) or is a junction. The agent therefore asks
//! Windows (AccessCheck with its own token) what this user may do with the file, its folder and the
//! folder's parent, and refuses the policy when any of them is modifiable or a reparse point.
//! An elevated agent is not checked: local administrators are outside the threat model.

use std::path::Path;

// Specific rights (winnt.h). Directory meanings in comments.
const FILE_WRITE_DATA: u32 = 0x2; // add file
const FILE_APPEND_DATA: u32 = 0x4; // add subdirectory
const FILE_DELETE_CHILD: u32 = 0x40;
const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;

/// Rights that let a user change what the agent loads, per level.
pub const FILE_FORBIDDEN: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER;
pub const DIR_FORBIDDEN: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;
/// The parent (`C:\ProgramData\ClipSanitizer`) inherits "create files / folders" for Users from
/// ProgramData, which cannot touch the policy folder. Renaming or deleting it, or changing its ACL, can.
pub const PARENT_FORBIDDEN: u32 = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;

fn describe(mask: u32) -> String {
    let names = [(FILE_WRITE_DATA, "write/add files"), (FILE_APPEND_DATA, "append/add folders"), (FILE_DELETE_CHILD, "delete children"),
                 (DELETE, "delete/rename"), (WRITE_DAC, "change permissions"), (WRITE_OWNER, "take ownership")];
    names.iter().filter(|(b, _)| mask & b != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(", ")
}

/// Ok when the policy file (if present), its folder and the folder's parent are neither reparse points
/// nor modifiable by the current user.
pub fn check_policy_location(policy_file: &Path) -> Result<(), String> {
    // Local end-to-end test builds only (a non-admin test cannot create an admin-only folder).
    // build.ps1 refuses to package a release with this set.
    if option_env!("CLIPSAN_E2E_ALLOW_USER_WRITABLE_POLICY").is_some() || imp::is_elevated() {
        return Ok(());
    }
    let dir = policy_file.parent().ok_or("policy path has no folder")?;
    if !dir.exists() {
        return Ok(()); // nothing deployed yet: reported as a missing policy
    }
    let mut levels = vec![(dir, DIR_FORBIDDEN, "policy folder")];
    if let Some(parent) = dir.parent().filter(|p| p.parent().is_some()) {
        levels.push((parent, PARENT_FORBIDDEN, "parent folder"));
    }
    if policy_file.exists() {
        levels.insert(0, (policy_file, FILE_FORBIDDEN, "policy file"));
    }
    for (path, forbidden, what) in levels {
        if imp::is_reparse_point(path)? {
            return Err(format!("the {what} {} is a junction or symbolic link; the policy is not trusted. An administrator must \
                                recreate it (Deploy-ClipSanitizerEnterprise.ps1 -Action SetPolicy)", path.display()));
        }
        let granted = imp::granted_access(path)?;
        if granted & forbidden != 0 {
            return Err(format!("the {what} {} can be modified by this user ({}); the policy is not trusted. An administrator must \
                                reset its owner and permissions (Deploy-ClipSanitizerEnterprise.ps1 -Action SetPolicy)",
                               path.display(), describe(granted & forbidden)));
        }
    }
    Ok(())
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        AccessCheck, DuplicateToken, GetTokenInformation, SecurityImpersonation, TokenElevation, DACL_SECURITY_INFORMATION,
        GENERIC_MAPPING, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain([0]).collect()
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn process_token(access: u32) -> Option<Handle> {
        let mut h: HANDLE = std::ptr::null_mut();
        (unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut h) } != 0).then_some(Handle(h))
    }

    pub fn is_elevated() -> bool {
        let Some(token) = process_token(TOKEN_QUERY) else { return false };
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = unsafe {
            GetTokenInformation(token.0, TokenElevation, &mut e as *mut _ as *mut c_void, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len)
        };
        ok != 0 && e.TokenIsElevated != 0
    }

    pub fn is_reparse_point(path: &Path) -> Result<bool, String> {
        let attrs = unsafe { GetFileAttributesW(wide(path).as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(format!("cannot read the attributes of {}: {}", path.display(), std::io::Error::last_os_error()));
        }
        Ok(attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }

    /// The access rights this process's user holds on `path` (owner rights included).
    pub fn granted_access(path: &Path) -> Result<u32, String> {
        let mut sd: *mut c_void = std::ptr::null_mut();
        let err = unsafe {
            GetNamedSecurityInfoW(wide(path).as_ptr(), SE_FILE_OBJECT,
                                  OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                  std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd)
        };
        if err != ERROR_SUCCESS {
            return Err(format!("cannot read the permissions of {}: {}", path.display(), std::io::Error::from_raw_os_error(err as i32)));
        }
        struct Sd(*mut c_void);
        impl Drop for Sd {
            fn drop(&mut self) {
                unsafe { LocalFree(self.0) };
            }
        }
        let sd = Sd(sd);
        let token = process_token(TOKEN_QUERY | TOKEN_DUPLICATE).ok_or("cannot open the process token")?;
        let mut imp: HANDLE = std::ptr::null_mut();
        if unsafe { DuplicateToken(token.0, SecurityImpersonation, &mut imp) } == 0 {
            return Err(format!("cannot duplicate the process token: {}", std::io::Error::last_os_error()));
        }
        let imp = Handle(imp);
        let mapping = GENERIC_MAPPING { GenericRead: 0x0012_0089, GenericWrite: 0x0012_0116, GenericExecute: 0x0012_00A0, GenericAll: 0x001F_01FF };
        let mut privileges = [0u8; 256];
        let mut privileges_len = privileges.len() as u32;
        let (mut granted, mut status) = (0u32, 0i32);
        let ok = unsafe {
            AccessCheck(sd.0, imp.0, MAXIMUM_ALLOWED, &mapping, privileges.as_mut_ptr() as *mut _, &mut privileges_len, &mut granted, &mut status)
        };
        if ok == 0 {
            return Err(format!("cannot evaluate the permissions of {}: {}", path.display(), std::io::Error::last_os_error()));
        }
        Ok(if status != 0 { granted } else { 0 })
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;
    pub fn is_elevated() -> bool {
        true // not a supported platform for the agent; never block tests elsewhere
    }
    pub fn is_reparse_point(_: &Path) -> Result<bool, String> {
        Ok(false)
    }
    pub fn granted_access(_: &Path) -> Result<u32, String> {
        Ok(0)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("clipsan-location-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("Enterprise")).unwrap();
        d
    }

    #[test]
    fn a_user_writable_folder_is_refused() {
        if imp::is_elevated() {
            return; // elevated test runs are not checked by design
        }
        let d = scratch("writable");
        let f = d.join("Enterprise").join("policy.json");
        std::fs::write(&f, b"{}").unwrap();
        let e = check_policy_location(&f).unwrap_err();
        assert!(e.contains("can be modified by this user"), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_junction_is_refused() {
        if imp::is_elevated() {
            return;
        }
        let d = scratch("junction");
        let target = d.join("Enterprise");
        let link = d.join("Link");
        let ok = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&link).arg(&target)
            .output().map(|o| o.status.success()).unwrap_or(false);
        if ok {
            let e = check_policy_location(&link.join("policy.json")).unwrap_err();
            assert!(e.contains("junction"), "{e}");
            std::fs::remove_dir(&link).unwrap(); // removes the junction only
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_system_protected_location_is_accepted() {
        // drivers\etc\hosts: read-only for users, folder and parent not modifiable by them.
        let windir = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
        let hosts = windir.join(r"System32\drivers\etc\hosts");
        if hosts.exists() {
            assert_eq!(check_policy_location(&hosts), Ok(()));
        }
    }
}
