//! Enterprise security audit events: a small bounded local log plus the Windows Application event log
//! (source "ClipSanitizer Enterprise", registered by the MSI).
//!
//! Events carry ids, versions, policy names/revisions, key ids and error categories ONLY - never
//! clipboard contents, sanitized text, secrets or policy rule expressions.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

/// Rotate at 256 KiB, keeping one previous file: at most ~512 KiB on disk per user.
const MAX_LOG_BYTES: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warning,
    Error,
}

/// Event ids (1-1000 so the EventCreate.exe message table renders them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    AppStarted = 100,
    VersionChanged = 101,
    PolicyLoaded = 110,
    PolicyUpdated = 111,
    PolicyUpdateRejected = 112,
    PolicyMissing = 120,
    SignatureInvalid = 121,
    PolicyValidationFailed = 122,
    RevisionRejected = 123,
    UnsupportedSchema = 124,
    PolicyNotUsable = 125,
    PolicyExpiredAtRuntime = 126,
    /// No valid organisation policy: the compiled-in baseline rules are enforced.
    BuiltinProtectionActive = 127,
    /// Enrolled (managed) computer without a valid organisation policy: sanitizing disabled (fail closed).
    ManagedPolicyUnavailable = 128,
    EngineInitFailed = 130,
    ConfigurationConflict = 140,
    ManagedSettingDenied = 150,
    SanitizeRefused = 160,
}

pub struct Audit {
    path: Option<PathBuf>,
    lock: Mutex<()>,
}

impl Audit {
    pub fn new(dir: Option<PathBuf>) -> Self {
        let path = dir.map(|d| {
            let _ = std::fs::create_dir_all(&d);
            d.join("audit.log")
        });
        Audit { path, lock: Mutex::new(()) }
    }

    pub fn path(&self) -> Option<&PathBuf> {
        self.path.as_ref()
    }

    pub fn log(&self, level: Level, event: Event, message: &str) {
        // One line, no control characters (log injection).
        let msg: String = message.chars().map(|c| if c.is_control() { ' ' } else { c }).take(600).collect();
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(path) = &self.path {
            if std::fs::metadata(path).map(|m| m.len() > MAX_LOG_BYTES).unwrap_or(false) {
                let _ = std::fs::rename(path, path.with_extension("1.log"));
            }
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{} {:?} {} {:?} {msg}", timestamp(), level, event as u32, event);
            }
        }
        report_event(level, event as u32, &format!("{:?}: {msg}", event));
    }
}

fn timestamp() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    format_utc(secs)
}

/// Unix seconds -> `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(all(windows, not(test)))]
fn report_event(level: Level, id: u32, message: &str) {
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
        EVENTLOG_WARNING_TYPE,
    };
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let source = wide("ClipSanitizer Enterprise");
    let text = wide(message);
    unsafe {
        let h = RegisterEventSourceW(std::ptr::null(), source.as_ptr());
        if h.is_null() {
            return;
        }
        let kind = match level {
            Level::Info => EVENTLOG_INFORMATION_TYPE,
            Level::Warning => EVENTLOG_WARNING_TYPE,
            Level::Error => EVENTLOG_ERROR_TYPE,
        };
        let strings = [text.as_ptr()];
        ReportEventW(h, kind, 0, id, std::ptr::null_mut(), 1, 0, strings.as_ptr(), std::ptr::null());
        DeregisterEventSource(h);
    }
}

/// Tests (and non-Windows builds) never write to the real event log.
#[cfg(any(not(windows), test))]
fn report_event(_level: Level, _id: u32, _message: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_formatting() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_796_083_200), "2026-12-01T00:00:00Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn log_is_bounded_and_single_line() {
        let dir = std::env::temp_dir().join(format!("clipsan-audit-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = Audit::new(Some(dir.clone()));
        for _ in 0..8000 {
            a.log(Level::Info, Event::PolicyLoaded, "policy loaded\nwith newline");
        }
        let main = std::fs::metadata(dir.join("audit.log")).unwrap().len();
        let old = std::fs::metadata(dir.join("audit.1.log")).unwrap().len();
        assert!(main <= MAX_LOG_BYTES + 1024 && old <= MAX_LOG_BYTES + 1024, "{main} {old}");
        let text = std::fs::read_to_string(dir.join("audit.log")).unwrap();
        assert!(text.lines().all(|l| l.contains("PolicyLoaded policy loaded with newline")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
