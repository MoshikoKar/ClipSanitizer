//! The hotkey flow's clipboard decisions, separated from Win32 so the fail-closed rules are testable.
//!
//! Rules (Enterprise, `clear_on_failure`):
//! - A missing, invalid or expired policy is refused BEFORE Ctrl+C: nothing is copied and whatever the
//!   user had on the clipboard stays untouched.
//! - If sanitizing fails AFTER this flow copied the selection, the copied text is removed, so the
//!   unsanitized selection never stays on the clipboard. Only text is removed (plain, HTML or RTF): a copy that produced no
//!   text (files, an image) is left alone, because nothing textual was exposed.
//! - When nothing was copied (no selection, or the tray action), the existing clipboard is the user's
//!   own content and is never cleared.

use clipsan_core::engine::SanitizeResult;

/// Clipboard and keyboard side effects of the flow.
pub trait ClipboardIo {
    /// Send Ctrl+C to the foreground app; true if the clipboard changed.
    fn copy_selection(&mut self) -> bool;
    fn read_text(&mut self) -> Result<String, String>;
    fn write_text(&mut self, text: &str) -> Result<(), String>;
    fn has_text(&mut self) -> bool;
    /// Empty the clipboard; false if that failed.
    fn clear(&mut self) -> bool;
}

/// Edition behaviour, as closures over the app state.
pub struct Rules<'a> {
    /// Policy gate run before anything is copied (Enterprise: valid, unexpired policy).
    pub precheck: &'a dyn Fn() -> Result<(), String>,
    /// Whether the existing clipboard may be sanitized when nothing was selected.
    pub fallback_allowed: &'a dyn Fn() -> bool,
    pub sanitize: &'a dyn Fn(&str) -> Result<SanitizeResult, String>,
    /// Remove our own unsanitized copy when sanitizing fails (Enterprise).
    pub clear_on_failure: bool,
}

/// Returns the result and whether the text came from the selection (vs the existing clipboard).
pub fn run(io: &mut dyn ClipboardIo, rules: &Rules, copy_selection: bool) -> Result<(SanitizeResult, bool), String> {
    (rules.precheck)()?;
    let from_selection = copy_selection && io.copy_selection();
    let mut process = || -> Result<SanitizeResult, String> {
        if copy_selection && !from_selection && !(rules.fallback_allowed)() {
            return Err("Nothing selected - select text first (sanitizing the existing clipboard is disabled by your organization)".into());
        }
        let text = io.read_text()?;
        if text.trim().is_empty() {
            return Err("Nothing to sanitize - select some text first".into());
        }
        let result = (rules.sanitize)(&text)?;
        io.write_text(&result.text)?;
        Ok(result)
    };
    match process() {
        Ok(result) => Ok((result, from_selection)),
        Err(e) if rules.clear_on_failure && from_selection && io.has_text() => {
            if io.clear() {
                Err(format!("{e} (the copied text was removed from the clipboard)"))
            } else {
                Err(format!("{e}. The copied text could NOT be removed from the clipboard - clear it before pasting"))
            }
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        clipboard: Option<String>, // None = no text on the clipboard (empty, files, image ...)
        selection: Option<String>, // what Ctrl+C would copy; None = nothing selected
        copies: usize,
        cleared: bool,
        clear_fails: bool,
        write_fails: bool,
    }

    impl ClipboardIo for Fake {
        fn copy_selection(&mut self) -> bool {
            self.copies += 1;
            match self.selection.take() {
                Some(s) => {
                    self.clipboard = if s.is_empty() { None } else { Some(s) }; // "" = a non-text copy
                    true
                }
                None => false,
            }
        }
        fn read_text(&mut self) -> Result<String, String> {
            self.clipboard.clone().ok_or_else(|| "The clipboard has no text".into())
        }
        fn write_text(&mut self, text: &str) -> Result<(), String> {
            if self.write_fails {
                return Err("Could not write the clipboard".into());
            }
            self.clipboard = Some(text.into());
            Ok(())
        }
        fn has_text(&mut self) -> bool {
            self.clipboard.is_some()
        }
        fn clear(&mut self) -> bool {
            if self.clear_fails {
                return false;
            }
            self.cleared = true;
            self.clipboard = None;
            true
        }
    }

    fn redact(text: &str) -> Result<SanitizeResult, String> {
        Ok(SanitizeResult { text: text.replace("hunter2", "<PASSWORD>"), counts: vec![], total: 1, segments: vec![], warnings: vec![], incomplete: false })
    }
    fn fail(_: &str) -> Result<SanitizeResult, String> {
        Err("A detection rule could not finish".into())
    }
    fn ok() -> Result<(), String> {
        Ok(())
    }
    fn no_policy() -> Result<(), String> {
        Err("Sanitizing is disabled: no valid organization policy".into())
    }
    fn yes() -> bool {
        true
    }
    fn no() -> bool {
        false
    }

    fn enterprise<'a>(precheck: &'a dyn Fn() -> Result<(), String>, sanitize: &'a dyn Fn(&str) -> Result<SanitizeResult, String>) -> Rules<'a> {
        Rules { precheck, fallback_allowed: &no, sanitize, clear_on_failure: true }
    }

    #[test]
    fn invalid_policy_copies_nothing_and_keeps_the_users_clipboard() {
        let mut io = Fake { clipboard: Some("user's own text".into()), selection: Some("pw=hunter2".into()), ..Default::default() };
        let r = run(&mut io, &enterprise(&no_policy, &redact), true);
        assert!(r.unwrap_err().contains("no valid organization policy"));
        assert_eq!(io.copies, 0, "Ctrl+C must not be sent without a valid policy");
        assert!(!io.cleared);
        assert_eq!(io.clipboard.as_deref(), Some("user's own text"));
        // The tray action (no copy) is refused the same way.
        let r = run(&mut io, &enterprise(&no_policy, &redact), false);
        assert!(r.is_err() && !io.cleared && io.clipboard.as_deref() == Some("user's own text"));
    }

    #[test]
    fn failure_after_copying_removes_the_unsanitized_selection() {
        let mut io = Fake { clipboard: Some("old".into()), selection: Some("pw=hunter2".into()), ..Default::default() };
        let e = run(&mut io, &enterprise(&ok, &fail), true).unwrap_err();
        assert!(io.cleared && io.clipboard.is_none(), "unsanitized copy left on the clipboard");
        assert!(e.contains("removed from the clipboard"), "{e}");
    }

    #[test]
    fn failed_write_also_removes_the_unsanitized_selection() {
        let mut io = Fake { selection: Some("pw=hunter2".into()), write_fails: true, ..Default::default() };
        assert!(run(&mut io, &enterprise(&ok, &redact), true).is_err());
        assert!(io.cleared && io.clipboard.is_none());
    }

    #[test]
    fn a_failed_clear_is_reported_not_hidden() {
        let mut io = Fake { selection: Some("pw=hunter2".into()), clear_fails: true, ..Default::default() };
        let e = run(&mut io, &enterprise(&ok, &fail), true).unwrap_err();
        assert!(e.contains("could NOT be removed"), "{e}");
    }

    #[test]
    fn a_non_text_copy_is_left_alone() {
        // Files or an image selected: Ctrl+C put no text on the clipboard, nothing textual was exposed.
        let mut io = Fake { selection: Some(String::new()), ..Default::default() };
        let e = run(&mut io, &enterprise(&ok, &redact), true).unwrap_err();
        assert!(e.contains("no text"), "{e}");
        assert!(!io.cleared);
    }

    #[test]
    fn nothing_selected_never_clears_the_existing_clipboard() {
        // Fallback disabled by policy: refused, the user's clipboard untouched.
        let mut io = Fake { clipboard: Some("user's own pw=hunter2".into()), ..Default::default() };
        assert!(run(&mut io, &enterprise(&ok, &redact), true).is_err());
        assert!(!io.cleared && io.clipboard.as_deref() == Some("user's own pw=hunter2"));
        // Fallback allowed but sanitizing fails: still the user's own content, still untouched.
        let rules = Rules { precheck: &ok, fallback_allowed: &yes, sanitize: &fail, clear_on_failure: true };
        assert!(run(&mut io, &rules, true).is_err());
        assert!(!io.cleared && io.clipboard.as_deref() == Some("user's own pw=hunter2"));
        // Tray / window action (no copy at all).
        assert!(run(&mut io, &rules, false).is_err());
        assert!(!io.cleared);
    }

    #[test]
    fn success_replaces_the_selection_with_sanitized_text() {
        let mut io = Fake { selection: Some("pw=hunter2".into()), ..Default::default() };
        let (r, from_selection) = run(&mut io, &enterprise(&ok, &redact), true).unwrap();
        assert!(from_selection);
        assert_eq!(r.text, "pw=<PASSWORD>");
        assert_eq!(io.clipboard.as_deref(), Some("pw=<PASSWORD>"));
    }

    #[test]
    fn personal_keeps_its_0_2_behaviour() {
        // Personal: fallback always on, never clears (unchanged from 0.2.x).
        let personal = Rules { precheck: &ok, fallback_allowed: &yes, sanitize: &fail, clear_on_failure: false };
        let mut io = Fake { selection: Some("pw=hunter2".into()), ..Default::default() };
        assert!(run(&mut io, &personal, true).is_err());
        assert!(!io.cleared);
        let personal = Rules { sanitize: &redact, ..personal };
        let mut io = Fake { clipboard: Some("pw=hunter2".into()), ..Default::default() };
        let (r, from_selection) = run(&mut io, &personal, true).unwrap();
        assert!(!from_selection && r.text == "pw=<PASSWORD>");
    }
}
