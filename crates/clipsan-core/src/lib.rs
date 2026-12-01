//! Shared ClipSanitizer core used by both editions and the policy administration tool.
//!
//! - `engine`  - the sanitizing engine (single implementation for Personal and Enterprise).
//! - `policy`  - Enterprise policy schema, validation, rollback checks, compilation into an engine.
//! - `signing` - Ed25519 signed-policy envelope and key files.
//! - `trust`   - machine-level trust anchors and policy location (HKLM, admin-only).
//! - `location` - refuses a policy whose file or folder this (non-admin) user could modify or redirect.
//! - `provision` - organisation MSI: embed a signed policy + key, and provision a computer from it (SYSTEM).

pub mod engine;
pub mod location;
pub mod policy;
pub mod provision;
pub mod signing;
pub mod trust;
