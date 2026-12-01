//! Ed25519 signed-policy envelope and key files.
//!
//! The signature covers the EXACT payload bytes (no JSON canonicalisation): the envelope carries the
//! payload base64-encoded, and the signed message is
//!
//! ```text
//! "ClipSanitizer-Policy-Signature-v1\n" || algorithm || "\n" || key_id || "\n" || payload_bytes
//! ```
//!
//! so the algorithm and key id are bound to the signature (no substitution), and the bytes that are
//! verified are byte-for-byte the bytes that are parsed (no wrapping / ambiguous representation).
//! Unknown envelope fields are rejected.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, Verifier};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ENVELOPE_FORMAT: u32 = 1;
pub const ALGORITHM: &str = "Ed25519";
const DOMAIN: &[u8] = b"ClipSanitizer-Policy-Signature-v1\n";
/// Signed policy files larger than this are refused before parsing.
pub const MAX_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;
const KEY_FILE_FORMAT: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    TooLarge,
    Malformed(String),
    UnsupportedFormat(u32),
    UnsupportedAlgorithm(String),
    UntrustedKey(String),
    BadSignature,
    NoTrustedKeys,
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::TooLarge => write!(f, "signed policy is larger than {MAX_ENVELOPE_BYTES} bytes"),
            SignError::Malformed(e) => write!(f, "signed policy envelope is malformed: {e}"),
            SignError::UnsupportedFormat(v) => write!(f, "unsupported signed policy format version {v}"),
            SignError::UnsupportedAlgorithm(a) => write!(f, "unsupported signature algorithm '{a}' (only {ALGORITHM})"),
            SignError::UntrustedKey(k) => write!(f, "policy is signed by key {k}, which is not a trusted key on this machine"),
            SignError::BadSignature => write!(f, "signature verification failed (policy modified or wrong key)"),
            SignError::NoTrustedKeys => write!(f, "no trusted policy signing keys are provisioned on this machine"),
        }
    }
}

/// On-disk signed policy (`policy.json` on endpoints).
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub clipsanitizer_signed_policy: u32,
    pub algorithm: String,
    pub key_id: String,
    /// Base64 of the exact policy JSON bytes that were signed.
    pub payload: String,
    /// Base64 Ed25519 signature over the domain-separated message.
    pub signature: String,
}

/// A public key trusted to sign policies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    pub key_id: String,
    pub key: VerifyingKey,
}

impl TrustedKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| "public key must be 32 bytes".to_string())?;
        let key = VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 public key: {e}"))?;
        Ok(TrustedKey { key_id: key_id(&key), key })
    }

    pub fn from_base64(b64: &str) -> Result<Self, String> {
        let bytes = B64.decode(b64.trim()).map_err(|e| format!("public key is not valid base64: {e}"))?;
        Self::from_bytes(&bytes)
    }

    pub fn public_base64(&self) -> String {
        B64.encode(self.key.as_bytes())
    }

    /// Full SHA-256 fingerprint of the public key (hex), for out-of-band verification.
    pub fn fingerprint(&self) -> String {
        hex::encode(Sha256::digest(self.key.as_bytes()))
    }
}

/// Key id: first 16 hex characters of SHA-256(public key).
pub fn key_id(key: &VerifyingKey) -> String {
    hex::encode(&Sha256::digest(key.as_bytes())[..8])
}

fn message(algorithm: &str, key_id: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + algorithm.len() + key_id.len() + payload.len() + 2);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(algorithm.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(key_id.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(payload);
    m
}

/// Sign `payload` (the exact policy JSON bytes) and return the envelope JSON text.
pub fn sign(payload: &[u8], signing: &SigningKey) -> String {
    let kid = key_id(&signing.verifying_key());
    let sig = signing.sign(&message(ALGORITHM, &kid, payload));
    let env = Envelope {
        clipsanitizer_signed_policy: ENVELOPE_FORMAT,
        algorithm: ALGORITHM.into(),
        key_id: kid,
        payload: B64.encode(payload),
        signature: B64.encode(sig.to_bytes()),
    };
    let mut text = serde_json::to_string_pretty(&env).expect("envelope serializes");
    text.push('\n');
    text
}

/// Parse the envelope WITHOUT verifying it (for `inspect`). Never use the payload for enforcement.
pub fn parse_envelope(bytes: &[u8]) -> Result<Envelope, SignError> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(SignError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| SignError::Malformed("not UTF-8".into()))?;
    let text = text.trim_start_matches('\u{feff}');
    let env: Envelope = serde_json::from_str(text).map_err(|e| SignError::Malformed(e.to_string()))?;
    if env.clipsanitizer_signed_policy != ENVELOPE_FORMAT {
        return Err(SignError::UnsupportedFormat(env.clipsanitizer_signed_policy));
    }
    Ok(env)
}

/// Decoded but UNVERIFIED payload, for diagnostics only.
pub fn unverified_payload(env: &Envelope) -> Result<Vec<u8>, SignError> {
    B64.decode(env.payload.as_bytes()).map_err(|e| SignError::Malformed(format!("payload is not base64: {e}")))
}

/// Verify an envelope against the trusted keys; returns (payload bytes, key id) on success.
pub fn verify(bytes: &[u8], trusted: &[TrustedKey]) -> Result<(Vec<u8>, String), SignError> {
    let env = parse_envelope(bytes)?;
    if env.algorithm != ALGORITHM {
        return Err(SignError::UnsupportedAlgorithm(env.algorithm));
    }
    if trusted.is_empty() {
        return Err(SignError::NoTrustedKeys);
    }
    let key = trusted.iter().find(|k| k.key_id == env.key_id).ok_or_else(|| SignError::UntrustedKey(env.key_id.clone()))?;
    let payload = unverified_payload(&env)?;
    let sig_bytes = B64.decode(env.signature.as_bytes()).map_err(|_| SignError::BadSignature)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| SignError::BadSignature)?;
    // verify_strict rejects small-order keys and non-canonical signatures (no malleability).
    key.key.verify_strict(&message(ALGORITHM, &env.key_id, &payload), &sig).map_err(|_| SignError::BadSignature)?;
    // Belt and braces: `verify` is also a valid check and must agree.
    key.key.verify(&message(ALGORITHM, &env.key_id, &payload), &sig).map_err(|_| SignError::BadSignature)?;
    Ok((payload, env.key_id))
}

// ----------------------------------------------------------------------------- key files

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyFile {
    pub clipsanitizer_key: u32,
    #[serde(rename = "type")]
    pub kind: String,
    pub key_id: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateKeyFile {
    pub clipsanitizer_key: u32,
    #[serde(rename = "type")]
    pub kind: String,
    pub key_id: String,
    /// Base64 Ed25519 32-byte seed. KEEP OFF ENDPOINTS AND OUT OF SOURCE CONTROL.
    pub private_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

pub fn generate_signing_key() -> Result<SigningKey, String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("OS random generator failed: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    seed.iter_mut().for_each(|b| *b = 0);
    Ok(key)
}

pub fn private_key_file(key: &SigningKey, comment: &str) -> String {
    let f = PrivateKeyFile {
        clipsanitizer_key: KEY_FILE_FORMAT,
        kind: "ed25519-private".into(),
        key_id: key_id(&key.verifying_key()),
        private_key: B64.encode(key.to_bytes()),
        comment: comment.into(),
    };
    serde_json::to_string_pretty(&f).expect("key serializes") + "\n"
}

pub fn public_key_file(key: &VerifyingKey, comment: &str) -> String {
    let f = PublicKeyFile {
        clipsanitizer_key: KEY_FILE_FORMAT,
        kind: "ed25519-public".into(),
        key_id: key_id(key),
        public_key: B64.encode(key.as_bytes()),
        comment: comment.into(),
    };
    serde_json::to_string_pretty(&f).expect("key serializes") + "\n"
}

pub fn read_private_key(text: &str) -> Result<SigningKey, String> {
    let f: PrivateKeyFile =
        serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| format!("not a private key file: {e}"))?;
    if f.clipsanitizer_key != KEY_FILE_FORMAT || f.kind != "ed25519-private" {
        return Err("unsupported private key file type".into());
    }
    let bytes = B64.decode(f.private_key.trim()).map_err(|e| format!("private key is not base64: {e}"))?;
    let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| "private key must be 32 bytes".to_string())?;
    let key = SigningKey::from_bytes(&seed);
    if key_id(&key.verifying_key()) != f.key_id {
        return Err("private key file key_id does not match the key".into());
    }
    Ok(key)
}

/// Reads a public key file, or a bare base64 key.
pub fn read_public_key(text: &str) -> Result<TrustedKey, String> {
    let text = text.trim_start_matches('\u{feff}').trim();
    if !text.starts_with('{') {
        return TrustedKey::from_base64(text);
    }
    let f: PublicKeyFile = serde_json::from_str(text).map_err(|e| format!("not a public key file: {e}"))?;
    if f.clipsanitizer_key != KEY_FILE_FORMAT || f.kind != "ed25519-public" {
        return Err("unsupported public key file type".into());
    }
    let k = TrustedKey::from_base64(&f.public_key)?;
    if k.key_id != f.key_id {
        return Err("public key file key_id does not match the key".into());
    }
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn trusted(k: &SigningKey) -> TrustedKey {
        TrustedKey::from_bytes(k.verifying_key().as_bytes()).unwrap()
    }

    #[test]
    fn valid_signature_accepted() {
        let k = key(1);
        let env = sign(br#"{"a":1}"#, &k);
        let (payload, kid) = verify(env.as_bytes(), &[trusted(&k)]).unwrap();
        assert_eq!(payload, br#"{"a":1}"#);
        assert_eq!(kid, key_id(&k.verifying_key()));
    }

    #[test]
    fn modified_payload_rejected() {
        let k = key(1);
        let env = sign(br#"{"a":1}"#, &k);
        let mut e: Envelope = serde_json::from_str(&env).unwrap();
        e.payload = B64.encode(br#"{"a":2}"#);
        let bad = serde_json::to_string(&e).unwrap();
        assert_eq!(verify(bad.as_bytes(), &[trusted(&k)]), Err(SignError::BadSignature));
    }

    #[test]
    fn wrong_key_rejected() {
        let env = sign(b"{}", &key(1));
        assert!(matches!(verify(env.as_bytes(), &[trusted(&key(2))]), Err(SignError::UntrustedKey(_))));
    }

    #[test]
    fn key_id_substitution_rejected() {
        // Attacker relabels a policy signed by key 1 with trusted key 2's id: signature binds the id.
        let (k1, k2) = (key(1), key(2));
        let env = sign(b"{}", &k1);
        let mut e: Envelope = serde_json::from_str(&env).unwrap();
        e.key_id = key_id(&k2.verifying_key());
        let bad = serde_json::to_string(&e).unwrap();
        assert_eq!(verify(bad.as_bytes(), &[trusted(&k1), trusted(&k2)]), Err(SignError::BadSignature));
    }

    #[test]
    fn missing_signature_or_unknown_fields_rejected() {
        let k = key(1);
        let env = sign(b"{}", &k);
        let mut v: serde_json::Value = serde_json::from_str(&env).unwrap();
        v.as_object_mut().unwrap().remove("signature");
        assert!(matches!(verify(v.to_string().as_bytes(), &[trusted(&k)]), Err(SignError::Malformed(_))));
        let mut v: serde_json::Value = serde_json::from_str(&env).unwrap();
        v["unsigned_override"] = serde_json::json!({"mode": "off"});
        assert!(matches!(verify(v.to_string().as_bytes(), &[trusted(&k)]), Err(SignError::Malformed(_))));
        let mut v: serde_json::Value = serde_json::from_str(&env).unwrap();
        v["signature"] = serde_json::json!("");
        assert_eq!(verify(v.to_string().as_bytes(), &[trusted(&k)]), Err(SignError::BadSignature));
    }

    #[test]
    fn unsupported_algorithm_and_format_rejected() {
        let k = key(1);
        let env = sign(b"{}", &k);
        let mut v: serde_json::Value = serde_json::from_str(&env).unwrap();
        v["algorithm"] = serde_json::json!("RS256");
        assert!(matches!(verify(v.to_string().as_bytes(), &[trusted(&k)]), Err(SignError::UnsupportedAlgorithm(_))));
        let mut v: serde_json::Value = serde_json::from_str(&env).unwrap();
        v["clipsanitizer_signed_policy"] = serde_json::json!(2);
        assert!(matches!(verify(v.to_string().as_bytes(), &[trusted(&k)]), Err(SignError::UnsupportedFormat(2))));
    }

    #[test]
    fn no_trusted_keys_and_oversize_rejected() {
        let env = sign(b"{}", &key(1));
        assert_eq!(verify(env.as_bytes(), &[]), Err(SignError::NoTrustedKeys));
        let big = vec![b' '; MAX_ENVELOPE_BYTES + 1];
        assert_eq!(verify(&big, &[trusted(&key(1))]), Err(SignError::TooLarge));
    }

    #[test]
    fn key_files_round_trip() {
        let k = generate_signing_key().unwrap();
        let priv_text = private_key_file(&k, "test");
        let pub_text = public_key_file(&k.verifying_key(), "test");
        let k2 = read_private_key(&priv_text).unwrap();
        assert_eq!(k.to_bytes(), k2.to_bytes());
        let t = read_public_key(&pub_text).unwrap();
        assert_eq!(t.key_id, key_id(&k.verifying_key()));
        assert_eq!(read_public_key(&t.public_base64()).unwrap(), t);
        assert_eq!(t.fingerprint().len(), 64);
        // Tampered key id inside the file is rejected.
        let tampered = pub_text.replace(&t.key_id, "0000000000000000");
        assert!(read_public_key(&tampered).is_err());
    }
}
