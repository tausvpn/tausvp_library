//! The signed release manifest: the installer fetches `latest.json` and trusts it, and so will
//! the auto-updater.
//!
//! Wire form, as for the exit list: `{"manifest": base64url(manifest_json), "sig":
//! base64url(ed25519 signature), "sig_pq": base64url(ml-dsa-65 signature)}`, no padding. Both
//! signatures cover the exact bytes inside `manifest`; `sig_pq` (see [`crate::pq`], context
//! [`pq::RELEASE_CONTEXT`]) is optional on the wire so old installers, which ignore it, keep
//! working. A verifier that embeds PQ keys requires it and `sig` both. The keys are offline
//! release keys that the installer embeds; they never touch a server.
//!
//! The file list is checked against a strict grammar by [`Manifest::validate`], which
//! [`verify_manifest`] runs after the signature: names become paths in the install directory
//! and URLs are fetched with admin rights, so only `download.tausvpn.net` over https is accepted.

use crate::pq;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::Signature;
pub use ed25519_dalek::VerifyingKey;
#[cfg(feature = "release-sign")]
pub use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

pub const VERSION: u8 = 1;
/// The only host a file may come from.
pub const DOWNLOAD_HOST: &str = "download.tausvpn.net";
/// Clock skew allowed for an `issued_at` in the future.
pub const MAX_SKEW: u64 = 24 * 3600;
/// A sensible `max_age` for `verify_manifest`: it stops a replayed old manifest (an old,
/// vulnerable build) from being served forever. Re-sign the current release inside this window.
pub const MAX_AGE: u64 = 90 * 24 * 3600;
pub const MAX_FILES: usize = 16;
/// Per-file size cap, applied to the manifest and to the download.
pub const MAX_FILE_SIZE: u64 = 128 * 1024 * 1024;
/// Larger envelopes are refused before any decoding.
pub const MAX_ENVELOPE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    /// File name in the install directory, e.g. `TausVPN.exe`: letters, digits, `.`, `_`, `-`.
    pub name: String,
    /// `https://download.tausvpn.net/<path>`.
    pub url: String,
    /// 64 lower-case hex digits.
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub v: u8,
    /// Unix seconds.
    pub issued_at: u64,
    /// `major.minor.patch`.
    pub version: String,
    pub files: Vec<File>,
    /// The oldest installer that may install this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_installer: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseError {
    Malformed,
    BadSignature,
    /// The Ed25519 signature is fine but the post-quantum one is missing, malformed or invalid.
    BadPqSignature,
    UnknownVersion,
    /// Older than the caller's `max_age`.
    Stale,
    /// `issued_at` is further ahead than [`MAX_SKEW`].
    FromTheFuture,
    /// A field breaks its grammar, or a name repeats. Names the field.
    Invalid(&'static str),
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed release manifest"),
            Self::BadSignature => f.write_str("bad release manifest signature"),
            Self::BadPqSignature => f.write_str("missing or bad post-quantum release manifest signature"),
            Self::UnknownVersion => f.write_str("unknown release manifest version"),
            Self::Stale => f.write_str("release manifest is too old"),
            Self::FromTheFuture => f.write_str("release manifest is dated in the future"),
            Self::Invalid(what) => write!(f, "invalid release manifest: {what}"),
        }
    }
}

impl std::error::Error for ReleaseError {}

#[derive(Serialize, Deserialize)]
struct Envelope {
    manifest: String,
    sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig_pq: Option<String>,
}

/// Sign `manifest` into its wire form, with `sig_pq` if `pq` is given. The caller validates
/// first ([`Manifest::validate`]): installers refuse an invalid manifest anyway.
#[cfg(feature = "release-sign")]
pub fn sign_manifest(key: &ed25519_dalek::SigningKey, pq: Option<&pq::SigningKey>, manifest: &Manifest) -> String {
    use ed25519_dalek::Signer;
    let bytes = serde_json::to_vec(manifest).expect("a manifest is always serialisable");
    let sig = key.sign(&bytes);
    let sig_pq = pq.map(|k| pq::sign(k, pq::RELEASE_CONTEXT, &bytes));
    let envelope = Envelope { manifest: B64.encode(&bytes), sig: B64.encode(sig.to_bytes()), sig_pq };
    serde_json::to_string(&envelope).expect("an envelope is always serialisable")
}

/// A public key as `release keygen` prints it: 32 bytes, standard base64.
pub fn parse_key(s: &str) -> Option<VerifyingKey> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(s.trim()).ok()?;
    VerifyingKey::from_bytes(&bytes.try_into().ok()?).ok()
}

/// The embedded keys of a program, parsed. Panics on a malformed constant (a program's unit
/// test rules that out) instead of quietly trusting fewer keys.
pub fn parse_keys(keys: &[&str]) -> Vec<VerifyingKey> {
    keys.iter().map(|k| parse_key(k).expect("embedded Ed25519 key is valid")).collect()
}

/// Check `envelope` against any of `keys` (strictly) and, if `pq_keys` is not empty, also
/// against any of those (a missing `sig_pq` is refused), then its version, age and fields.
/// `now` is unix seconds. A manifest older than `max_age` is refused (see [`MAX_AGE`]).
pub fn verify_manifest(
    envelope: &str,
    keys: &[VerifyingKey],
    pq_keys: &[pq::VerifyingKey],
    now: u64,
    max_age: u64,
) -> Result<Manifest, ReleaseError> {
    if envelope.len() > MAX_ENVELOPE {
        return Err(ReleaseError::Malformed);
    }
    let Envelope { manifest, sig, sig_pq } = serde_json::from_str(envelope).map_err(|_| ReleaseError::Malformed)?;
    let bytes = B64.decode(manifest).map_err(|_| ReleaseError::Malformed)?;
    let sig = B64.decode(sig).map_err(|_| ReleaseError::Malformed)?;
    let sig = Signature::from_slice(&sig).map_err(|_| ReleaseError::Malformed)?;
    if !keys.iter().any(|k| k.verify_strict(&bytes, &sig).is_ok()) {
        return Err(ReleaseError::BadSignature);
    }
    if !pq::check(pq_keys, pq::RELEASE_CONTEXT, &bytes, sig_pq.as_deref()) {
        return Err(ReleaseError::BadPqSignature);
    }
    let m: Manifest = serde_json::from_slice(&bytes).map_err(|_| ReleaseError::Malformed)?;
    if m.v != VERSION {
        return Err(ReleaseError::UnknownVersion);
    }
    if now.saturating_sub(m.issued_at) > max_age {
        return Err(ReleaseError::Stale);
    }
    if m.issued_at.saturating_sub(now) > MAX_SKEW {
        return Err(ReleaseError::FromTheFuture);
    }
    m.validate()?;
    Ok(m)
}

/// `major.minor.patch`: three plain decimal numbers without leading zeros. No pre-release or
/// build suffix, so ordering is the array's.
pub fn parse_version(s: &str) -> Option<[u32; 3]> {
    let mut parts = s.split('.');
    let mut out = [0; 3];
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        *slot = p.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

impl Manifest {
    /// A valid version, 1 to [`MAX_FILES`] files, every field in its grammar, names unique
    /// (ignoring case, as the install directory does).
    pub fn validate(&self) -> Result<(), ReleaseError> {
        let check = |ok: bool, what| ok.then_some(()).ok_or(ReleaseError::Invalid(what));
        check(parse_version(&self.version).is_some(), "version")?;
        check(self.min_installer.as_deref().is_none_or(|v| parse_version(v).is_some()), "min_installer")?;
        check(!self.files.is_empty(), "no files")?;
        check(self.files.len() <= MAX_FILES, "too many files")?;
        for (i, f) in self.files.iter().enumerate() {
            f.validate()?;
            check(!self.files[..i].iter().any(|o| o.name.eq_ignore_ascii_case(&f.name)), "duplicate name")?;
        }
        Ok(())
    }
}

impl File {
    pub fn validate(&self) -> Result<(), ReleaseError> {
        let check = |ok: bool, what| ok.then_some(()).ok_or(ReleaseError::Invalid(what));
        check(file_name(&self.name), "name")?;
        check(download_path(&self.url).is_some(), "url")?;
        check(self.sha256.len() == 64 && self.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "sha256")?;
        check((1..=MAX_FILE_SIZE).contains(&self.size), "size")
    }
}

/// The path of an `https://download.tausvpn.net/<path>` URL: segments of letters, digits, `.`,
/// `_` and `-`, none empty, `.` or `..`. No port, userinfo, query or fragment.
pub fn download_path(url: &str) -> Option<&str> {
    let path = url.strip_prefix("https://")?.strip_prefix(DOWNLOAD_HOST)?.strip_prefix('/')?;
    (path.len() <= 256
        && path.split('/').all(|s| !matches!(s, "" | "." | "..") && s.bytes().all(name_byte)))
    .then_some(path)
}

fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

/// A single file name that is safe on Windows: 1-64 name bytes, no leading or trailing dot, no
/// `..`, and not a device name (`CON`, `NUL`, `COM1`...), with or without an extension.
fn file_name(s: &str) -> bool {
    let stem = s.split('.').next().unwrap_or_default().to_ascii_uppercase();
    let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.ends_with(|c: char| c.is_ascii_digit() && c != '0'));
    (1..=64).contains(&s.len())
        && s.bytes().all(name_byte)
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && !device
}

#[cfg(all(test, feature = "release-sign", feature = "pq-test-keys"))]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    const NOW: u64 = 1_800_000_000;
    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn file(name: &str) -> File {
        File {
            name: name.into(),
            url: format!("https://download.tausvpn.net/{name}"),
            sha256: HASH.into(),
            size: 1000,
        }
    }

    fn manifest() -> Manifest {
        Manifest {
            v: 1,
            issued_at: NOW,
            version: "0.2.10".into(),
            files: vec![file("TausVPN-0.2.10.exe"), file("wireguard.dll")],
            min_installer: Some("0.1.0".into()),
        }
    }

    fn check(m: &Manifest) -> Result<Manifest, ReleaseError> {
        let k = key(1);
        verify_manifest(&sign_manifest(&k, None, m), &[k.verifying_key()], &[], NOW, MAX_AGE)
    }

    #[test]
    fn round_trip() {
        assert_eq!(check(&manifest()), Ok(manifest()));
        let m = Manifest { min_installer: None, ..manifest() };
        let signed = sign_manifest(&key(1), None, &m);
        let env: Envelope = serde_json::from_str(&signed).unwrap();
        assert!(!String::from_utf8(B64.decode(env.manifest).unwrap()).unwrap().contains("min_installer"));
        assert_eq!(check(&m), Ok(m));
    }

    #[test]
    fn keys_parse_from_base64() {
        let k = key(1).verifying_key();
        let text = base64::engine::general_purpose::STANDARD.encode(k.to_bytes());
        assert_eq!(parse_key(&format!(" {text}\n")), Some(k));
        for bad in ["", "AAAA", "!!!", &text[..40]] {
            assert_eq!(parse_key(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn tampered_manifest_or_signature() {
        let k = key(1);
        let keys = [k.verifying_key()];
        let env: Envelope = serde_json::from_str(&sign_manifest(&k, None, &manifest())).unwrap();
        let mut evil = manifest();
        evil.files[0].sha256 = "f".repeat(64);
        let forged = Envelope { manifest: B64.encode(serde_json::to_vec(&evil).unwrap()), sig: env.sig.clone(), sig_pq: None };
        let forged = serde_json::to_string(&forged).unwrap();
        assert_eq!(verify_manifest(&forged, &keys, &[], NOW, MAX_AGE), Err(ReleaseError::BadSignature));
        let mut sig = B64.decode(&env.sig).unwrap();
        sig[0] ^= 1;
        let bad = Envelope { manifest: env.manifest, sig: B64.encode(sig), sig_pq: None };
        let bad = serde_json::to_string(&bad).unwrap();
        assert_eq!(verify_manifest(&bad, &keys, &[], NOW, MAX_AGE), Err(ReleaseError::BadSignature));
    }

    #[test]
    fn wrong_key_and_rotation() {
        let signed = sign_manifest(&key(1), None, &manifest());
        assert_eq!(
            verify_manifest(&signed, &[key(2).verifying_key()], &[], NOW, MAX_AGE),
            Err(ReleaseError::BadSignature)
        );
        assert_eq!(verify_manifest(&signed, &[], &[], NOW, MAX_AGE), Err(ReleaseError::BadSignature));
        let both = [key(2).verifying_key(), key(1).verifying_key()];
        assert!(verify_manifest(&signed, &both, &[], NOW, MAX_AGE).is_ok());
    }

    #[test]
    fn too_old_and_future() {
        let k = key(1);
        let keys = [k.verifying_key()];
        let signed = sign_manifest(&k, None, &manifest());
        assert!(verify_manifest(&signed, &keys, &[], NOW + MAX_AGE, MAX_AGE).is_ok());
        assert_eq!(verify_manifest(&signed, &keys, &[], NOW + MAX_AGE + 1, MAX_AGE), Err(ReleaseError::Stale));
        assert!(verify_manifest(&signed, &keys, &[], NOW - MAX_SKEW, MAX_AGE).is_ok());
        assert_eq!(
            verify_manifest(&signed, &keys, &[], NOW - MAX_SKEW - 1, MAX_AGE),
            Err(ReleaseError::FromTheFuture)
        );
    }

    #[test]
    fn unknown_version() {
        for v in [0, 2] {
            assert_eq!(check(&Manifest { v, ..manifest() }), Err(ReleaseError::UnknownVersion));
        }
    }

    #[test]
    fn bad_urls() {
        for url in [
            "http://download.tausvpn.net/a.exe",
            "https://evil.example/a.exe",
            "https://download.tausvpn.net.evil.example/a.exe",
            "https://download.tausvpn.net@evil.example/a.exe",
            "https://evil.example/download.tausvpn.net/a.exe",
            "https://download.tausvpn.net:8443/a.exe",
            "https://download.tausvpn.net/",
            "https://download.tausvpn.net",
            "https://download.tausvpn.net//a.exe",
            "https://download.tausvpn.net/../a.exe",
            "https://download.tausvpn.net/a.exe?x=1",
            "https://download.tausvpn.net/a.exe#x",
            "https://download.tausvpn.net/a b.exe",
            "https://download.tausvpn.net/a\\b.exe",
            "https://DOWNLOAD.tausvpn.net/a.exe",
            "ftp://download.tausvpn.net/a.exe",
            "download.tausvpn.net/a.exe",
            "",
        ] {
            let mut m = manifest();
            m.files[1].url = url.into();
            assert_eq!(check(&m), Err(ReleaseError::Invalid("url")), "{url:?}");
        }
        let mut m = manifest();
        m.files[1].url = "https://download.tausvpn.net/v/0.2.10/x.dll".into();
        assert!(check(&m).is_ok());
    }

    #[test]
    fn duplicate_names() {
        for dup in ["TausVPN-0.2.10.exe", "tausvpn-0.2.10.EXE"] {
            let m = Manifest { files: vec![file("TausVPN-0.2.10.exe"), file("a.dll"), file(dup)], ..manifest() };
            assert_eq!(check(&m), Err(ReleaseError::Invalid("duplicate name")), "{dup}");
        }
    }

    #[test]
    fn bad_fields() {
        let bad_names = ["", ".a", "a.", "a..b", "a/b", "a\\b", "a b", "CON", "nul.txt", "Com1.dll", "lpt9", "a:b", &"x".repeat(65)];
        for n in bad_names {
            let mut m = manifest();
            m.files[1].name = n.into();
            assert_eq!(check(&m), Err(ReleaseError::Invalid("name")), "{n:?}");
        }
        let bad_hashes = ["", "abc", &"A".repeat(64), &"g".repeat(64), &"a".repeat(65)];
        for h in bad_hashes {
            let mut m = manifest();
            m.files[1].sha256 = h.into();
            assert_eq!(check(&m), Err(ReleaseError::Invalid("sha256")), "{h:?}");
        }
        for s in [0, MAX_FILE_SIZE + 1] {
            let mut m = manifest();
            m.files[0].size = s;
            assert_eq!(check(&m), Err(ReleaseError::Invalid("size")), "{s}");
        }
        for v in ["", "1", "1.2", "1.2.3.4", "01.2.3", "1.2.3-beta", "a.b.c", "1..3", "-1.0.0", "1.2.3 "] {
            assert_eq!(check(&Manifest { version: v.into(), ..manifest() }), Err(ReleaseError::Invalid("version")), "{v:?}");
            assert_eq!(
                check(&Manifest { min_installer: Some(v.into()), ..manifest() }),
                Err(ReleaseError::Invalid("min_installer")),
                "{v:?}"
            );
        }
        assert_eq!(check(&Manifest { files: vec![], ..manifest() }), Err(ReleaseError::Invalid("no files")));
        let many = (0..=MAX_FILES).map(|i| file(&format!("f{i}.dll"))).collect();
        assert_eq!(check(&Manifest { files: many, ..manifest() }), Err(ReleaseError::Invalid("too many files")));
    }

    #[test]
    fn versions_order() {
        assert_eq!(parse_version("0.2.10"), Some([0, 2, 10]));
        assert!(parse_version("0.2.10") > parse_version("0.2.9"));
        assert!(parse_version("1.0.0") > parse_version("0.99.99"));
    }

    #[test]
    fn garbage() {
        let keys = [key(1).verifying_key()];
        for t in ["", "{}", "[]", "x", r#"{"manifest":"!!","sig":"!!"}"#, r#"{"manifest":"AAAA","sig":"AAAA"}"#] {
            assert_eq!(verify_manifest(t, &keys, &[], NOW, MAX_AGE), Err(ReleaseError::Malformed), "{t:?}");
        }
        let big = " ".repeat(MAX_ENVELOPE + 1);
        assert_eq!(verify_manifest(&big, &keys, &[], NOW, MAX_AGE), Err(ReleaseError::Malformed));
    }

    #[test]
    fn small_order_key_rejected() {
        let mut id = [0u8; 32];
        id[0] = 1;
        let weak = VerifyingKey::from_bytes(&id).unwrap();
        let mut sig = [0u8; 64];
        sig[0] = 1;
        let env = Envelope { manifest: B64.encode(serde_json::to_vec(&manifest()).unwrap()), sig: B64.encode(sig), sig_pq: None };
        let env = serde_json::to_string(&env).unwrap();
        assert_eq!(verify_manifest(&env, &[weak], &[], NOW, MAX_AGE), Err(ReleaseError::BadSignature));
    }

    fn pq_keys() -> [pq::VerifyingKey; 2] {
        [pq::public_key(&pq::test_key(0)), pq::public_key(&pq::test_key(1))]
    }

    /// Re-wraps `signed` with its `sig_pq` replaced (`None` strips it).
    fn with_pq(signed: &str, sig_pq: Option<String>) -> String {
        let mut env: Envelope = serde_json::from_str(signed).unwrap();
        env.sig_pq = sig_pq;
        serde_json::to_string(&env).unwrap()
    }

    fn pq_of(signed: &str) -> String {
        serde_json::from_str::<Envelope>(signed).unwrap().sig_pq.unwrap()
    }

    #[test]
    fn dual_signature_accepted() {
        let k = key(1);
        let keys = [k.verifying_key()];
        for n in 0..2 {
            let signed = sign_manifest(&k, Some(&pq::test_key(n)), &manifest());
            assert_eq!(verify_manifest(&signed, &keys, &pq_keys(), NOW, MAX_AGE), Ok(manifest()), "pq key {n}");
            // An installer/client without PQ keys still verifies it.
            assert!(verify_manifest(&signed, &keys, &[], NOW, MAX_AGE).is_ok());
        }
    }

    #[test]
    fn pq_signature_required_when_keys_embedded() {
        let k = key(1);
        let keys = [k.verifying_key()];
        let old = sign_manifest(&k, None, &manifest());
        assert!(!old.contains("sig_pq"));
        assert!(verify_manifest(&old, &keys, &[], NOW, MAX_AGE).is_ok());
        assert_eq!(verify_manifest(&old, &keys, &pq_keys(), NOW, MAX_AGE), Err(ReleaseError::BadPqSignature));
        // Stripped from a dual-signed file.
        let dual = sign_manifest(&k, Some(&pq::test_key(0)), &manifest());
        assert_eq!(verify_manifest(&with_pq(&dual, None), &keys, &pq_keys(), NOW, MAX_AGE), Err(ReleaseError::BadPqSignature));
        assert_eq!(verify_manifest(&with_pq(&dual, Some(String::new())), &keys, &pq_keys(), NOW, MAX_AGE), Err(ReleaseError::BadPqSignature));
    }

    #[test]
    fn bad_pq_signatures_refused() {
        let k = key(1);
        let keys = [k.verifying_key()];
        let signed = sign_manifest(&k, Some(&pq::test_key(0)), &manifest());
        let good = pq_of(&signed);
        let raw = B64.decode(&good).unwrap();
        let mut flipped = raw.clone();
        flipped[500] ^= 1;
        let mut long = raw.clone();
        long.push(0);
        for (what, bad) in [
            ("truncated", B64.encode(&raw[..raw.len() - 1])),
            ("half", B64.encode(&raw[..raw.len() / 2])),
            ("flipped", B64.encode(flipped)),
            ("long", B64.encode(long)),
            ("zeros", B64.encode(vec![0; raw.len()])),
            ("not base64", "!!!".into()),
        ] {
            assert_eq!(verify_manifest(&with_pq(&signed, Some(bad)), &keys, &pq_keys(), NOW, MAX_AGE), Err(ReleaseError::BadPqSignature), "{what}");
        }
        // Signed by a key that is not embedded.
        let stranger = pq::signing_key(&[9; 32]);
        let foreign = sign_manifest(&k, Some(&stranger), &manifest());
        assert_eq!(verify_manifest(&foreign, &keys, &pq_keys(), NOW, MAX_AGE), Err(ReleaseError::BadPqSignature));
    }

    #[test]
    fn swapped_pq_signature_refused() {
        // A valid sig_pq from another file (different content, or the other file type) is no good here.
        let k = key(1);
        let keys = [k.verifying_key()];
        let a = sign_manifest(&k, Some(&pq::test_key(0)), &manifest());
        let other = sign_manifest(&k, Some(&pq::test_key(0)), &Manifest { version: "0.2.11".into(), ..manifest() });
        assert_eq!(verify_manifest(&with_pq(&a, Some(pq_of(&other))), &keys, &pq_keys(), NOW, MAX_AGE), Err(ReleaseError::BadPqSignature));
        let bytes = B64.decode(serde_json::from_str::<Envelope>(&a).unwrap().manifest).unwrap();
        let wrong_context = pq::sign(&pq::test_key(0), pq::EXITS_CONTEXT, &bytes);
        assert_eq!(verify_manifest(&with_pq(&a, Some(wrong_context)), &keys, &pq_keys(), NOW, MAX_AGE), Err(ReleaseError::BadPqSignature));
    }

    #[test]
    fn both_signatures_needed() {
        // A good sig_pq does not rescue a bad Ed25519 signature.
        let k = key(1);
        let signed = sign_manifest(&k, Some(&pq::test_key(0)), &manifest());
        assert_eq!(verify_manifest(&signed, &[key(2).verifying_key()], &pq_keys(), NOW, MAX_AGE), Err(ReleaseError::BadSignature));
        assert_eq!(verify_manifest(&signed, &[], &pq_keys(), NOW, MAX_AGE), Err(ReleaseError::BadSignature));
    }

    /// A file signed by tooling of this version, frozen: it must keep verifying.
    #[test]
    fn stable_vector() {
        let signed = sign_manifest(&key(1), Some(&pq::test_key(0)), &manifest());
        let env: Envelope = serde_json::from_str(&signed).unwrap();
        assert_eq!(env.sig, "GwkRLor_Ju4k9JBFzRu6HYENqYMoxxyyv4GTJNkSMkvDGT-oimpwX5M545oDFbwM_8hDCSiHV_MbGbBbcZhdAQ");
        assert_eq!(&env.sig_pq.as_deref().unwrap()[..48], "VrX-tKvWSu20niOm9n7h27MXnmRfxvtk43ojSCpI6iLa2RXC");
        assert_eq!(verify_manifest(&signed, &[key(1).verifying_key()], &pq_keys(), NOW, MAX_AGE), Ok(manifest()));
    }
}
