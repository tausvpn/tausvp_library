//! The post-quantum half of the hybrid signatures on the release manifest and the exit list.
//!
//! Both files keep their Ed25519 `sig` and gain `sig_pq`: an ML-DSA-65 signature (FIPS 204,
//! `ml-dsa` crate) by base64url, no padding, 3309 bytes before encoding. It signs exactly the
//! bytes the Ed25519 signature signs (the decoded `manifest` or `list` field) with the FIPS 204
//! context string for that file type ([`RELEASE_CONTEXT`], [`EXITS_CONTEXT`]), so a signature
//! on one kind of file is no signature on the other. Signing is the deterministic variant.
//!
//! A verifier that embeds PQ keys requires a valid `sig_pq` from one of them *and* a valid
//! Ed25519 `sig`: stripping `sig_pq` is a refusal, not a downgrade. A verifier given no PQ keys
//! ignores `sig_pq` (the old format keeps verifying while keys roll out).
//!
//! Text forms: a public key is the standard base64 of its 1952 encoded bytes. A private key
//! file is one line `mldsa65-seed:<standard base64 of the 32 byte FIPS 204 seed>`; the prefix
//! stops an Ed25519 seed file being used for both algorithms.

use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature};

pub type VerifyingKey = ml_dsa::VerifyingKey<MlDsa65>;
#[cfg(feature = "pq-sign")]
pub type SigningKey = ml_dsa::SigningKey<MlDsa65>;

/// FIPS 204 context for the release manifest.
pub const RELEASE_CONTEXT: &[u8] = b"tausvpn/release-manifest/v1";
/// FIPS 204 context for the exit list.
pub const EXITS_CONTEXT: &[u8] = b"tausvpn/exit-list/v1";
#[cfg(feature = "pq-sign")]
pub const SEED_LEN: usize = 32;
#[cfg(feature = "pq-sign")]
const SEED_PREFIX: &str = "mldsa65-seed:";
/// The build-time variable that lets a release-profile build embed the test keys: it must be
/// exactly `1`, set for that one command (`TAUS_ALLOW_TEST_PQ_KEYS=1 cargo build ...`), never
/// persisted (`setx`, a profile, CI settings).
pub const ALLOW_TEST_KEYS_ENV: &str = "TAUS_ALLOW_TEST_PQ_KEYS";
/// Secrets that wipe themselves on drop.
#[cfg(feature = "pq-sign")]
pub use zeroize::Zeroizing;

/// A public key as `release keygen --pq` prints it.
pub fn parse_key(s: &str) -> Option<VerifyingKey> {
    let bytes = STANDARD.decode(s.trim()).ok()?;
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice()).ok()?;
    Some(VerifyingKey::decode(&enc))
}

pub fn encode_key(key: &VerifyingKey) -> String {
    STANDARD.encode(key.encode())
}

/// The embedded keys of a program, parsed. Panics on a malformed constant (including stray
/// whitespace, which `parse_key` alone would forgive), which each program's unit test rules out.
pub fn parse_keys(keys: &[&str]) -> Vec<VerifyingKey> {
    keys.iter()
        .map(|k| {
            assert!(*k == k.trim(), "embedded post-quantum key has whitespace");
            parse_key(k).expect("embedded post-quantum key is valid")
        })
        .collect()
}

/// Whether `key` is one of the published test keys, by its decoded bytes.
pub fn is_test_key(key: &VerifyingKey) -> bool {
    TEST_PUBLIC_KEYS.iter().any(|t| parse_key(t).as_ref() == Some(key))
}

/// Whether `bytes` (a program, say) contain the text of a test public key.
pub fn contains_test_key(bytes: &[u8]) -> bool {
    TEST_PUBLIC_KEYS.iter().any(|t| {
        let t = t.as_bytes();
        bytes.windows(t.len()).any(|w| w == t)
    })
}

/// Whether `sig` (the `sig_pq` field) satisfies the verifier: true without keys; otherwise
/// `sig` must be present, well formed and valid for `message` under one of `keys`.
pub fn check(keys: &[VerifyingKey], context: &[u8], message: &[u8], sig: Option<&str>) -> bool {
    if keys.is_empty() {
        return true;
    }
    let Some(sig) = sig.and_then(|s| B64.decode(s).ok()) else {
        return false;
    };
    let Some(sig) = EncodedSignature::<MlDsa65>::try_from(sig.as_slice()).ok().and_then(|e| Signature::decode(&e)) else {
        return false;
    };
    keys.iter().any(|k| k.verify_with_context(message, context, &sig))
}

/// Sign `message`; the result is the `sig_pq` field.
#[cfg(feature = "pq-sign")]
pub fn sign(key: &SigningKey, context: &[u8], message: &[u8]) -> String {
    let sig = key.expanded_key().sign_deterministic(message, context).expect("the context is short");
    B64.encode(sig.encode())
}

#[cfg(feature = "pq-sign")]
pub fn signing_key(seed: &[u8; SEED_LEN]) -> SigningKey {
    SigningKey::from_seed(&(*seed).into())
}

#[cfg(feature = "pq-sign")]
pub fn public_key(key: &SigningKey) -> VerifyingKey {
    ml_dsa::Keypair::verifying_key(key)
}

/// The text of a private key file for `seed` (see the module docs).
#[cfg(feature = "pq-sign")]
pub fn seed_file_text(seed: &[u8; SEED_LEN]) -> Zeroizing<String> {
    Zeroizing::new(format!("{SEED_PREFIX}{}\n", STANDARD.encode(seed)))
}

/// The key in a private key file's text.
#[cfg(feature = "pq-sign")]
pub fn parse_seed_file(text: &str) -> Option<SigningKey> {
    let bytes = Zeroizing::new(STANDARD.decode(text.trim().strip_prefix(SEED_PREFIX)?).ok()?);
    let seed = Zeroizing::new(<[u8; SEED_LEN]>::try_from(bytes.as_slice()).ok()?);
    Some(signing_key(&seed))
}

/// Public halves of the TEST key pairs whose seeds are public (see [`test_key`]). A program
/// that embeds one of these in a shipped build trusts anyone: [`forbid_test_keys!`] stops that.
pub const TEST_PUBLIC_KEYS: [&str; 2] = [
    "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",
];

/// Test key pair `n` (0 or 1): seed `[0x51 + n; 32]`, public on purpose.
#[cfg(feature = "pq-test-keys")]
pub fn test_key(n: u8) -> SigningKey {
    signing_key(&[0x51 + n; 32])
}

/// The SHA-256 of the key's decoded bytes, lower-case hex: what a program's unit test pins so
/// that changing an embedded key is a deliberate edit.
#[cfg(feature = "pq-test-keys")]
pub fn fingerprint(key: &str) -> String {
    use sha2::{Digest, Sha256};
    let bytes = STANDARD.decode(key).expect("a key in base64");
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether `keys` hold anything but plain base64 characters (stray whitespace, say), which
/// would slip past the exact comparison of [`has_test_key`]. `const`, for [`forbid_test_keys!`].
pub const fn unclean(keys: &[&str]) -> bool {
    let mut i = 0;
    while i < keys.len() {
        let k = keys[i].as_bytes();
        let mut j = 0;
        while j < k.len() {
            if !(k[j].is_ascii_alphanumeric() || k[j] == b'+' || k[j] == b'/' || k[j] == b'=') {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

/// Whether the build-time value of [`ALLOW_TEST_KEYS_ENV`] is exactly `1`.
pub const fn env_allows(value: Option<&str>) -> bool {
    match value {
        Some(v) => same(v.as_bytes(), b"1"),
        None => false,
    }
}

/// Whether any of `keys` is a [`TEST_PUBLIC_KEYS`] entry. `const`, for [`forbid_test_keys!`].
pub const fn has_test_key(keys: &[&str]) -> bool {
    let mut i = 0;
    while i < keys.len() {
        let mut j = 0;
        while j < TEST_PUBLIC_KEYS.len() {
            if same(keys[i].as_bytes(), TEST_PUBLIC_KEYS[j].as_bytes()) {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

const fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Fails the build of a program that embeds a test key (`forbid_test_keys!(MY_PQ_KEYS)`),
/// unless debug assertions are on (`cargo build`, `cargo test`) or the environment variable
/// [`ALLOW_TEST_KEYS_ENV`] is exactly `1` at build time (a test copy built with `--profile quick`).
/// Keys with whitespace or other stray characters fail it too.
/// Replace the keys with the real ones and the check passes by itself.
#[macro_export]
macro_rules! forbid_test_keys {
    ($keys:expr) => {
        const _: () = assert!(
            !$crate::pq::unclean($keys)
                && (!$crate::pq::has_test_key($keys)
                    || cfg!(debug_assertions)
                    || $crate::pq::env_allows(option_env!("TAUS_ALLOW_TEST_PQ_KEYS"))),
            "the embedded post-quantum keys are the public TEST keys (or are not plain base64): \
             put the real ones in, or set TAUS_ALLOW_TEST_PQ_KEYS=1 for that one test build"
        );
    };
}

#[cfg(all(test, feature = "pq-test-keys"))]
mod tests {
    use super::*;

    const MSG: &[u8] = b"signed bytes";

    #[test]
    fn test_keys_match_their_seeds() {
        for n in 0..2 {
            assert_eq!(encode_key(&public_key(&test_key(n))), TEST_PUBLIC_KEYS[n as usize]);
            assert!(parse_key(TEST_PUBLIC_KEYS[n as usize]).is_some());
        }
        assert!(has_test_key(&TEST_PUBLIC_KEYS));
        assert!(has_test_key(&["x", TEST_PUBLIC_KEYS[1]]));
        assert!(!has_test_key(&["x", ""]));
        assert!(!has_test_key(&[]));
        assert!(is_test_key(&parse_key(TEST_PUBLIC_KEYS[1]).unwrap()));
        assert!(!is_test_key(&public_key(&signing_key(&[9; 32]))));
    }

    #[test]
    fn guard_helpers() {
        assert!(!unclean(&TEST_PUBLIC_KEYS));
        for bad in [" abc", "abc\n", "a b", "a\u{a0}"] {
            assert!(unclean(&[bad]), "{bad:?}");
        }
        assert!(env_allows(Some("1")));
        for no in [None, Some(""), Some("0"), Some("11"), Some("true"), Some(" 1")] {
            assert!(!env_allows(no), "{no:?}");
        }
        let mut exe = vec![0u8; 6000];
        assert!(!contains_test_key(&exe));
        exe[300..300 + TEST_PUBLIC_KEYS[1].len()].copy_from_slice(TEST_PUBLIC_KEYS[1].as_bytes());
        assert!(contains_test_key(&exe));
        assert!(!contains_test_key(&exe[..400]));
        assert_eq!(fingerprint(TEST_PUBLIC_KEYS[0]).len(), 64);
    }

    #[test]
    #[should_panic(expected = "whitespace")]
    fn embedded_key_with_whitespace_panics() {
        parse_keys(&[&format!("{}\n", TEST_PUBLIC_KEYS[0])]);
    }

    #[test]
    fn sign_and_check() {
        let k = test_key(0);
        let keys = [public_key(&k)];
        let sig = sign(&k, RELEASE_CONTEXT, MSG);
        assert_eq!(B64.decode(&sig).unwrap().len(), 3309);
        assert!(check(&keys, RELEASE_CONTEXT, MSG, Some(&sig)));
        // Wrong message, wrong context, wrong key, missing, truncated, flipped, garbage.
        assert!(!check(&keys, RELEASE_CONTEXT, b"other", Some(&sig)));
        assert!(!check(&keys, EXITS_CONTEXT, MSG, Some(&sig)));
        assert!(!check(&[public_key(&test_key(1))], RELEASE_CONTEXT, MSG, Some(&sig)));
        assert!(!check(&keys, RELEASE_CONTEXT, MSG, None));
        assert!(!check(&keys, RELEASE_CONTEXT, MSG, Some(&sig[..sig.len() - 4])));
        assert!(!check(&keys, RELEASE_CONTEXT, MSG, Some("")));
        assert!(!check(&keys, RELEASE_CONTEXT, MSG, Some("!!")));
        let mut raw = B64.decode(&sig).unwrap();
        raw[100] ^= 1;
        assert!(!check(&keys, RELEASE_CONTEXT, MSG, Some(&B64.encode(&raw))));
        raw.push(0);
        assert!(!check(&keys, RELEASE_CONTEXT, MSG, Some(&B64.encode(&raw))));
    }

    #[test]
    fn no_keys_means_no_requirement() {
        assert!(check(&[], RELEASE_CONTEXT, MSG, None));
        assert!(check(&[], RELEASE_CONTEXT, MSG, Some("junk")));
    }

    #[test]
    fn either_of_two_keys() {
        let keys = [public_key(&test_key(0)), public_key(&test_key(1))];
        for n in 0..2 {
            assert!(check(&keys, EXITS_CONTEXT, MSG, Some(&sign(&test_key(n), EXITS_CONTEXT, MSG))));
        }
    }

    #[test]
    fn signing_is_deterministic() {
        let k = test_key(0);
        assert_eq!(sign(&k, EXITS_CONTEXT, MSG), sign(&k, EXITS_CONTEXT, MSG));
    }

    #[test]
    fn keys_parse_from_base64() {
        let text = TEST_PUBLIC_KEYS[0];
        assert!(parse_key(&format!(" {text}\n")).is_some());
        for bad in ["", "AAAA", "!!!", &text[..text.len() - 4], &format!("{text}AAAA")] {
            assert!(parse_key(bad).is_none(), "{}", bad.len());
        }
    }

    #[test]
    fn seed_files() {
        let text = seed_file_text(&[0x51; 32]);
        assert!(text.starts_with("mldsa65-seed:") && text.ends_with('\n'));
        assert_eq!(public_key(&parse_seed_file(&text).unwrap()), public_key(&test_key(0)));
        // A bare Ed25519-style seed line, wrong length, junk.
        for bad in ["", "UVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVE=", "mldsa65-seed:AAAA", "mldsa65-seed:!!"] {
            assert!(parse_seed_file(bad).is_none(), "{bad}");
        }
    }

    /// Fixed vector: the signature is deterministic, so a change of crate behaviour (or of the
    /// context strings) shows up here.
    #[test]
    fn stable_vector() {
        let sig = sign(&test_key(0), RELEASE_CONTEXT, b"vector");
        let digest = sig.bytes().fold(0u64, |h, b| h.wrapping_mul(1_099_511_628_211).wrapping_add(u64::from(b)));
        assert_eq!(digest, 17551393598643210553, "{sig:.40}");
    }
}
