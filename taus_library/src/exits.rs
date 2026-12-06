//! The signed exit list: the account service publishes it, clients find exits with it.
//!
//! Wire form: `{"list": base64url(list_json), "sig": base64url(ed25519 signature), "sig_pq":
//! base64url(ml-dsa-65 signature)}`, no padding. Both signatures cover the exact bytes inside
//! `list`, so there is nothing to canonicalise. `sig_pq` (see [`crate::pq`], context
//! [`pq::EXITS_CONTEXT`]) is optional on the wire so old clients, which ignore it, keep working
//! and the service can roll the key out; a verifier that embeds PQ keys requires it and `sig`
//! both. The keys are long-lived ones that clients embed, separate from the ticket key.
//!
//! Every field ends up in a URL, a pinned certificate or a WireGuard config, so each is
//! checked against a strict grammar by [`ExitList::validate`], which `verify_exit_list`
//! runs after the signature.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::pq;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::Signature;
pub use ed25519_dalek::VerifyingKey;
#[cfg(feature = "exits-sign")]
pub use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

pub const VERSION: u8 = 1;
/// Clock skew allowed for an `issued_at` in the future.
pub const MAX_SKEW: u64 = 24 * 3600;
/// A sensible `max_age` for `verify_exit_list`: a stale list can't be replayed forever. The
/// service re-signs every minute, so a week is generous.
pub const MAX_AGE: u64 = 7 * 24 * 3600;
pub const MAX_EXITS: usize = 64;
/// Larger envelopes are refused before any decoding.
pub const MAX_ENVELOPE: usize = 256 * 1024;
const MAX_CERT: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exit {
    /// e.g. `no-osl-1`: lowercase letters, digits and dashes.
    pub id: String,
    /// ISO 3166 alpha-2, upper case.
    pub country: String,
    pub city: String,
    /// `https://host:port` of the exit's API.
    pub api_url: String,
    /// The exit's self-signed API certificate (PEM): the only one trusted for `api_url`.
    pub api_cert: String,
    /// `ip:port` of the WireGuard endpoint (`[v6]:port` for IPv6). An address, never a DNS name.
    pub wg_endpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitList {
    pub v: u8,
    /// Unix seconds.
    pub issued_at: u64,
    pub exits: Vec<Exit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitsError {
    Malformed,
    BadSignature,
    /// The Ed25519 signature is fine but the post-quantum one is missing, malformed or invalid.
    BadPqSignature,
    UnknownVersion,
    /// Older than the caller's `max_age`.
    Stale,
    /// `issued_at` is further ahead than [`MAX_SKEW`].
    FromTheFuture,
    Empty,
    /// A field breaks its grammar, or an id repeats. Names the field.
    Invalid(&'static str),
}

impl std::fmt::Display for ExitsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed exit list"),
            Self::BadSignature => f.write_str("bad exit list signature"),
            Self::BadPqSignature => f.write_str("missing or bad post-quantum exit list signature"),
            Self::UnknownVersion => f.write_str("unknown exit list version"),
            Self::Stale => f.write_str("exit list is too old"),
            Self::FromTheFuture => f.write_str("exit list is dated in the future"),
            Self::Empty => f.write_str("exit list has no exits"),
            Self::Invalid(what) => write!(f, "invalid exit list: {what}"),
        }
    }
}

impl std::error::Error for ExitsError {}

#[derive(Serialize, Deserialize)]
struct Envelope {
    list: String,
    sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig_pq: Option<String>,
}

/// Sign `list` into its wire form, with `sig_pq` if `pq` is given. The caller validates first
/// ([`ExitList::validate`]): clients refuse an invalid list anyway.
#[cfg(feature = "exits-sign")]
pub fn sign_exit_list(key: &ed25519_dalek::SigningKey, pq: Option<&pq::SigningKey>, list: &ExitList) -> String {
    use ed25519_dalek::Signer;
    let bytes = serde_json::to_vec(list).expect("an exit list is always serialisable");
    let sig = key.sign(&bytes);
    let sig_pq = pq.map(|k| pq::sign(k, pq::EXITS_CONTEXT, &bytes));
    let envelope = Envelope { list: B64.encode(&bytes), sig: B64.encode(sig.to_bytes()), sig_pq };
    serde_json::to_string(&envelope).expect("an envelope is always serialisable")
}

/// A public key as `tausvpn_accounts keys generate` prints it: 32 bytes, standard base64.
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
/// `now` is unix seconds. A list older than `max_age` is refused (see [`MAX_AGE`]).
pub fn verify_exit_list(
    envelope: &str,
    keys: &[VerifyingKey],
    pq_keys: &[pq::VerifyingKey],
    now: u64,
    max_age: u64,
) -> Result<ExitList, ExitsError> {
    if envelope.len() > MAX_ENVELOPE {
        return Err(ExitsError::Malformed);
    }
    let Envelope { list, sig, sig_pq } = serde_json::from_str(envelope).map_err(|_| ExitsError::Malformed)?;
    let bytes = B64.decode(list).map_err(|_| ExitsError::Malformed)?;
    let sig = B64.decode(sig).map_err(|_| ExitsError::Malformed)?;
    let sig = Signature::from_slice(&sig).map_err(|_| ExitsError::Malformed)?;
    if !keys.iter().any(|k| k.verify_strict(&bytes, &sig).is_ok()) {
        return Err(ExitsError::BadSignature);
    }
    if !pq::check(pq_keys, pq::EXITS_CONTEXT, &bytes, sig_pq.as_deref()) {
        return Err(ExitsError::BadPqSignature);
    }
    let list: ExitList = serde_json::from_slice(&bytes).map_err(|_| ExitsError::Malformed)?;
    if list.v != VERSION {
        return Err(ExitsError::UnknownVersion);
    }
    if now.saturating_sub(list.issued_at) > max_age {
        return Err(ExitsError::Stale);
    }
    if list.issued_at.saturating_sub(now) > MAX_SKEW {
        return Err(ExitsError::FromTheFuture);
    }
    list.validate()?;
    Ok(list)
}

impl ExitList {
    /// At least one exit, at most [`MAX_EXITS`], every field in its grammar, ids unique.
    pub fn validate(&self) -> Result<(), ExitsError> {
        if self.exits.is_empty() {
            return Err(ExitsError::Empty);
        }
        if self.exits.len() > MAX_EXITS {
            return Err(ExitsError::Invalid("too many exits"));
        }
        for (i, e) in self.exits.iter().enumerate() {
            e.validate()?;
            if self.exits[..i].iter().any(|o| o.id == e.id) {
                return Err(ExitsError::Invalid("duplicate id"));
            }
        }
        Ok(())
    }
}

impl Exit {
    pub fn validate(&self) -> Result<(), ExitsError> {
        let check = |ok: bool, what| ok.then_some(()).ok_or(ExitsError::Invalid(what));
        let id = self.id.as_bytes();
        check(
            (1..=32).contains(&id.len())
                && id.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
                && id[0] != b'-'
                && id[id.len() - 1] != b'-',
            "id",
        )?;
        check(self.country.len() == 2 && self.country.bytes().all(|b| b.is_ascii_uppercase()), "country")?;
        check(
            (1..=64).contains(&self.city.chars().count())
                && !self.city.chars().any(|c| c.is_control() || hidden(c))
                && self.city.trim() == self.city,
            "city",
        )?;
        check(self.api_url.strip_prefix("https://").is_some_and(|a| host_port(a).is_some()), "api_url")?;
        check(self.wg_endpoint.parse::<SocketAddr>().is_ok_and(|a| a.port() != 0), "wg_endpoint")?;
        check(looks_like_cert(&self.api_cert), "api_cert")
    }
}

/// `host:port` where host is an IPv4 address, a bracketed IPv6 address or a DNS name, and
/// the port is 1-65535. Nothing else: no scheme, path, userinfo, spaces or control characters.
pub fn host_port(s: &str) -> Option<(&str, u16)> {
    let (host, port) = s.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    let ok = match host.strip_prefix('[') {
        Some(v6) => v6.strip_suffix(']')?.parse::<Ipv6Addr>().is_ok(),
        None => host.parse::<Ipv4Addr>().is_ok() || dns_name(host),
    };
    ok.then_some((host, port))
}

/// Bidirectional controls and zero-width characters: they reorder or hide text.
fn hidden(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Labels of letters, digits and dashes. The last label may not be all digits or start with
/// `0x`: resolvers and URL parsers read `1.2.3`, `0x7f.1` and the like as IPv4 addresses.
fn dns_name(s: &str) -> bool {
    let last = s.rsplit('.').next().unwrap_or_default();
    s.len() <= 253
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !last.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x"))
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// One PEM certificate: the armour lines around base64 lines. Parsing the DER is the TLS
/// stack's job; this keeps anything else (more blocks, odd bytes) out.
fn looks_like_cert(pem: &str) -> bool {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let Some(body) = pem.trim().strip_prefix(BEGIN).and_then(|r| r.strip_suffix(END)) else {
        return false;
    };
    pem.len() <= MAX_CERT
        && body.len() > 3
        && body.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=\n".contains(&b))
}

#[cfg(all(test, feature = "exits-sign", feature = "pq-test-keys"))]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const NOW: u64 = 1_800_000_000;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn exit(id: &str) -> Exit {
        Exit {
            id: id.into(),
            country: "NO".into(),
            city: "Oslo".into(),
            api_url: "https://203.0.113.5:8443".into(),
            api_cert: "-----BEGIN CERTIFICATE-----\nMIIBqTCCAU6gAwIBAgIU\nabc+/=\n-----END CERTIFICATE-----\n".into(),
            wg_endpoint: "203.0.113.5:51820".into(),
        }
    }

    fn list() -> ExitList {
        ExitList { v: 1, issued_at: NOW, exits: vec![exit("no-osl-1"), exit("no-osl-2")] }
    }

    fn check(l: &ExitList) -> Result<ExitList, ExitsError> {
        let k = key(1);
        verify_exit_list(&sign_exit_list(&k, None, l), &[k.verifying_key()], &[], NOW, MAX_AGE)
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
    fn round_trip() {
        assert_eq!(check(&list()), Ok(list()));
    }

    #[test]
    fn tampered_list_or_signature() {
        let k = key(1);
        let keys = [k.verifying_key()];
        let env: Envelope = serde_json::from_str(&sign_exit_list(&k, None, &list())).unwrap();
        let mut evil = list();
        evil.exits[0].api_url = "https://198.51.100.1:8443".into();
        let forged = Envelope { list: B64.encode(serde_json::to_vec(&evil).unwrap()), sig: env.sig.clone(), sig_pq: None };
        let forged = serde_json::to_string(&forged).unwrap();
        assert_eq!(verify_exit_list(&forged, &keys, &[], NOW, MAX_AGE), Err(ExitsError::BadSignature));
        let mut sig = B64.decode(&env.sig).unwrap();
        sig[0] ^= 1;
        let bad = Envelope { list: env.list, sig: B64.encode(sig), sig_pq: None };
        let bad = serde_json::to_string(&bad).unwrap();
        assert_eq!(verify_exit_list(&bad, &keys, &[], NOW, MAX_AGE), Err(ExitsError::BadSignature));
    }

    #[test]
    fn wrong_key_and_rotation() {
        let signed = sign_exit_list(&key(1), None, &list());
        assert_eq!(
            verify_exit_list(&signed, &[key(2).verifying_key()], &[], NOW, MAX_AGE),
            Err(ExitsError::BadSignature)
        );
        assert_eq!(verify_exit_list(&signed, &[], &[], NOW, MAX_AGE), Err(ExitsError::BadSignature));
        let both = [key(2).verifying_key(), key(1).verifying_key()];
        assert!(verify_exit_list(&signed, &both, &[], NOW, MAX_AGE).is_ok());
    }

    #[test]
    fn too_old_and_future() {
        let k = key(1);
        let keys = [k.verifying_key()];
        let signed = sign_exit_list(&k, None, &list());
        assert!(verify_exit_list(&signed, &keys, &[], NOW + MAX_AGE, MAX_AGE).is_ok());
        assert_eq!(verify_exit_list(&signed, &keys, &[], NOW + MAX_AGE + 1, MAX_AGE), Err(ExitsError::Stale));
        // The signing clock is ahead of ours by up to MAX_SKEW.
        assert!(verify_exit_list(&signed, &keys, &[], NOW - MAX_SKEW, MAX_AGE).is_ok());
        assert_eq!(
            verify_exit_list(&signed, &keys, &[], NOW - MAX_SKEW - 1, MAX_AGE),
            Err(ExitsError::FromTheFuture)
        );
        assert_eq!(verify_exit_list(&signed, &keys, &[], 0, MAX_AGE), Err(ExitsError::FromTheFuture));
    }

    #[test]
    fn version_and_empty() {
        assert_eq!(check(&ExitList { v: 2, ..list() }), Err(ExitsError::UnknownVersion));
        assert_eq!(check(&ExitList { v: 0, ..list() }), Err(ExitsError::UnknownVersion));
        assert_eq!(check(&ExitList { exits: vec![], ..list() }), Err(ExitsError::Empty));
    }

    #[test]
    fn bad_fields() {
        type Set = fn(&mut Exit, &str);
        let cases: [(&str, Set, &[&str]); 6] = [
            ("id", |e, v| e.id = v.into(), &["", "NO-1", "-a", "a-", "a b", "a\n", &"a".repeat(33)]),
            ("country", |e, v| e.country = v.into(), &["", "N", "no", "NOR", "N1", "Ø\u{d8}"]),
            ("city", |e, v| e.city = v.into(), &["", " Oslo", "Os\nlo", "O\0", &"x".repeat(65), "Os\u{200B}lo", "\u{202E}olsO", "Oslo\u{2066}", "\u{FEFF}Oslo", "O\u{200F}"]),
            (
                "api_url",
                |e, v| e.api_url = v.into(),
                &[
                    "http://203.0.113.5:8443",
                    "https://203.0.113.5",
                    "https://203.0.113.5:0",
                    "https://203.0.113.5:+80",
                    "https://203.0.113.5:99999",
                    "https://203.0.113.5:8443/v1",
                    "https://u@203.0.113.5:8443",
                    "https://:8443",
                    "https://a b:8443",
                    "https://[::1:8443",
                    "https://-a.example:8443",
                    "https://1.2.3:8443",
                    "https://example.123:8443",
                    "https://0x7f.1:8443",
                    "https://exit.0x7f:8443",
                    "https://exit.0X7F:8443",
                    "https://256.1.1.1:8443",
                    "ftp://x:1",
                    "",
                ],
            ),
            (
                "wg_endpoint",
                |e, v| e.wg_endpoint = v.into(),
                &[
                    "203.0.113.5",
                    "203.0.113.5:51820\nPostUp = x",
                    "ho st:1",
                    "[2001:db8::1]",
                    ":1",
                    "x:65536",
                    "a..b:1",
                    "exit.example.com:51820",
                    "203.0.113.5:0",
                    "2001:db8::1:51820",
                    " 203.0.113.5:51820",
                ],
            ),
            (
                "api_cert",
                |e, v| e.api_cert = v.into(),
                &[
                    "",
                    "cert",
                    "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
                    "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
                    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
                    "-----BEGIN CERTIFICATE-----\nAA AA!\n-----END CERTIFICATE-----",
                ],
            ),
        ];
        for (name, set, values) in cases {
            for v in values {
                let mut l = list();
                set(&mut l.exits[1], v);
                assert_eq!(check(&l), Err(ExitsError::Invalid(name)), "{name} = {v:?}");
            }
        }
    }

    #[test]
    fn good_fields() {
        for (api, wg) in [
            ("https://exit.example.com:8443", "203.0.113.9:51820"),
            ("https://[2001:db8::5]:8443", "[2001:db8::5]:51820"),
            ("https://203.0.113.5:1", "203.0.113.5:65535"),
        ] {
            let mut l = list();
            l.exits[0].api_url = api.into();
            l.exits[0].wg_endpoint = wg.into();
            assert!(check(&l).is_ok(), "{api} {wg}");
        }
    }

    #[test]
    fn max_age_is_a_week() {
        assert_eq!(MAX_AGE, 7 * 24 * 3600);
    }

    #[test]
    fn two_keys_each_verify() {
        let (primary, backup) = (key(1), key(2));
        let keys = [primary.verifying_key(), backup.verifying_key()];
        for k in [&primary, &backup] {
            assert_eq!(verify_exit_list(&sign_exit_list(k, None, &list()), &keys, &[], NOW, MAX_AGE), Ok(list()));
        }
        let third = sign_exit_list(&key(3), None, &list());
        assert_eq!(verify_exit_list(&third, &keys, &[], NOW, MAX_AGE), Err(ExitsError::BadSignature));
    }

    #[test]
    fn dns_names_that_read_as_numbers() {
        for bad in ["1", "a.1", "1.2.3", "0x7f", "a.0x1", "a.0XFF", "0x", "a.", ".a"] {
            assert!(!dns_name(bad), "{bad}");
        }
        for good in ["a", "a.b", "exit.example.com", "1.example", "x0x.com", "a.0y", "a.b2"] {
            assert!(dns_name(good), "{good}");
        }
    }

    #[test]
    fn duplicate_ids_and_too_many() {
        let l = ExitList { exits: vec![exit("a"), exit("b"), exit("a")], ..list() };
        assert_eq!(check(&l), Err(ExitsError::Invalid("duplicate id")));
        let l = ExitList { exits: (0..=MAX_EXITS).map(|i| exit(&format!("x{i}"))).collect(), ..list() };
        assert_eq!(check(&l), Err(ExitsError::Invalid("too many exits")));
    }

    #[test]
    fn garbage() {
        let keys = [key(1).verifying_key()];
        for t in ["", "{}", "[]", "x", r#"{"list":"!!","sig":"!!"}"#, r#"{"list":"AAAA","sig":"AAAA"}"#] {
            assert_eq!(verify_exit_list(t, &keys, &[], NOW, MAX_AGE), Err(ExitsError::Malformed), "{t:?}");
        }
        let big = " ".repeat(MAX_ENVELOPE + 1);
        assert_eq!(verify_exit_list(&big, &keys, &[], NOW, MAX_AGE), Err(ExitsError::Malformed));
    }

    #[test]
    fn signed_garbage_is_malformed() {
        let k = key(1);
        let bytes = b"not json";
        let env = Envelope { list: B64.encode(bytes), sig: B64.encode(k.sign(bytes).to_bytes()), sig_pq: None };
        let env = serde_json::to_string(&env).unwrap();
        assert_eq!(verify_exit_list(&env, &[k.verifying_key()], &[], NOW, MAX_AGE), Err(ExitsError::Malformed));
    }

    #[test]
    fn small_order_key_rejected() {
        let mut id = [0u8; 32];
        id[0] = 1;
        let weak = VerifyingKey::from_bytes(&id).unwrap();
        let mut sig = [0u8; 64];
        sig[0] = 1;
        let bytes = serde_json::to_vec(&list()).unwrap();
        let env = Envelope { list: B64.encode(bytes), sig: B64.encode(sig), sig_pq: None };
        let env = serde_json::to_string(&env).unwrap();
        assert_eq!(verify_exit_list(&env, &[weak], &[], NOW, MAX_AGE), Err(ExitsError::BadSignature));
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
            let signed = sign_exit_list(&k, Some(&pq::test_key(n)), &list());
            assert_eq!(verify_exit_list(&signed, &keys, &pq_keys(), NOW, MAX_AGE), Ok(list()), "pq key {n}");
            // An installer/client without PQ keys still verifies it.
            assert!(verify_exit_list(&signed, &keys, &[], NOW, MAX_AGE).is_ok());
        }
    }

    #[test]
    fn pq_signature_required_when_keys_embedded() {
        let k = key(1);
        let keys = [k.verifying_key()];
        let old = sign_exit_list(&k, None, &list());
        assert!(!old.contains("sig_pq"));
        assert!(verify_exit_list(&old, &keys, &[], NOW, MAX_AGE).is_ok());
        assert_eq!(verify_exit_list(&old, &keys, &pq_keys(), NOW, MAX_AGE), Err(ExitsError::BadPqSignature));
        // Stripped from a dual-signed file.
        let dual = sign_exit_list(&k, Some(&pq::test_key(0)), &list());
        assert_eq!(verify_exit_list(&with_pq(&dual, None), &keys, &pq_keys(), NOW, MAX_AGE), Err(ExitsError::BadPqSignature));
        assert_eq!(verify_exit_list(&with_pq(&dual, Some(String::new())), &keys, &pq_keys(), NOW, MAX_AGE), Err(ExitsError::BadPqSignature));
    }

    #[test]
    fn bad_pq_signatures_refused() {
        let k = key(1);
        let keys = [k.verifying_key()];
        let signed = sign_exit_list(&k, Some(&pq::test_key(0)), &list());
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
            assert_eq!(verify_exit_list(&with_pq(&signed, Some(bad)), &keys, &pq_keys(), NOW, MAX_AGE), Err(ExitsError::BadPqSignature), "{what}");
        }
        // Signed by a key that is not embedded.
        let stranger = pq::signing_key(&[9; 32]);
        let foreign = sign_exit_list(&k, Some(&stranger), &list());
        assert_eq!(verify_exit_list(&foreign, &keys, &pq_keys(), NOW, MAX_AGE), Err(ExitsError::BadPqSignature));
    }

    #[test]
    fn swapped_pq_signature_refused() {
        // A valid sig_pq from another file (different content, or the other file type) is no good here.
        let k = key(1);
        let keys = [k.verifying_key()];
        let a = sign_exit_list(&k, Some(&pq::test_key(0)), &list());
        let other = sign_exit_list(&k, Some(&pq::test_key(0)), &ExitList { exits: vec![exit("other")], ..list() });
        assert_eq!(verify_exit_list(&with_pq(&a, Some(pq_of(&other))), &keys, &pq_keys(), NOW, MAX_AGE), Err(ExitsError::BadPqSignature));
        let bytes = B64.decode(serde_json::from_str::<Envelope>(&a).unwrap().list).unwrap();
        let wrong_context = pq::sign(&pq::test_key(0), pq::RELEASE_CONTEXT, &bytes);
        assert_eq!(verify_exit_list(&with_pq(&a, Some(wrong_context)), &keys, &pq_keys(), NOW, MAX_AGE), Err(ExitsError::BadPqSignature));
    }

    #[test]
    fn both_signatures_needed() {
        // A good sig_pq does not rescue a bad Ed25519 signature.
        let k = key(1);
        let signed = sign_exit_list(&k, Some(&pq::test_key(0)), &list());
        assert_eq!(verify_exit_list(&signed, &[key(2).verifying_key()], &pq_keys(), NOW, MAX_AGE), Err(ExitsError::BadSignature));
        assert_eq!(verify_exit_list(&signed, &[], &pq_keys(), NOW, MAX_AGE), Err(ExitsError::BadSignature));
    }

    /// A file signed by tooling of this version, frozen: it must keep verifying.
    #[test]
    fn stable_vector() {
        let signed = sign_exit_list(&key(1), Some(&pq::test_key(0)), &list());
        let env: Envelope = serde_json::from_str(&signed).unwrap();
        assert_eq!(env.sig, "MIAFqBPIX1cuSAyGsq0fY2XyNsg_Ef-ioH1bvvxgYNXbxJQS2O46BLo0T6nEG73I9VPu07PtytSrm87h1qkzDg");
        assert_eq!(&env.sig_pq.as_deref().unwrap()[..48], "mBFv9B2iSjeTl7rcdx3LqRp563fBk1IJ1WrRUky4YmSeNTgv");
        assert_eq!(verify_exit_list(&signed, &[key(1).verifying_key()], &pq_keys(), NOW, MAX_AGE), Ok(list()));
    }
}
