//! Access tickets: the account service signs them, exits verify them offline.
//!
//! Wire form: `base64url(payload) "." base64url(signature)`, no padding.
//! The payload is fixed-size binary: version (1 byte), random id (16 bytes),
//! expiry as big-endian unix seconds (8 bytes). It names no account.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signature, VerifyingKey};

const VERSION: u8 = 1;
const PAYLOAD_LEN: usize = 1 + 16 + 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    pub id: [u8; 16],
    /// Unix seconds. The ticket is invalid at `now >= expires`.
    pub expires: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketError {
    Malformed,
    UnknownVersion,
    BadSignature,
    Expired,
    /// `expires` is further away than the caller's `max_lifetime`: no honest
    /// signer issues such a ticket, so a leaked or misconfigured key is bounded.
    TooLong,
}

impl std::fmt::Display for TicketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed ticket",
            Self::UnknownVersion => "unknown ticket version",
            Self::BadSignature => "bad ticket signature",
            Self::Expired => "ticket expired",
            Self::TooLong => "ticket lifetime too long",
        })
    }
}

impl std::error::Error for TicketError {}

impl Ticket {
    #[cfg(feature = "ticket-sign")]
    fn encode(&self) -> [u8; PAYLOAD_LEN] {
        let mut b = [0; PAYLOAD_LEN];
        b[0] = VERSION;
        b[1..17].copy_from_slice(&self.id);
        b[17..].copy_from_slice(&self.expires.to_be_bytes());
        b
    }
}

/// Sign `ticket` into its wire form.
#[cfg(feature = "ticket-sign")]
pub fn sign(key: &ed25519_dalek::SigningKey, ticket: &Ticket) -> String {
    use ed25519_dalek::Signer;
    let payload = ticket.encode();
    let sig = key.sign(&payload);
    format!("{}.{}", B64.encode(payload), B64.encode(sig.to_bytes()))
}

/// Check `token` against any of `keys` and against `now` (unix seconds).
/// Signatures are checked strictly (no malleable or small-order encodings).
/// A ticket expiring after `now + max_lifetime` is rejected with `TooLong`.
pub fn verify(
    token: &str,
    keys: &[VerifyingKey],
    now: u64,
    max_lifetime: u64,
) -> Result<Ticket, TicketError> {
    let (p, s) = token.split_once('.').ok_or(TicketError::Malformed)?;
    let payload = B64.decode(p).map_err(|_| TicketError::Malformed)?;
    let sig = B64.decode(s).map_err(|_| TicketError::Malformed)?;
    let payload: [u8; PAYLOAD_LEN] = payload.try_into().map_err(|_| TicketError::Malformed)?;
    let sig = Signature::from_slice(&sig).map_err(|_| TicketError::Malformed)?;
    if payload[0] != VERSION {
        return Err(TicketError::UnknownVersion);
    }
    if !keys.iter().any(|k| k.verify_strict(&payload, &sig).is_ok()) {
        return Err(TicketError::BadSignature);
    }
    let ticket = Ticket {
        id: payload[1..17].try_into().unwrap(),
        expires: u64::from_be_bytes(payload[17..].try_into().unwrap()),
    };
    if now >= ticket.expires {
        return Err(TicketError::Expired);
    }
    if ticket.expires > now.saturating_add(max_lifetime) {
        return Err(TicketError::TooLong);
    }
    Ok(ticket)
}

#[cfg(all(test, feature = "ticket-sign"))]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const LIFE: u64 = 1000;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn ticket() -> Ticket {
        Ticket {
            id: [7; 16],
            expires: 1000,
        }
    }

    #[test]
    fn round_trip() {
        let k = key(1);
        let t = sign(&k, &ticket());
        assert_eq!(verify(&t, &[k.verifying_key()], 999, LIFE), Ok(ticket()));
    }

    #[test]
    fn tampered_payload() {
        let k = key(1);
        let t = sign(&k, &ticket());
        let (_, s) = t.split_once('.').unwrap();
        let forged = Ticket {
            expires: 9999,
            ..ticket()
        };
        let t = format!("{}.{s}", B64.encode(forged.encode()));
        assert_eq!(
            verify(&t, &[k.verifying_key()], 0, LIFE),
            Err(TicketError::BadSignature)
        );
    }

    #[test]
    fn tampered_signature() {
        let k = key(1);
        let t = sign(&k, &ticket());
        let (p, s) = t.split_once('.').unwrap();
        let mut sig = B64.decode(s).unwrap();
        sig[0] ^= 1;
        let t = format!("{p}.{}", B64.encode(sig));
        assert_eq!(
            verify(&t, &[k.verifying_key()], 0, LIFE),
            Err(TicketError::BadSignature)
        );
    }

    #[test]
    fn wrong_key() {
        let t = sign(&key(1), &ticket());
        assert_eq!(
            verify(&t, &[key(2).verifying_key()], 0, LIFE),
            Err(TicketError::BadSignature)
        );
        assert_eq!(verify(&t, &[], 0, LIFE), Err(TicketError::BadSignature));
    }

    #[test]
    fn key_rotation() {
        let (old, new) = (key(1), key(2));
        let keys = [new.verifying_key(), old.verifying_key()];
        assert!(verify(&sign(&old, &ticket()), &keys, 0, LIFE).is_ok());
        assert!(verify(&sign(&new, &ticket()), &keys, 0, LIFE).is_ok());
    }

    #[test]
    fn expiry_boundary() {
        let k = key(1);
        let t = sign(&k, &ticket());
        let keys = [k.verifying_key()];
        assert!(verify(&t, &keys, 999, LIFE).is_ok());
        assert_eq!(verify(&t, &keys, 1000, LIFE), Err(TicketError::Expired));
        assert_eq!(verify(&t, &keys, 5000, LIFE), Err(TicketError::Expired));
    }

    #[test]
    fn unknown_version() {
        let k = key(1);
        let mut payload = ticket().encode();
        payload[0] = 2;
        let t = format!(
            "{}.{}",
            B64.encode(payload),
            B64.encode(k.sign(&payload).to_bytes())
        );
        assert_eq!(
            verify(&t, &[k.verifying_key()], 0, LIFE),
            Err(TicketError::UnknownVersion)
        );
    }

    #[test]
    fn garbage() {
        let keys = [key(1).verifying_key()];
        for t in ["", ".", "abc", "!!!.!!!", "AAAA.AAAA", "a.b.c"] {
            assert_eq!(
                verify(t, &keys, 0, LIFE),
                Err(TicketError::Malformed),
                "{t:?}"
            );
        }
    }

    #[test]
    fn extra_dots() {
        let k = key(1);
        let t = sign(&k, &ticket());
        let keys = [k.verifying_key()];
        assert_eq!(
            verify(&format!("{t}."), &keys, 0, LIFE),
            Err(TicketError::Malformed)
        );
        assert_eq!(
            verify(&format!("{t}.x"), &keys, 0, LIFE),
            Err(TicketError::Malformed)
        );
        assert_eq!(
            verify(&format!(".{t}"), &keys, 0, LIFE),
            Err(TicketError::Malformed)
        );
    }

    #[test]
    fn too_long() {
        let k = key(1);
        let keys = [k.verifying_key()];
        let t = sign(&k, &ticket());
        // expires 1000: allowed up to now + life.
        assert!(verify(&t, &keys, 0, 1000).is_ok());
        assert_eq!(verify(&t, &keys, 0, 999), Err(TicketError::TooLong));
        let huge = Ticket {
            expires: u64::MAX,
            ..ticket()
        };
        let t = sign(&k, &huge);
        assert_eq!(verify(&t, &keys, 5, 100), Err(TicketError::TooLong));
        assert!(verify(&t, &keys, 5, u64::MAX).is_ok());
    }

    #[test]
    fn small_order_key_rejected() {
        // The identity point as a public key, with the identity signature: accepted by
        // lenient verification for any message, refused by verify_strict.
        let mut id = [0u8; 32];
        id[0] = 1;
        let weak = VerifyingKey::from_bytes(&id).unwrap();
        let mut sig = [0u8; 64];
        sig[0] = 1;
        let payload = ticket().encode();
        let t = format!("{}.{}", B64.encode(payload), B64.encode(sig));
        assert_eq!(verify(&t, &[weak], 0, LIFE), Err(TicketError::BadSignature));
    }
}
