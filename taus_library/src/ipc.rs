//! The local protocol between the GUI and the privileged daemon.
//!
//! A frame is a 4-byte big-endian length and that many bytes of JSON. Each side sends
//! [`Hello`] first. The daemon answers a [`PROTOCOL_VERSION`] mismatch with
//! [`Response::Incompatible`]. Nothing here carries a WireGuard key: the daemon alone holds it.
//! Everything is pure: no I/O, no OS code.

use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const PROTOCOL_VERSION: u16 = 1;
/// Larger frames are refused from the header alone, before anything is buffered or parsed.
pub const MAX_FRAME: usize = 64 * 1024;
const DIGITS: usize = 20;

/// The 20-digit account number, a bearer credential: `Debug` never prints it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Number(String);

impl Number {
    /// Accepts spaces and dashes between the digits, as people write them.
    pub fn parse(s: &str) -> Option<Self> {
        let digits: String = s.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
        (digits.len() == DIGITS && digits.bytes().all(|b| b.is_ascii_digit())).then_some(Self(digits))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Number {
    type Error = &'static str;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s).ok_or("not a 20-digit account number")
    }
}

impl std::fmt::Debug for Number {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Number(<redacted>)")
    }
}

/// A voucher code: a credential until redeemed, so `Debug` never prints it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Voucher(pub String);

impl std::fmt::Debug for Voucher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Voucher(<redacted>)")
    }
}

/// First frame each way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol: u16,
    pub app_version: String,
}

impl Hello {
    pub fn new(app_version: impl Into<String>) -> Self {
        Self { protocol: PROTOCOL_VERSION, app_version: app_version.into() }
    }

    /// The daemon's check of the GUI's hello.
    pub fn check(&self) -> Result<(), Response> {
        if self.protocol == PROTOCOL_VERSION {
            Ok(())
        } else {
            Err(Response::Incompatible { daemon: PROTOCOL_VERSION })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub lockdown: bool,
    pub auto_connect: bool,
    pub exit: Option<String>,
}

/// Closed, so the GUI never parses message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorKind {
    NoAccount,
    Expired,
    ExitRefused { status: u16 },
    Network,
    Backend,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelState {
    Disconnected,
    Connecting { exit: String },
    Connected { exit: String },
    Disconnecting,
    /// `blocked`: the firewall still blocks traffic until the user disconnects.
    Error { blocked: bool, reason: ErrorKind },
}

/// `Status`'s answer: the state plus what a connected tunnel shows. The exit's public IP is
/// not private; the user's address and account never appear here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: TunnelState,
    /// The connected exit's IP, without the port.
    pub exit_ip: Option<String>,
    /// Bytes per second over the last sample, from the tunnel's counters.
    pub rx_bps: u64,
    pub tx_bps: u64,
}

/// An exit as the GUI sees it: no certificate, no endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitInfo {
    pub id: String,
    pub country: String,
    pub city: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    Status,
    Subscribe,
    ListExits,
    Connect { exit: String },
    Disconnect,
    CreateAccount,
    SetAccount { number: Number },
    LogOut,
    RevealAccount,
    AccountStatus,
    RedeemVoucher { code: Voucher },
    SetSettings(Settings),
    GetSettings,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Ok,
    State(TunnelState),
    Status(Status),
    Exits(Vec<ExitInfo>),
    AccountCreated { number: Number },
    /// `RevealAccount`'s answer, to the owner only.
    AccountNumber { number: Number },
    Account { paid_until: Option<u64>, has_number: bool },
    Settings(Settings),
    Error { kind: ErrorKind, message: String },
    Denied,
    Incompatible { daemon: u16 },
}

/// Pushed to subscribers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    State(TunnelState),
    Account { paid_until: Option<u64> },
    ExitsChanged,
}

/// What the daemon sends on a subscribed connection: answers and events interleave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Server {
    Response(Response),
    Event(Event),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    TooLarge,
    Malformed,
}

/// Header plus JSON, ready to write.
pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(msg).map_err(|_| FrameError::Malformed)?;
    if body.len() > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decodes the first frame in `buf`: `Ok(None)` means more bytes are needed, otherwise the
/// message and the bytes it used. An oversize length is an error as soon as the header is in.
pub fn decode<T: DeserializeOwned>(buf: &[u8]) -> Result<Option<(T, usize)>, FrameError> {
    let Some(header) = buf.first_chunk::<4>() else { return Ok(None) };
    let len = u32::from_be_bytes(*header) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    let Some(body) = buf[4..].get(..len) else { return Ok(None) };
    let msg = serde_json::from_slice(body).map_err(|_| FrameError::Malformed)?;
    Ok(Some((msg, 4 + len)))
}

/// Who is on the other end, as the OS says (not as the client claims): the transport fills it
/// from `SO_PEERCRED` / `getpeereid` / the pipe client's token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// The uid or SID, as text.
    pub id: String,
    /// Admin or root.
    pub is_admin: bool,
}

/// The owner rule. `owner` is the stored principal id, if an account was ever set.
///
/// - `Status`, `Subscribe`, `ListExits`: any admitted peer.
/// - `CreateAccount`, `SetAccount`: any peer while there is no owner (it becomes the owner,
///   see [`becomes_owner`]); afterwards only the owner or an admin.
/// - Everything else (connect, disconnect, log out, reveal, settings, account status,
///   vouchers): the owner or an admin. Account state is private to them.
pub fn authorise(peer: &Peer, owner: Option<&str>, req: &Request) -> bool {
    use Request::*;
    match req {
        Status | Subscribe | ListExits => true,
        CreateAccount | SetAccount { .. } if owner.is_none() => true,
        _ => peer.is_admin || owner == Some(peer.id.as_str()),
    }
}

/// Whether an allowed request makes its sender the owner.
pub fn becomes_owner(req: &Request) -> bool {
    matches!(req, Request::CreateAccount | Request::SetAccount { .. })
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: &str = "12345678901234567890";

    fn number() -> Number {
        Number::parse(N).unwrap()
    }

    fn settings() -> Settings {
        Settings { lockdown: true, auto_connect: false, exit: Some("no-osl-1".into()) }
    }

    fn requests() -> Vec<Request> {
        vec![
            Request::Status,
            Request::Subscribe,
            Request::ListExits,
            Request::Connect { exit: "no-osl-1".into() },
            Request::Disconnect,
            Request::CreateAccount,
            Request::SetAccount { number: number() },
            Request::LogOut,
            Request::RevealAccount,
            Request::AccountStatus,
            Request::RedeemVoucher { code: Voucher("abc".into()) },
            Request::SetSettings(settings()),
            Request::GetSettings,
        ]
    }

    fn states() -> Vec<TunnelState> {
        vec![
            TunnelState::Disconnected,
            TunnelState::Connecting { exit: "a".into() },
            TunnelState::Connected { exit: "a".into() },
            TunnelState::Disconnecting,
            TunnelState::Error { blocked: true, reason: ErrorKind::ExitRefused { status: 402 } },
            TunnelState::Error { blocked: false, reason: ErrorKind::Network },
        ]
    }

    fn responses() -> Vec<Response> {
        let mut v = vec![
            Response::Ok,
            Response::Status(Status {
                state: TunnelState::Connected { exit: "a".into() },
                exit_ip: Some("203.0.113.5".into()),
                rx_bps: 1,
                tx_bps: 2,
            }),
            Response::Exits(vec![ExitInfo { id: "a".into(), country: "NO".into(), city: "Oslo".into() }]),
            Response::AccountCreated { number: number() },
            Response::AccountNumber { number: number() },
            Response::Account { paid_until: Some(9), has_number: true },
            Response::Account { paid_until: None, has_number: false },
            Response::Settings(settings()),
            Response::Denied,
            Response::Incompatible { daemon: 7 },
        ];
        for kind in [ErrorKind::NoAccount, ErrorKind::Expired, ErrorKind::Network, ErrorKind::Backend] {
            v.push(Response::Error { kind, message: "m".into() });
        }
        v.extend(states().into_iter().map(Response::State));
        v
    }

    fn round_trip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(msg: T) {
        let bytes = encode(&msg).unwrap();
        let (back, used): (T, usize) = decode(&bytes).unwrap().unwrap();
        assert_eq!(back, msg);
        assert_eq!(used, bytes.len());
    }

    #[test]
    fn every_message_round_trips() {
        requests().into_iter().for_each(round_trip);
        responses().into_iter().for_each(round_trip);
        round_trip(Hello::new("1.2.3"));
        round_trip(Event::ExitsChanged);
        round_trip(Event::Account { paid_until: Some(1) });
        for s in states() {
            round_trip(Event::State(s));
        }
        round_trip(Server::Response(Response::Ok));
        round_trip(Server::Event(Event::ExitsChanged));
    }

    #[test]
    fn partial_frames_ask_for_more() {
        let bytes = encode(&Request::Status).unwrap();
        for cut in 0..bytes.len() {
            assert_eq!(decode::<Request>(&bytes[..cut]), Ok(None), "cut at {cut}");
        }
    }

    #[test]
    fn two_frames_decode_one_at_a_time() {
        let mut bytes = encode(&Request::Status).unwrap();
        bytes.extend(encode(&Request::Disconnect).unwrap());
        let (first, used): (Request, _) = decode(&bytes).unwrap().unwrap();
        assert_eq!(first, Request::Status);
        let (second, _): (Request, _) = decode(&bytes[used..]).unwrap().unwrap();
        assert_eq!(second, Request::Disconnect);
    }

    #[test]
    fn oversize_is_rejected_from_the_header() {
        let header = ((MAX_FRAME + 1) as u32).to_be_bytes();
        assert_eq!(decode::<Request>(&header), Err(FrameError::TooLarge));
        assert_eq!(decode::<Request>(&u32::MAX.to_be_bytes()), Err(FrameError::TooLarge));
        let big = Request::Connect { exit: "x".repeat(MAX_FRAME) };
        assert_eq!(encode(&big), Err(FrameError::TooLarge));
    }

    #[test]
    fn largest_frame_is_accepted() {
        let body = format!("\"{}\"", "a".repeat(MAX_FRAME - 2));
        let mut buf = (MAX_FRAME as u32).to_be_bytes().to_vec();
        buf.extend(body.as_bytes());
        // Valid JSON of the cap's size is read in full; it just is not a Request.
        assert_eq!(decode::<Request>(&buf), Err(FrameError::Malformed));
        assert_eq!(decode::<String>(&buf).unwrap().unwrap().1, buf.len());
    }

    #[test]
    fn garbage_is_malformed() {
        let frame = |body: &[u8]| {
            let mut v = (body.len() as u32).to_be_bytes().to_vec();
            v.extend(body);
            v
        };
        for body in [&b"not json"[..], b"", b"{}", b"\"Nope\"", b"{\"Connect\":{}}", b"\xff\xfe"] {
            assert_eq!(decode::<Request>(&frame(body)), Err(FrameError::Malformed), "{body:?}");
        }
    }

    #[test]
    fn number_must_be_20_digits_on_the_wire() {
        for bad in ["\"123\"", "\"1234567890123456789a\"", "\"123456789012345678901\"", "12345678901234567890"] {
            let json = format!("{{\"SetAccount\":{{\"number\":{bad}}}}}");
            assert!(serde_json::from_str::<Request>(&json).is_err(), "{bad}");
        }
        assert_eq!(Number::parse("1234 5678-9012 3456 7890"), Some(number()));
    }

    #[test]
    fn handshake() {
        assert_eq!(Hello::new("x").check(), Ok(()));
        let old = Hello { protocol: PROTOCOL_VERSION + 1, app_version: "9".into() };
        assert_eq!(old.check(), Err(Response::Incompatible { daemon: PROTOCOL_VERSION }));
        let zero = Hello { protocol: 0, ..old };
        assert!(zero.check().is_err());
    }

    #[test]
    fn debug_redacts_secrets() {
        let all = format!(
            "{:?} {:?} {:?} {:?} {:?}",
            requests(),
            responses(),
            number(),
            Voucher("SECRETCODE".into()),
            Server::Response(Response::AccountCreated { number: number() }),
        );
        for secret in [N, "SECRETCODE", "\"abc\""] {
            assert!(!all.contains(secret), "{secret} leaked");
        }
        assert!(all.contains("<redacted>"));
    }

    fn peer(id: &str, is_admin: bool) -> Peer {
        Peer { id: id.into(), is_admin }
    }

    #[test]
    fn owner_rule() {
        let open = [Request::Status, Request::Subscribe, Request::ListExits];
        let account = [Request::CreateAccount, Request::SetAccount { number: number() }];
        let owned: Vec<Request> = requests()
            .into_iter()
            .filter(|r| !open.contains(r) && !account.contains(r))
            .chain(account.clone())
            .collect();

        let owner = peer("1000", false);
        let other = peer("1001", false);
        let admin = peer("0", true);
        let admin_owner = peer("500", true);

        for r in &open {
            for p in [&owner, &other, &admin] {
                assert!(authorise(p, Some("1000"), r), "{r:?}");
                assert!(authorise(p, None, r), "{r:?}");
            }
        }
        for r in &owned {
            assert!(authorise(&owner, Some("1000"), r), "{r:?}");
            assert!(authorise(&admin, Some("1000"), r), "{r:?}");
            assert!(authorise(&admin_owner, Some("500"), r), "{r:?}");
            assert!(!authorise(&other, Some("1000"), r), "{r:?}");
        }
        // No owner yet: anyone may start an account, nobody unprivileged may do the rest.
        for r in &account {
            assert!(authorise(&other, None, r), "{r:?}");
            assert!(becomes_owner(r));
        }
        for r in owned.iter().filter(|r| !account.contains(r)) {
            assert!(!authorise(&other, None, r), "{r:?}");
            assert!(authorise(&admin, None, r), "{r:?}");
            assert!(!becomes_owner(r));
        }
        assert!(!becomes_owner(&Request::Connect { exit: "a".into() }));
    }

    #[test]
    fn owner_id_is_matched_exactly() {
        let p = peer("100", false);
        assert!(!authorise(&p, Some("1000"), &Request::Disconnect));
        assert!(!authorise(&p, Some(""), &Request::Disconnect));
        assert!(!authorise(&peer("", false), None, &Request::Disconnect));
    }
}
