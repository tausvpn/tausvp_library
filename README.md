# tausvp_library

---

## About this source release

Shared types and verification code: wire API, tickets, signed exit list, signed release manifest, ML-DSA-65.

Part of TausVPN's source release: a snapshot of the released source, without history, under GPL-3.0-only (see `LICENSE`). The repositories are meant to sit side by side (relative `path` dependencies): `git clone` all of them into one folder. Deployment configuration, provider tooling and secrets are not published. Source: https://github.com/tausvpn/tausvp_library

### Build

`cd taus_library && cargo test --locked`. Consumers pick features (`ticket-verify`, `exits-verify`, `release-verify`, ...); there are no defaults.

### Verify a release

- A release is `https://download.tausvpn.net/latest.json` plus the files it lists. It is a JSON envelope `{manifest, sig, sig_pq}`: `manifest` and both signatures are base64url without padding, the public keys in the code are standard base64. Both signatures cover the exact manifest bytes: Ed25519 (`sig`, `verify_strict`) and ML-DSA-65 / FIPS 204 (`sig_pq`, context `tausvpn/release-manifest/v1`). Both must verify, each against one of the embedded keys. The manifest lists every file with its size and SHA-256.
- Release public keys: `RELEASE_KEYS` (Ed25519) and `RELEASE_PQ_KEYS` (ML-DSA-65), two each (primary and backup), in `tausvpn_installer/src/lib.rs`. Verification code: `tausvp_library/taus_library/src/release.rs` and `pq.rs`.
- The signed exit list uses the same two algorithms with context `tausvpn/exit-list/v1`; its keys are `LIST_KEYS` and `LIST_PQ_KEYS` in `tausvpn_client/src/exits.rs` and `tausvpn_service/src/exits.rs`.
- Check a download yourself, no secret needed: in `tausvpn_installer`, `cargo run --release --locked --features tool --bin release -- verify latest.json --file TausVPN.exe=PATH`. It verifies both signatures with the embedded keys, prints the manifest and compares each given file's SHA-256 with the manifest.
- The setup program `TausVPN-setup.exe` is not listed in the manifest (it is what fetches it). Its SHA-256 is on the download page and in `SHA256SUMS` next to it. Those are not signed yet: they only tell you the file you got is the one that was published, not who published it.
- The Linux `.deb` is not published yet.
- Builds are not reproducible yet. Compare the hash of the file you downloaded with the manifest, not with a build of your own.


### Security

Report vulnerabilities to support@tausvpn.net (see `SECURITY.md`).
