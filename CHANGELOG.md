# Changelog

## Unreleased

- Return `invalid_flag` for repeated flags on a token request. When constructing requests in Rust, use the typed `access_token` field. Serialization rejects duplicate flags and an `access_token` entry in request extensions.

## 0.1.1

All twelve SDK crates retain Rust 1.95 as their minimum. The optional Biscuit profile has a breaking API change in 0.1.1.

**Biscuit migration.** Update `biscuit-auth` to 7.0.0. Pass a `biscuit_auth::PrivateKey` to `gnap_biscuit::Issuer::new` in place of the removed `KeyPair`. Use `PrivateKey::new()` for a fresh Ed25519 root and `root.public()` for its public key. Update the root map passed to `VerifiedToken::from_token` to use Biscuit 7's `PublicKey`. This also applies to the `gnap::biscuit` re-export.

For ECDSA signatures, `VerifiedToken::revocation_identifiers` now returns alternate signature forms after the per-block identifiers. The live callback receives the same list. Check every entry for revocation. The authorizer also enforces a 1,000-step Datalog budget.

- Require `serde_json` 1.0.157 or later in the 1.x series and update `httpsig` to 0.0.27 and `sfv` to 0.17.
- Refresh the SDK and application lockfiles, including `url` 2.5.9 and `curve25519-dalek` 5.1.0.
- Clarify that callers wait from receipt of a continuation response before sending the next request.

If you keep a lockfile, check your resolved versions when upgrading. The [verification guide](docs/verification.md#dependencies) covers all four dependency graphs.

The delegation example now reports refusals when you poll, modify or revoke a grant. If the server offers a new continuation, the demo keeps the session open for a retry and shows the new wait. It defaults to five seconds when the server omits `wait`. Local failures leave the original deadline unchanged.

## 0.1.0

Initial public release.
