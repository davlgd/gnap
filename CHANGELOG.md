# Changelog

## 0.1.1 (unreleased)

All twelve SDK crates retain Rust 1.95 as their minimum. The optional Biscuit profile has a breaking API change in 0.1.1.

**Biscuit migration.** Update `biscuit-auth` to 7.0.0. Pass a `biscuit_auth::PrivateKey` to `gnap_biscuit::Issuer::new` in place of the removed `KeyPair`. Use `PrivateKey::new()` for a fresh Ed25519 root and `root.public()` for its public key. Update the root map passed to `VerifiedToken::from_token` to use Biscuit 7's `PublicKey`. This also applies to the `gnap::biscuit` re-export.

For ECDSA signatures, `VerifiedToken::revocation_identifiers` and the live callback now receive alternate signature forms after the per-block identifiers. Check the full list for revocation. The authorizer also enforces a 1,000-step Datalog budget.

- Require `serde_json` 1.0.157 or later in the 1.x series and update `httpsig` to 0.0.27 and `sfv` to 0.17.
- Refresh the SDK and application lockfiles, including `url` 2.5.9 and `curve25519-dalek` 5.1.0.
- Clarify that callers wait from receipt of a continuation response before sending the next request.

If you keep a lockfile, check your resolved versions when upgrading. The [verification guide](docs/verification.md#dependencies) covers all four dependency graphs.

The delegation example now reports recoverable continuation refusals, retains the session for a retry and applies the five-second default when the server omits `wait`.

## 0.1.0

Initial public release.
