# Changelog

## 0.1.1 (unreleased)

All twelve SDK crates keep the 0.1.0 public API and Rust 1.95 minimum. No source changes are required for callers.

- Require `serde_json` 1.0.157 or later in the 1.x series and update `httpsig` to 0.0.27 and `sfv` to 0.17.
- Refresh the SDK and application lockfiles, including `url` 2.5.9 and `curve25519-dalek` 5.1.0.
- Clarify that callers wait from receipt of a continuation response before sending the next request.

If you keep a lockfile, check your resolved versions when upgrading. The optional Biscuit profile still uses Biscuit 6 and carries [two RustSec findings](docs/verification.md#dependencies).

The delegation example now reports recoverable continuation refusals, retains the session for a retry and applies the five-second default when the server omits `wait`.

## 0.1.0

Initial public release.
