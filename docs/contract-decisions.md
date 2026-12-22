# Review an SDK change for 0.23

Review 0.23.x patches against these decisions. The applications and comparison runners inform this update to the [compatibility proposal](compatibility.md). Treat each later 0.x minor as a separate upgrade. The maintainer decides whether to release a patch and what to guarantee for 1.0.

## Check the twelve crates

Keep all SDK crates at the same resolved version. Preserve public paths, constructors, fields, variants, implementations, ownership, bounds and associated types. Check that callers can still use trait objects and borrowed adapters. The [declaration comparison](releasing.md#compare-the-sdk) misses some of those constraints. Each row links a caller and a sample check.

| Crate | Keep in a patch | Outside the contract | Caller | Check |
| --- | --- | --- | --- | --- |
| [`gnap`](../crates/gnap) | Module paths, feature combinations, `full` and type identity across imports | Which roles you enable | [Reader](../compatibility/wire.rs) | [Imports](../tools/check_consumers.py) |
| [`gnap-registry`](../crates/gnap-registry) | All nine exhaustive enums, including `ErrorCode`, their wire names and `Unregistered` strings | Handling unknown names | [Matches](../compatibility/registry.rs) | [Serde](../crates/gnap-registry/tests/serde.rs) |
| [`gnap-types`](../crates/gnap-types) | Message forms, codes, extension maps and `Send + Sync` for owned `GrantRequest` and `GrantResponse` | JSON spacing, key order and memory layout | [Reader](../compatibility/wire.rs) | [Auto traits](../crates/gnap-types/tests/compatibility.rs) |
| [`gnap-core`](../crates/gnap-core) | `State` transitions, waits, error codes, response constraints and version 1 checkpoint recovery | Storage budget and record migration | [Recovery](../compatibility/recovery.rs) | [Transitions](../crates/gnap-core/tests/specification.rs) |
| [`gnap-crypto`](../crates/gnap-crypto) | Signing, verification, replay callbacks, JWK exchange and `ProofError` categories | Key custody and method selection | [Lab signer](../apps/delegation-demo/src/lab.rs) | [Key types](../crates/gnap-crypto/tests/key_types.rs) |
| [`gnap-client`](../crates/gnap-client) | Session steps, blocking transport and the `ClientError` distinction between transport failure and server refusal | HTTP client, callback routing and local state | [Transport](../compatibility/calls.rs) | [Sessions](../crates/gnap-client/tests/flow.rs) |
| [`gnap-as`](../crates/gnap-as) | Policy and storage traits, grant outcomes and atomic revision checks, including conflicts in `MemoryStorage` | Owner identity, durable transactions and backups | [First read](../starters/read/src/main.rs) | [Store](../crates/gnap-as/tests/storage.rs) |
| [`gnap-rs`](../crates/gnap-rs) | Authorized content and the two `AuthorizationError` outcomes, `Denied` and `Unavailable` | Audience, local rights and HTTP status mapping | [Authorizer](../compatibility/calls.rs) | [Decisions](../crates/gnap-rs/tests/authorize.rs) |
| [`gnap-subject`](../crates/gnap-subject) | Assertion issuance, verification, identity accessors and `AssertionError` cases such as recipient and nonce mismatch | Trusted issuers and disclosure policy | [Session](../crates/gnap-client/src/session.rs) | [ID token](../crates/gnap-subject/tests/id_token.rs) |
| [`gnap-biscuit`](../crates/gnap-biscuit) | File rights, attenuation, live decisions and distinct `Error` cases for denial and outage | Root selection and authority availability | [Files](../apps/biscuit-files/src/resource.rs) | [File policy](../crates/gnap-biscuit/tests/file_profile.rs) |
| [`gnap-net`](../crates/gnap-net) | The `public_ip` classification of a `std::net::IpAddr` and its Boolean result | Destination policy and connection handling | [Workbench](../apps/conformance-web/src/probe.rs) | [Addresses](../crates/gnap-net/src/lib.rs) |
| [`gnap-conformance`](../crates/gnap-conformance) | Public library types, `cli::Report`, commands, options, exit codes, required fields, finding IDs and their meaning | Human output and which profiles you require | [CLI](../crates/gnap-conformance/src/main.rs) | [Reports](../crates/gnap-conformance/tests/cli.rs) |

The [inventory check](../tools/check_contract_decisions.py) matches each decision to the consumer matrix. Keep the [0.3.0 baseline](../compatibility/0.3.0.txt) fixed and review the [delta](../compatibility/changes.txt). Run the [downstream tests](../tools/check_contracts.py) separately. From 0.18, four cases in `calls.rs` check owned messages, a borrowed transport error, a stale grant write and the content returned after authorization.

## Compare types before you upgrade

Keep the Rust 1.95 minimum for all twelve crates. Only [the facade](../crates/gnap/README.md) declares Cargo features. Default and minimal builds expose `core`, `crypto`, `registry` and `types`. Preserve all 128 subsets of the seven role features and the `full` shorthand. The `server` feature exposes `gnap-as`. A transitive dependency alone doesn't enable a facade module.

Review dependency types wherever callers pass values or implement traits. The [lockfile](../Cargo.lock) records one resolution. Check which versions Cargo actually resolves in your application.

- `gnap-registry`, `gnap-types` and `gnap-conformance` implement Serde 1's `Serialize` and `Deserialize`.
- `gnap-types`, `gnap-crypto` and `gnap-biscuit` expose `serde_json` 1 types `Map` and `Value`.
- [`gnap-biscuit`](../crates/gnap-biscuit/src/lib.rs) takes `PrivateKey` and `PublicKey` from `biscuit-auth` 7.0.0.
- [`gnap-conformance`](../crates/gnap-conformance/src/net.rs) exposes `tokio::runtime::Handle` (Tokio 1) and `reqwest::Url` (`url` 2 via reqwest 0.13).

Preserve SDK types across crates too. The client re-exports HTTP messages from `gnap-types`. Its sessions use `gnap-core` state, `gnap-crypto` signers and `gnap-subject` trust. The AS accepts a core grant in a store record. The RS takes client transport and proof callbacks. Two copies of a crate can give those types different identities.

Match typed errors and GNAP codes. Diagnostic strings and debug formatting can change. Keep a fallback for the five `#[non_exhaustive]` enums. These are `ClientError` in the client and `ProofError`, `PublicKey`, `DigestAlgorithm` and `HashMethod` in `gnap-crypto`. Adding a variant to any other public enum breaks exhaustive matches. Check [JSON forms](support-matrix.md#rust-and-json-compatibility) separately.

## Decide what to copy

The [first application](../starters/read/src/main.rs) owns the session, clock, note, consent policy and volatile stores. The client calls [`HttpTransport::send`](../crates/gnap-client/src/transport.rs) synchronously. Its associated error type needs only `Display`. Preserve the exact method, URI, header order and body bytes in your adapter. A timeout after sending the request leaves the remote outcome unknown.

The [HTTPS adapter](../starters/https/README.md#reuse-the-outgoing-client) serves the starter and the separate role processes. Share one absolute deadline across discovery and introspection. Choose a new deadline for the next operation. In async code, run the blocking operation on a bounded worker. Cancelling the wait can leave that worker occupied. Keep the network deadline separate from the session's finish timeout and continuation wait.

Retain the blocking API. Consider an additional native async API when an application measures missed deadlines or worker saturation despite bounded admission. Require a reproducible workload and a caller that demonstrates cancellation, backpressure and recovery. Keep the existing trait usable without a runtime.

Verifier processes and [two HTTP routes](durable-consumers.md#reopen-the-store-on-two-routes) reuse the [SQLite reservation code](durable-consumers.md#reuse-the-transaction). You choose the database, schema, retention, capacity, lock timeout and disk budget. Keep the grant, revision and indexes in a [separate transaction](architecture.md#store-recovery). Before switching readers, test your saved checkpoints and replay your application's decisions after a lost response.

Track fixes in each copy of a starter or adapter. These sources carry no compatibility guarantee. Pin private fixtures, runner commands, intermediate files, comparison plans and operator forms to the same revision. Write automation against the [CLI report](cli-compatibility.md). Accept extra fields and review new findings before relying on them.

The [six comparisons](direction-inventory.md) constrain what you can claim. For example, the Rust RS stops at discovery with TwigBush. Biscuit Go reads Rust tokens without exercising the live authority. Review the [deployment criteria](operator-review.md) and [profile decisions](profile-decisions.md) separately before extending a claim.

## Plan a change

Record the affected callers, replacement, support window and migration in the [changelog](../CHANGELOG.md). Keep a deprecated 0.23 API through every 0.23.x patch. Reserve breaking changes for 0.24.0 or a later minor. This sets a compatibility window without promising a date, maintenance period or backports. Rehearse the [upgrade](getting-started.md#rehearse-the-upgrade) from the preceding published version.

| Change | Release and remaining support | Your action |
| --- | --- | --- |
| Add a helper such as [checkpoint recovery](../CHANGELOG.md#0100) | A patch can add it without deprecation. Test existing calls through 0.23.x. | Adopt it when useful. |
| Replace a constructor or rename a [feature](../crates/gnap/README.md#choose-the-features) | Add the replacement and deprecate the old path through 0.23.x. | Switch imports or Cargo features before removal. |
| Raise the [Rust floor](releasing.md#choose-the-toolchain) or replace an exposed type | Announce the change for a later minor. Keep compatible types and Rust 1.95 through 0.23.x. | Upgrade the compiler or align dependencies first. |
| Add a [transport bound](../compatibility/calls.rs) or a required trait method | Offer a separate opt-in adapter. Keep the old trait through 0.23.x. | Implement the new contract before switching. |
| Promote a registry name or add an exhaustive variant | Announce a breaking minor. Keep the old variants through 0.23.x. | [Update matches](support-matrix.md#upgrade-a-registry-enum) and compare saved wire names. |
| Change [accepted JSON](../CHANGELOG.md#070), an error outcome or a checkpoint reader | Document the change even with identical signatures. Keep old behavior through 0.23.x. Offer new behavior separately. | Replay stored values and refusals. Migrate records with the old reader. |
| Rename a [finding](cli-compatibility.md) or change its meaning | Introduce a new schema. Keep the old default and IDs through 0.23.x. | Accept both schemas before changing producers. |
