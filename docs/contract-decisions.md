# Review an SDK change for 0.25

Use these [proposed contracts](compatibility.md) to review the step from 0.24.0 to 0.25.0 and each patch in 0.25.x. The maintainer decides which patches to release and which guarantees to adopt for 1.0.

## Upgrade from 0.24.0

Test grants, continuations and token rotations with each server. Include grant changes and key rotations if you use them. Try both readers on live and saved replies. The 0.24.0 reader can turn a two-item array into an object or drop an explicit `null`.

| If you use | What to check before switching |
| --- | --- |
| [Token management](token-management.md) | The issuer supplies `uri` and a separate `access_token` in the `manage` object. A successful rotation reply requires `manage`. |
| [Interaction by code](secondary-device-interaction.md) | Supply `code` and `uri` as named strings inside `interact.user_code_uri`. A pair in an array fails to decode. |
| [Rust report readers](../CHANGELOG.md) | Inspect `Check::undecided` for ambiguous grants, continuations, token pairs and RFC 9767 imports. JSON uses `not_tested` for both missing evidence and undecided checks. |
| [Import automation](cli-compatibility.md#read-an-import) | Pass a workbench envelope to `gnap-conformance analyze --json` on standard input. Read its `checks` separately from the other commands' `findings`. |
| [Lifecycle automation](cli-compatibility.md#compare-reports-across-the-upgrade) | A reply that gave exit 0 or 2 can now give 1. Check which step failed and confirm the grant or token status with the issuer. |

The 0.25.0 reader rejects arrays and `null` for both `manage` and `interact.user_code_uri`. If the first reply fails to decode, starting again can create a second grant. [Check the result with the issuer](token-management.md#upgrade-from-0240) before retrying.

The [client tests](../crates/gnap-client/tests/multiple_tokens.rs) check local state after a continuation or modification reply fails to decode. The [rotation tests](../crates/gnap-client/tests/key_rotation.rs) check which token, management offer and signing key the client keeps. Both use scripted replies.

## Upgrade from 0.23.0

Check how you handle an HTTP 200 response with an empty JSON object. On a start, a return from interaction or a grant modification, 0.23.0 can return `Step::Pending` without a continuation. The [updated client](../crates/gnap-client/src/session/tests.rs) returns `ClientError::Protocol` and preserves local state.

Check the outcome with the authorization server before retrying. It may have acted on the request. A poll on an already approved grant can still close continuation without issuing another token.

When the server returns `interact.finish`, the SDK must be able to verify a callback. It refuses an unrequested finish and requires a nonempty ASCII nonce without a newline. A push callback still works with an empty list of start modes.

Approval ends the current interaction. A successful modification that replaces `interact` also retires the previous callback. If a later modification returns just a continuation, you can poll after the wait.

A PATCH never carries a callback reference. If the interaction stays pending and neither side replaces it, the client saves any unused reference for the next POST.

After that POST, a decision such as `user_denied` spends the reference even if negotiation stays open. Wait before you use the new continuation. This SDK treats `too_fast` as a [timing refusal before processing](getting-started.md#run-a-grant) and keeps the reference for that retry.

The client now [honors the refusal](../crates/gnap-client/src/session/tests/outcomes.rs) even when an ignored error field exceeds the number or depth limits of `serde_json::Value`. Use the replacement offer and its wait if the server provides one. A final refusal ends negotiation without revoking earlier tokens.

On a well-formed callback without a current offer, `accept_callback` and `accept_redirect` return `ClientError::Usage`. That includes arrivals after approval or a final refusal. Use `accept_push` for a push endpoint. It returns `ClientError::Interaction` so `as_callback_error()` can supply `unknown_interaction` even after approval.

Send a JSON object with `hash` and `interact_ref` to a push endpoint. [The push reader](../crates/gnap-types/tests/push_object.rs) accepts extra fields. It rejects duplicate required fields and arrays, even if both values are present.

Version 0.24.0 adds two `Session` methods. Both run locally. Existing calls stay available without deprecation. If your own trait defines the same method name, qualify the trait call explicitly.

| Method | When to use it | What to check separately |
| --- | --- | --- |
| [`usable_token(label, now)`](../crates/gnap-client/tests/multiple_tokens.rs) | Borrow an unexpired token by exact label. With two tokens held, you still need a label when one expires. | Rights, revocation and the signer for that label. |
| [`continuation_wait_remaining()`](../crates/gnap-client/src/session/tests/receipt.rs) | Read the wait since receipt. No offer gives `Ok(None)`. An offer without a receipt clock gives `ClientError::Usage`. | Even at zero, Unix time and callback checks still apply. |

Both token lookups skip tokens recorded after the time you supply. Use the same Unix clock for the grant and the lookup. A token with [zero lifetime](../crates/gnap-client/src/session/tests/token_time.rs) is never usable.

An empty HTTP 204 confirms revocation for both grants and tokens. In 0.23.0, `revoke_token` ignored any body your transport supplied with that status. The [updated client](../crates/gnap-client/tests/key_rotation/owned.rs) reports a protocol error and preserves local state. The server may already have revoked the token.

[Error objects](../crates/gnap-types/tests/error_diagnostics.rs) still need a string code. A null description still counts as absent. Match the code instead of parsing diagnostics. Serde errors can include submitted data, so keep them out of shared logs.

If you check response headers, [`HttpResponse::has_no_store()`](../crates/gnap-types/tests/cache_control.rs) now reads repeated `Cache-Control` fields as one list. Send a separate `no-store` directive without an argument. In the Biscuit demo, a reply with only `no-store=1` now leaves the live decision unavailable.

With `--json`, `c1`, `c2`, `discover`, `probe` and `lifecycle` report `schema` and `findings` in the [`gnap-conformance/1` format](cli-compatibility.md#read-the-machine-fields).

If your CLI supports [`analyze --json`](cli-compatibility.md#read-an-import), expect `schema_version` 1 and `checks` in its [import report](../crates/gnap-conformance/tests/analyze.rs).

The [`lint` example](../crates/gnap-types/README.md#inspect-a-message-from-the-command-line) checks selected message fields and has its own exit codes.

## Check the twelve crates

Keep all SDK crates at the same resolved version. Preserve public paths, constructors, fields, variants, implementations, ownership, bounds and associated types. Check that callers can still use trait objects and borrowed adapters.

| Crate | Keep in a patch | Outside the contract | Caller | Check |
| --- | --- | --- | --- | --- |
| [`gnap`](../crates/gnap) | Module paths, feature combinations, `full` and type identity across imports | Which roles you enable | [Reader](../compatibility/wire.rs) | [Imports](../tools/check_consumers.py) |
| [`gnap-registry`](../crates/gnap-registry) | All nine exhaustive enums, including `ErrorCode`, their wire names and `Unregistered` strings | Handling unknown names | [Matches](../compatibility/registry.rs) | [Serde](../crates/gnap-registry/tests/serde.rs) |
| [`gnap-types`](../crates/gnap-types) | Message forms, codes, extension maps and `Send + Sync` for owned `GrantRequest` and `GrantResponse` | JSON spacing, key order and memory layout | [Reader](../compatibility/wire.rs) | [Auto traits](../crates/gnap-types/tests/compatibility.rs) |
| [`gnap-core`](../crates/gnap-core) | `State` transitions, waits, error codes, response constraints and version 1 checkpoint recovery | Storage budget and record migration | [Recovery](../compatibility/recovery.rs) | [Transitions](../crates/gnap-core/tests/specification.rs) |
| [`gnap-crypto`](../crates/gnap-crypto) | Signing, verification, replay callbacks, JWK exchange and `ProofError` categories | Key custody and method selection | [Lab signer](../apps/delegation-demo/src/lab.rs) | [Key types](../crates/gnap-crypto/tests/key_types.rs) |
| [`gnap-client`](../crates/gnap-client) | Session steps, token lookup, wait since receipt, blocking transport and distinct `ClientError` cases for transport failure and server refusal | HTTP client, callback routing and local state | [Transport](../compatibility/calls.rs) | [Sessions](../crates/gnap-client/tests/flow.rs) |
| [`gnap-as`](../crates/gnap-as) | Policy and storage traits, grant outcomes and atomic revision checks, including conflicts in `MemoryStorage` | Owner identity, durable transactions and backups | [First read](../starters/read/src/main.rs) | [Store](../crates/gnap-as/tests/storage.rs) |
| [`gnap-rs`](../crates/gnap-rs) | Authorized content and the two `AuthorizationError` outcomes, `Denied` and `Unavailable` | Audience, local rights and HTTP status mapping | [Authorizer](../compatibility/calls.rs) | [Decisions](../crates/gnap-rs/tests/authorize.rs) |
| [`gnap-subject`](../crates/gnap-subject) | Assertion issuance, verification, identity accessors and `AssertionError` cases such as recipient and nonce mismatch | Trusted issuers and disclosure policy | [Session](../crates/gnap-client/src/session.rs) | [ID token](../crates/gnap-subject/tests/id_token.rs) |
| [`gnap-biscuit`](../crates/gnap-biscuit) | File rights, attenuation, live decisions and distinct `Error` cases for denial and outage | Root selection and authority availability | [Files](../apps/biscuit-files/src/resource.rs) | [File policy](../crates/gnap-biscuit/tests/file_profile.rs) |
| [`gnap-net`](../crates/gnap-net) | The `public_ip` classification of a `std::net::IpAddr` and its Boolean result | Destination policy and connection handling | [Workbench](../apps/conformance-web/src/probe.rs) | [Addresses](../crates/gnap-net/src/lib.rs) |
| [`gnap-conformance`](../crates/gnap-conformance) | Public library types, `cli::Report`, commands, options, exit codes, required fields, finding IDs and their meaning | Human output and which profiles you require | [CLI](../crates/gnap-conformance/src/main.rs) | [Reports](../crates/gnap-conformance/tests/cli.rs) |

The [inventory check](../tools/check_contract_decisions.py) matches each decision to the consumer matrix. Keep the [0.3.0 baseline](../compatibility/0.3.0.txt) fixed and review the [delta](../compatibility/changes.txt). The [declaration comparison](releasing.md#compare-the-sdk) misses some caller constraints.

Run the [downstream tests](../tools/check_contracts.py) separately. From 0.18, four cases in `calls.rs` check owned messages, a borrowed transport error, a stale grant write and the content returned after authorization. Version 0.24.0 adds a fifth case for a labelled read after partial approval.

## Compare types before you upgrade

Keep the Rust 1.95 minimum for all twelve crates. Only [the facade](../crates/gnap/README.md) declares Cargo features. Default and minimal builds expose `core`, `crypto`, `registry` and `types`. Preserve all 128 subsets of the seven role features and the `full` shorthand. The `server` feature exposes `gnap-as`. A transitive dependency alone doesn't enable a facade module.

Preserve the types that callers exchange with the SDK. A second version can give a key or URL a different type, even if its name stays the same. Compare your resolved versions with the [workspace lockfile](../Cargo.lock).

- `gnap-registry`, `gnap-types` and `gnap-conformance` implement Serde 1's `Serialize` and `Deserialize`.
- `gnap-types`, `gnap-crypto` and `gnap-biscuit` expose `serde_json` 1 types `Map` and `Value`.
- [`gnap-biscuit`](../crates/gnap-biscuit/src/lib.rs) takes `PrivateKey` and `PublicKey` from `biscuit-auth` 7.0.0.
- [`gnap-conformance`](../crates/gnap-conformance/src/net.rs) exposes `tokio::runtime::Handle` (Tokio 1) and `reqwest::Url` (`url` 2 via reqwest 0.13).

Preserve SDK types across crates too. The client re-exports HTTP messages from `gnap-types`. Its sessions use `gnap-core` state, `gnap-crypto` signers and `gnap-subject` trust. The AS accepts a core grant in a store record. The RS takes client transport and proof callbacks. Two copies of a crate can give those types different identities.

Match typed errors and GNAP codes. Keep a fallback for the five `#[non_exhaustive]` enums. These are `ClientError` in the client and `ProofError`, `PublicKey`, `DigestAlgorithm` and `HashMethod` in `gnap-crypto`.

Adding a variant to any other public enum breaks exhaustive matches. For the [nine registry enums](../compatibility/registry.rs), a saved name can also stop matching `Unregistered` even when its JSON stays identical. [Review promotions](support-matrix.md#upgrade-a-registry-enum) before switching readers.

## Decide what to copy

The [first application](../starters/read/src/main.rs) owns the session, clock, note, consent policy and volatile stores. The client calls [`HttpTransport::send`](../crates/gnap-client/src/transport.rs) synchronously. Its associated error type needs only `Display`. Preserve the exact method, URI, header order and body bytes in your adapter. A timeout after sending the request leaves the remote outcome unknown.

The [HTTPS adapter](../starters/https/README.md#reuse-the-outgoing-client) serves the starter and the separate role processes. Share one absolute deadline across discovery and introspection. Choose a new deadline for the next operation. In async code, run the blocking operation on a bounded worker. Cancelling the wait can leave that worker occupied. Keep the network deadline separate from the session's finish timeout and continuation wait.

Retain the blocking API. Consider an additional native async API when an application measures missed deadlines or worker saturation despite bounded admission. Require a reproducible workload and a caller that demonstrates cancellation, backpressure and recovery. Keep the existing trait usable without a runtime.

Verifier processes and [two HTTP routes](durable-consumers.md#reopen-the-store-on-two-routes) reuse the [SQLite reservation code](durable-consumers.md#reuse-the-transaction). You choose the database, schema, retention, capacity, lock timeout and disk budget. Keep the grant, revision and indexes in a [separate transaction](architecture.md#store-recovery).

Before switching readers, replay [saved requests and reports](upgrading.md#keep-the-lockfile-and-previous-data). Restore version 1 grant checkpoints and check the next decision after a lost response. Back up the surrounding records separately. The [example export](upgrading.md#check-the-restored-grant) belongs to its application.

Track fixes in each copy of a starter or adapter. These sources carry no compatibility guarantee. Pin private fixtures, runner commands, intermediate files, comparison plans and operator forms to the same revision. Write automation against the [CLI report](cli-compatibility.md). Accept extra fields and review new findings before relying on them.

The [six baseline comparisons](direction-inventory.md) constrain what you can claim. For example, the Rust RS stops at discovery with TwigBush. Biscuit Go reads Rust tokens without exercising the live authority. Review the [deployment criteria](operator-review.md) and [profile decisions](profile-decisions.md) separately before extending a claim.

## Plan a change

Record affected callers, replacements, support windows and migrations in the [changelog](../CHANGELOG.md). Keep deprecated APIs through every 0.25.x patch. Reserve breaking changes for a later minor. This proposal sets no release date, maintenance period or backport policy.

[Rehearse the upgrade](upgrading.md#rehearse-the-upgrade) from the preceding published version and compare the behavior of existing callers.

| Change | What to preserve through 0.25.x | Your action |
| --- | --- | --- |
| Add a helper such as [checkpoint recovery](../CHANGELOG.md#0100) | Test existing calls without the helper. | Adopt it when useful. |
| Replace a constructor or rename a [feature](../crates/gnap/README.md#choose-the-features) | Offer the replacement and deprecate the old path. | Switch imports or Cargo features before removal. |
| Raise the [Rust floor](releasing.md#choose-the-toolchain) or replace an exposed type | Keep Rust 1.95 and compatible types. Announce the change for a later minor. | Upgrade the compiler or align dependencies first. |
| Add a [transport bound](../compatibility/calls.rs) or a required trait method | Keep the old trait and offer a separate opt-in adapter. | Implement the new contract before switching. |
| Promote a registry name or add an exhaustive variant | Keep the old variants. Announce a breaking minor. | [Update matches](support-matrix.md#upgrade-a-registry-enum) and compare saved wire names. |
| Change [accepted JSON](../CHANGELOG.md#070), an error outcome or a checkpoint reader | Keep the old behavior. Offer new behavior separately, even with identical signatures. | Replay stored values and refusals. Migrate records with the old reader. |
| Rename a [finding](cli-compatibility.md) or change its meaning | Keep the old default and IDs. Introduce a new schema for the change. | Accept both schemas before changing producers. |

## Review an SDK change for 0.24

For a patch, see the [0.24.x decisions](https://github.com/davlgd/gnap/blob/bb1ee9002bf2a548525bd18ceaf29c7f5e8a71b2/docs/contract-decisions.md) and [published 0.24.0 baseline](https://github.com/davlgd/gnap/issues/393#issuecomment-8104809715). The 0.24.0 package on crates.io has no `analyze` command.

## Review an SDK change for 0.23

Use the [0.23.x decisions](https://github.com/davlgd/gnap/blob/ae93e68e6d17ddef85444595bee19cfb2f063222/docs/contract-decisions.md) for a patch to that series. Compare callers with the [published 0.23.0 baseline](https://github.com/davlgd/gnap/issues/368#issuecomment-7934562147). Keep the two new session methods out of examples that use 0.23.
