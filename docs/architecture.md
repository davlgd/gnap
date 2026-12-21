# Architecture

The libraries implement the protocol roles, and leave to your application the network, the authentication of users, and durable storage. This page explains the contract between the two; [Getting started](getting-started.md#add-the-libraries-to-your-application) shows it in runnable examples.

## Protocol roles

| Component | Provides | Application supplies |
| --- | --- | --- |
| `gnap-client::Session` | Grant requests, response checks, interaction binding, continuation and token management | Signer, synchronous HTTP transport, timestamps and session ownership |
| `gnap-as::AuthorizationServer` | Grant processing, proof verification, state rules and credential management | Authorization policy, trusted key resolution, storage, nonce generation and HTTP routing |
| `gnap-rs::Authorizer` | Opaque-token introspection followed by local request authorization | Trusted transport, replay memory, audience and access policy |
| `gnap-biscuit` | A typed Biscuit file-access profile and request-proof validation | Trusted roots, replay memory and a live authority decision |

Neither the client nor the authorization server imposes an HTTP framework or an async runtime, and the client's transport interface is synchronous. Network adapters must preserve the signed method, exact URI, headers and body bytes, validate TLS and control redirects, response sizes and timeouts. The clock and randomness helpers backed by the operating system stay separate from the timestamps that you pass to each protocol operation.

The [delegation lab](../apps/delegation-demo/README.md) runs its roles in one process, but uses authenticated HTTP introspection for protected reads. The [Biscuit files application](../apps/biscuit-files/README.md) runs three processes, linked by a signed live-decision channel of its own, which isn't the introspection API of RFC 9767.

## External adapters

### Choose what to copy

The [first read](../starters/read/README.md#run-your-first-read) needs neither a network runtime nor a database. Add an adapter when you need to send signed requests over HTTPS or to remember proof nonces across restarts. These examples share source files. Copy the file with its dependencies and keep your own application policy.

| Need | First use | Second use | What you supply |
| --- | --- | --- | --- |
| [HTTPS calls](../starters/https/README.md#reuse-the-outgoing-client) | Client and RS in the starter | [Separate processes](resource-server-sdk.md#run-three-local-processes) in the delegation lab | A loopback port, pinned certificate, deadline and worker capacity |
| [SQLite reservations](durable-consumers.md#reuse-the-transaction) | [Concurrent verifiers](../compatibility/reservations/store.rs) | [HTTP routes](durable-consumers.md#reopen-the-store-on-two-routes) in the starter and delegation tests | A private file per domain, a clock, a capacity and a recovery policy |

Clone a [transport](../starters/https/src/transport.rs) for calls that share a deadline. Use the same handle for discovery and introspection. Create a new handle for the next operation. The application still owns the listener, key selection and trust decisions. Use a bounded worker for blocking calls from an async task.

The [SQLite transaction](../compatibility/reservations/sqlite.rs) handles one reservation or a linked pair. Keep grant state and indexes in a [separate transaction](#store-recovery). Check which proof window you need before adopting the example's retention period.

Source copies let you change these choices without adding dependencies to the SDK. You must track fixes in each copy. An SDK feature would let Cargo distribute those fixes, but would also commit the library to a runtime or database interface. Reconsider that trade-off when another application needs the same policy.

### Check a downstream consumer

Run `python3 -B tools/check_contracts.py` with Rust 1.95.0 installed through rustup. The [runner](../tools/check_contracts.py) builds a fresh downstream project with [wire cases](../compatibility/wire.rs), [generic calls](../compatibility/calls.rs) and selected integration tests. It copies public RFC fixtures and uses the SDK through normal dependencies. The tests have no access to private modules.

The runner prints the SHA-256 digest of the temporary project's lockfile. Both local and published consumers resolve third-party dependencies afresh. A new upstream release can change the result. Cargo uses `--locked` to keep that resolution fixed across the eight test binaries. Compare the digests before comparing runs.

The digest identifies the resolution but can't restore it. Use `--show-failures` only in a private local run to include raw assertion output. The default failure message names the affected tests without displaying their captured output.

| Example | Contract exercised |
| --- | --- |
| [Client and AS](../crates/gnap-conformance/tests/scenario.rs) | The transport carries signed requests. A test clock controls polling and interruption. Owner approval leads to issuance. Denial or no answer has a distinct outcome. After interruption only cleanup can send another request. |
| [Signing and token management](../crates/gnap-as/tests/key_types.rs) | The AS policy permits rotation in this example. The client continues, changes the token's key, selects the replacement signer and revokes the token. |
| [Grant store](../crates/gnap-as/tests/storage_failures.rs) | A lost acknowledgement after issuance leaves the write committed. Retrying the spent continuation fails. A new session can obtain an independent grant. |
| [Resource server](../crates/gnap-rs/tests/authorize.rs) | Distinguish denial from unavailability. Policy refusal leaves the nonce unused. Transport errors and unusable responses produce the same public unavailability error without the underlying details. |
| [Subject](../crates/gnap-subject/tests/id_token.rs) | Verify the assertion with the configured issuer, audience, session nonce and clock. Compare the returned subject and timestamps with the fixture. The debug view omits the subject and nonce. |
| [File service](../crates/gnap-biscuit/tests/file_profile.rs) | A live decision allows the first request. Revoking the parent denies a fresh request with the attenuated token. |

Keep transport errors safe to display. Distinguish cancellation from a missing acknowledgement. The client session retains shared signers for rotated tokens. Use `Session::signer_for` for a token and the original signer for grant operations.

The [comparison since 0.3.0](releasing.md#changes-since-030) found no change to these integration traits or ownership requirements. Custom names gained a [Serde bound](support-matrix.md#rust-and-json-compatibility). The sample policies, synthetic clocks and volatile stores belong to these fixtures.

## Messages and extensibility

`gnap-types` represents GNAP's object/reference and single/multiple forms with dedicated types. Its diagnostics name the field and the RFC rule. Checking a message's shape is distinct from verifying its signature, matching a response to its request, and authorizing it.

Continuation and management credentials use a separate `BoundToken` type that refuses bearer, management and explicit-key fields. The SDK checks token cardinality and labels when reading and writing messages. The client also checks the returned tokens against the request and validates interaction hashes before using the returned reference.

The client counts the continuation wait from the time supplied with the request. Install a monotonic clock with `Session::with_continuation_clock` to enforce the full wait from receipt as well. This check applies to POST, PATCH and DELETE. Without that clock the caller must wait the full period after the response arrives.

Messages with an `extra` map retain extension data. Registry enums preserve unregistered strings. Carrying an extension doesn't implement its meaning or authorize its use. The selected handler and application policy determine acceptance. The code of the [23 IANA registries](../registries) is generated from vendored CSV files, so that each change can be reproduced and reviewed.

## Grants, tokens and storage

`gnap-core` implements the grant-state transitions and response constraints. The AS stores a grant and its issued tokens as one revisioned aggregate; a storage adapter must publish the aggregate and credential indexes atomically. A stale write can't restore a token removed by a concurrent operation. See the [AS storage contract](../crates/gnap-as/src/lib.rs) before replacing the in-memory adapter. A transactional interface alone doesn't make the storage behind it persistent across restarts.

Deployment policy chooses rights, lifetimes, interaction and whether approval keeps a continuation open. A grant can issue several independently selected tokens; token management and grant continuation have different lifecycles. See the [multiple-token guide](multiple-access-tokens.md) and the [delegation lab](../apps/delegation-demo/README.md) for concrete flows.

The default encoder issues opaque reference tokens. The trusted [`TokenEncoder`](../crates/gnap-as/src/encoding.rs) hook receives approved rights, key binding and lifetime for issuance and rotation; management credentials stay separate. A custom encoder must preserve these claims and have a matching RS verifier. The hook isn't a generic structured-token validator.

Biscuit attenuation adds restrictions without changing the client's key. In the file application, rotating or revoking the parent retires its descendants through live authority state. Token-value rotation and presentation-key rotation are separate actions. Neither is a substitute for checking rights, proof and expiry on every resource request.

### Concurrent decisions

A successful replacement advances the grant's revision. Two writers can prepare replacements from the same revision, but only one can commit. On conflict, discard the prepared outcome and reconcile the latest state before deciding what to do next.

The reference store checks the parent revision without changing it. The [derived grant](downstream-delegation.md) has its own ID and revision.

| Overlap | Expected result and local check |
| --- | --- |
| Proof or nonce reuse | [One JWS reservation](../crates/gnap-crypto/tests/jws.rs) wins. A [pair](../crates/gnap-as/tests/nonce_pairs.rs) sharing a nonce with another request commits both entries or neither. |
| Two start modes for one interaction | Looking up a code leaves it usable. [Completion](../crates/gnap-as/tests/user_codes/storage.rs) consumes the code and handle together. Only one caller obtains the finish directive. |
| Owner completion and grant DELETE | The [two schedules](../crates/gnap-as/tests/concurrent_management.rs) pause one prepared write. Cancellation retires the continuation. If completion wins, the stale DELETE returns 503. Neither result issues access. The other grant still progresses. |
| Approval POST and grant DELETE | The [approval race](../crates/gnap-as/tests/concurrent_management.rs) returns one indexed token or cancels without issuing one. The losing write returns 503. Both outcomes retire the reference and the old continuation. |
| Continuation, rotation and deletion | A replacement retires the previous credential. A stale PATCH or rotation cannot restore revoked access. Check the winning revision, remaining token and retired aliases in the same suite. |

Completion records the interaction. The AS still evaluates authorization on continuation. Check a [pending reference](../crates/gnap-as/tests/interop.rs) separately from a completed interaction. A committed approval consumes the presented reference. A premature call can replace the credential and restart the wait while preserving the reference.

### Store recovery

A store receives a `GrantRecord` with a `Grant`. Call `record.grant.checkpoint()` to save the state machine and `Grant::from_checkpoint(&bytes)` to restore it. If either returns `None`, stop the operation and report storage failure. Never substitute a new grant.

Treat the bytes as opaque. The reader accepts version 1 and rejects malformed records, unknown versions and deadlines beyond the sum of two 64-bit times. The bytes contain spent interaction references. Keep them out of logs. Protect them against disclosure, modification, rollback and substitution between grants.

A grant can accumulate any number of spent references. There is no universal checkpoint size limit. Choose a byte budget that fits both the store and the reader after allowing for the rest of the record. The encoder allocates the complete checkpoint before you can measure it.

Check the encoded size before committing the aggregate. Reject the entire write if it exceeds the budget. Never truncate the checkpoint or discard references to make it fit. Apply the same budget when loading the record, before decoding. Migrate existing records before lowering the budget.

You own retention and migration. Before changing SDK versions, test your saved records against the new reader or migrate them with the original reader. Keep the same transaction for the rest of the record, tokens, indexes, identity and revision. Manage proof reservations separately. A checkpoint says nothing about support for the `durable` access token flag.

Install Rust 1.95.0 through rustup. Run `python3 -B tools/check_recovery.py` from the repository root. Expect `recovery: 4 passed`. The [example adapter](../compatibility/recovery.rs) reserves eight bytes of a 256-byte record for a revision. It tests the exact fit and a budget one byte smaller.

The same downstream consumer compares restoration with uninterrupted operation and replay of the original transitions. It checks waits, completed start modes, spent references and terminal decisions. Replay needs every operation, its time and even refusals that change the grant. The storage interface doesn't supply that history.

Run the [volatile store contract](../crates/gnap-as/tests/support/volatile.rs) with the SDK, both application test suites and the lab's `resource_servers` example tests. It exercises `MemoryStorage`, the lab's indexed adapter, the Biscuit adapter and the sequential example observer. Each uses the same in-memory store for publication. The shared case uses one live token per grant without continuation, which all four support.

The test reads back the ID, revision and token through each applicable index. It checks stale writes and removals, retirement of aliases after replacement or removal, reuse of freed aliases by a new grant and the state of an independent grant. All tokens in this case remain within their lifetime, so the test doesn't exercise removal on expiry. A fresh instance loses all of this state. The concurrent schedules run against the shared publication implementation. They don't exercise parallel access to the sequential observer.

The [failure tests](../crates/gnap-as/tests/storage_failures.rs) distinguish a failed read or write from an acknowledgement lost after publication. Both can produce an empty 503. If the initial write succeeds but the acknowledgement is lost, the client can miss a continuation or an immediately issued access token. Repeating the initial request can create another grant while the original remains in the store.

If the store commits issuance on continuation but loses the acknowledgement, the old credential is gone. A retry cannot retrieve the issued access token and a separate session can still complete. Don't assume automatic retry is safe.

Losing the acknowledgement of interaction completion returns a storage error without a finish directive. The handle is already spent. A committed DELETE can also return 503 with the continuation already retired. Retrying deletion with that credential yields an invalid continuation.

For durable storage, transact the aggregate and indexes together, preserve identity allocation and replay reservations across restart, and protect backups like live state. Confirm recovery after interruption at each commit stage. Reconcile outstanding issuance and expiry before resuming service. The reference store and HTTP applications remain volatile.

### Reopen a SQLite store

On Unix, install Rust 1.95.0 through rustup. Include the rustfmt component for the [formatting check](verification.md#minimum-supported-rust-version). You also need Python 3.11 or later and a C compiler. Run `python3 -B tools/check_restart.py` from the repository root.

The [supervisor](../tools/check_restart.py) compiles an external [consumer](../compatibility/restart/main.rs) with the published 0.10.0 SDK and bundled SQLite. The test uses synthetic state and a [public RFC test key](../crates/gnap-as/tests/fixtures/README.md). Requests go through the AS handler without a network connection.

The [adapter](../compatibility/restart/store.rs) stores one opaque token per grant and supports redirect with polling. It uses a 64 KiB aggregate budget and a version 1 grant checkpoint. Each replacement holds a SQLite write transaction from the revision check through the aggregate and index updates. The in-memory SDK store checks the proposed transition. SQLite assigns identities and enforces uniqueness across grants.

The example checks the encoder directly on copies of one issued grant. It must reject a user code, a second token, derivation metadata, a token identifier or a different client on the token. Removing any one of these checks must expose acceptance of that input. The decoder rejects unknown fields and an empty checkpoint.

After interaction, a signed continuation triggers issuance. The supervisor kills the writer at a marker inside the storage call. Each case opens the database in a fresh server process.

| Case | Expected state on reopening | Check |
| --- | --- | --- |
| `normal` | Acknowledged issuance at revision 2 | Refuse the spent continuation |
| `before` | Completed interaction at revision 1, no token | Sign a fresh poll and issue once |
| `after` | Committed issuance at revision 2, no acknowledgement | Refuse the spent continuation |

All three cases must reach `issued` equal to `[1, 2, 1]` for grant ID, revision and token count. The normal run records issuance at second 1005 and only the `read` right. The `before` case issues a new token at the same poll time after rollback. Only the `after` interruption tests recovery of a previously committed token. Both results must match the normal run’s `issued_at` and `read_only` observations. Two modified copies change the stored time or remove the right before the `after` interruption. Each must fail the corresponding comparison on reopening.

A third copy commits the grant row before updating its indexes. The supervisor interrupts the second transaction at the usual `before` marker. On reopening, the revision check must catch revision 2 where rollback should have left revision 1.

A management DELETE uses the stored token under test supervision. A client that missed the acknowledgement cannot retrieve that token by polling. The supervisor also builds a copy without the management index. The grant still loads and DELETE must fail.

Two connections compete for one revision of a second grant. The first writer pauses after checking its revision. SQLite must report a busy lock to the second writer before it can check the same revision. After the first commit, the second writer must report a conflict. In a separate copy with deferred transactions, the second writer must reach the revision check too early.

Each intact case removes both grants and checks for remaining aliases. Proof reservations commit separately and survive grant cleanup. The fixture retains five reservations, or six with the extra poll, until its temporary directory is removed.

Read `commit_ns` as one successful issuance commit, including the fresh poll in the rollback case. The `reopen_ns` interval covers opening SQLite through the first decoded read. The `retained_bytes` count measures the database file before DELETE. These local samples exclude process startup and network time.

The test interrupts the process immediately before commit or after commit before acknowledgement. It doesn't simulate interruption inside SQLite's commit, host power loss, disk failure, backup restoration or replication. You still own key protection, retention limits, operator access and recovery on the target hardware.

For the SDK in your checkout, run the [three SQLite tests](durable-consumers.md). They reuse the grant adapter, exercise continuation over loopback HTTP and check nonce retention in a separate store.

## Trust and identity

A valid client key and signature prove possession, not the client's identity or entitlement. The AS resolver and policy decide what to trust and approve. The authentication of the resource owner and the consent interface belong to the application; the public examples use only synthetic identities on purpose.

Likewise, decoded subject information isn't a verified identity assertion. The [subject profile](subject-assertions.md) verifies a pinned issuer signature, audience, time and session binding. Its ID Tokens are identity assertions, not JWT access tokens.

The [support matrix](support-matrix.md) describes exact implemented profiles and limitations. The [verification guide](verification.md) separates local tests, observations of hosted applications, and interoperability with independent implementations.

Use the [operational controls](operational-controls.md) to trace disclosure, retention and responsibility at each boundary. Check the deployment steps separately from the local examples.
