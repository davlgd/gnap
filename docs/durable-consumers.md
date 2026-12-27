# Check recovery with SQLite

A lost continuation response can hide an issued token. Use these tests to compare what the client received with what the authorization server (AS) committed. You can also check how long a verifier remembers a proof nonce across restarts.

On Unix, install Python 3.11 or later, Rust 1.95.0 through rustup and a C compiler for bundled SQLite. Python's own `sqlite3` module needs SQLite 3.37.0 or later to read the [strict tables](https://www.sqlite.org/stricttables.html) in the reservation test.

Run all three commands from the repository root. Allow HTTP on loopback for the second test.

```bash
python3 -B tools/check_durable.py
python3 -B tools/check_delivery.py
python3 -B tools/check_reservations.py
```

Each script [builds a temporary Rust application](../tools/temporary_consumer.py) with synthetic data. Check that Cargo uses seven workspace packages in each of the first two runs and five in the third. Keep the printed lockfile digest with your revision. These are the final lines from each command in a local run.

```text
Removed temporary SDK consumer and synthetic grant stores
Removed the consumer and all four temporary stores
Removed local synthetic stores. Deployment retention and recovery remain operator checks.
```

## Reopen a grant

The [restart test](../tools/check_durable.py) uses the same [adapter](../compatibility/restart/store.rs) as the [test of the published 0.10.0 SDK](architecture.md#reopen-a-sqlite-store). The supervisor kills the AS process just before or after commit. A fresh process reopens the database. Compare the issuance time and the single `read` right with the uninterrupted run.

Two [competing decisions](../compatibility/durable/decisions.rs) start with the same grant at revision 1. Approval wins in one run and denial in another. Only the winner writes revision 2. The test checks that the credential indexes match the grant and that denial leaves no token. Rotation succeeds in the last valid second and fails at expiry.

The reader accepts a grant record of exactly 64 KiB. The test uses separate copies to check an extra byte, truncation, an unknown field and an empty checkpoint. [Rotation returns HTTP 503](../compatibility/durable/main.rs) with an empty body in each case.

## Decide whether to retry

The [delivery test](../tools/check_delivery.py) drives a signed grant request, a redirect and a continuation over HTTP on `127.0.0.1`. The client signs for `https://as.example`, a fictional origin. The test makes no connection to that host and uses no TLS. A fresh AS process opens the same database for each request.

The [test application](../compatibility/durable/routes.rs) exposes `GET /outcome` for one grant. This local route falls outside GNAP and returns only the revision and token count. Compare the first continuation response with the next observation.

| Case | First response | Stored result | Client action |
| --- | --- | --- | --- |
| `normal` | HTTP 200 | `[2, 1]` | Keep the token from the response. |
| `before` | Connection lost before commit | `[1, 0]` | Sign a fresh request and receive one token. |
| `after` | Connection lost after commit | `[2, 1]` | Stop without a token or a retry. |
| `outage` | Empty HTTP 503 | `[1, 0]` | Retry once after the store recovers. |

In `outage`, a SQLite trigger interrupts an index write. Before removing it, the test checks that the grant and its indexes stayed unchanged. Each run ends at revision 2 with one token. The test compares every received token with the stored one. In `after`, the AS has spent the continuation. The client stops without retrying. The outcome route never returns the token.

## Check nonce retention

The [reservation test](../tools/check_reservations.py) gives one verifier four slots in a [SQLite file](../compatibility/reservations/sqlite.rs). With a 300-second clock tolerance, the verifier accepts [proofs](../compatibility/reservations/proof.rs) dated 1,300 at second 1,000. It refuses repeats through second 1,600, even across process restarts.

At second 1,601 the verifier rejects the original proofs before it consults the store. Cleanup removes the three oldest reservations and keeps a later one. A fresh proof can then reuse each released nonce once.

Five pairs of processes compete for reservations. The store admits one writer in each race. For key rotation it reserves both nonces together. A missing nonce needs no row. A full table, a failed second insert or a failed commit leaves no new reservation.

The [test worker](../compatibility/reservations/store.rs) pauses after removing an expired row and inserting the first nonce. The supervisor kills it. Another process sees the old row and neither nonce. A fresh attempt removes that row and commits both values.

## Reuse the transaction

Copy [sqlite.rs](../compatibility/reservations/sqlite.rs) into `src/`, declare `mod sqlite;` and add this line under `[dependencies]` in `Cargo.toml`.

```toml
rusqlite = { version = "0.44", default-features = false, features = ["bundled", "fallible_uint"] }
```

Use a private directory on a local disk. Call `sqlite::create` once for a new file. Use `sqlite::open` on each subsequent connection. If the file disappears or the table is missing, stop accepting proofs. Recreating the store would forget earlier reservations.

In your [nonce callback](../crates/gnap-as/src/storage.rs), pass the connection, your capacity, `[Some(nonce), None]` and the verifier's time to `sqlite::reserve`. For rotation pass `[previous, replacement]` in a single call. Return `true` only for `Decision::Reserved`. Keep the reason local. A replay, invalid input, full table and unavailable database all produce `false`.

Use one file and capacity per verifier domain. Allow up to 64 UTF-8 bytes per nonce. Size the table for all nonces first seen at or after `now - 600`. Use Unix seconds and keep clocks synchronized. The tests assume time never goes backwards.

Each valid reservation starts an immediate transaction. The zero busy timeout avoids waiting for another writer. You still need a separate budget for disk access. The tests use a strict table and a rollback journal. Close the connection before making a network request. The [route tests](../compatibility/reservations/observer.rs) share the file path across threads and open a connection per proof.

## Reopen the store on two routes

The [HTTPS example](../starters/https/README.md) normally uses two volatile stores for these proofs. The [delegation lab](../apps/delegation-demo/src/introspection.rs) also keeps client and introspection proofs in memory. Both need to reject a repeated client proof while the grant stays active. Neither needs the other verifier's history.

Try the optional exercise outside the workspace. Follow the [HTTPS copy instructions](../starters/https/README.md#run-the-example), including the C toolchain and OpenSSL 3 or later. Add [sqlite.rs](../compatibility/reservations/sqlite.rs), [observer.rs](../compatibility/reservations/observer.rs) and [reopen.rs](../compatibility/reservations/reopen.rs) beside `src/main.rs`. Append this section to `Cargo.toml`.

```toml
[dev-dependencies]
rusqlite = { version = "0.44", default-features = false, features = ["bundled", "fallible_uint"] }
```

Add the following lines to the end of `src/main.rs`.

```rust
#[cfg(test)]
mod reopen;
```

Run the ordinary example to update your lockfile. Then select the SQLite exercise.

```bash
cargo run --quiet
cargo test --locked -- --exact reopen::sqlite_verifiers_reopen_on_the_real_notes_route --show-output
```

The exercise starts the real HTTPS listeners. It uses eight slots per verifier. The [lab test](../apps/delegation-demo/src/introspection_tests.rs) exercises the HTTP folder route with 16 slots per verifier. Each store accepts the same synthetic value once and then refuses it independently. The following five reads use one active token.

| Signed read | Client proof at the RS | HTTPS notes | HTTP folder |
| --- | --- | --- | --- |
| First presentation | Reserved | 200 | 200 |
| Same signature after reopen | Replay | 403 | 401 |
| Fresh signature | Reserved | 200 | 200 |
| Competing writer | Unavailable | 403 | 401 |
| Fresh signature after recovery | Reserved | 200 | 200 |

Each read also reserves a fresh introspection proof at the AS. The tests check the local decision, HTTP status and delivered content separately. Neither refusal returns protected data. The two applications choose their own HTTP statuses.

To check both routes from the repository root, install both Rust toolchains and run the [application checks](../tools/check_reservations_apps.py).

```bash
python3 -B tools/check_reservations_apps.py --toolchain 1.95.0
python3 -B tools/check_reservations_apps.py --toolchain 1.98.0
```

The runner checks the compiler versions and registry archives, repeats the process tests and builds the HTTPS project from the published SDK. The lab uses the workspace SDK. Keep the two lockfile digests and both five-read traces with the revision you tested.

Copying the module lets you choose the SQLite dependency and its build options. An SDK feature would tie those choices to the SDK release. You maintain your copy and choose its path, clock and capacity.

Only HTTP signature nonces use SQLite in these routes. The applications keep grants in memory, and the lab keeps its separate JOSE replay cache. Reopening connections leaves the application running. The process test separately checks interruption and restart.

## Rotate a key over HTTPS

Run the [rotation check](verification.md#test-a-rotation-across-restarts) to combine the HTTPS starter with both SQLite adapters. The [temporary application](../compatibility/rotation/main.rs) keeps the client and the resource server running while it restarts the AS worker behind its TLS listener.

The [grant store](../compatibility/restart/store.rs) supports one token per grant. Request two grants so you can retire the writer independently. The [resource server](../compatibility/rotation/roles.rs) checks each read and write through signed introspection. A refused write must leave the note unchanged.

### Compare the policy decisions

Give each token a finite lifetime so the resource server can check its expiry. To change the reader's key, enable `with_key_rotation` and check [both policy decisions](../crates/gnap-as/src/policy.rs). By default `may_rotate` allows a new token value and `may_rotate_key` refuses a new key.

| Case | What the client observes |
| --- | --- |
| `disabled` | Discovery says rotation is off. The AS refuses the request. |
| `refused` | Discovery advertises rotation, but the policy refuses it for this token. |
| `allowed` | The reader gets a replacement with a new key. The same policy refuses the writer a new key. |

Each refusal returns `KeyRotationNotSupported`. Check the discovery flag and your local policy to see why. Keep messages, credentials, rights and endpoint addresses out of the diagnostic.

In `allowed`, the client sends one rotation request for each token. The reader needs both its new token and its new key. The writer still writes with its original token and key.

For introspection, return the key bound to the current token. Fall back to the client's original key only when the token has no explicit binding. A successful rotation changes the binding while the original client stays on the grant.

### Lose the reply

In `reopen-before`, the AS rolls back the transaction. In `reopen-after`, it commits and drops the reply. Both reopen the database in the same process. The two `restart` cases stop and replace the AS worker at those same points.

In all four cases the [client](../compatibility/rotation/client.rs) sees a transport error and keeps the old value. Stop before retrying. The local token alone can't tell you whether the AS committed the change.

Each lost reply follows a single rotation request. The test checks the database separately. Before commit, the old value still works. After commit, the AS holds a replacement the client never received. The test retires the writer and leaves that replacement in the temporary store until cleanup.

When rotation is enabled, two connections compete to reserve the same pair of proof nonces. One succeeds and the other reports a repeat. The [reservation test](../compatibility/rotation/storage.rs) covers HTTP message signatures. JOSE persistence and [CLI results](cli-compatibility.md) require separate checks.

## Check your deployment separately

Collect the [five continuation cases](operator-delivery.md#compare-the-five-cases) and [verifier observations](operator-reservations.md) for the [offline review](operator-review.md). Compare them with the local exercises. Keep the local results and the operator’s records separate.

Trace your own client's decision after a lost response. Establish the [committed outcome](operational-controls.md#authorization-server-and-storage) before you retry. Check atomic nonce reservations across your full time window and all verifiers sharing state. Test power loss, backup restoration and replication on your infrastructure. The [ordinary HTTP applications](support-matrix.md#diagnostics-and-deployment) use volatile stores. Check [push delivery to a physical device](device-review.md) separately.
