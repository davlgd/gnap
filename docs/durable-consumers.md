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

The [reservation test](../tools/check_reservations.py) gives one verifier a [separate store](../compatibility/reservations/store.rs) with four slots and a 64-byte limit per nonce. With a 300-second clock tolerance, the verifier accepts [proofs](../compatibility/reservations/proof.rs) dated 1,300 at second 1,000. It refuses repeats through second 1,600, even across restarts.

At second 1,601 the verifier rejects the original proofs before it consults the store. Cleanup removes the three oldest reservations and keeps a later one. A fresh proof can then reuse each released nonce once.

Five pairs of processes compete for reservations. The store admits one writer in each race. For key rotation, the verifier reserves both proof nonces together. If the store fills or the second insert fails, the request leaves no new reservation.

## Check your deployment separately

Trace your own client's decision after a lost response. Establish the [committed outcome](operational-controls.md#authorization-server-and-storage) before you retry. Check atomic nonce reservations across your full time window and all verifiers sharing state. Test power loss, backup restoration and replication on your infrastructure. The [HTTP applications](support-matrix.md#diagnostics-and-deployment) use volatile stores. Check [push delivery to a physical device](device-review.md) separately.
