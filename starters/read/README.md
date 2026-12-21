# Read a protected note with GNAP

[Start from `cargo new`](#run-your-first-read) to get a read grant, try a write and see what changes after revocation. The client, authorization server (AS) and resource server (RS) run in one process. You don't need a checkout, an account or a running service.

## Run your first read

Use Rust 1.95 or later. In a directory outside an existing Cargo workspace, create a binary.

```bash
cargo new --bin first-read
cd first-read
```

Replace the two generated files with [`Cargo.toml`](Cargo.toml) and [`src/main.rs`](src/main.rs). Copy each file in full. Cargo downloads `gnap` 0.18.0 with the `client`, `server` and `rs` features and `serde_json` 1. The program itself opens no network connections.

```bash
cargo run --quiet
```

You should see these seven lines.

```text
AS approved files:read for 60 seconds
AS denied files:write for the same key
GET /notes -> 200 (original)
PUT /notes -> 403
GET /notes -> 200 (original)
AS revoked the token
GET /notes -> 403 (inactive)
```

## Follow the decisions

Start at `main`. The client and Files, the RS, each generate an Ed25519 key. This example uses `httpsig` for both roles. The AS resolves the client's inline public key and checks its signature. The synthetic `Permit(READ)` policy grants any such client exactly one read right for 60 seconds. A separate request for a write grant with the same key gets `request_denied` from the AS.

The client signs each resource request with its private key and presents the read token. Files pins the AS endpoints. It fetches the discovery document and sends an introspection request signed with its own preregistered key. The AS answers for this RS and the exact requested right. Files uses `IntrospectionContext` for the audience. It rejects an explicit `aud`. The AS and Files keep separate replay records in memory.

Files reads the note only after `Authorizer::authorize` succeeds. The resulting `Authorized` holds the authenticated request bytes. For a bodyless GET, `Files::authorize` extracts an empty vector. The route returns the stored note. A PUT needs `files:write`, so introspection for that operation returns inactive. Files refuses the write and the next GET still reads `original`.

The AS confirms revocation with HTTP 204. The example keeps the retired value only to sign one more GET. The clock stays inside the original lifetime. Files gets a fresh inactive answer and refuses the read. All keys, tokens and stored content disappear when the process exits.

## Check the policy choices

Copy [`src/tests.rs`](src/tests.rs) into `src/` next to `main.rs`. Keep the lockfile from your first run.

```bash
cargo test --locked
```

The tests check the wire fields produced by the JSON helper `request` and its Rust alternative `typed_read`. They also check that a write grant lets Files store the authenticated PUT body. Reusing the same signed GET fails even with an active token.

The following local GET checks all receive HTTP 200 for discovery and active introspection. The AS supplies `iat` and omits `sub`. The tests count calls to the RS policy.

| AS lifetime | RS requires | `exp` | Calls | RS decision |
| --- | --- | --- | --- | --- |
| Default | Agreed subject | Absent | 0 | `Unavailable` |
| 60 seconds | Agreed subject | Present | 1 | `Denied` |
| 60 seconds | Read right | Present | 1 | Authorized |

Choose the subject variant only when your issuer agrees to disclose that claim. One separate fixture adds only `sub` to an active response and the same subject policy succeeds. See the [RS profile limits](../../docs/resource-server-sdk.md#profile-limits) for the time and proof checks.

Files maps `Denied` to 403 and `Unavailable` to 503. Neither error identifies a cause. An inactive answer can also mean the AS couldn't decide. Use status, field presence and call counts for local diagnosis. Keep credentials, subject identifiers and raw messages out of errors.

## Where to go next

Try [consent and token selection](../next/README.md) or [repeat the read over local HTTPS](../https/README.md) to see what happens when introspection fails.

To go further, explore [browser redirection](../../docs/web-redirection.md) or [run the servers in separate processes](../../docs/resource-server-sdk.md#run-three-local-processes).
