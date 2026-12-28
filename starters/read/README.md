# Read a protected note with GNAP

Read a note, try to overwrite it and check that the original text survives. Revoke the token and try reading again. The client, authorization server (AS) and resource server (RS) run together in memory.

## Run your first read

Use Rust 1.95 or later with rustfmt. You don't need an account or a running service.

Cargo uses `gnap` 0.24.0 from crates.io with the `client`, `server` and `rs` features, plus `serde_json` 1. Once built, the example runs entirely in memory and makes no network requests.

If you have the repository locally and only want to run the example, open a terminal in `starters/read` and [skip the setup](#run-and-check-the-output).

### Make a copy to edit

If you plan to add a write token or don't have a local checkout, create `first-read` outside any Cargo workspace.

```bash
cargo new --bin first-read
cd first-read
```

Copy **three files** in full. Replace [`Cargo.toml`](Cargo.toml) and [`src/main.rs`](src/main.rs), then add [`src/tests.rs`](src/tests.rs) beside `main.rs`. Both rustfmt and the test runner need the third file.

### Run and check the output

```bash
cargo run --quiet
```

Check the seven lines below. The two successful reads should both return `original`.

```text
AS approved files:read for 60 seconds
AS denied files:write for the same key
GET /notes -> 200 (original)
PUT /notes -> 403
GET /notes -> 200 (original)
AS revoked the token
GET /notes -> 403 (inactive)
```

Keep the lockfile Cargo created. Check the formatting and run the ten tests.

```bash
cargo fmt --check
cargo test --locked
```

The format check succeeds silently. Look for `10 passed` and `0 failed` in the test summary.

## Follow the decisions

Start at `main`. The client and Files, the RS, each generate an Ed25519 key and use `httpsig`. The AS checks the client's signature against its inline public key.

The example's `Permit(READ)` policy gives any such client read access for 60 seconds. A separate request for a write grant with the same key gets `request_denied` from the AS.

Use `session.usable_token(None, NOW)` when the session holds a single token. This checks its lifetime locally. Files still checks whether the AS accepts it for each operation.

The client signs each GET and PUT and presents the read token. Files pins the AS endpoints. It fetches discovery metadata, then sends an introspection request signed with its preregistered key.

The AS answers for this RS and the exact requested right. Files uses `IntrospectionContext` for the audience. It rejects an explicit `aud`. The AS and Files keep separate replay records in memory.

Files reads the note only after `Authorizer::authorize` succeeds. The resulting `Authorized` holds the authenticated request bytes. For a bodyless GET, `Files::authorize` extracts an empty vector and the route returns the stored note.

The PUT needs `files:write`. When the client presents its read token, the AS reports it inactive for that operation. Files returns 403 without changing the note, so the next GET still reads `original`.

The AS confirms revocation with HTTP 204. One last GET uses the retired token within its original lifetime. Files sees an inactive response and refuses the read. Keys, tokens and stored content disappear on exit.

## Check the policy choices

The [tests](src/tests.rs) compare the fields produced by the JSON helper `request` and its Rust alternative `typed_read`. A separate policy grants write access so Files can store the authenticated PUT body.

Check the token status, HTTP response and stored bytes separately. An authorized PUT returns 204 and changes the note. Repeating the same signed GET returns 403 even with an active token.

The following local GET checks all receive HTTP 200 for discovery and active introspection. The AS supplies `iat` and omits `sub`. The tests count calls to the RS policy.

| AS lifetime | RS requires | `exp` | Calls | RS decision |
| --- | --- | --- | --- | --- |
| Default | Agreed subject | Absent | 0 | `Unavailable` |
| 60 seconds | Agreed subject | Present | 1 | `Denied` |
| 60 seconds | Read right | Present | 1 | Authorized |

Choose the subject variant only when your issuer agrees to disclose that claim. One separate fixture adds only `sub` to an active response and the same subject policy succeeds. See the [RS profile limits](../../docs/resource-server-sdk.md#profile-limits) for the time and proof checks.

Files maps `Denied` to 403 and `Unavailable` to 503. Neither status tells you the cause. The AS can also return an inactive result when it can't decide. Check the status, fields and call counts locally. Keep credentials, subject identifiers and raw messages out of errors.

## Where to go next

Use [your own copy](#make-a-copy-to-edit) to [add a write token](../../docs/multiple-access-tokens.md#add-a-second-right-to-your-first-read). Try partial approval and check that revoking write access leaves your read token usable.

Try [consent and token selection](../next/README.md) or [repeat the read over local HTTPS](../https/README.md) to see what happens when introspection fails.

To go further, explore [browser redirection](../../docs/web-redirection.md) or [run the servers in separate processes](../../docs/resource-server-sdk.md#run-three-local-processes).
