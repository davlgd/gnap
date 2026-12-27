# Getting started

[Read a protected note](../starters/read/README.md#run-your-first-read) in a new Cargo project with Rust 1.95 or later. The three roles run in memory with the published SDK. Check that the note survives a refused write, then revoke access and try another read.

To build your own application, [choose a role](#add-the-libraries-to-your-application). If you already use the SDK, [check the upgrade steps](upgrading.md) before changing versions.

## Run an HTTP application

From a checkout, start the [delegation lab](../apps/delegation-demo/README.md#run) with a recent stable Rust toolchain. Leave `APP_ORIGIN` unset for local use.

```bash
cargo run --manifest-path apps/delegation-demo/Cargo.toml --locked
```

Open <http://127.0.0.1:8080> and choose **Start** under **Consent in this browser**. Review the rights and choose **Allow this exact request**.

After the wait, choose **Continue after the callback**, then **Read the folder** to see the synthetic documents.

If port 8080 is busy, run the command below and open <http://127.0.0.1:8081> instead.

```bash
PORT=8081 cargo run --manifest-path apps/delegation-demo/Cargo.toml --locked
```

Use only synthetic data. Inspect a message in the [diagnostic workbench](../apps/conformance-web/README.md#run-and-test). In [Biscuit files](../apps/biscuit-files/README.md#run-locally), restrict the client's access and try the same operation again to see what the server refuses.

## Run a grant

Run `flow` from the repository root to trace the client's conversation with the authorization server (AS). The example simulates transport, policy and owner decisions. It stops before the client calls a resource server (RS).

```console
$ cargo run -p gnap-as --example flow --locked

1. The client asks for access (§2)
   It signs the request with its own key; there is no client secret.
  --> POST https://as.example/gnap
  <-- 200 continue, interact

   The AS wants a resource owner to approve. State: pending
   Send the user to: https://as.example/interact/value0002

2. The resource owner approves, elsewhere (§4)
   Once the RO has answered, the AS creates the interaction reference,
   binds it to this grant, and hashes it with both nonces (§4.2.3).
   Send the user back to: https://client.example/callback?hash=5Z8LxOdZ3jYe4SxnkiyTKfqhKFTNopPBLDeVC_MijO8&interact_ref=value0004
   Hash validated; the client will pass the reference on.
   A forged one is refused: untrusted interaction callback: the interaction hash does not validate; the client MUST NOT send the interaction reference to the AS (RFC 9635 §4.2.1)

3. The client continues after two refusals (§5)
   The client stops with 1 s left and sends 0 requests.
   The client counts 5 s since receipt. The AS counts only 4 s.
  --> POST https://as.example/continue
      Authorization: GNAP value0003
  <-- 400 continue, error
   The AS returns too_fast after 1 request.
   The client waits 5 s on the new offer, then tries again.
  --> POST https://as.example/continue
      Authorization: GNAP value0005
  <-- 200 access_token

   State: approved. Token issued, good for:
     - Reference("dolphin-metadata")

4. The client manages the token it was issued (§6)
   Management URI: https://as.example/token/value0007
  --> POST https://as.example/token/value0007
      Authorization: GNAP value0008
  <-- 200 access_token
   Rotated: a new value, the same rights (§6.1-M05)
     - Reference("dolphin-metadata")
   And a new management URI to carry on with (§6.1-M04): https://as.example/token/value0011
  --> DELETE https://as.example/token/value0011
      Authorization: GNAP value0010
  <-- 204 (no body)
   Revoked: the AS answered 204, the token is gone (§6.2)

Before revoking it, the client could have called a resource server with
that token (§7.2). This in-memory example does not call a resource server.
```

[The example](../crates/gnap-as/examples/flow.rs) advances the two clocks independently. The first call stops locally with `ClientError::Usage`. The next one reaches the authorization server (AS) too early. The AS returns `too_fast` with a replacement offer. The client gets `Step::Recoverable` and keeps the validated interaction reference.

Install a monotonic clock with `Session::with_continuation_clock`. Then `session.continuation_wait_remaining()?` gives you the time left since receipt, or `None` if there's no offer. An offer without a clock gives `ClientError::Usage`.

Even at zero, Unix time and callback checks still apply. You decide whether to try again. A lost reply can leave the client holding a credential the AS has already replaced.

## Try smaller examples

Try one step at a time from the repository root. Cargo dependencies don't include these commands in your project.

```bash
cargo run -p gnap-as --example jwk_client --locked
cargo run -p gnap-crypto --example sign --locked
cargo run -p gnap-biscuit --example file_access --locked
```

[`jwk_client`](../crates/gnap-as/examples/jwk_client.rs) sends a public key by value, then gets, rotates and revokes a token. The policy approves a fixed right. Possession of the key alone doesn't identify the client.

[`sign`](../crates/gnap-crypto/examples/sign.rs) signs and verifies a request. [`file_access`](../crates/gnap-biscuit/examples/file_access.rs) runs without a GNAP grant. It restricts a Biscuit token locally and shows why revoking the parent also blocks the restricted token.

To check the shape of a sample request, pipe its JSON to the `lint` example.

```bash
echo '{"client":"c","access_token":[{"access":["a"]},{"access":["b"]}]}' \
  | cargo run -q -p gnap-types --example lint --locked -- request
```

Expect a refusal. When you request several tokens, each needs a label. The example checks the request's shape and leaves signatures and authorization to other layers.

## Add the libraries to your application

The examples below isolate one role at a time. In the [first read](../starters/read/README.md#run-your-first-read), all three roles agree on keys, rights and a 60-second lifetime. Start there to run a complete exchange.

| Example | Features on `gnap` | What to expect |
| --- | --- | --- |
| [Client](#build-a-client) | `client` | A scripted response approves a request |
| [Authorization server](#build-an-authorization-server) | `server` | An unknown client gets HTTP 400 |
| [Resource server](#build-a-resource-server) | `client`, `rs` | A helper that requires an agreed subject compiles |
| [First read](../starters/read/README.md) | `client`, `server`, `rs` | A read succeeds and a write fails |

In a new Cargo project, replace the empty `[dependencies]` section of `Cargo.toml` with the block for your role. Keep all SDK dependencies on the same [crates.io](https://crates.io/crates/gnap) release.

Use the linked source as written for direct imports. For the `gnap` facade, follow the substitutions below each block.

### Build a client

Copy the [client example](../crates/gnap-client/src/intro.rs) into `src/main.rs` in a binary project and run `cargo run`. The client signs a request. Its `Canned` transport ignores that request and returns a fixed approval. The program checks `Step::Approved` and exits silently.

```toml
[dependencies]
gnap-client = "0.24"
gnap-crypto = "0.24"
gnap-types = "0.24"
serde_json = "1"
```

For the facade, replace the three SDK lines with `gnap = { version = "0.24", features = ["client"] }`. Keep `serde_json`. Replace the import prefixes `gnap_client`, `gnap_crypto` and `gnap_types` with `gnap::client`, `gnap::crypto` and `gnap::types`.

Implement `HttpTransport::send`, provide a signer, and create a `Session` for the grant endpoint of the authorization server. The [`jwk_client` example](../crates/gnap-as/examples/jwk_client.rs) connects it to a real authorization server without a network.

Handle approval, pending interaction and recoverable errors carrying a continuation. Validate a callback through the session before you continue the grant. Pass consistent timestamps and configure a finish timeout. After a transport failure, establish whether the server committed the operation before deciding whether to retry.

Try [consent and token selection](../starters/next/README.md) to see how to continue a grant and select a live token by label. The [local HTTPS example](../starters/https/README.md) adds a transport and bounded workers. The [delegation lab](../apps/delegation-demo/README.md) also handles browser sessions.

### Build an authorization server

Copy the [constructor example](../crates/gnap-as/src/intro.rs) into `src/main.rs` in a binary project and run `cargo run`. The server checks its refusal path. The resolver knows no clients, so `invalid_client` comes before the deny-all policy. The assertions also check `no-store`.

```toml
[dependencies]
gnap-as = "0.24"
gnap-crypto = "0.24"
gnap-types = "0.24"
gnap-registry = "0.24"
```

For the facade use `gnap = { version = "0.24", features = ["server"] }`. Change `gnap_as` to `gnap::server`, including imports. Use `gnap::crypto`, `gnap::types` and `gnap::registry` for the other components.

Supply the policy, key resolver, storage, nonce generator and endpoint URIs to `AuthorizationServer`. Route requests without changing the signed method, URI, headers or body. Read the [storage contract](https://docs.rs/gnap-as) before replacing the in-memory store.

Your policy authenticates the resource owner, selects rights and sets lifetimes. Proving a client's key doesn't authorize the request. By default the server issues opaque reference tokens. [Biscuit files](../apps/biscuit-files/README.md) pairs a trusted [`TokenEncoder`](../crates/gnap-as/src/encoding.rs) with a matching verifier.

To serve `gnap-rs`, choose a finite lifetime in `Policy::token_lifetime`. Its default leaves the expiry out of the introspection response. [Compare the policy choices](../starters/read/README.md#check-the-policy-choices) and check the [RS profile limits](resource-server-sdk.md#profile-limits) with the resource server operator.

### Build a resource server

Start with [a policy based on rights](resource-server-sdk.md#write-the-access-policy). The [first read](../starters/read/README.md#check-the-policy-choices) works because the RS requires the agreed read right and the AS supplies a finite expiry.

To require an owner as well, copy the [read helper](../crates/gnap-rs/src/intro.rs) into `src/lib.rs` in a library project. Run `cargo check` to compile it. Calling it requires a transport, a registered RS key and an issuer that supplies `sub` and a finite expiry.

The AS in the first read omits `sub`. The [helper test](../compatibility/read_helper.rs) checks the refusal, then adds the agreed subject in a fixture and verifies that the same policy allows the read.

```toml
[dependencies]
gnap-rs = "0.24"
gnap-client = "0.24"
gnap-crypto = "0.24"
gnap-types = "0.24"
```

For the facade use `gnap = { version = "0.24", features = ["client", "rs"] }`. Use `gnap::rs`, `gnap::client`, `gnap::crypto` and `gnap::types` throughout. The helper imports `gnap::client::HttpTransport`, so enabling only `rs` won't compile it.

Use the [resource-server SDK](resource-server-sdk.md) for opaque tokens with authenticated introspection. For Biscuit tokens, try the [file-profile verifier](../crates/gnap-biscuit/README.md) in the [example application](../apps/biscuit-files/README.md) and check which files a token can read.

A token format doesn't replace the checks of the request proof, the rights, the lifetime, and revocation. The [architecture](architecture.md) shows how the responsibilities split, and the [support matrix](support-matrix.md) gives the exact profiles.

## Upgrade from 0.3.0 or later

Follow the [upgrade guide](upgrading.md#upgrade-from-030-or-later) to align SDK versions and migrate detailed interaction starts.

### Rehearse the upgrade

[Check direct and facade imports](upgrading.md#rehearse-the-upgrade) and inspect the local CLI report.

### Keep the lockfile and previous data

[Replay a migration](upgrading.md#keep-the-lockfile-and-previous-data) with saved requests, reports and grant checkpoints.

### Rehearse a private candidate

[Check the staged packages](upgrading.md#rehearse-a-private-candidate) against the published application's lockfile.
