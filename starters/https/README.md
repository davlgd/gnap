# Run the three roles over local HTTPS

Keep the signed read, denied write and revocation. Move the requests onto two temporary HTTPS listeners and see what happens when introspection fails or a reply goes missing. The client, authorization server (AS) and resource server (RS) run in one process.

## Run the example

Use Rust 1.95 or later with a C toolchain for the TLS provider. Put OpenSSL 3 or later on your `PATH`. Allow two ephemeral ports on `127.0.0.1`. Once Cargo has the dependencies, you need no external service.

Even inside the repository, Cargo gets `gnap` from crates.io at the version pinned in `Cargo.toml`.

If you have the repository locally and only want to run the example, open a terminal in `starters/https` and [skip the setup](#run-and-check-the-output).

### Make a copy to edit

If you plan to change the example or don't have a local checkout, start outside `first-read` and any other Cargo workspace.

```bash
cargo new --bin --vcs none gnap-starter-https
cd gnap-starter-https
```

Replace [Cargo.toml](Cargo.toml) and [src/main.rs](src/main.rs) with the linked files. Save [https.rs](src/https.rs), [messages.rs](src/messages.rs), [roles.rs](src/roles.rs), [transport.rs](src/transport.rs) and [worker.rs](src/worker.rs) alongside `main.rs`.

### Run and check the output

```bash
cargo run --quiet
```

The program checks each response and the sequence of server decisions before it prints these lines.

```text
GET /notes -> 200 (original)
PUT /notes -> 403
GET /notes -> 200 (unchanged)
GET /notes -> 503 (introspection interrupted)
GET /notes -> 200 (recovered)
GET /notes -> 403 (revoked)
Lost grant reply -> one POST, one commit, no retry
Cancelled caller -> busy until its job ends, then available
```

## Follow one request

Start in [main.rs](src/main.rs). The client uses `Session::start` to obtain 60 seconds of `files:read` access. It calls `sign_request` for every presentation. The AS accepts any proven inline client key for this synthetic document. It registers a separate public key for the RS.

Follow the handlers in [roles.rs](src/roles.rs). The AS uses `AuthorizationServer::handle` and exposes its resource server API. The RS calls `Authorizer::authorize` with `files:read` for GET and `files:write` for PUT. Each call here fetches discovery metadata and sends a fresh signed introspection request. For this registered RS, the AS discloses only the exact granted right.

For a write, the AS reports the read token inactive. The RS returns 403 and a new read checks the original bytes. Interrupting introspection makes the RS return 503. The next read succeeds after recovery.

After `Session::revoke_token`, a fresh signed read fails before expiry. Introspection reports the token inactive.

For a separate grant, the AS confirms the issued token in its store and closes the connection before sending a response. The client sees a transport error. Only the test can see the one committed grant and count the single POST. Treat a lost reply as an uncertain outcome.

## Supply the transport

[transport.rs](src/transport.rs) implements the synchronous `HttpTransport::send`. You can call it from an ordinary thread. In an async application, move the SDK operation to a bounded blocking worker. Each call runs an async HTTP client on a private Tokio runtime. Calling it directly from an async task would nest runtimes and panic.

The [listeners](src/https.rs) each use a fresh OpenSSL identity and serve one connection at a time. The client trusts the supplied certificate for one IPv4 loopback port. It refuses target changes and disables proxies, redirects, automatic retries and decompression. It allows two seconds to connect and limits request and response bodies to 8 KiB. One 30-second deadline after certificate setup covers all three roles, including discovery, introspection and all response chunks.

The client signs the exact URL and content. For zero bytes, each listener uses `Content-Digest` to distinguish signed empty content (`Some(vec![])`) from absent content (`None`). The header itself proves nothing. The [message tests](src/messages.rs) check the digest, repeated fields, body and signature at the receiver. An unsigned message with zero bytes and no digest carries no such distinction.

[worker.rs](src/worker.rs) gives each role one slot. The blocking job holds its permit until it finishes. Cancelling the wait leaves the worker busy. The test releases the job and checks that a new call succeeds. Blocking work can outlive the caller’s deadline.

Run the seven tests to check the journey, signed messages, TLS, cancellation and shutdown. The deadline tests cover expired work, a pending reply and a slow response that keeps sending bytes.

```bash
cargo test --locked
```

## Reuse the outgoing client

Copy [transport.rs](src/transport.rs) into `src/`. Keep the `reqwest`, `tokio` and `tokio-rustls` entries from [Cargo.toml](Cargo.toml). Declare `mod transport;` at the root of your application. Choose one SDK dependency and its matching import.

With the facade, keep the `gnap` entry with only `features = ["client"]`. Write `use gnap::client as sdk;`.

For a direct import, replace the entire `gnap` line. Set `gnap-client` to the same quoted version, including the leading `=`. Omit the feature list and write `use gnap_client as sdk;`.

Call `transport::Wire::new(port, &der, deadline)` with your configured port, certificate bytes and an absolute `tokio::time::Instant`. Use `wire.origin()` to build the URL before signing. Give the same handle or a clone to each exchange in one operation. Start a new operation with its own deadline. Keep protocol time, keys, admission, policy and storage in your application.

The [delegation lab](../../docs/resource-server-sdk.md#run-three-local-processes) uses this same source in separate processes. See [deployment responsibilities](../../docs/resource-server-sdk.md#deployment-responsibilities) for certificate renewal, outstanding work and the limits of this local adapter.
