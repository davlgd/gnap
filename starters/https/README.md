# Run the three roles over local HTTPS

Keep the signed read, denied write and revocation. Move the requests onto two temporary HTTPS listeners and see what happens when introspection fails or a reply goes missing. The client, authorization server (AS) and resource server (RS) run in one process.

## Run the example

Use Rust 1.95 or later with a C toolchain for the TLS provider. Put OpenSSL 3 or later on your `PATH`. Allow two ephemeral ports on `127.0.0.1`. Once Cargo has the dependencies, you need no external service.

Start outside any workspace.

```bash
cargo new --bin --vcs none gnap-starter-https
cd gnap-starter-https
```

Replace [Cargo.toml](Cargo.toml) and [src/main.rs](src/main.rs) with the linked files. Save [https.rs](src/https.rs), [roles.rs](src/roles.rs) and [worker.rs](src/worker.rs) alongside `main.rs`. If you already have this directory, run the following command here.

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

Follow the handlers in [roles.rs](src/roles.rs). The AS uses `AuthorizationServer::handle` and exposes its resource server API. The RS calls `Authorizer::authorize` with `files:read` for GET and `files:write` for PUT. Each call discovers the configured AS and signs a fresh introspection request. For this registered RS, the AS discloses only the exact granted right.

The write needs a different right. The AS reports the token inactive for that operation, the RS returns 403 and a new read checks the original bytes. When the test interrupts introspection, the RS returns 503. The next read succeeds after recovery. After `Session::revoke_token`, the test signs another read with the retired value. Fresh introspection reports it inactive within the original time window.

For a separate grant, the AS confirms the issued token in its store and closes the connection before sending a response. The client sees a transport error. Only the test can see the one committed grant and count the single POST. Treat a lost reply as an uncertain outcome.

## Supply the transport

[https.rs](src/https.rs) implements the synchronous `HttpTransport::send` with a Tokio worker and an async HTTP client. OpenSSL creates a fresh identity for each listener in memory. Each client trusts only its configured certificate and accepts one origin. The adapter rejects changes to the signed target and preserves body bytes. It disables redirects, ambient proxies and automatic retries.

The listeners handle one connection at a time and stop when the exercise ends. Requests and responses have an 8 KiB body limit. After certificate setup, one 30-second deadline covers the journey, including nested discovery, introspection and body reads. The client allows two seconds to establish a connection.

[worker.rs](src/worker.rs) gives each role one slot. The blocking job holds its permit until it finishes. Cancel the waiting task and another call still finds the worker busy. The test releases the job and checks that a new call succeeds. A deadline can stop the caller waiting while blocking work continues.

Run the four tests to check the journey, cancellation, HTTPS controls and a pending request that reaches its deadline.

```bash
cargo test --locked
```

## Decide what to reuse

The transport and runtime belong to this example. The SDK calls stay the same. This exercise uses a fixed protocol clock, volatile stores and fixed origins. The 0.20.0 adapter decision needs to account for certificate rotation, concurrent requests, shutdown and cancellation of ongoing work. Review the [deployment responsibilities](../../docs/resource-server-sdk.md#deployment-responsibilities) before integrating a service.
