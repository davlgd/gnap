# Resource-server SDK

`gnap-rs` checks an opaque access token on a resource server. It asks an explicitly trusted authorization server about the token through authenticated introspection, then verifies the client's proof on the actual resource request. It depends neither on `gnap-as`, nor on an authorization-server store, nor on an HTTP framework.

Two other components look similar and do something else. `gnap-as::ResourceServerApi` serves the endpoints that a resource server calls on the authorization server. `gnap-biscuit::VerifiedToken::authorize` validates the Biscuit profile locally, without introspection.

[Run your first read](../starters/read/README.md#run-your-first-read) to see a signed GET succeed, a PUT fail and the note stay unchanged. Then [try local HTTPS](../starters/https/README.md) with separate listeners and a bounded worker for each role.

## What your application supplies

- `TrustedAs`: the exact grant and introspection endpoints your deployment approves
- A `ResourceServer` identity and its signer, agreed with the authorization server
- An implementation of the `gnap-client` `HttpTransport` trait
- A `NonceMemory` that reserves replay nonces atomically, and for the `jws` and `jwsd` proofs a `JwsReplayMemory`
- The access entries a request needs, and an `AccessPolicy`

The SDK derives the well-known discovery address from your grant endpoint, and discovery can't replace either approved endpoint. It refuses user information in an authority, such as `user@host`. The RFC doesn't require that rule, and an `@` in a path or a query stays valid.

The resource server's signer authenticates the introspection request: it isn't the key of the incoming client. The SDK reads the client's key from the authorization server's answer, and a valid request signature alone doesn't establish the token's rights or audience.

The transport is blocking, like the client's. In an async server, use a [bounded blocking worker](../starters/https/src/worker.rs). Keep its capacity until the blocking job finishes, even if the caller stops waiting.

## Authorize a request

Pass the original method, absolute target URI, headers, and body to `Authorizer::authorize`, with the required access entries, your `AccessPolicy`, and a clock in Unix seconds. Reconstructing a different URL behind a proxy, or decoding and re-encoding the body, can invalidate the request's signature: build the external URI only from proxy information your deployment approves. Perform the protected operation only when `authorize` returns an `Authorized`, and on the content it carries: the body for `httpsig` and `jwsd`, and the JWS payload for `jws`, whose body is the compact JWS.

A successful authorization needs two exchanges with the AS. The authorizer fetches discovery metadata, then sends the signed introspection request. An invalid request can stop before discovery. Failed discovery prevents introspection.

The authorizer checks the issuer and endpoints, the response, the required rights, the public key binding, the client's proof and its replay protection, and the token's time window. This profile caches neither discovery nor a positive result.

The SDK compares the required access entries with the authorization server's answer by exact inclusion. Interpreting an access entry for your resource remains your application's job: no normalization, no label-derived audience, no implicit expansion.

## Write the access policy

In the [first read](../starters/read/src/main.rs), `Files::serve` maps GET to `files:read` and PUT to `files:write`. The local `check_right` policy accepts only the single right for that operation. The issuer provides a 60-second lifetime. The application loads the note after authorization, even though a bodyless GET yields empty authenticated request bytes.

The [optional `httpsig` helper](../crates/gnap-rs/src/intro.rs) also requires a specific subject. Use it only with an issuer that agrees to supply `sub`. The SDK authorization server omits that field here. [Compare the policy choices](../starters/read/README.md#check-the-policy-choices) to see whether a refusal occurs before or during local policy evaluation.

`AccessPolicy::validate` receives a typed `TokenInfo`: rights, issuance and expiry times, an optional `nbf`, the audience, the subject, and the client-instance identifier. It never sees a key, a token value, or the raw response. It can add limits, such as on rights or duration, and return `Denied` or `Unavailable`, but it can't override the checks of the SDK.

The policy runs before the proof is verified and reserved against replay, so that a request refused by policy can be retried. A caller without a valid proof can therefore trigger the bounded introspection and policy work, but never a successful authorization. The policy mustn't perform the protected operation itself: being called doesn't prove that the caller is authenticated. Profile checks run before the exact rights comparison, which keeps unusable information from the server apart from insufficient permissions.

## Choose the audience policy

The authorization server and the resource server agree on audience identifiers, which the SDK never infers from a registration reference:

- `AudiencePolicy::IntrospectionContext` trusts the server's active decision, and refuses an explicit `aud`
- `AudiencePolicy::Exact(value)` requires the configured value in an `aud` string or string array

## Handle the result

`Denied` covers a malformed presentation, an inactive introspection, missing rights, a wrong audience, an invalid time or proof, a replay, and a policy refusal. `Unavailable` covers transport errors, unusable responses, an incompatible profile, and an undecided policy. Neither carries an upstream body, credential, or transport message. You choose the HTTP status, as the delegation lab does with 401 and 503.

An inactive answer can mean the authorization server couldn't determine validity. For local diagnosis, record the transport status, expected field presence and whether your policy ran. Keep credentials, subjects and raw responses out of diagnostics.

## Profile limits

For HTTP signatures, use the string `"httpsig"` with a public PS256, ES256 or Ed25519 key. Ed25519 and P-256 also accept the [matching proof object](support-matrix.md#proofs-keys-and-interaction). Sign requests with a nonempty nonce. Any `Content-Digest` must include SHA-256. A digest with SHA-512 alone leads to `Denied`.

These rules apply to the introspected key and the RS identity. When the RS presents its HTTP signature key by value, provide a public JWK. The SDK checks the proof parameters, algorithm and key identifier, then verifies its outgoing signature with that key. A mismatch or an unsupported key format returns `Unavailable` before the SDK contacts the AS. For key references, the deployment handles key resolution.

With `with_jose_proofs` and a JOSE replay memory, you can also use `jws` or `jwsd` with a public RS256, ES256 or Ed25519 key. The proof envelope must match the introspected key. The introspection request names `httpsig` for HTTP signatures and omits the method otherwise.

The SDK treats the token as opaque. It requires integer `iat` and `exp` claims in the introspection response, with `exp` after `iat`. Requiring both dates is a choice of this SDK. See [RFC 9767 §3.3](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.3) for the protocol requirements.

Token dates get no grace period: `nbf` and `iat` are inclusive, `exp` is exclusive, and a clock that goes backwards refuses access. Three non-decreasing clock readings frame the network work and the proof verification, and the last one must still precede expiry. The proof verifier's 300-second clock-skew allowance doesn't extend a token's validity, and a failed final check can spend a valid proof.

The SDK decodes `aud`, `nbf`, `sub`, and `instance_id` strictly: `nbf` is an inclusive integer, and a negative, fractional, or null value is refused. It refuses unknown claims, although RFC 9767 permits extensions, and doesn't support bearer tokens, referenced proof keys, the `mtls` proof method, or other proof parameter sets. The `flags` list must be absent or empty: the SDK refuses every flag, registered ones such as `durable` included. It accepts an HTTP 200 JSON response of up to 8,192 bytes with a single `application/json` content type, matched case-insensitively and with parameters allowed, which isn't a complete MIME validation. A missing `key_proofs_supported` list is accepted; a list that's present must include `httpsig`.

## Deployment responsibilities

The transport must authenticate HTTPS, keep the signed URI and bytes intact, refuse redirects, unwanted proxies, and unapproved destinations, and bound buffering, connection time, and total execution. The SDK checks its 8,192-byte limit after receipt, which can't stop an adapter from first allocating a larger body.

The replay memories must reserve atomically, nonces for `httpsig` and proof identifiers for `jws` and `jwsd`, for the verifier's whole acceptance window. Use a shared or durable store when replicas or restart recovery are part of your guarantees: the SDK provides neither a permissive no-op store nor an in-memory default. Keep this namespace apart from the one the AS uses for introspection requests.

A revocation can race a decision already made, and the next request always gets a fresh one: the SDK reuses no positive result and retries no failure. `TrustedAs::for_local_development` allows plain HTTP on the loopback interface for local tests, as a development exception that keeps exact endpoint matching and never allows HTTP elsewhere.

The [HTTPS starter](../starters/https/README.md#reuse-the-outgoing-client) and the [process example](../apps/delegation-demo/examples/resource_servers/wire.rs) share one outbound client. The starter runs all three roles on Tokio. The example uses a supervisor thread and synchronous handlers in child processes. Each app owns its listeners, certificates, keys and clocks.

Sharing source keeps the local TLS policy visible and the [first read](../starters/read/README.md) free of HTTP runtimes. An optional SDK feature would let applications receive adapter updates through Cargo. It would also commit the SDK to a runtime, TLS provider and certificate policy. Both callers use fixed loopback origins. Public destinations, certificate distribution and framework integration need separate design and testing.

When a listener renews its certificate, authenticate the replacement through your own provisioning channel. Build a new client for new work. Retire the old client after outstanding jobs finish or reach their deadlines. Stop admissions before shutting down, wait for the jobs you own and reconcile uncertain writes with the issuer. Closing a connection can leave an operation committed at its destination.

## Run three local processes

With OpenSSL 3 or later on your path, run the [process example](../apps/delegation-demo/examples/resource_servers/main.rs) from the repository root.

```bash
cargo run --manifest-path apps/delegation-demo/Cargo.toml --locked --example resource_servers
```

The supervisor starts an AS and two resource servers, Files (RS1) and Metadata (RS2). Each binds its own ephemeral HTTPS port on IPv4 loopback and generates its own keys. The supervisor distributes public identities through private pipes and checks each role over HTTPS. Only the AS holds grant storage.

The initial `/check` route tests the link from each RS to the AS. It signs the introspection request directly with `gnap-client`. It checks the RS discovery document but doesn't use `gnap-rs` or verify a client's proof. To protect a resource, use `Authorizer` as described above.

Each RS signs an introspection request for an absent synthetic token. The AS authenticates the RS and returns `active: false`. In a separate set of processes, changing only the public key for Files produces `invalid_resource_server`. Metadata still succeeds. The supervisor tests a certificate mismatch, a failed replacement and AS loss, then waits for its children to exit.

The [discovery checks](../apps/delegation-demo/examples/resource_servers/discovery.rs) compare client OPTIONS with `/.well-known/gnap-as-rs`. Both advertise the same grant endpoint and HTTP signatures. On `/check` and `/register`, each RS checks the advertised profile before a signed POST. Resource reads use the SDK's `TrustedAs` checks.

With [registration](../apps/delegation-demo/examples/resource_servers/registration.rs) enabled, Files registers `documents:read` and Metadata registers `metadata:read`. On `/retry`, the application hides the first successful response from each caller. It signs a second POST with a fresh proof and checks that the owner gets the same reference. The AS refuses a named token format, an attempt by Metadata to register the right of Files and a simulated loss of introspection eligibility for Files. After simulated consent, an unknown reference is refused and both original references yield exactly their registered rights.

The [resource checks](../apps/delegation-demo/examples/resource_servers/access.rs) pair each HTTPS result with a fresh observation from the AS. This fixture adds the intended RS origin as `aud` to active responses and uses `AudiencePolicy::Exact`. Files verifies the request proof and requires `documents:read`. With that right removed, the answer stays active and Files returns HTTP 403. An incompatible issuer, malformed answer or simulated outage gives HTTP 503. At expiry the AS reports inactivity and Files returns HTTP 401.

The [delegation scenarios](downstream-delegation.md#follow-a-grant-across-processes) follow a child token from Files to Metadata and check when it stops working. The private pipes also carry test commands and synthetic token values for these checks. Each signing key stays in its own process.

The supervisor advances a logical clock before continuation. Each process starts its own monotonic deadlines and keeps them local. Each operation allows three seconds for the AS, 11 for Metadata or 16 for Files. Each server gives the asynchronous connection handler 20 seconds. A synchronous handler can finish later. The scripted grant session shares its AS deadline through later management calls.

Run the [listener tests](../apps/delegation-demo/examples/resource_servers/process/tests.rs) to check signed content and cumulative timing on local HTTPS.

```bash
cargo test --manifest-path apps/delegation-demo/Cargo.toml --locked --example resource_servers
```

Both discovery and introspection normally succeed. With a two-second delay on each response, the AS still verifies the signed introspection and prepares the same inactive reply. Files reports 503 on both `/check` and the protected route because the pair exceeds three seconds. The AS and Files listeners in these timing tests run on separate threads in one process.

Each child rejects a configuration for a previous listener. The supervisor checks certificate isolation and waits for its children on shutdown. A child checks its control pipe between commands. When it reads the end of the stream, it exits without waiting for incoming requests to finish.

The transcript names the roles and outcomes without printing messages, keys or tokens. All three processes use this repository's crates. Interoperability with an independent server remains unverified.

## Compare Files with the Node peer

From the repository root, run the [Node comparison](../tools/interop/rs/run.mjs) with the same prerequisites and Node.js. The command starts fresh local processes.

```bash
node tools/interop/rs/run.mjs
```

[Node](../tools/interop/rs/files.mjs) implements the Files role and generates its own Ed25519 key. The Rust client, AS and Metadata share the SDK. The [supervisor](../apps/delegation-demo/examples/resource_servers/peer.rs) relays Node's requests to the AS and Metadata over local HTTPS. The Rust Files listener supplies only its origin. The challenge and signed client read travel through private pipes.

The comparison uses synthetic consent and one client read. Node checks the same presentation against several answers, without a replay store. Each passing stage prints one line. A failure names the role and stage without disclosing messages or keys.

| Stage | Expected observations |
| --- | --- |
| `files.discovery` | Accept the pinned endpoints and refuse a different introspection URL. |
| `as.registration` | Register `documents:read` and refuse `metadata:read` for Files. |
| `client.challenge` | Resolve the registered reference and reject another path before a grant POST. |
| `files.introspection` | Separate inactivity, missing rights, a different proof key and an authorized read. |
| `files.audience` | Change only the expected audience and refuse the same active answer. |
| `files.validation` | Observe HTTP 503, confirm recovery and classify six altered answers as unavailable. |
| `as.derivation` | Distinguish a disabled handler from a denied write and a granted metadata read. |
| `metadata.read` | Observe an active child under both keys. Only its holder gets the resource. |

Files changes one field at a time in a local copy of the active response. It checks the activity flag, issuer, issue time, expiry, flags and access array. These fixed expectations describe this fixture. The AS sends the original response.

The base AS handler returns `invalid_request` for a derivation request in this fixture. With derivation enabled, policy refuses `metadata:write` with `request_denied`. You can't infer an arbitrary AS's capabilities from those error codes alone. This project maintains both implementations.

## What it doesn't do

The crate doesn't introspect Biscuit tokens, register a resource server, derive downstream tokens, choose an authorization server from an untrusted request, or provide a complete production service. The delegation lab enforces stricter limits on top of it: its own rights and durations, and no additional claims. [RFC 9767 §§3.1–3.3](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.1) and [RFC 9635 §§7.2–7.3.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-7.2) give the protocol rules behind this profile.
