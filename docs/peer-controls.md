# Prepare a comparison with another implementation

Run the [project controls](../tools/peer_controls.py) on a committed checkout with the [application tools](verification.md#applications). They use temporary build directories, private pipes and loopback. Keep the report outside the checkout.

```bash
controls=$(mktemp)
python3 -B tools/peer_controls.py > "$controls"
```

Check the exit status and read `$controls` for the commands and exact observations. All five runs must finish, including the two Files variants. The report identifies the project revision and tool versions. Its `unverified` map records the SHA-256 digest of each planned recipe. A [local matrix](interop.md#what-each-direction-checks) remains a separate requirement.

## Agree on a profile

Choose one row for each [independent comparison](interop.md#check-an-independent-comparison-offline). The project supplies the sender at the tested revision. The other maintainer supplies the receiver. Each profile requires its own observations.

| Profile | Sender and implementation | Receiver | Cases |
| --- | --- | --- | ---: |
| `gnap-c2/1` | `client` using `gnap-client` | `as` | 4 |
| `gnap-files/1` | `files` using `gnap-rs` | `as` | 7 |
| `gnap-files-derived/1` | `files` using `gnap-rs` | `as` | 9 |
| `gnap-jose/1` | `rust-signer` using `gnap-crypto` | `verifier` | 18 |
| `gnap-biscuit-policy/1` | `client` using `gnap-client` | `files` | 7 |
| `gnap-biscuit/1` | `client` using `gnap-client` | `files` | 11 |

For example, prepare the C.2 input and inspect the expected map before connecting a receiver.

```bash
fixture=$(mktemp)
python3 -B tools/peer_controls.py --fixture gnap-c2/1 > "$fixture"
python3 -B tools/peer_controls.py --expected gnap-c2/1
```

Pin the exact recipe bytes as the synthetic fixture, including the final LF. Use [the source](../tools/peer_profiles.py) at the reviewed revision with its Apache-2.0 license. Pin the adapter and the implementation separately. Set `run.profile` to the chosen name. Copy the expected map into the plan. Derive each actual value from the exchange. Keep ephemeral keys, generated proofs, credentials and raw frames out of the report.

Pass `--require-profile gnap-c2/1` to the [offline verifier](../tools/independent_peers.py) for this example. Substitute the corresponding name for each other comparison. This pins the direction, local sender, recipe and full inventory independently of the plan digest. Without a required profile, the generic verifier also supports other reviewed plans. A smaller agreed profile establishes only that subset.

Use trusted local software with synthetic inputs. Set a process deadline and reap the adapter and its children. The project runner gives each command 570 seconds. Obtain explicit authorization before contacting another party, sending any fixture outside the local environment or running against a hosted target.

## Client to authorization server

Keep [C.1 redirect](interop.md#connect-a-separate-c1-authorization-server) separate. Both profiles use signed POSTs, PS256 and the client thumbprint as the ID Token audience. Both bind the assertion to the finish nonce. C.1 uses two issuer pins without key identifiers and varies the synthetic owner. C.2 uses one issuer at `https://as.example` with key ID `issuer`. Both the opaque identifier and the signed subject must equal `river`.

Run the [Rust client](../apps/delegation-demo/examples/identity_peer/client.rs) with the bundled AS.

```bash
cargo run --locked --manifest-path apps/delegation-demo/Cargo.toml --example identity_peer -- client
```

The direct CLI has no deadline. Run any separate AS under a supervisor with a deadline that stops the whole process group on timeout, including the client and adapter.

To replace the AS, append the absolute path of a local executable. It receives no arguments. Use one JSON value per line on standard input and output. Flush each reply and limit it to 32 KiB including the final LF. Send a public PS256 JWK before the first grant. The [AS worker](../apps/delegation-demo/examples/identity_peer/main.rs) shows the frame types. Treat each request and response body as a string preserving the JSON bytes.

1. At Unix second 1000 the client sends a `post` frame with `url`, `headers` and `body`. Reply with `status` and `body`.
2. Return an interaction and a continuation at `https://as.example/continue` with a five-second wait.
3. For `user_code` the client knows the entry address. For `user_code_uri` return it with the code.
4. At 1005 the client sends `consent` with `start.code` and the simulated owner's `allow` choice.
5. The AS delivers a push frame with the requested `uri` and a JSON `body` containing only `hash` and `interact_ref`.
6. The client checks the receipt and collects at 1010. Return identity alone or HTTP 400 with `user_denied`.

Use `kind` for the client frame type, the entry URI `https://as.example/code` and an eight-symbol [canonical code](secondary-device-interaction.md#configure-the-authorization-server). Use the offer's finish nonce and the [interaction hash convention](interop.md#exchange-messages) with the actual grant URL. On approval use authentication time 1005, issuance at 1010 and expiry at 1070. The client checks the last valid second and expiry.

Run all four cases on one connection. For each start in the order above, the client tries approval and then denial. Reset the virtual clock to 1000 for each case. The client closes the input pipe after the last exchange. On EOF on standard input, the AS must exit with status 0. The client waits for that status. Keep the supervisor deadline active even after all four `PASS` lines appear.

The client observes two decisions per start. Pipes simulate the owner and push transport. The driver supplies JSON and no-store response headers locally. Polling, HTTPS delivery, browser interaction and independent server storage observations lie outside these four results.

## Rust Files to authorization server

Run the [Files driver](../apps/delegation-demo/examples/resource_servers/comparison.rs) with three local HTTPS processes.

```bash
cargo run --locked --manifest-path apps/delegation-demo/Cargo.toml --example resource_servers -- compare
cargo run --locked --manifest-path apps/delegation-demo/Cargo.toml --example resource_servers -- compare-derived
```

Append an absolute executable path to either command to replace only the AS worker. It receives the argument `as`. Our Files and Metadata processes keep their resources. The Rust client obtains a grant after simulated consent.

Implement the [worker contract](../apps/delegation-demo/examples/resource_servers/process.rs) in the adapter. Announce an `As` endpoint on a fresh IPv4 loopback port with a certificate and public JWK. Read the provisioned network and acknowledge each clock and behavior setting. Expose the local [control routes](../apps/delegation-demo/examples/resource_servers/authority.rs) alongside the agreed protocol operations. Keep test counters independent of the expected results.

Start at Unix second 1000. The driver advances the clock by the advertised continuation wait for collection and again before the recovery read. Keep the grant open with one 120-second parent token. Honor each clock update. On EOF on standard input, exit with status 0 within two seconds. Check the driver status after shutdown.

The common profile uses [discovery](../apps/delegation-demo/examples/resource_servers/discovery.rs), Ed25519 HTTP signatures, registration and opaque read access. Files checks the registered right and active read. A write with the read grant yields 403 with inactive introspection. Then the fixture supplies an active answer without the required right. Files must refuse that read with 403. An injected upstream outage yields 503.

Before revocation, record a fresh read as `recover` in both profiles. Require HTTP 200 and active introspection after the outage. The initial read cannot supply this observation. A final read after revocation yields 401 with inactive introspection.

The derived profile also requires Files to obtain a child and use it at Metadata. Check the downstream read before and after the parent grant retires. Keep derivation unsupported if the AS implements only the common profile. Record a real connection failure as unavailable, separately from a differing decision or the controlled outage.

## JOSE verifier

The [generator](../apps/delegation-demo/examples/jose_peer/main.rs) emits six synthetic lines. Pipe them into the [Node.js control](../tools/interop/jose/peer.mjs) or a separately maintained verifier.

```bash
set -o pipefail
cargo run --quiet --locked --manifest-path apps/delegation-demo/Cargo.toml --example jose_peer -- --fixtures |
  node tools/interop/jose/peer.mjs --verify-fixtures
```

Each line contains the method, algorithm, previous and replacement public JWKs, and three wire objects. The recipe fixes time, method and target. Fresh keys and signatures vary. Follow the [binding rules](jose-interop.md) with the synthetic management value `synthetic-management-value`. Check the ordinary proof, the linked inner and outer proofs, and refusal of the replacement alone as rotation.

The Node.js control covers JWS and detached JWS with RS256, ES256 and EdDSA on Ed25519. The algorithm stays fixed through each rotation. An ordinary signature check alone leaves the GNAP request binding and linked operation open. Retain both [original directions](interop.md#what-each-direction-checks).

## Biscuit file policy

The [policy driver](../apps/biscuit-files/examples/policy_peer.rs) runs locally with the checkout's GNAP SDK and biscuit-auth 7.0.0. Record the verifier revision and supported semantics with any external result.

```bash
cargo run --locked --manifest-path apps/biscuit-files/Cargo.toml --example policy_peer
```

Give a separately maintained implementation the same synthetic recipe. Generate fresh test material locally on each side. At Unix second 1700000000, the parent grants reads of notes and photo for 300 seconds. Derive two tokens from it. Both restrict access to notes. One also requires the time to be strictly before 1700000120.

Compare seven policy decisions. A successful parse leaves all seven open.

| Unix second | Token | Read | Expected decision |
| ---: | --- | --- | --- |
| 1700000000 | Parent | Notes | Allow |
| 1700000000 | Parent | Photo | Allow |
| 1700000000 | Notes with earlier deadline | Notes | Allow |
| 1700000000 | Notes with earlier deadline | Photo | Deny |
| 1700000119 | Notes with earlier deadline | Notes | Allow |
| 1700000120 | Notes with earlier deadline | Notes | Deny |
| 1700000120 | Notes with parent deadline | Notes | Allow |

For the full profile, repeat the last read at the same second after retiring the parent. Local policy still allows it. The live check must find the retired parent and refuse it. Neither the photo refusal nor the expiration may trigger a live check. An implementation without a live authority can compare policy alone.

Sign all eight GETs separately with PS256 at the listed seconds. The driver verifies each signature with zero clock skew and a separate nonce store. The service checks expiry first. It reserves a nonce for each unexpired read, including the refused photo. The expired request has a valid signature but consumes no service nonce.

## Open comparisons

The [Biscuit Go comparison](upstream-comparisons.md#file-policy) covers seven portable policy decisions on tokens issued by Go. A [second comparison](biscuit-comparison.md) checks Rust token bytes. The full file profile still needs an independent implementation of proof and retirement.

The [baseline](direction-inventory.md#read-the-results-by-operation) keeps the SUNET models and router results separate. Check the [grant trials](grant-exchanges.md) before assuming that every field of a C.1 or C.2 recipe was exercised.

The [Files trials](resource-exchanges.md) use a separate adapter that maps a denial to 403. They leave the child read and retirement at Metadata open.

This project maintains the Node.js control. The [JOSE trials](jose-interop.md#what-outside-implementations-verified) use an outside signer and verifier. The verifier checked the proofs without changing a grant. Hold a release if it needs an operation that the comparison did not cover.
