# Compare JOSE proofs across implementations

Run the [Rust driver](../apps/delegation-demo/examples/jose_peer/main.rs) from the repository root with Node.js on your path. Both processes generate ephemeral keys. Private pipes carry public keys, synthetic requests and temporary management credentials. The comparison uses a fixed clock and makes no network requests.

```bash
cargo run --quiet --locked --manifest-path apps/delegation-demo/Cargo.toml --example jose_peer
```

A successful run prints these twelve results and exits with zero. Check the exit code before using any output, as a later pair can fail.

```text
PASS jws RS256 node-to-rust
PASS jws RS256 rust-to-node
PASS jws ES256 node-to-rust
PASS jws ES256 rust-to-node
PASS jws EdDSA node-to-rust
PASS jws EdDSA rust-to-node
PASS jwsd RS256 node-to-rust
PASS jwsd RS256 rust-to-node
PASS jwsd ES256 node-to-rust
PASS jwsd ES256 rust-to-node
PASS jwsd EdDSA node-to-rust
PASS jwsd EdDSA rust-to-node
```

## Rust signs and Node.js verifies

The [Node.js peer](../tools/interop/jose/peer.mjs) uses the built-in crypto module and public keys supplied separately from each proof. It checks the seven protected fields on an ordinary proof and on both layers of a key change. The previous key signs the content for `jws` or its SHA-256 digest for `jwsd`. The replacement signs that compact JWS.

The peer compares the payload byte for byte, including the final newline. It changes the case of one percent escape in the expected URI while keeping the signed request intact. Node varies the expected URI, HTTP method, creation time and token hash on each layer separately. Other checks vary the expected content and verification key. The peer refuses a missing inner proof and repeated signing inputs.

## Node.js signs and Rust verifies

The [Rust authorization server](../apps/delegation-demo/examples/jose_peer/server.rs) accepts a synthetic read grant and rejects an exact replay. Node uses the returned management URI and credential for key rotation. The server refuses either ordinary signature alone, a change of proof method and a change of payload. Each refusal preserves the original token, management credential, key and store revision.

The Rust verifier also checks both linked signatures separately from the server. It varies each public key in turn with the expected key ID and requires a signature error. It rejects changes to the inner URI, method, token hash or creation time under a valid outer signature. It checks the payload failure before accepting the original request once. The server then rotates the token, removes the old value and stores the replacement key.

## Scope

Both directions cover [attached](https://www.rfc-editor.org/rfc/rfc9635.html#section-7.3.4) and [detached](https://www.rfc-editor.org/rfc/rfc9635.html#section-7.3.3) proofs with RS256, ES256 and EdDSA using Ed25519. The Node.js comparison keeps the same algorithm on rotation. The [SDK tests](../crates/gnap-as/tests/jose.rs) also rotate across algorithms. The project maintains both implementations. Rust exercises the signing and verification functions of `gnap-crypto` and the authorization server. The comparison leaves the resource server's `Authorizer`, the client `Session`, `sign_jose_request`, cross-algorithm changes, empty bodies, live transports and third-party products unverified.
