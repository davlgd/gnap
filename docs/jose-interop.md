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

The peer compares the payload byte for byte, including the final newline. One check changes the case of a percent escape in the expected URI while keeping the signed request intact.

Node varies the expected URI, HTTP method, creation time and token hash on each layer separately. Other checks vary the expected content and verification key. The peer refuses a missing inner proof and repeated signing inputs.

## Node.js signs and Rust verifies

The [Rust authorization server](../apps/delegation-demo/examples/jose_peer/server.rs) accepts a synthetic read grant and rejects an exact replay. Node uses the returned management URI and credential for key rotation. The server refuses either ordinary signature alone, a change of proof method and a change of payload. Each refusal preserves the original token, management credential, key and store revision.

The Rust verifier also checks both linked signatures separately from the server. It varies each public key in turn with the expected key ID and requires a signature error.

It rejects changes to the inner URI, method, token hash or creation time under a valid outer signature. It checks the payload failure before accepting the original request once. The server then rotates the token, removes the old value and stores the replacement key.

## Scope of the local example

Both directions cover [attached](https://www.rfc-editor.org/rfc/rfc9635.html#section-7.3.4) and [detached](https://www.rfc-editor.org/rfc/rfc9635.html#section-7.3.3) proofs with RS256, ES256 and EdDSA using Ed25519. The Node.js comparison keeps the same algorithm on rotation. The [SDK tests](../crates/gnap-as/tests/jose.rs) also rotate across algorithms. The project maintains both implementations.

Rust uses `gnap-crypto` and the authorization server. This example skips `Authorizer`, `Session`, `sign_jose_request`, changes across algorithms, empty bodies, live transports and outside implementations.

## What outside implementations verified

The command above runs the local example only. We kept the adapters, plans and reports for the following trials outside this repository. You cannot replay these trials from this checkout.

Three local trials used the [Rust SDK 0e71ecd2](https://github.com/davlgd/gnap/tree/0e71ecd20cabbb5fbbadaf7bcf346f97a6b09587) in two directions with synthetic requests and temporary keys. The [peer inventory](peer-selection.md#check-the-relevant-code) records the source revisions and licenses. The same owner, `rcbj`, maintains both outside projects.

Each comparison used `jws` and `jwsd` with EdDSA, ES256 and RS256. The method and algorithm stayed the same across each key change. Rust 1.98.0 and Node.js 26.13.0 ran locally. No requests went to a remote service.

### A client module signs for the Rust server

The [id-proto-debugger request builder](https://github.com/rcbj/id-proto-debugger/blob/9e8663ef388ac5a158f59d078e15f1c10e6a1cdf/client/src/gnap_client.js#L904-L955) produced the headers and body bytes. Private pipes carried them to the SDK. The Rust adapter alone read the three replies in the six grant trials. It checked the initial grant, a refused rotation and a successful linked rotation.

The server issued a token. The original key alone then signed a change request. That signature passed a separate check, but the server refused the rotation at the `jws` envelope or `jwsd` link. The grant revision, token, binding and management credential stayed the same.

The linked request succeeded in all six cases. It replaced the token, key and management credential. For each pair we ran two more trials at a resource called Files. We used distinct key labels in one trial and the same label for two different keys in the other.

Our Rust adapter played Files. It enabled [`gnap_rs::Authorizer::with_jose_proofs`](../crates/gnap-rs/src/lib.rs#L154-L162) before calling `authorize`. The Files examples in the [read starter](../starters/read/src/main.rs#L231-L239) and the [three-process demo](../apps/delegation-demo/examples/resource_servers/resource.rs#L61-L69) use `httpsig` only.

| When Files checked a read | Result across the twelve runs |
| --- | --- |
| Before rotation | The original token and key worked 12 times. |
| After rotation | Only the new token and new key worked. The other 36 combinations failed. |
| After revocation | All 48 attempts failed, covering both tokens with both keys. |

Files authorized 24 reads and denied 84. On 12 denials the token was active but the caller used the earlier key. A separate SDK check distinguished six name mismatches from six signature failures. Files reported a denial in both cases.

In all 12 Files runs, the Node.js adapter also decoded the three JSON replies and read the management fields. It used [module helpers](https://github.com/rcbj/id-proto-debugger/blob/9e8663ef388ac5a158f59d078e15f1c10e6a1cdf/client/src/gnap_client.js#L759-L801) for token values and errors.

Rust mapped 108 resource decisions to 200 or 403 in memory. The Node.js adapter checked every read and all 12 revocations.

### Rust signs for the outside verifier

With [`--fixtures`](peer-controls.md#jose-verifier), the Rust driver emitted six sets of requests. Our adapter sent the same bytes to the Node.js control and to the [iya-sts proof module](https://github.com/rcbj/iya-sts/blob/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0/gnap/gnap_proof.ts#L1168-L1198) running on Node.js 24.22.1. The adapter supplied the request context and preserved the signed content.

The outside verifier accepted six ordinary proofs from the current key and six linked rotations. It refused all six rotations signed by the replacement key alone. A separate run first accepted those six replacement signatures as ordinary proofs.

This direction covers 18 observations under `gnap-jose/1`. It stops at verification. We did not observe a change to an outside grant, an issued replacement token or its use at a resource.
