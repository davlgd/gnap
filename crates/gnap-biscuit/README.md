# gnap-biscuit

This crate issues real Biscuit tokens, lets their holders attenuate them locally, and verifies GNAP HTTP Message Signatures before authorizing file requests. It implements the application profile `gnap-biscuit-file-v1`, not the whole Biscuit language.

[Restrict a Biscuit token](https://github.com/davlgd/gnap/blob/main/apps/biscuit-files/README.md#run-locally) and try a write. For an opaque token instead, [read a protected note](https://github.com/davlgd/gnap/blob/main/starters/read/README.md#run-your-first-read) in memory.

Add it with `cargo add gnap-biscuit`. Its [API documentation](https://docs.rs/gnap-biscuit) is on docs.rs.

Run the file example and tests from the repository root or the unpacked `gnap-biscuit` package.

```bash
cargo run -p gnap-biscuit --example file_access --locked
cargo test -p gnap-biscuit --locked
```

The example creates fresh root and PS256 client keys. It issues one read right, adds resource and deadline checks and accepts a signed read. Once it revokes the parent, a fresh signed request with the descendant fails.

The in-memory callback checks revocation and reserves nonces for one configured client key. Its reservations and the local nonce filter last for this process only. The example uses `gnap_client::sign_request` without an HTTP server, AS grant flow or client session.

## Access and proof contract

Each `FileRight` pairs an exact HTTP(S) resource URI with `read` (GET) or `write` (PUT). The verifier preserves URI spelling and rejects fragments and embedded credentials. Read A plus write B never grants write A or read B.

Each access description needs this profile's exact `type`, one `locations` value and one `actions` value. The verifier rejects other dimensions, extensions, references and unknown actions.

These URI checks validate syntax, not network transport. HTTP strings are accepted so local examples can describe their endpoints; this isn't an HTTPS exception in GNAP. A hosted adapter must require HTTPS for public GNAP endpoints and reconstruct the public request URI correctly behind TLS termination.

The authority block contains exactly these singleton facts, plus 1–32 distinct `right(resource, action)` facts:

| Fact | Value |
| --- | --- |
| `gnap_profile` | `gnap-biscuit-file-v1` |
| `gnap_issuer` | Configured AS grant URI |
| `gnap_audience` | Configured RS URI |
| `gnap_jwk` | JSON string containing the complete public PS256 JWK |
| `gnap_proof` | `httpsig` |
| `gnap_iat` | Integer Unix issuance time |
| `gnap_exp` | Integer Unix exclusive expiry time |

Times must fit a nonnegative signed 64-bit integer, with issuance before expiry. The root key ID is required in the Biscuit envelope and resolved only from a locally configured key map. No URL, certificate or token claim triggers a fetch. The complete client JWK is validated by `gnap-crypto`: matching a `kid` alone doesn't establish possession of the RSA key.

An added block contains one or two checks of these exact forms only:

```text
check if resource("https://files.example/notes/demo.txt");
check if time($now), $now < 1800000000;
```

Every check must pass. A later deadline can't undo an earlier one. The client's key and authority rights stay fixed. Added facts, rules, explicit trust scopes, third-party blocks and arbitrary expressions all fail.

This prevents a holder's claims from passing as authority facts. The authorizer takes resource and action facts from the request and trusts the authority in its allow rule.

To authorize a request, call `VerifiedToken::authorize`. It requires exactly one `Authorization: GNAP <value>` matching the verified token, then checks the request and proof coverage. Signing a parent while presenting a descendant, or vice versa, fails.

Each accepted signature needs a nonce. A first signature without one doesn't hide a later signature that satisfies the profile. Supply an atomic nonce store with the scope and retention required by `gnap_crypto::NonceMemory`.

The authentication scheme is case-insensitive and accepts HTTP's one-or-more space separator. The encoded token itself remains an exact, case-sensitive comparison, including any final base64 padding.

Configure the expected issuer and audience independently. Supply a fallible clock. The verifier reads it before proof verification and again after evaluation and the live decision.

The final check rejects backwards time, expired authority or attenuation deadlines, and signatures that became stale during processing. Use the result immediately for the same request. Never cache or reuse it.

## Revocation and boundaries

After cryptographic and Datalog checks, `VerifiedToken::authorize` calls your callback with two arguments. Use `&[Vec<u8>]` for the revocation identifiers and `&gnap_biscuit::ReceivedParams` for the signature parameters.

The first argument lists one revocation identifier per block, from the authority to the newest block, followed by any alternate ECDSA signatures. The list can contain more entries than the token has blocks. Check every identifier for revocation. The last entry may be an alternate signature for an ancestor.

The second argument contains the authenticated parameters of the signature the verifier accepted. Use its nonce and timestamp directly. The verifier may reject the first signature and accept a later one, so don't reconstruct these parameters from the first signature header.

The callback returns `LiveDecision::Allowed`, `Denied` or `Unavailable`. Revocation and a refused one-use reservation both give `Denied`, which maps to `Error::Denied`. Return `Unavailable` for unknown state.

The callback receives authenticated parameters without the token. To combine revocation with an atomic replay check, scope shared reservations by the trusted client key. Different keys can share a `keyid`, and one key can have several identifiers.

Local nonce memory filters replays first. A volatile store loses its history on restart. Use durable or shared state, or a central one-use decision, to cover the full signature acceptance window.

You supply that service. The crate caches no positive decision. An availability or final clock check can still deny access after a nonce or central reservation has been consumed.

Use a current, authenticated revocation channel and retain state at least through the token's lifetime. The callback leaves that channel to your application. This crate doesn't implement GNAP introspection, mTLS, JWTs, token management or AS grant policy.

Local attenuation preserves the original client key. In [RFC 9767 downstream token derivation](https://www.rfc-editor.org/rfc/rfc9767.html#section-4), a resource server asks the AS for a new token bound to its own key for use at another server. This crate doesn't implement that exchange.

## Resource limits and dependencies

`inspect` performs bounded decoding and profile checks without signature verification or Datalog evaluation. Its result is unauthenticated. The same preflight runs before `VerifiedToken` invokes Biscuit verification.

| Input or operation | Limit |
| --- | --- |
| Token | 16 KiB decoded, with an encoded length cap before decoding |
| Blocks | 16 including the authority, format version 3 only |
| Authority | 7 singleton facts and up to 32 rights, 39 facts in total, no checks |
| Added block | Up to two checks, no facts or rules |
| Custom symbols | 128 per token, 4,096 bytes per symbol |
| Resource, issuer or audience URI | 2,048 bytes each |
| Terms | Two per authority fact, one body predicate or term per check |
| Deadline | Exactly three operations |
| Datalog | 128 facts, 10 iterations, 1,000 steps and 20 ms |

Only the expected scalar terms pass. The profile rejects nested terms, closures, external calls and arbitrary expressions.

The protobuf recursion limit stays on. Byte limits apply before parsing. After decoding, the reader checks counts and terms before it converts the data and evaluates the policy.

The Datalog engine checks its own deadline. A response timeout can't stop CPU work. Bound ingress, queue length and worker count. Hold each worker permit until execution ends.

Your service handles TLS and request-body limits. Reconstruct the canonical URI behind a reverse proxy and keep persistent records for nonces and revocation.

This profile uses `biscuit-auth` 7.0.0 with default features disabled. The `datalog-macro` feature binds parameters in checks. The profile rejects regex checks even though the library enables `regex-full`. We enable `unsafe-protobuf-access` to inspect the raw schema with `prost` 0.14 before verifying the signature chain. Decoding the schema alone establishes no trust.

When upgrading from 0.1.0, pass a Biscuit 7 `PrivateKey` to `Issuer::new` instead of a `KeyPair`. Use `root.public()` to populate the verifier's map of Biscuit 7 public keys. For ECDSA, Biscuit appends alternate signature forms after the per-block revocation identifiers. Check the entire list for revoked identifiers.

The tests exercise native chains and real RSA signatures. They cover tampering, root selection, same-`kid` key substitution, exact token presentation, live revocation, deadlines, rights correlation and structural rejection of hostile blocks. They are regression/self-interop tests, not independent certification. Public RSA fixture provenance is recorded in `gnap-crypto/tests/README.md`.

Protocol references: [GNAP key formats](https://www.rfc-editor.org/rfc/rfc9635.html#section-7.1), [GNAP HTTP signatures](https://www.rfc-editor.org/rfc/rfc9635.html#section-7.3.1), [Biscuit specifications](https://doc.biscuitsec.org/reference/specifications.html), and [Biscuit Datalog trust rules](https://doc.biscuitsec.org/reference/datalog.html).

Part of [gnap](https://github.com/davlgd/gnap). Rust 1.95 or newer; Apache-2.0.
