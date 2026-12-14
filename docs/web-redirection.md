# Check Web-Based Redirection

Use three checks for different parts of [RFC 9635 Appendix C.1](https://www.rfc-editor.org/rfc/rfc9635.html#appendix-C.1). The CLI runs the SDK client and authorization server (AS). Chromium exercises the delegation lab. A Node.js test server computes the protocol messages independently for the Rust client. All three checks run locally with synthetic consent.

## Read the CLI report

From a checkout, run the [command](../crates/gnap-conformance/README.md#exercise-web-redirection-locally) without a server URL.

```bash
cargo run --locked -p gnap-conformance -- c1 --json
```

Look for `command` set to `c1` and `target` set to `local-sdk-in-memory`. Each finding names a decision, a role and a check. For example, `c1-allow-client-id-token` checks the approved identity. Its denial counterpart checks that the client retains no assertion.

For denial, the scenario expects HTTP 400 and a JSON object with only the `error` member carrying `user_denied`. The status and the absence of `continue` are local requirements. [Section 3.6](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.6) allows `continue` alongside `error` while the grant is pending and forbids other response fields. [Section 5.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-5.1) shows a refusal with a continuation. If the AS sends an approval instead, its decision fails and the client's identity checks for denial stay inconclusive.

A final response with duplicate JSON members fails the AS decision for either outcome. The CLI leaves identity checks for both roles inconclusive because the message is ambiguous.

The [binary test](../crates/gnap-conformance/tests/cli.rs) checks the 36 identifiers and both output formats. The [controlled responses](../crates/gnap-conformance/src/cli/c1/tests.rs) test failure attribution and redaction. An exit code of 1 means a failed check. An inconclusive run without failures, a usage error or an output error gives 2.

## Compare the roles

[Appendix C](https://www.rfc-editor.org/rfc/rfc9635.html#appendix-C) requires every listed capability for an AS claiming this profile. A client can use a functional subset. The [local scenario](../crates/gnap-conformance/src/cli/c1.rs) requests all eight capabilities. It also checks the decision for each role against [§3.2.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.2.1) on approval and [§3.6](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.6) on denial.

| Check | Client | AS |
| --- | --- | --- |
| `start` | Sends one grant request for redirect alone without extra fields and accepts a valid offer | Returns a usable redirect before releasing access or identity |
| `finish` | Requests redirect finish and presents the reference once | Builds a callback for the requested URI |
| `sha256` | Rejects a changed hash, premature continuation and callback replay | Binds both nonces, the reference and the grant endpoint |
| `httpsig` | Sends `httpsig` as a string and signs both POSTs with distinct nonces | Accepts both proofs and remembers their nonces |
| `jwk` | Sends one public key with `alg` | Imports the presented key |
| `ps256` | Signs with the corresponding RSA key | Verifies both signatures |
| `opaque` | Requests an opaque identifier and retains exactly one matching identifier on approval | Returns the requested identifier only on approval |
| `id-token` | Verifies the assertion with pinned trust | Issues the assertion for the expected audience and nonce only on approval |
| `decision` | Retains a usable read token until expiry or recognizes refusal and keeps no usable access or continuation | Returns a time-limited read token or `user_denied` without a token |

The CLI judges the AS offer from the response and local grant state. The offer requires HTTP 200, JSON, `Cache-Control: no-store`, a finish nonce and the expected continuation URI and credential.

The scenario accepts no extension fields in the `interact` response. The client passes `start` only after accepting a valid offer. An invalid offer leaves that client check inconclusive. A client that sends no request after setup, sends more than one or rejects a valid offer fails it.

At the end of the announced wait, the stored grant must allow continuation and the redirect must still be usable. If the AS would still require the client to wait, the offer fails `as-start` before the callback trials. At that time the client rejects an altered hash and refuses to continue without a valid callback. It accepts the genuine callback once and rejects a replay. Only then does it send the continuation.

The CLI checks the presented key separately from the signatures. A valid signature on the first request alone cannot establish that the client signed both requests. The CLI verifies both requests independently with the same clock tolerance as the AS. This lets both select the same signature when several are present. It requires distinct, nonempty signature nonces where [§7.3.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-7.3.1) recommends their use. If a client repeats a nonce without a valid alternative, the AS nonce check stays inconclusive.

The CLI tests the local read token one second before expiry and at expiry without contacting a resource server. The lifetime comes from the test policy. Token key rotation requires a separate check. The CLI requires JSON, `Cache-Control: no-store` and no continuation on both final responses. It expects HTTP 200 without an error or further interaction on approval. For `c1-allow-as-decision`, the returned token value must also match the one in the AS store for this grant.

The SDK follows [§7.1 for a single JWK](support-matrix.md#public-keys-and-management-credentials) where the appendix says `jwks`. The [identity profile](subject-assertions.md) uses the proof key thumbprint as the audience and the finish nonce as the assertion nonce. These are local conventions. The scenario compares the opaque identifier in the session with the synthetic owner. The ID Token signature alone doesn't bind that identifier.

## Check the limits of each result

The [Chromium test](../apps/delegation-demo/README.md#test-identity-in-chromium) runs the page over loopback HTTPS with a registered client and one fictional owner. It checks approval, denial, crossed sessions, a changed hash and replay. The [route test](../apps/delegation-demo/src/finish_timeout_tests.rs) advances the clock to 299 and 300 seconds separately from the browser.

The [Node.js peer](verification.md#local-web-redirection-peer) checks the Rust client with two client keys, two owners and two issuers. This exchange requests identity alone over local pipes. The Rust client checks denial, the wrong audience or nonce, and both sides of assertion expiry. The peer verifies both HTTP signatures, computes the callback hash and key thumbprint independently, and signs the ID Token.

```bash
cargo run --locked -p gnap-client --example c1_peer
```

This project maintains both implementations. The reverse direction and exchanges with third-party software remain open.

Use the [peer report](verification.md#record-a-peer-comparison) to record the Rust client run with its revision and environment. Keep these observations separate from the [six SDK cases](../conformance/README.md#local-sdk-assertions) and historical discovery captures. None of these checks establishes production readiness, hosted behavior or full profile conformance.
