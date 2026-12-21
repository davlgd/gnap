# Human codes for secondary-device interaction

The SDK implements the `user_code` and `user_code_uri` start modes from [RFC 9635 §§3.3.3–3.3.4](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.3.3). In the [delegation lab](../apps/delegation-demo/README.md#secondary-device-flow), you can poll for a decision or combine either code with push and identity. The lab uses synthetic resources and separate browser sessions. It doesn't authenticate the owner.

## Compare the roles

[Appendix C](https://www.rfc-editor.org/rfc/rfc9635.html#appendix-C) requires every [Secondary Device capability](https://www.rfc-editor.org/rfc/rfc9635.html#appendix-C.2) for an authorization server (AS) claiming this profile. A client can use a working subset. For instance, the lab's polling page requests `user_code_uri` without a finish method.

| Capability | Client | AS |
| --- | --- | --- |
| `user_code` | Uses a known entry address | Returns a code without an address |
| `user_code_uri` | Reads the address from the offer | Returns the code and entry URI together |
| `push` | Validates the callback before continuing | Checks the requested destination before sending the reference and hash |
| `sha-256` | Checks the interaction hash | Binds both nonces, the reference and the grant endpoint |
| `httpsig` | Sends the proof name without parameters | Verifies the signed requests |
| `jwk` | Sends one public key with `alg` | Imports that key for proof verification |
| `PS256` | Signs with the corresponding RSA key | Checks the signatures with the public key |
| `opaque` | Requests and retains an unverified identifier | Releases the identifier only on approval |
| `id_token` | Verifies the assertion and its context | Issues the requested assertion only on approval |

Run [`gnap-conformance c2`](../crates/gnap-conformance/README.md#exercise-secondary-device-locally) to check both roles in memory. The scenario combines each start with push and a request for an opaque identifier and an ID Token. It checks the signed assertion on approval and the absence of both identity and access on denial. This combination is a project test, not a requirement to use every capability in one grant.

The [SDK code tests](../crates/gnap-as/tests/user_codes.rs) exercise both starts with push in memory. The lab tests cover [redirect with push](../apps/delegation-demo/src/push_finish/tests.rs) and [both code starts](../apps/delegation-demo/src/push_finish/tests/device_clocks.rs) through the HTTP routes. The [Chromium scenario](#combine-codes-push-and-identity) checks HTTPS delivery. With push, even after the wait, a client needs a valid callback to continue. With polling, it can ask again when the wait ends.

The [Web scenario](web-redirection.md#compare-the-roles) checks the hash, proof, key, signature and both identity formats with a redirect. The SDK follows [§7.1](support-matrix.md#public-keys-and-management-credentials) and sends a single `jwk` where Appendix C says `jwks`. The [identity profile](subject-assertions.md) uses the finish nonce, which the polling path lacks.

The [AS engine](../crates/gnap-as/src/server/interaction.rs) returns the requested push URI. The sender checks that destination before connecting. The lab restricts it to a [registered callback](push-finish.md#callback-ownership-and-network-boundary). Likewise, the Web test knows the synthetic owner in advance. A signature on the ID Token alone cannot establish who an opaque identifier represents.

## Configure the authorization server

`AuthorizationServer::with_user_code_uri("https://as.example/code")` enables both modes. The URI is stable: a code-only client knows it out of band, whereas a `user_code_uri` client receives the exact URI in the response. It isn't a template, and never contains the issued code. Your entry component serves a GET page at that address, since the SDK creates no HTTP route.

This profile accepts an absolute HTTPS URI, or HTTP on an explicit loopback host, up to 256 bytes. Query strings, fragments, percent encoding and `@` are refused. These are deliberately narrower adapter choices, not GNAP's complete URI rules. Prefer a URI that people can type: the RFC recommends 20 characters or fewer. A loopback URI is only usable on the browser's own machine, not as the address of another device on the network.

Discovery lists `redirect` by default, and adds both code modes once you enable them. These are engine capabilities, not evidence that a deployment's pages or push callbacks are reachable. A grant response includes only modes the client offered; when both code modes are offered, they carry the same code. An offered redirect also remains available, with a separate opaque handle.

## Try each polling mode

Use the second-screen button for the URI mode. The lab sends `POST /api/start-code`. Read the code and address in `user_code_uri`. For a client that already knows the address, use `POST /api/start-user-code` instead. Read the string in `user_code` and open `/code` at the lab origin in another browser session.

Both actions use the same origin and cookie rules. Keep the client's cookie for `POST /api/continue`. Only a poll tells the client what the owner decided. Until then, `GET /api/status` can still show the consumed code. Once the client receives approval, denial or confirmation of revocation, the code disappears and that interaction ends without a redirect. If you expand an approved grant, open the new redirect in `interaction_uri` while the expansion is pending.

The client counts `code_expires_in` in whole seconds remaining, rounded up from the original offer's receipt. A poll doesn't extend that deadline. At expiry, the view switches to `code_expired` and hides the code. You can still poll for an earlier decision while continuation stays open and the session has actions left. A terminal refusal that closes continuation without confirming the outcome leaves the code hidden and reports `code_closed`.

The lab allows 40 actions per client session. Every poll the worker handles counts, even one it refuses as too early. Status reads don't count. Polling every five seconds uses all 40 actions in about 200 seconds, before the ten-minute code expires. Space out polls and leave room for collection or revocation. Once the budget runs out, the worker refuses both, even if `continuation_open` is true.

## Generate, resolve, and complete a code

Each code has eight Crockford base32 symbols: 40 bits of output space. A dedicated draw from the AS's trusted `Nonces` source is hashed with the `GNAP-user-code-v1` domain separator and a trailing zero byte. The first 40 bits become eight five-bit symbol selections, without modulo bias. The source draw must contain 1–512 bytes and be unpredictable; hashing a test counter isn't secure randomness. The `OsNonces` implementation supplies the source for normal deployments.

Input normalization is case-insensitive, maps O to zero and I/L to one, removes other characters outside the alphabet, and requires eight remaining symbols. It accepts at most 128 UTF-8 bytes before allocating the result. For example, `a l o b 2 3 4 5` means `A10B2345`. This normalization belongs to this profile; it isn't a validator for every code alphabet another GNAP implementation might choose.

The trusted interaction component calls `resolve_user_code(input, now)` to get the pending request's opaque handle. Resolution checks state and expiration but neither authenticates the person nor consumes or approves the request. After authenticating the owner as appropriate and obtaining consent for that exact request, the component calls `complete_interaction(handle, now)`. Only a successfully committed completion returns a finish directive.

Completion removes the code and the redirect handle together. Concurrent attempts can't both complete the same snapshot. A redirect completion also invalidates the code, and a code-based completion invalidates the redirect. The normal ten-minute AS interaction window applies. Expired entries are refused, but the in-memory store retains their records and indexes until replacement or explicit maintenance; expiration isn't automatic garbage collection. A caller-supplied clock must be reliable.

The finish rules still apply: a push or redirect directive must be delivered before the client presents its validated interaction reference. With no finish method, the component tells the owner to return to the client, which polls while respecting the continuation wait. Returning a `Finish::Push` value in a test isn't evidence of HTTP push delivery or SSRF-safe routing.

## Store the codes

Opt-in requires `UserCodeStore`, an optional extension of `GrantStore`. `MemoryStorage`, `Arc` and borrowed adapters implement it. A store that doesn't enable codes needs no extra trait, and `GrantSelector` has no code variant.

`GrantRecord` has an optional `user_code` field, which stays `None` without codes. An adapter enabling codes must maintain its code index in the same transaction as the grant, including creation, replacement, completion, revocation and maintenance. The code isn't an access, management or continuation credential. It must disappear from both record and index when the interaction is consumed.

Generation tries at most three candidates when a code is already indexed or would occur in the entry URI. The store checks uniqueness again at publication. A collision introduced concurrently at that boundary refuses the entire write; it doesn't rerun authorization policy. A failed modification preserves the previous grant and its code. Handle an inconclusive response without assuming that a retry is idempotent.

## Protect the entry page

The code is a request locator, not proof of the resource owner's identity. A public entry page must limit both per-session and aggregate attempts, bound pending grants and request sizes, and warn about excessive attempts. Forty bits alone don't establish the RFC's required resistance to guessing during the acceptance window. Admission policy and the number of simultaneously valid codes matter too.

Use a POST form for code submission, without putting the code in the URL, referrer or logs. Show the requested rights and require an explicit decision. Unknown and expired codes should produce the same generic error and count against the same attempt budget; neither may redirect to a client. The SDK distinguishes expiry and storage failure for diagnostics, not public reflection.

A capable client should prefer `user_code_uri` over code-only operation and communicate its URI unchanged, without adding the code as a parameter. A client able to convey a long URI, such as a scannable one, should consider `redirect` as the RFC recommends. None of these choices makes a code an authentication factor.

## Evidence

[SDK tests](../crates/gnap-as/tests/user_codes.rs) exercise both modes alone and together with redirect, followed by polling or parsed redirect/push callbacks. They cover normalization, expiry, renewal, maintenance, URI constraints and bounded code generation. [Storage regressions](../crates/gnap-as/tests/user_codes/storage.rs) force collisions immediately before creation and replacement, force both completion readers to reach compare-and-exchange, and check index failure, invalid candidates, adapter forwarding and revocation.

These SDK exchanges use an in-memory transport. The [polling tests](../apps/delegation-demo/src/secondary_device/tests/polling.rs) use the lab's HTTP routes and separate owner sessions. They check each code mode alone, both decisions, expiry, attempt budgets and the loss of a revocation reply. After approval, they narrow the grant and request additional rights through a new redirect interaction.

The [other lab tests](../apps/delegation-demo/src/secondary_device/tests.rs) drive the URI flow through a poll while the owner reads the request, then a protected resource read or refusal. They cover cookie separation, form tickets, request size, origin checks and malformed or unknown codes. Forced interleavings cover either side losing a concurrent storage write and a poll waiting for its consent decision.

Those tests are local HTTP evidence. The [6 September validation](validation-2026-09-06.md) separately records two hosted HTTPS flows using independent cookie stores. Neither establishes automated rendering in two browser engines, a physical second device, a real owner authentication, or interoperability with an independent vendor.

To check push on a receiving device, follow the [physical device procedure](device-review.md). For both code modes and decisions, trace when the client validates the callback and sends its continuation request. Check that missing and altered callbacks block continuation even after the wait.

## Combine codes, push and identity

On HTTPS, choose **Known address** for `user_code` or **Address from server** for `user_code_uri`. Open the displayed address in another browser profile and enter the code. Review the rights, then choose River or Sky to share that fictional identity, or deny the request. The entry page never navigates to the client.

The lab registers a [push callback](push-finish.md) before the request. Complete the interaction and callback within five minutes. For push, `code_expires_in` reports the shorter of the remaining code and callback lifetimes. The ten-minute code lifetime alone doesn't keep the callback open. The first screen refreshes its local status. Once the client accepts the callback and the wait ends, continue to learn the result.

The [Chromium test](../apps/delegation-demo/tests/browser/secondary-device.mjs) exercises both decisions for both starts over local HTTPS. It crosses the forms of two live grants, checks consumed and expired codes and compares each identity with the selected owner. A [separate receiver](../apps/delegation-demo/src/push_finish/https.rs) runs on another test origin. In a deployment, the lab registers a same-origin receiver.

The [identity tests](../apps/delegation-demo/src/identity/tests/device.rs) use two issuers and two client proof keys in memory. The lab maps its own opaque identifiers to the signed subject. That convention belongs to this application. The two browser contexts share the lab's client key. Neither exercise uses a physical second device or an independent implementation.

## Check a separate push receiver

Run the [Node.js client](web-redirection.md#check-the-rust-as-with-a-nodejs-client) against the Rust AS. Look for an `allow` and a `deny` result for each of `c2-user_code` and `c2-user_code_uri`. All six grants use distinct keys, callback addresses and finish nonces.

The client checks the exact offer for each start. The Rust AS resolves the returned code and compares it with the stored value. The client receives the AS push URI and JSON body over a pipe. It checks the destination, computes the hash and refuses a reference from the other grant or a digest for another endpoint.

The receiver checks its five-minute window on copies of the pending session. The callback works one second before expiry and fails at expiry. On the original session, only a valid callback enables the signed continuation. The client checks the AS decision and identity as in the redirect exchange.

These results cover a separately written client and receiver maintained by this project. The [Chromium test](#combine-codes-push-and-identity) checks HTTPS delivery separately. This peer neither polls nor uses a physical second device.
