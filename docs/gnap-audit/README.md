# GNAP audit at 0.2.2

This audit maps the [0.2.2 sources](https://github.com/davlgd/gnap/tree/870c362e375d9b8a90961ff140730d1b68b37a29) to [RFC 9635](https://www.rfc-editor.org/rfc/rfc9635.html) and [RFC 9767](https://www.rfc-editor.org/rfc/rfc9767.html). The [requirements matrix](matrix.csv) records what to inspect. Use the [backlog](backlog.md) for acceptance criteria and the [roadmap](roadmap.md) for the proposed order.

Start with the Web-Based Redirection profile in [Appendix C.1](#appendix-c-checklist). The SDK has the individual mechanisms. The remaining question is which combinations have run with a browser, a trusted issuer and an independent peer.

## What the matrix covers

The [pinned XML](../../conformance/NOTICE.md) supplies the normative text for [RFC 9635](https://www.rfc-editor.org/rfc/rfc9635.html) and [RFC 9767](https://www.rfc-editor.org/rfc/rfc9767.html). The [inventory](../../conformance/clauses.json) groups BCP 14 keywords by source block. The matrix preserves each occurrence, including recommendations, prohibitions and options.

| RFC | Blocks | Sentence IDs | Obligations | Recommendations | Options | Rows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 9635 | 295 | 488 | 372 | 56 | 114 | 542 |
| 9767 | 44 | 65 | 45 | 1 | 23 | 69 |
| Total | 339 | 553 | 417 | 57 | 137 | 611 |

The counts exclude 11 terminology markers per RFC. One sentence can assign duties to several parties. One keyword can govern a list. Use the checklist for Appendix C. Treat unmarked prose, examples and deployment guidance separately.

### How to read one row

Filter `work` to `FLAG`. The client must avoid duplicates. The authorization server (AS) must use a specific error when it receives them. A parser refusal alone leaves the server's response unverified.

| Column | How to use it |
| --- | --- |
| `requirement` | Group by sentence ID. These local identifiers can also appear in code comments. |
| `occurrence` | Match the exact marker in the inventory. Use this as the stable join key. |
| `keyword` | Read the force of this particular marker, including negation. |
| `role` | Select client, AS, resource server (RS) or a shared function. A plus joins roles. |
| `condition` and `criterion` | Check applicability first. Read the surrounding RFC text and lists via `rfc_url`. |
| `assessment` | Use the review categories below to decide what to investigate. |
| `work` | Find the primary task in the [backlog](backlog.md). A task can span RFCs. |
| `source` and `test_target` | Open these repository paths to start the review or add a test. |
| `case` | Find a candidate test or a historical capture. Blank means unassigned. |
| `test_references` | Find exact sentence ID mentions under the SDK test directories at this baseline. |

The local sentence identifiers come from the earlier audit. The pinned source and the occurrence IDs are the reference for this review. A sentence ID can name a stronger keyword elsewhere in that sentence. Always use the individual keyword and its condition.

### Review by role

Filter by membership in the role column. Shared rows count once for each party. Signers and verifiers cover several protocol roles, so review those rows alongside the client, AS or RS you implement.

| Role | Rows | Obligations including conditional ones | First review |
| --- | ---: | ---: | --- |
| Client | 177 | 124 | Receipt time, discovery, callbacks |
| AS | 329 | 211 | Error codes, issuance, consent |
| RS | 30 | 18 | Challenges, authorization, delegation |
| Signer | 46 | 43 | Explicit algorithms, request binding |
| Verifier | 21 | 21 | Component coverage, key and replay checks |
| Proof method | 7 | 3 | Method definition and key rotation |
| Registrant | 8 | 5 | Extension and registry rules |
| API designer | 2 | 0 | Resource names and references |

### Review findings by category

| Assessment | 9635 | 9767 | What the review established |
| --- | ---: | ---: | --- |
| Trace | 329 | 43 | A relevant implementation path exists. Verify each condition and refusal. |
| Limited | 77 | 12 | A selected profile or caller obligation limits the behavior. |
| Integration | 63 | 1 | The application, policy, trust configuration or deployment owns the decision. |
| Model | 36 | 6 | A message or registry can represent the option. Execution remains unqualified. |
| Review | 18 | 5 | An interpretation, applicability decision or runtime check remains open. |
| Gap | 10 | 2 | The selected SDK or demo lacks this behavior. Some gaps depend on optional features. |
| Specification | 9 | 0 | A method designer or registry author owns the rule. |

The matrix retains the original role and condition analysis except where this review found a change. The 611 occurrence IDs and their keywords match the pinned inventory. The 163 distinct sentence IDs cited in Rust and JSON files under the crates' test directories point to 191 rows. The three unknown IDs from the earlier audit no longer appear in this search.

Only 54 rows name a candidate case or a historical observation. A test name, a comment and a source path are leads for a reviewer. Read the assertion and its controls before crediting any behavior.

For example, the core tests mention [§5.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-5.1-3). In 0.2.2, the [AS handler](https://github.com/davlgd/gnap/blob/870c362e375d9b8a90961ff140730d1b68b37a29/crates/gnap-as/src/server/continuation.rs#L147-L159) checks the reference first. After approval and the wait, a spent reference with the current continuation token closes the grant but returns [the wrong error](https://github.com/davlgd/gnap/issues/105).

The [published report](../../conformance/REPORT.md) links six assertions to two discovery blocks from one historical capture. The [local SDK adapter](../../conformance/README.md#local-sdk-assertions) maps six Rust cases to ten occurrences in five other blocks. Both sets concern RFC 9635. Neither establishes profile completion or independent interoperability.

## What changed since 0.1.1

The [historical probes](probes.patch) exercise signed requests in memory on [0.1.1](https://github.com/davlgd/gnap/tree/6e488cd18d22dd15547f6f7699c14802751dc49a) only. From the checkout containing this audit, create a temporary copy and run each probe separately.

```bash
probe=$(mktemp -d)
git archive 6e488cd18d22dd15547f6f7699c14802751dc49a | tar -x -C "$probe"
patch="$PWD/docs/gnap-audit/probes.patch"
cd "$probe"
git apply "$patch"
cargo test -q --locked -p gnap-as --test key_types audit_httpsig_parameters -- --exact
cargo test -q --locked -p gnap-as --test multiple_tokens audit_repeated_flag -- --exact
```

Expect one failing test per command. The [signature probe](runs/httpsig-0.1.1.txt) compares `issued` with six expected decisions. All six requests succeeded locally, including the last four that should fail. The [flag probe](runs/flags-0.1.1.txt) got `invalid_request` where it expected `invalid_flag`. A build failure or zero selected tests reproduces neither result.

### Repeated flags and signature parameters

For FLAG, the old server replied with `invalid_request` for repeated flags. The [AS test](../../crates/gnap-as/tests/interop.rs) checks `invalid_flag` and empty storage, alongside malformed requests that still return `invalid_request`. The [serializer test](../../crates/gnap-types/tests/conformance.rs) constructs two flags with the same wire spelling and checks that serialization fails.

For PARAM, the old probe obtained tokens with missing or inconsistent parameters. The [peer tests](../../crates/gnap-as/tests/key_types.rs) now exercise local refusal and the AS response to a signed invalid declaration. The [supported combinations](../support-matrix.md#proofs-keys-and-interaction) reflect receiver policy. Send both parameters in the object form.

### Continuation and cleanup

For WAIT, the [client tests](../../crates/gnap-client/src/session/tests/receipt.rs) install a monotonic receipt clock. A delayed response starts a new wait on arrival. The tests count transport calls for early POST, PATCH and DELETE requests. Callers must supply the clock to get this check in the session.

The AS has a separate [wait check](https://www.rfc-editor.org/rfc/rfc9635.html#section-5-14). In 0.2.2, an early authenticated poll returns `too_fast`. An early POST with a wrong reference on a pending grant instead returns [`invalid_interaction`](https://github.com/davlgd/gnap/issues/107). On a separate pending grant, sign a fresh request with a wrong reference at the deadline. The reference error is then appropriate.

The AS uses the stable continuation URI set in [`Endpoints`](../../crates/gnap-as/src/server.rs). The integrator supplies an absolute URI. [§3.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.1) also permits a different URI per request, an option this AS doesn't use.

For credential isolation, the [introspection test](../../crates/gnap-as/tests/rs.rs) reports a continuation token as inactive. The [RS test](../../crates/gnap-rs/tests/authorize.rs) separately denies access on an inactive response. An integrated request with the same credential remains a separate check.

The [CLI scenario tests](../../crates/gnap-conformance/tests/scenario.rs) distinguish a safe presentation deadline from the longer interval during which cleanup can still matter. They exercise interruptions, delayed replies and whole-second clocks. The [0.2.2 CLI](https://github.com/davlgd/gnap/tree/870c362e375d9b8a90961ff140730d1b68b37a29/crates/gnap-conformance) polls without a finish callback. This leaves C.1 open at that revision.

### Discovery and the first protected read

The [client discovery tests](../../crates/gnap-client/tests/discovery.rs) check the configured endpoint and metadata. The [resource-first journey](../../crates/gnap-conformance/tests/rs_first.rs) uses a registration reference in a challenge and a grant. It allows a read, denies a write and refuses reads after revocation. An outage gives 503.

All roles use this SDK. The [profile notes](../support-matrix.md#starting-at-a-protected-resource) explain the trust configuration, exact URI comparison and limits of the example route.

## Appendix C checklist

[Appendix C](https://www.rfc-editor.org/rfc/rfc9635.html#appendix-C) requires every listed capability for an AS claiming a profile. A client can implement a functional subset. Record the exact subset and why it works. Combining capabilities in one journey is an additional project test.

| Feature | C.1 Web | C.2 Secondary Device | Review before claiming support |
| --- | --- | --- | --- |
| Start | `redirect` | `user_code`, `user_code_uri` | Exercise each mode and expiry independently. |
| Finish | `redirect` | `push` | Verify the correct session, refusal and one-time use. |
| Hash | SHA-256 | SHA-256 | Compare independently calculated callback hashes. |
| Proof | `httpsig` | `httpsig` | Use the string form without parameters. |
| Key | `jwks` with `alg` | Same | Check the [single JWK decision](../support-matrix.md#public-keys-and-management-credentials) with a peer. |
| Algorithm | PS256 | PS256 | Verify with a second implementation. |
| Subject | `opaque` | `opaque` | Check two owners, two clients and cross-session isolation. |
| Assertion | `id_token` | `id_token` | Check issuer, audience, freshness, nonce and consent. |

The [identity profile](../subject-assertions.md) uses local conventions for audience and nonce. The lab lets the owner choose River or Sky for [either code start with push and identity](../secondary-device-interaction.md#combine-codes-push-and-identity). Local HTTPS tests deliver the callback to a [second origin](../push-finish.md#check-delivery-on-a-second-origin). A deployment sends only to its own origin. The lab doesn't authenticate the owner. Hosted delivery, durable identity and interoperability with an independent C.2 implementation remain open.

## Security and privacy review

Review deployment risks separately. Use [RFC 9635 §§11–12](https://www.rfc-editor.org/rfc/rfc9635.html#section-11) and [RFC 9767 §§6–7](https://www.rfc-editor.org/rfc/rfc9767.html#section-6) alongside the matrix.

| Sections | Review question | Work |
| --- | --- | --- |
| 9635 §§11.1–11.10 | Who protects transport, key material, randomness and token binding? | KEY, PROOF, TOKEN |
| §§11.11–11.20 | Can hints, logos, redirects or session mix-ups impersonate a party? | CLIENT, WEB, DISC |
| §§11.21–11.30 | How do rotation, timeouts, storage and consent interact? Does each callback return to the session that started it? | ROTATE, WAIT, IDENTITY, WEB, PUSH |
| §§11.31–11.38 | What happens after replay, AS mix-up, conflicting key formats, response loss or a blocked callback? | LIFE, PUSH, RS, KEY, DISC |
| §12 | Which claims or shared references let parties correlate people? | IDENTITY, RIGHTS |
| 9767 §§6.1–6.6 | Who validates the proof and owns stale validation results? | METADATA, RS |
| §§6.7–6.12 | Who can see, reissue or register which resources and keys? | REGISTER, DERIVE |
| §7 | What can an AS infer from introspection and identifier reuse? | RS, IDENTITY |

The inventory covers the marked occurrences. Production deployment, unmarked prose, independent implementations and individual assertions still need separate review.
