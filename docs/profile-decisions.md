# Review the nine GNAP profile choices

Check whether your clients and servers can work with the [documented divergences](../conformance/integration/divergences.tsv). The [0.25 review](releasing.md#evidence-for-the-0250-decision) revisits the nine choices proposed for 0.23.0. They change no RFC requirement, SDK contract or deployment setting. The maintainer decides which guarantees to adopt for 1.0.

Each entry names the responsible authorization server (AS) or resource server (RS), configuration and RFC occurrence. Follow its role link to the original decision. The [scope review](../conformance/integration/scope.md) keeps these nine assignments separate from the 468 selected pairs, 76 integration contracts, 51 exclusions and 16 design duties.

## HTTP exceptions in development

All four occurrences require HTTPS. Keep HTTP confined to local fixtures that explicitly enable loopback discovery. The AS advertises capabilities to two audiences. Changing one URL can therefore affect both client and RS configuration. The [lab checks](../tools/smoke_ecosystem.py) compare both documents and their development headers.

### Grant endpoint in OPTIONS

[AS · Development only](../conformance/review/148.tsv) · `rfc9635:section-9-3.2.1:bcp14-2`

Keep the [AS option](../crates/gnap-as/src/server.rs) for developers who start the lab without a certificate. The [OPTIONS test](../crates/gnap-as/tests/interop.rs) checks the loopback marker, strict rejection and refusal of remote HTTP. To remove the exception, give the lab a trusted HTTPS listener and update the exact grant URL in each client.

### Grant endpoint in RS metadata

[AS · Development only](../conformance/review/148.tsv) · `rfc9767:section-3.1-3.2.1:bcp14-3`

Keep [local discovery](../crates/gnap-types/src/rs.rs) for RS developers sharing the [grant URL](../crates/gnap-as/tests/rs.rs) with clients. The [URL tests](../crates/gnap-types/tests/rs.rs) derive `/.well-known/gnap-as-rs` from the grant origin and reject remote HTTP. On migration, update RS trust and both discovery documents together.

### Introspection endpoint

[AS · Development only](../conformance/review/148.tsv) · `rfc9767:section-3.1-3.4.1:bcp14-2`

Keep the [loopback option](../crates/gnap-as/src/rs.rs) for local RS fixtures. The [API test](../crates/gnap-as/tests/rs.rs) keeps the local grant URL and rejects a remote HTTP introspection URL. To use HTTPS, update RS certificate trust and the target of signed introspection requests.

### Resource registration endpoint

[AS · Development only](../conformance/review/148.tsv) · `rfc9767:section-3.1-3.8.1:bcp14-2`

Keep [registration](../crates/gnap-as/src/rs.rs) opt-in for developers who register resource sets. The [registration test](../crates/gnap-as/tests/resource_registration.rs) checks advertised HTTPS and disabled routes. The [shared validator](../crates/gnap-types/src/rs.rs) applies the local option here too. The test lacks a remote HTTP control with that option enabled. Migrating requires updating the advertised URL and the registering RS together, then checking that the grant still resolves its reference.

## Departures from recommendations

### Account update time

[AS · Identity lab](../conformance/review/144.tsv) · `rfc9635:section-3.4-3.6.1:bcp14-2`

Keep omitting `updated_at` in the [fictional identity response](../apps/delegation-demo/src/identity.rs). Clients deciding when to refresh a profile have no account history here. The [identity tests](../apps/delegation-demo/src/identity/tests.rs) check released identifiers and assertions. They leave the update time untested. To adopt the recommendation, obtain the account’s last change time. Validate the [RFC 3339 string](../crates/gnap-types/src/user.rs) and preserve it across grants while the account stays unchanged.

### Public key after rotation

[AS · Rotation with a replacement key](../conformance/review/146.tsv) · `rfc9635:section-3.2.1-2.12.1:bcp14-3`

Keep returning the [replacement public key](../crates/gnap-as/src/server/key_rotation.rs) by value. The [client](../crates/gnap-client/src/session/tokens.rs) compares it with the key it presented. The [second rotation](../crates/gnap-as/tests/key_rotation.rs) checks the exact new object. It leaves reference lookup untested. Adopting references requires a shared catalogue, client resolution and a transition for existing callers. Allow clients to read both forms before changing the AS response.

### Revocation after expiry or removal

[AS · Management DELETE](../conformance/review/146.tsv) · `rfc9635:section-6.2-6:bcp14-2`

Keep requiring a [management binding](../crates/gnap-as/src/server/management.rs). After a lost DELETE reply, a [signed retry](support-matrix.md#public-keys-and-management-credentials) can fail. The [in-memory test](../crates/gnap-as/tests/interop.rs) gets 204 after expiry with the binding intact, then 400 `invalid_client` after removal.

Even a first token DELETE can fail after [grant revocation](../crates/gnap-as/tests/ongoing.rs). A [separate test](../crates/gnap-as/tests/multiple_tokens.rs) sends one sibling’s management token to the other’s URI.

To recognize retired handles, the AS would need to consult retained records. Storage owners would need a retention and cleanup policy. Clients and the AS would need to agree on a response to retries.

### Denied writes to Files

[RS · Files signed write](../conformance/review/148.tsv) · `rfc9635:section-9.1-1:bcp14-1`

Keep 403 without a read challenge for a denied PUT carrying `Authorization` on the [Files route](../apps/delegation-demo/examples/resource_servers/resource.rs). Writers can receive the [same denial](support-matrix.md#starting-at-a-protected-resource) for insufficient rights and an invalid token. The [in-process example](../crates/gnap-conformance/tests/rs_first.rs) contrasts a revoked write with a revoked read and an unsigned write, both challenged with 401. Changing this requires a distinct invalid-token decision, a useful write challenge and updated client retry rules.

### Proof hint in introspection

[RS · JOSE presentation](../conformance/review/148.tsv) · `rfc9767:section-3.3-7.4.1:bcp14-2`

Keep omitting the [RS proof hint](../crates/gnap-rs/src/lib.rs) for JOSE. The unverified header cannot establish the method. An AS that requires the hint cannot rely on receiving it. The [JOSE tests](../crates/gnap-rs/tests/jose.rs) check omission for `jws` and `jwsd`. The [HTTP signature test](../crates/gnap-rs/tests/authorize.rs) expects `httpsig`. Adding the hint requires an agreed method source and paired AS and RS tests that preserve verification against the returned binding.

## Check the coverage

Run the [offline check](../tools/check_profile_decisions.py) at the repository root with Python 3.11 or later.

```bash
python3 -B tools/check_profile_decisions.py
```

```text
9 profile decisions match the scope review (4 HTTP exceptions, 5 recommendations)
```

The check compares the role, configuration, classification and source links with the scope review. It reads the indexed tests without running them. Review the proposed changes and migration work with affected users.

Only rotation and revocation have [reviewed acceptance criteria](../conformance/qualification/README.md) among these nine assignments. Rotation lacks a reviewed control and revocation has a partial one. The other seven have neither criterion reviewed. A related test alone leaves those assessments unchanged.

## Decide what would justify a wider claim

Before adopting the [compatibility proposal](compatibility.md), agree which Rust APIs, compiler versions, features, stored forms and CLI schemas to preserve. Require callers, upgrade evidence and a deprecation window. Keep the [0.x release review](releasing.md#review-the-release) separate.

### Which exchanges have an outside peer?

The [local matrix](interop.md#what-each-direction-checks) exercises seven directions with code from this project. The [six baseline comparisons](direction-inventory.md#read-the-results-by-operation) use TwigBush for discovery, SUNET for models and proofs, and Biscuit Go for policy and bytes.

The seven rows below group [trials with outside code](peer-selection.md#pick-the-direction) by sender and receiver. In the local matrix, Node.js Files calls the Rust AS. Here Rust Files calls an outside AS.

Each link gives the revisions, controls and limits. We used synthetic data and kept the adapters, plans and reports outside the repository.

| Direction | What we observed locally | What would extend the result |
| --- | --- | --- |
| Rust client to another AS | [gnap.net](grant-exchanges.md#rust-client-and-gnapnet-server) issued tokens. We simulated approval and refusal in C.1 and C.2. For C.2, Rust checked the captured push in memory. | An [iya-sts integrator](grant-exchanges.md#rust-client-and-iya-sts-server) could take a pending grant through sign-in and consent. |
| Another client to the Rust AS | The [.NET client](grant-exchanges.md#gnapnet-client-and-rust-server) collected an approval and a refusal for the redirect and each code mode. On refusal its pending object still held the earlier continuation. | A client integrator could use the approved token at a resource, revoke it and repeat the read. |
| Rust push to .NET callback helpers | A [local HTTPS listener](grant-exchanges.md#what-crossed-the-https-connection) used .NET helpers to check the push before collection. | A receiver operator could confirm delivery and collection on a service they run. |
| Rust Files to another AS | [gnap.net](resource-exchanges.md) handled discovery, introspection and registration. A read succeeded after an interruption. A new read after revocation failed. [iya-sts](resource-exchanges.md#when-an-active-reply-isnt-enough) reported active tokens without a successful read. | Operators could use a child token at Metadata and repeat the read after retiring the parent. |
| Rust signer to another JOSE verifier | The [iya-sts module](jose-interop.md#rust-signs-for-the-outside-verifier) accepted linked rotations and refused the replacement signature alone. | A server integrator could rotate the key at an outside AS and use the new token at a resource. |
| Another JOSE signer to Rust | A [client module](jose-interop.md#a-client-module-signs-for-the-rust-server) signed the grant request and both rotations. Rust refused a single proof and accepted the linked proofs. Our Node.js adapter sent reads with each key. Rust Files checked them. | A client maintainer could demonstrate the whole exchange with their own response handling. |
| Rust Biscuit issuer to Go readers | [Two Go readers](biscuit-comparison.md#compare-the-two-go-releases) agreed on Rust token bytes and seven policy decisions. | A file service operator could check a signed read and live status before and after retiring the parent. |

In the [derivation trial](resource-exchanges.md#check-the-other-routes), iya-sts issued a child token. We did not try it at Metadata. Two later checks differed from the plan.

An outside resource server still needs to try discovery, introspection, registration and derivation against the Rust AS. We supplied the test receivers in both push directions.

The two JOSE modules share [one owner](peer-selection.md#count-independent-implementations). The Go releases belong to one project. Get the service owner’s permission before any hosted trial.

### What the examples can tell you

Two coding agents completed a [first integration](first-integration.md). The revised guide shows how to approve two rights and what still works after you revoke either token first. The target of **under 15 minutes** remains unmeasured.

Time an [unaided human reader](first-integration.md#repeat-the-trial) from opening the guide through the first read, the refused write and the unchanged second read. Include downloads and builds. Record the cache state and any help separately.

The [HTTPS example](durable-consumers.md#rotate-a-key-over-https) ran at [1d1d5534](https://github.com/davlgd/gnap/tree/1d1d5534b2e7f99ad0f1b0acd4478d4f6b9d4006) with the published 0.24.0 SDK. It covered a lost rotation reply and process restarts with a temporary store. An integrator needs observations from the deployed workers and database.

The [offline CLI](../crates/gnap-conformance/README.md#check-a-saved-message-offline) at [c044e292](https://github.com/davlgd/gnap/tree/c044e29213b4069719ee626d0fec740c8a2e049e) checked [saved templates](template-imports.md). The [Open Payments example](token-management.md#compare-an-open-payments-reply) uses a synthetic reply to show how the CLI handles a URL in `manage`. A peer integrator can show how a running client fills the template or how a server manages an issued token.

### Which evidence stays private?

The integrator owns the [eight partial criteria](operator-review.md#collect-operator-observations). An authorized operator supplies observations from the deployment. Six cover delivery, receipt and display on physical devices. Two cover a lost continuation reply and an atomic reservation across workers.

Keep the records outside Git and shared logs. Use the same revision and redacted configuration for the [76 integration procedures](../conformance/integration/README.md#collect-evidence). Assess those separately. A rehearsal supplies no deployment observations.

For a new comparison, agree on the profile and [expected results](interop.md#check-an-independent-comparison-offline) before running it. Share only an approved summary with the direction, revisions, observed outcomes and limits. Keep raw traffic, identifiers and private reports out of issues.

Revisit [optional mechanisms](optional-profiles.md#decisions-by-consumer) when a named consumer meets the trust conditions and can demonstrate success and refusal.

## Scope an independent review

This review supplies no independent security assessment and authorizes no testing. Before commissioning one, the maintainer must agree on the exact revision, enabled profiles, scope and permitted environment. Choose reviewers independent of the implementation and its approval. Record their affiliations, responsibilities and conflicts.

Ask for a private report identifying what the reviewers examined, their methods, evidence, controls, exclusions and unresolved questions. Record the disposition of each finding and independent confirmation of any correction on the revised source. The maintainer decides whether that evidence supports a change in scope.

Use the [private reporting procedure](../CONTRIBUTING.md#propose-a-change). If you lack a private channel, ask the maintainer how to reach them without describing the concern. Keep reports, evidence, reviews and corrections private until the maintainer authorizes disclosure.
