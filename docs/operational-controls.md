# Who sees what in a GNAP exchange

Start with the [supported profiles](support-matrix.md) and the [review by role](../conformance/review/README.md). Use this map to assign an owner to each boundary before connecting services. It includes the prose in [RFC 9635 §§11–12](https://www.rfc-editor.org/rfc/rfc9635.html#section-11) and [RFC 9767 §§6–7](https://www.rfc-editor.org/rfc/rfc9767.html#section-6), including sections without normative keywords.

The checks below describe project policy. For each deployment, record the owner, configuration, date and result. Use synthetic data and separate browser contexts. Keep the results private if they contain operational details.

## Client and owner

**Sections** — RFC 9635 11.11, 11.13, 11.14, 11.15, 11.16, 12.1.1, 12.3

**Owner** — The client integrator chooses the AS and the requested rights. The AS operator authenticates the resource owner and shows the actual request. A signed client request alone establishes neither identity nor entitlement.

**Data** — The client sees the AS, requested rights and later the granted subset. The owner sees a consent screen and the requesting application. The AS sees both parties, requested resources and any subject hints. Treat hints, labels and logos as unverified. Keep owner credentials at the AS.

**Retention** — A library session lives as long as its caller keeps it. The lab uses volatile browser sessions with a twenty-minute limit. A new start leaves the previous session subject to its own deadline.

**Check** — In the [lab](../apps/delegation-demo/README.md), start two grants. Approve one and deny the other. Compare the offered rights and the two final views. Confirm the denied client receives no new access.

**Follow-up** — Review the approval text and client registration with the owner. Drop unused hints and rights. Never reuse the lab's synthetic consent as authentication.

## Interaction and callback

**Sections** — RFC 9635 11.12, 11.17, 11.18, 11.19, 11.20, 11.23, 11.24, 11.25, 11.29, 11.36

**Owner** — The AS operator controls interaction URIs. The client operator owns the callback origin, polling clock and session binding for web redirection and secondary devices.

**Data** — The browser carries the interaction URI or user code. The redirect receiver sees a hash and reference. The push receiver gets a notification at its configured destination. Polling uses the private continuation channel. Browser history and access logs can retain the front-channel URI.

**Retention** — The lab accepts callbacks for at most five minutes. Internal AS interactions and code entry sessions each have a ten-minute limit. For the external workbench client, local consent expires five minutes after the grant starts. A replacement owner session cannot extend it. Distinguish a consumed reference from a pending request.

**Check** — Run the [browser journeys](../apps/delegation-demo/src/identity/tests/browser.rs) and [push checks](../apps/delegation-demo/src/push_finish/https/tests.rs). Check both code forms, refusal and one notification after lost acknowledgement. Confirm the exact origin and the receiving session before continuing. For a redirect after credential submission, check for HTTP 303. A 307 would forward the POST body to the next destination.

**Follow-up** — After an origin change, replace the registration and start a fresh interaction. Remove query strings from access logs. Reconcile uncertain delivery before taking another action.

## Subject and identity

**Sections** — RFC 9635 11.30, 12.4.1

**Owner** — The issuer selects approved claims. The consuming client pins its issuer, recipient, verification key and session nonce.

**Data** — The issuer and client see the signed assertion. The lab's verified view shows the subject and issuer context. The RS needs access rights, not the identity assertion. The issuer can correlate requests for the same owner.

**Retention** — The lab uses synthetic subjects per instance. The assertion lasts five minutes. Its expiry changes the view without erasing stored copies or ending a separately issued resource token.

**Check** — Follow [identity release](../apps/delegation-demo/src/identity/tests.rs) from pending through approval and denial. Before continuation, neither client has a subject. Approval gives a verified view without the assertion bytes. Denial gives no subject, token or continuation in this initial grant.

**Follow-up** — Minimize the subject data, choose identifiers scoped to each recipient and set a deletion schedule. Verify removal from backups separately.

## Authorization server and storage

**Sections** — RFC 9635 11.6, 11.8, 11.26, 11.27, 11.28, 11.33, 12.1.2, 12.2, 12.4.3

**Owner** — The AS integrator chooses policy, entropy, state storage and cleanup. The operator assigns write authority and controls store access.

**Data** — The AS holds client bindings, decisions, request identifiers, nonces, rights and token indexes. Continuation and management operations link these records. The AS can observe when a client changes or relinquishes access.

**Retention** — The example stores are volatile. The lab retains continuations from creation for up to twenty minutes internally and five minutes for the external workbench client. A token can outlive continuation. Cleanup must respect both lifetimes. Removing a binding also removes the ability to authenticate a repeated deletion.

**Check** — Rotate one of two [labelled tokens](multiple-access-tokens.md). Check the old value retires and the sibling still works. Interrupt the reply in a test adapter and distinguish an unknown outcome from a confirmed refusal.

**Follow-up** — Reconcile against committed state before retrying. Define backup retention, restoration of indexes and replay state, clock monitoring and a procedure for outstanding grants after a restart.

## Proofs and keys

**Sections** — RFC 9635 11.2, 11.5, 11.7, 11.9, 11.10, 11.21, 11.22, 11.31, 11.35, 11.38 and RFC 9767 6.4, 6.11

**Owner** — Each signer controls its private keys. Each verifier resolves the trusted public key, algorithm and method for that role. The deployment operator maintains the trust configuration.

**Data** — The verifier receives a public key or reference, signed components and proof metadata. An attached JWS exposes its payload to readers. A stable key identifier or public key can link requests across services.

**Retention** — Keep replay state throughout the verifier's acceptance interval. The examples hold it in memory. Application key material can outlive that state. Token rotation and signing-key replacement have distinct lifecycles.

**Check** — Run the [proof comparisons](jose-interop.md) and [key rotation tests](../crates/gnap-as/tests/key_rotation.rs). Confirm that a rotation refused before commit preserves the current binding. If the [rotation reply is lost or truncated](../crates/gnap-conformance/tests/scenario.rs), the replacement may already be active. Check the committed state with the AS before retrying. Inventory which applications share a signing key.

**Follow-up** — Allocate keys by trust domain. Establish replacement and retirement procedures. Bearer issuance, symmetric proofs and client-certificate authentication are outside these profiles.

## Resource server and discovery

**Sections** — RFC 9635 12.4.2, 12.5 and RFC 9767 6.2, 6.3, 6.5, 6.8, 6.9, 6.12, 7.2, 7.3

**Owner** — The resource operator pins the issuer, audience, destination and local rights policy. The AS decides what each registered RS can learn.

**Data** — The RS sees the presentation, operation and resource. The AS learns which RS makes each introspection request. Shared references can correlate services. Starting from a detailed challenge can disclose the resource URI to the AS.

**Retention** — Treat an active response as an observation at request time. The [local examples](resource-server-sdk.md) check current state. The lab retains immutable resource registrations in memory for its lifetime.

**Check** — Run the [separated roles](downstream-delegation.md#follow-a-grant-across-processes). Compare a permitted read, a refused write, a revoked read and an introspection outage. Verify that only the detailed challenge sends the resource URI.

**Follow-up** — Audit registration ownership and remove sensitive queries from resource identifiers. If you cache an answer, set and measure the accepted revocation delay. Never turn unavailability into authorization.

## Downstream services

**Sections** — RFC 9635 11.37 and RFC 9767 6.6, 6.10

**Owner** — The requesting RS controls its service key. The AS owns the explicit rights mapping. The downstream RS checks its own audience and request proof.

**Data** — Files presents the parent value to the AS. Metadata receives a separately bound child. The AS knows their relationship. A common service operator can still correlate the two reads.

**Retention** — The child lasts at most sixty seconds within its parent's lifetime. Revocation and expiry can end access sooner. Retired child records can remain until maintenance.

**Check** — Follow the [delegation example](downstream-delegation.md). Delete one child and use its sibling. Then revoke the parent and check that neither remaining child nor parent authorizes a read.

**Follow-up** — Review each service mapping, exclude recursive delegation and reconcile retained aggregates. Review trust in the requesting service independently of the client's approval.

## Biscuit files

**Sections** — RFC 9635 11.32 and RFC 9767 6.7, 7.1

**Owner** — The issuer controls the root and live authority state. The file service configures its trusted root and check channel. The client chooses local attenuation.

**Data** — The client and file service can read embedded facts and restrictions. The AS receives a live decision request with the authority identifier and request binding. The file service receives file contents. Local attenuation alone offers no confidentiality.

**Retention** — The application issues for twenty minutes. A restriction can shorten access. The AS keeps resource reservations for ten minutes. Files, authority state and client sessions are volatile.

**Check** — Run the [file decisions](support-matrix.md#biscuit-file-decisions). Compare the original and restricted token, then retire the parent. Stop the AS and require an unavailable result on a fresh eligible read.

**Follow-up** — Review data in facts before issuance. Define file backup policy independently of token storage. Reconcile lost authority state before reopening service.

## Diagnostics and reports

**Sections** — RFC 9635 11.34

**Owner** — The workbench operator selects reachable targets. The person importing a message controls its contents and any exported report. The CLI operator approves the destination.

**Data** — The analysis server receives the submitted message. The browser holds the editable input. Reports expose check identifiers and outcomes. In the optional [authenticated scenario](authenticated-workbench.md), the target also sees a registered client and the owner decision.

**Retention** — The workbench limits lifecycle work to five minutes. Report access expires ten minutes after the start. Expired entries can remain in memory until a later start request reaches cleanup. The table holds at most eight entries. Downloads and command output remain under the user's control. Clearing a form cannot delete downloaded files.

**Check** — Submit a synthetic client reference, compare the input with the report and download, then clear the page. Check the [transport rules](verification.md#operational-checks) before enabling a connector.

**Follow-up** — Keep connectors disabled until you approve their destinations. Delete unneeded reports, review terminal capture and keep real messages out of the public examples.

## Transport and operations

**Sections** — RFC 9635 11, 11.1, 11.3, 11.4, 12, 12.1, 12.4 and RFC 9767 6, 6.1, 7

**Owner** — The operator controls TLS termination, certificate roots, proxies, DNS, access logs, quotas and service recovery. SDK callers supply the actual HTTP adapter. The SDK has no built-in mTLS proof verifier. An integrator adding one must bind each message to the authenticated connection and validate the client certificate against the chosen trust policy. Confirm that its public key matches the key expected for this request.

**Data** — A terminating proxy can see body bytes, headers, callbacks and client addresses. Network observers can correlate traffic timing. The operator can link events even when the application omits message bodies.

**Retention** — Set explicit windows for request metadata, metrics and backups at every layer. The applications cannot enforce a hosting provider's retention policy.

**Check** — In an isolated deployment, trace a labelled synthetic approval and refusal through each configured sink. Confirm the proxy preserves authority and validates its upstream. Compare timeouts with worker occupancy and verify that a fresh session progresses after recovery.

**Follow-up** — Restrict log readers and remove request bodies, authorization fields and callback parameters. Check deletion after the chosen window. Treat unmeasured hosting limits and third-party retention as open deployment checks.

## Scope of the review

The [operational checks](verification.md#operational-checks) exercise local examples. The [inventory check](../tools/tests/test_operational_controls.py) compares the sections above with both RFCs. It requires one assignment per section and nonempty fields. Human review still determines whether each control addresses its assigned prose and how it works in a deployment.

Residual risks include correlation by shared infrastructure, stale observations during concurrent changes, disclosure through user-managed copies and loss of volatile state. Record any accepted risk with an operator and a review date. The example limits do not establish service capacity.
