# Diagnostic workbench: developer feedback

This feedback comes from a real HTTP consumer, not from independent GNAP interoperability tests.

## What worked

- Protocol messages are usable without an authorization server or a transport framework
- Polymorphic visitors catch meaningful errors, such as a client repeated on continuation
- The JSON shape follows the RFC's terminology
- Raw body bytes and ordered header pairs are the right shape for signature and digest tools
- Digest validation works offline, without a key store or network access

## Open friction

Deserialization isn't validation. Each nested type exposes its own selected `validate()` method; consumers must discover and call them. A public recursive `validate_message(profile, context)` returning structured findings could make coverage explicit and prevent forgetting client display, key or token checks.

Errors are excellent for local debugging but some embed URIs or values. A web service can't safely return arbitrary `Display` text. Add stable error code, field path and redacted public guidance, separately from debug detail.

`KeyObject::validate()` verifies selected presentation constraints, not mathematical public-key/certificate validity or all private parameter cases. Expose validation scope clearly so UI authors can't equate `Ok(())` with a usable and safely presented key.

Message shape doesn't check request/response cardinality, state, semantics of rights or elapsed time. A bounded, importable trace with explicit role, endpoint, exact bytes, observations and redaction would enable black-box scenario tests without rebuilding SDK state.

SDK shared checks can reproduce SDK bugs. Keep these diagnostics labelled; grow independently authored wire-level assertions, published vectors, and a second implementation before claiming interoperability or certification.

HTTP framework, async integration, body limits and privacy-safe logging are integrator responsibilities. [Reuse the local HTTPS client](../../starters/https/README.md#reuse-the-outgoing-client).

The shared verifier in `gnap-crypto` can be used without constructing a full AS. The analyzer intentionally leaves proof checks `not_tested` until complete request context, trusted key, intended token and explicit clock/replay policies can be supplied safely.

The workbench listens on all IPv4 interfaces for a local HTTP origin. The delegation lab and Biscuit files bind such origins to loopback only.

The [authenticated workbench scenario](../../docs/authenticated-workbench.md) exercises consent, token binding, resource access, rotation and revocation against operator-approved AS/RS pairs with a separately configured client key. It doesn't turn an imported target into an authorized network destination. Third-party self-service probes would additionally need target ownership challenges, immutable operation plans, distributed quotas, audit records without secrets, a reviewed egress policy, and tightly scoped synthetic credentials. The scenario with approved pairs doesn't supply any of those controls.

In the delegation lab, the RS signs its RFC 9767 introspection requests with its own key. The workbench doesn't verify those requests directly or test refusals for a wrong audience or insufficient rights.
