# Proposed GNAP releases after 0.2.2

The [audit](README.md) records the baseline. The [backlog](backlog.md) gives the checks for each work item. Treat the versions below as proposals.

Run FLAG, PARAM, WAIT, GRANT, LIFE, TOKEN, KEY, PROOF, ROTATE, RIGHTS and DISC for every release. Two continuation checks described below fail at the 0.2.2 baseline.

## 0.3.0 · Web-Based Redirection

Correct both AS responses before the release check. WAIT requires [`too_fast` during the announced wait](https://github.com/davlgd/gnap/issues/107), even with a wrong reference. LIFE requires [`too_many_attempts` after approval](https://github.com/davlgd/gnap/issues/105) when a client reuses a reference with the current credential after the wait.

Publish a [C.1 checklist](README.md#appendix-c-checklist) by role. Record the client subset and the [single JWK interpretation](../support-matrix.md#public-keys-and-management-credentials) next to the results.

1. Make the six local SDK cases reproducible by a reviewer from their recorded revision.
2. Exercise CLIENT, IDENTITY and WEB with a browser, including consent and denial.
3. Add a dedicated C.1 scenario to the CLI with a machine-readable report.
4. Compare the observed messages and identity with an independent implementation.

**Release check** — Bind the returned identity to the correct interaction. Exercise denial, mixed sessions, an altered hash, a wrong nonce, expiry and replay. Keep the profile open wherever an independent result is missing. Qualify token key rotation separately.

## 0.4.0 · Secondary Device

**Goal** — Qualify both code entry modes and direct completion.

Complete DEVICE and PUSH. Run the existing polling route separately. Introduce a receiver on a pre-approved origin and test delivery loss without weakening destination checks. The combined identity case uses the finish nonce required by this project's assertion profile.

**Release check** — Two isolated sessions complete approval and denial for each start. The callback binds to the right session once. Expired codes and unknown callbacks disclose no grant details. Record whether tests use simulated sessions, browsers or physical devices.

## 0.5.0 · Resource server connections

**Goal** — A separately operated RS can use the GNAP endpoints with its own key and explicit AS trust.

Complete METADATA, RS and DERIVE. Revisit REGISTER under a second RS identity. Split the AS, RS1 and RS2 into independent processes. Check identity, access and expiry across those boundaries.

Repeat FIRST with separate peers, from the initial challenge to the refused read after revocation.

**Release check** — An AS credential never authorizes a resource read. An active introspection result alone cannot grant access. Each downstream token is bound to the correct RS key, audience and parent lifecycle. Publish the exact RFC 9767 cases that ran.

## 0.6.0 · Broader interoperability and extensions

**Goal** — Repeat the earlier tests with independent peers and qualify optional methods in actual use.

Prioritize JOSE for the existing SDK. Select NATIVE or additional token and key formats only with a documented consumer. Use REG for new definitions. Track Biscuit's file policy and attenuation separately from opaque-token introspection.

**Release check** — Publish a role-by-role compatibility table with peer revisions, configurations, discrepancies and unsupported features. Keep a profile open if the necessary peer is unavailable.

## 1.0.0 · Stable APIs and reproducible claims

Freeze the public API when the selected profiles have stable integration examples and migration guidance. Check these criteria first.

- Every applicable obligation has a reviewed, reproducible result or a documented integration contract.
- Every recommendation has an outcome or a reason for divergence.
- Every excluded feature has an explicit condition and a consistent discovery response.
- Evidence identifies the revision, environment, assertions and limitations of each exchange.
- Independent results distinguish between AS, client and RS implementations.

Report the remaining conditions by profile and role. Keep deployment readiness separate. Real owner authentication, durable storage, restart recovery, TLS operations and key custody need deployment evidence of their own.
