# Engineering backlog at 0.2.2

Use the `work` column in the [matrix](matrix.csv) to locate a rule, then inspect its conditions and the actual assertion. Each item below describes a check to retain or extend. The [roadmap](roadmap.md) proposes an order.

## Baseline checks

| Work | Control | Refusal or limit |
| --- | --- | --- |
| FLAG | One flag per token | A duplicate within one token gives `invalid_flag` without issuance. |
| PARAM | A supported explicit signature and digest pair | Missing fields and conflicts fail even on signed input. |
| WAIT | Poll at the deadline. Sign each call and use the exact continuation URI with a fresh token bound to the client key. | With a receipt clock, early POST, PATCH and DELETE send nothing. Check the AS separately below. |

Keep the [0.2.2 checks](README.md#what-changed-since-011) separate from the historical probes. Check error codes structurally. A diagnostic substring cannot establish which error a peer received.

### WAIT on the authorization server

- Check the continuation credential and proof. An unknown grant, a retired token or a token for another purpose must give `invalid_continuation`. Refuse a continuation token at the resource server.
- Require `too_fast` on early authenticated calls even with a wrong reference. Sign a fresh request with the replacement token at the new deadline to isolate the reference check. [The early case fails in 0.2.2](https://github.com/davlgd/gnap/issues/107).
- While pending, withhold access and identity. Check that each new offer rotates the credential and retires its predecessor. Without a new offer, stop calling and verify that further attempts get `invalid_continuation`.
- Send the callback reference once. Check polling and callback responses against the grant state. Distinguish the stable URI used here from the optional per-request URI.

## EVIDENCE · Connect assertions to roles and conditions

Keep each occurrence, profile, role, precondition and assertion with the case ID and source revision. Begin with the [local SDK cases](../../conformance/README.md#local-sdk-assertions). Make results safe to share and independently checkable. Keep historical discovery observations unchanged.

Record local runs, CI, hosted observations and independent exchanges separately. Preserve prior receipts and failures. Require a positive control, an intended refusal and a mutation that fails at the expected assertion. Reject stale, empty or skipped evidence.

## Regression and integration checks

| Work | Depends on | Acceptance check |
| --- | --- | --- |
| **GRANT** | FLAG | Validate the JSON envelope, media type, `no-store`, labels, partial arrays and error shape. Refuse duplicate labels before issuance. |
| **LIFE** | GRANT, WAIT | Exercise approval, replacement, denial and deletion. Check old rights while pending, terminal state and replay after revocation. After approval, replay a spent reference with the current continuation token once the wait ends. Check for [`too_many_attempts`](https://github.com/davlgd/gnap/issues/105) and finalization. |
| **TOKEN** | GRANT | Rotate one sibling without changing rights or another token. Reject swapped management credentials. Record the §6.2 repeat-delete policy. |
| **KEY** | PARAM | Check one public format, `kid`, `alg`, key identity and references. Reject secret material before transport. Apply the [single JWK decision](../support-matrix.md#public-keys-and-management-credentials). |
| **PROOF** | KEY | Verify method, target, digest, token binding, timestamp, nonce and tag. With several signatures, require one candidate to satisfy every check. |
| **ROTATE** | TOKEN, PROOF | Verify both linked signatures and unchanged proof parameters. Reject either missing proof. Check the old state survives a failed write. |
| **RIGHTS** | GRANT | Preserve exact type bytes, mixed rights and opaque references. Deny an unrecognized action, resource or audience. |
| **DISC** | KEY | Exercise client OPTIONS discovery. Validate the exact queried HTTPS endpoint and metadata. Refuse endpoint substitution before a grant request. |
| **REGISTER** | RIGHTS, PROOF | Authenticate the RS with its own key. Test owner isolation, retries, unsupported formats and the unavailable-introspection branch. |
| **FIRST** | DISC, REGISTER | Connect the challenge, reference and grant across distinct origins. Repeat the local journey with separate peers. |

### FIRST · Start with a protected resource

The [local exchange](../../crates/gnap-conformance/tests/rs_first.rs) covers bare and detailed challenges. Repeat with independent peers for [RFC 9635 §9.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-9.1) and [RFC 9767 §3.4](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.4).

1. Register a read right and recover its `resource_reference`.
2. Read without a token and inspect the challenge.
3. Match the entire referrer URI and apply configured trust before contacting the AS.
4. Discover the AS and send the reference with the matching HTTP `Referer` field.
5. Obtain consent, present the token and check that only the requested read succeeds.
6. Revoke the grant and repeat the read with a fresh proof.

Exercise the configured fallback for a bare challenge. Distinguish insufficient rights, absent credentials and unavailable introspection.

## Qualify the two profiles and the RS

| Work | Depends on | Acceptance check |
| --- | --- | --- |
| **CLIENT** | KEY | Bind a registered instance to its key. Ignore or refuse unknown class hints. Show that display claims cannot override registration or supply identity. |
| **IDENTITY** | CLIENT | Separate two owners, two clients and two issuers. Withhold unapproved claims. Refuse mismatched subjects, audience, issuer, nonce and expired assertions. |
| **WEB** | LIFE, IDENTITY, PROOF | Run C.1 approval and denial in a browser. Refuse stale, mixed-session, altered-hash and repeated callbacks before continuation. |
| **PUSH** | WEB | Test a separately provisioned callback receiver. Preserve destination restrictions. Verify malformed callbacks, uncertain delivery, expiry and replay. |
| **DEVICE** | PUSH, IDENTITY | Exercise both C.2 starts, independent sessions, allow and deny, expiry and attempt limits. Combine each start with push and consented identity. |
| **METADATA** | DISC | Compare client and RS discovery for the same AS. Require configured endpoints and omit disabled capabilities. |
| **RS** | METADATA, TOKEN, RIGHTS | Check inactive responses, issuer, key binding, rights, expiry and replay. Refuse a valid signature for the wrong RS. Separate AS-only credentials. |
| **DERIVE** | RS, LIFE | Authenticate RS1 as client, verify parent eligibility and authorize RS2 with the child. Test parent retirement, wrong RS and excessive rights. |

Run these cases with a second implementation for each role you intend to call interoperable. Record each side's version, enabled features and trust assumptions. A separate process using the same SDK tests deployment boundaries only.

## Qualify optional paths when needed

| Work | Trigger | Acceptance check |
| --- | --- | --- |
| **JOSE** | Existing `jws` and `jwsd` profiles | Cross-check independent fixtures, protected headers, exact URI, payload, token hash and replay. Verify both rotation proofs. |
| **NATIVE** | Application launch consumer | Open the exact unique URI with no secrets or added parameters. Test absent handlers and cancellation. |
| **REG** | New parameters or methods | Check registered names, JSON type, array members and object schema. Keep generated files under their existing generators. |

Revisit dynamic instance issuance under CLIENT, certificates and mTLS under KEY, bearer or JWT access tokens under TOKEN, and RS management credentials under RS when a consumer needs them. Keep SAML under IDENTITY. Each option activates its own conditions.

Multi-hop delegation, persistent registration and broader Biscuit profiles need a product decision. The [one-hop design](../downstream-delegation.md) already distinguishes downstream issuance from local attenuation. Treat the hop limit and 60-second lifetime as project choices.
