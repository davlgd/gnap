# Multiple access tokens in one grant

GNAP lets a client request several access tokens in one grant, each under a unique label. The authorization server can approve a subset, and each issued token keeps its requested label. A token that isn't approved is left out, never merged into the rights of another token. See RFC 9635 [§2.1.2](https://www.rfc-editor.org/rfc/rfc9635.html#section-2.1.2) and [§3.2.2](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.2.2).

## Add a second right to your first read

Work in [a separate `first-read` project](../starters/read/README.md#make-a-copy-to-edit) outside the repository. Keep `starters/read` unchanged.

Run the example once and keep its lockfile. The manifest already enables the client, the authorization server (AS) and the resource server that protects the note.

Ask for two tokens in either order. Label the one for `files:read` as `view` and the one for `files:write` as `edit`. The policy checks both pairs before it approves either right. Only the server sets `allow_edit`.

Append this block to `src/tests.rs`. It reuses the first read's `right` helper and 60-second lifetime.

```rust
use gnap::server::TokenApproval;

struct Notes {
    allow_edit: bool,
}

impl Policy for Notes {
    fn evaluate(&self, req: &GrantRequest) -> Decision {
        let Some(batch) = &req.access_token else {
            return Decision::Deny(ErrorCode::RequestDenied);
        };
        let asks = |label: &str, name: &str| {
            batch
                .tokens
                .iter()
                .any(|t| t.label.as_deref() == Some(label) && t.access == [right(name)])
        };
        if batch.tokens.len() != 2 || !asks("view", READ) || !asks("edit", WRITE) {
            return Decision::Deny(ErrorCode::RequestDenied);
        }

        let approve = |label: &str, name: &str| TokenApproval {
            requested_label: Some(label.into()),
            access: vec![right(name)],
        };
        let mut tokens = vec![approve("view", READ)];
        if self.allow_edit {
            tokens.push(approve("edit", WRITE));
        }
        Decision::ApproveTokens {
            tokens,
            subject: None,
        }
    }

    fn token_lifetime(&self, _: &GrantRequest) -> Option<NonZeroU64> {
        NonZeroU64::new(LIFETIME)
    }
}
```

Append the entire [file with the helper and three tests](../compatibility/read_approval.rs) to `src/tests.rs`. Run `cargo test --locked guide_approval` in your `first-read` copy. Look for `3 passed` and `0 failed`. The original program stays unchanged.

| Server choice | What to check in the tests |
| --- | --- |
| Read only | The response array contains only `view`. The client skips the PUT and reads `original`. |
| Read and write | The PUT returns 204 with active introspection. Revoke `edit` and read back `42` with `view`. |
| Incorrect pair or count | The AS refuses the grant with `request_denied`. The client has no usable token. |

With only `view` in the session, `usable_token(None, now)` can select it even when you intend to write. Use `session.usable_token(Some("edit"), now)` and skip the PUT if that returns `None`.

Check the token's rights and pass the same label to `signer_for`. That method can still find the signer after the token expires.

The session stops selecting a token once `revoke_token` receives an empty HTTP 204. If the reply is lost, the call fails. The session can still select the token until it expires, even if the AS has already revoked it.

To check the resource server, the tests keep synthetic copies and sign fresh requests. Revoke `edit` first and PUT returns 403 while GET still reads `42`. On a fresh grant, revoke `view` first and GET returns 403 while PUT still works.

This exercise uses a fixed server choice. For [owner consent](../starters/next/README.md#bind-the-decision-to-one-grant), return `RequireInteraction` first. After interaction, check the request again and apply only the decision for that grant. A refusal denies the grant.

## Select tokens in the server policy

`Decision::ApproveTokens` selects requested slots explicitly. Each `TokenApproval` contains the exact requested label and the rights approved for that token alone. For an unlabelled singleton, `requested_label` is `None`. Labels are opaque strings, never normalized.

For example, a policy can approve a `reports` token without approving the `documents` token in the same request. It returns one `TokenApproval` for `reports`. The response is still an array, because the request was an array; the issued token keeps the `reports` label. Selection order doesn't matter: this AS emits tokens in request order. Consumers must correlate by label.

The selection must contain between 1 and 64 tokens, with unique labels drawn from the request. This is a bound on this SDK's policy output, not a GNAP limit on request arrays. Invalid policy output produces a non-GNAP server failure without issuing tokens. To refuse the grant or request consent, return `Deny` or `RequireInteraction`; there is no per-label pending state.

`Decision::Approve` is a shorthand for a request of one token, or of none, and the server refuses it as a configuration fault when the request holds several. A policy serving several resources uses `ApproveTokens`, which makes the selection and the rights explicit.

## Publish and manage the tokens

For an actual batch, the AS prepares every candidate value, management handle and management credential, plus one continuation credential when the policy keeps the grant open, before invoking an encoder. It checks collisions between siblings and with the previous grant's credentials. Encoded values and native identifiers must also be distinct. The store checks collisions with other grants at publication.

All selected tokens are published through one grant creation or compare-and-exchange. An encoder failure on the second token doesn't publish the first. A failed reapproval leaves the previous tokens and continuation unchanged. This doesn't make arbitrary external side effects of a custom encoder transactional; the encoder mustn't publish authority independently.

Each token has its own management endpoint and credential. Rotation or deletion of one token doesn't renew or revoke its siblings. A successful PATCH reapproval replaces the whole previous token set in this implementation. Deleting the grant revokes all its tokens. These operations retain the [atomic storage contract](../crates/gnap-as/src/storage.rs).

The [downstream derivation profile](downstream-delegation.md) tracks an exact parent token, not just its grant. Revoking a sibling leaves a parent's derived token intact. Removing or replacing the parent cascades to its derived token; a stale compare-and-exchange can't restore it.

## The delegation lab's two-token flow

The [delegation lab](../apps/delegation-demo/README.md) offers a single-token flow and a two-token flow. Its resource-server roles run in one process, and each authenticates its introspection requests with its own key:

| Token | Resource-server role | Key proving the resource request |
| --- | --- | --- |
| `documents` | RS1: document reads and the operation that obtains downstream metadata | Original client key |
| `reports` | RS3: the synthetic reports summary | Original client key |
| Derived metadata token, without a label | RS2: archive metadata only | RS1's own key |

Consent can approve both requested tokens or only `reports`. The browser keeps its multiple-token mode even when only one token is held. Actions select by label and fail locally when that token is missing; they never fall back to a sibling. A PATCH is compared against each live token with the same label, not the union of all the grant's rights. Requesting a previously omitted slot therefore requires fresh consent. These are decisions of the lab's policy.

## Client session rules

The client session retains the requested labels and rejects unknown or contradictory response labels. It accepts partial and reordered responses. Management by label selects a held token; omitting the label is allowed only when exactly one token is held, labelled or not.

During rotation the session preserves an omitted label and compares flags as an unordered set. It refuses to reuse the previous resource token's value. As RFC 9635 §6.1 requires, it also refuses a value equal to the credential used for this management call.

Both key fields must be absent or both must contain the same explicit representation. A matching `kid` can't identify a key on its own. Different keys can share that identifier.

The session can't equate an implicit client key with an explicit one or resolve two key references. An external resolver might recognize the same key across representations. The stricter comparison is a limitation of this session.

All tokens in a selected batch use the requesting client's key and the common lifetime returned by the policy. This path doesn't issue bearer or durable tokens, select different keys for individual tokens, or infer resource-server audiences from labels. The deployment still has to authorize each token's rights and enforce its intended audience.

## Evidence

The socket-based [lab tests](../apps/delegation-demo/src/multiple_tests.rs) exercise the real client, AS, RS roles and browser worker. They cover full and partial approval, cross-audience refusals, sibling management, derivation cascades, consent after expansion and grant revocation. The browser's retired token is stored together with its label so its check addresses the intended RS; an audience refusal at another RS would not demonstrate retirement.

The signed authorization-server tests cover selection, partial approval, singleton cardinality, credential and native-identifier collisions, encoder failure, targeted token management, reapproval and exact-parent derivation cascades. They're local protocol tests. The lab adds HTTP execution with co-located roles, which proves neither interoperability with another implementation, nor a deployment where the resource servers run separately.
