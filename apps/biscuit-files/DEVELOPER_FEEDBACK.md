# Biscuit files: developer feedback

This example is an integration exercise, not an independent conformance test. It runs the same SDK on both sides, but splits the AS, RS and client into real HTTP processes and injects failures between them.

## What worked

The token encoder hook is sufficient for this profile: approved rights convert directly to exact resource/action pairs, the selected lifetime becomes Biscuit claims, and a native authority identifier can stay beside the token record. The adapter rejects unresolved client references, unsupported proof methods, missing lifetimes and issuer mismatches. It doesn't infer authorization from the encoded token or mutate the AS store from inside the encoder.

Native revocation is more than a token parser. The RS needs current, authenticated authority state. The example uses the AS's actual token store, an RS-specific signing key and correlated, uncached HTTPS responses. Rotation and revocation tests sign fresh requests to distinguish retired-token rejection from rejection of an already spent request nonce.

Deployment uses an explicit choice between local key files and role-scoped environment material. Both reject mixed or incomplete configuration, including recognized variables belonging to another role. Injected lookup tests verify the boundaries without modifying global process environment or printing keys.

## Open friction

The remaining limits are deliberate: one configured grant-client identity, synthetic shared files, fixed immediate approval, authority-wide revocation, bounded in-memory state. Local tests alone don't establish hosted behavior; the [delivery guide](../../docs/biscuit-public-delivery.md) separates those checks. The [public delivery record](https://github.com/davlgd/gnap/pull/32#issuecomment-5562885907) documents HTTPS acceptance and maintenance for its identified revision. Local attenuation preserves the client's key and isn't RFC 9767 downstream token derivation.

The serial worker can delay other sessions during [key generation](README.md#inspect-the-session).
