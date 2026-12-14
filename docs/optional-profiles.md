# Optional GNAP mechanisms

Use the [support matrix](support-matrix.md) for what you can run. The SDK and its bundled applications have no identified use case for enabling another option in this review. The table below gives the conditions for each option. It also covers symmetric keys and durable access, which the [audit backlog](gnap-audit/backlog.md#qualify-optional-paths-when-needed) omits.

## Decisions by consumer

A deferred option needs an application that can meet the trust conditions in its row. An exclusion reflects a policy or protocol constraint. A name in the [registry](../crates/gnap-registry/src/generated.rs) establishes only its spelling.

| Option | Current consumer and runtime | Decision and activation condition |
| --- | --- | --- |
| Dynamic client identifiers | The [lab](../apps/delegation-demo/src/lab.rs) registers its `httpsig` sessions by reference outside GNAP. Its `jws` and `jwsd` sessions and external clients send public keys by value. The [response type](../crates/gnap-types/src/message.rs) carries `instance_id`. The AS doesn't issue one. | Defer until a registration client can bind an identifier to the right issuer and key across requests. |
| Native launch | The [interaction model](../crates/gnap-types/src/interact.rs) carries `app`. The browser lab has no native launcher. | Defer until a native client can trust the URI handler, open the exact URI and handle cancellation. |
| RS management tokens | The [RS API](../crates/gnap-as/src/rs.rs) authenticates registered keys. Neither the lab nor the SDK issues a separate RS management credential. | Defer until an RS needs independent provisioning and retirement. [RFC 9767 §3.2](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.2) requires the issued token alongside RS authentication. |
| Certificate keys | The [key model](../crates/gnap-types/src/key.rs) carries `cert` and `cert#S256`. The examples use public JWKs. | Defer until a consumer supplies certificate validation, trusted issuers and a binding from certificate to identity. |
| Mutual TLS | No supplied `mtls` proof adapter. The local HTTPS examples authenticate servers. | Allow when a deployment validates client certificates at a trusted TLS boundary and binds them to requests. A forwarded header alone is insufficient. |
| Symmetric keys | The [type checks](../crates/gnap-types/tests/conformance.rs) refuse an inline secret. No supplied resolver implements shared secrets. | Exclude by value. Defer references until two peers have a secure provisioning and rotation agreement. |
| Bearer access | The [client](../crates/gnap-client/src/session/tokens.rs) supports management with its own key. The lab and file service require proof for reads. | Exclude issuance and resource access in these profiles. A different profile would need explicit approval for possession alone to grant access. |
| Signed JWT access | No bundled application issues or verifies `jwt-signed` for access. The lab uses identity assertions. | Allow when an RS needs local verification and agrees on issuer keys, audience, lifetime and retirement. |
| Encrypted JWT access | No bundled application encrypts or decrypts `jwt-encrypted` access tokens. | Allow when a recipient needs confidential claims and can manage decryption keys and authenticate the issuer. |
| SAML | The message model carries `saml2`. No bundled application validates SAML assertions. | Defer until a relying party supplies federation trust, signature checks and recipient policy. |
| Durable access | The [AS](../crates/gnap-as/src/server/issuance.rs) emits no flags. The examples retire replaced tokens. | Defer until a consumer needs access to survive changes and defines which values remain valid and how to revoke them. |

The `durable` flag concerns continued access across changes. Persistent storage alone doesn't activate it. Macaroon and ZCAP access tokens remain outside the [selected formats](support-matrix.md#token-formats).

## Check the advertised configuration

The [application smoke test](../tools/smoke_ecosystem.py) compares both discovery documents with the delegation lab's configuration. It checks exact fields and ordered arrays for this application. Other GNAP deployments can publish different capabilities and extensions.

On `OPTIONS /gnap`, the [lab](../apps/delegation-demo/src/main.rs) enables `redirect`, `user_code` and `user_code_uri`. It advertises `httpsig`, `jws` and `jwsd` with key rotation disabled. The [AS](../crates/gnap-as/src/server.rs) omits finish methods and subject formats. The lab still exercises [push](push-finish.md) and [identity assertions](subject-assertions.md).

On `GET /.well-known/gnap-as-rs`, the lab publishes its grant, introspection and resource registration endpoints. It advertises only `httpsig` for the RS and no named token format. The [three-process example](../apps/delegation-demo/examples/resource_servers/discovery.rs) has its own narrower client configuration and checks optional registration separately.

The [Biscuit application](../apps/biscuit-files/src/authorization.rs) uses a dedicated token encoder, a configured client key and key rotation. It validates file rights locally with a separate live status check. These settings apply only to the file service.

The [offline tests](../tools/tests/test_smoke_ecosystem.py) vary one capability at a time and check the reason for refusal. They also check that a repeated field can't hide an unsupported proof. Run the [application checks](verification.md#applications) for the live routes. Discovery alone doesn't demonstrate execution.
