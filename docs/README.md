# Documentation

## Try GNAP

[Read a protected note](../starters/read/README.md#run-your-first-read) in a new Cargo project. The client obtains a grant, the resource server refuses a write and the note stays unchanged. Then try [owner consent and token selection](../starters/next/README.md) or [repeat the read over local HTTPS](../starters/https/README.md).

To start in a browser, [run the delegation lab](getting-started.md#run-an-http-application). See [GNAP and modern OAuth](gnap-and-modern-oauth.md) for a comparison of the two approaches.

## Build a role

[Choose a crate](../README.md#use-the-libraries) and [add the dependencies](getting-started.md#add-the-libraries-to-your-application) for your role. The [architecture guide](architecture.md) explains which checks the SDK performs and which decisions your application makes. [Build the API reference](../README.md#build-the-api-reference) to explore the modules locally.

Already using the SDK? Check the [upgrade guide](upgrading.md) and [CLI report format](cli-compatibility.md) before changing versions. For project checks and release work, see [Maintain the SDK](#maintain-the-sdk).

## Applications

| Application | What to try |
| --- | --- |
| [Delegation lab](../apps/delegation-demo/README.md) | Approve a grant, change its rights and check a retired token |
| [Biscuit files](../apps/biscuit-files/README.md) | Restrict a token and use it with a separate file server |
| [Diagnostic workbench](../apps/conformance-web/README.md) | Inspect a message or probe a server with permission |

The [hosted applications](../README.md#try-the-applications) use synthetic data and lose state on restart. Never submit personal data or production credentials.

## Build an authorization flow

Select [multiple access tokens](multiple-access-tokens.md) by label. [Check the management offer](token-management.md) before rotating or revoking a token.

Use a [second device](secondary-device-interaction.md) to approve with a code or [push finish](push-finish.md) to send the result directly to the client.

For identity information, [request a subject assertion](subject-assertions.md) and check its issuer, audience and session binding.

## Protect a resource

Check an opaque token through [authenticated introspection](resource-server-sdk.md). To reach a second service, [derive a token](downstream-delegation.md) bound to the first service's key and limited to the parent's remaining lifetime.

The [Biscuit file profile](../crates/gnap-biscuit/README.md) lets a client add restrictions locally. Follow [Biscuit delivery](biscuit-public-delivery.md) to deploy the three roles and check their behavior.

## Test an integration

[Measure a first integration](first-integration.md) or [choose an adapter](architecture.md#choose-what-to-copy) for HTTPS calls and durable nonce reservations. Use the [authenticated workbench](authenticated-workbench.md) for a signed run against an approved pair of servers.

### Compare implementations

The [interoperability matrix](interop.md) lists each direction and the gaps that remain. Try [Web-Based Redirection](web-redirection.md) in the CLI and Chromium.

Compare [JOSE signatures and key rotation](jose-interop.md) between Rust and Node.js. Then see what an [outside signer and verifier](jose-interop.md#what-outside-implementations-verified) checked.

See [which exchanges have an outside peer](profile-decisions.md#which-exchanges-have-an-outside-peer) and [what still needs a person](profile-decisions.md#what-the-examples-can-tell-you). The [direction inventory](direction-inventory.md) covers the six baseline comparisons.

The [grant trials](grant-exchanges.md) with gnap.net and iya-sts simulated consent when they reached it. In the [introspection trials](resource-exchanges.md), Files returned 503 even when iya-sts reported an active token.

## Maintain the SDK

[Run the checks](verification.md) and [review a change](contract-decisions.md) against callers of all twelve crates. Use the [profile decisions](profile-decisions.md) before extending a support claim.

[Application-driven development](ecosystem-development.md) shows how to turn integration problems into library improvements. The [release guide](releasing.md) covers package verification, publication and recovery.

## Support and evidence

The [0.2.2 GNAP audit](gnap-audit/README.md) maps RFC requirements to roles, engineering tasks and proposed releases.

The [support matrix](support-matrix.md) lists each capability with its state and limits. See the [proposed compatibility policy](compatibility.md) when planning an SDK upgrade.

Use the [operational controls](operational-controls.md) to review disclosure, retention, owners and deployment checks. The [evidence ledger](../conformance/README.md) keeps the RFC source text and maps reviewed observations to it. Its [report](../conformance/REPORT.md) describes the scope of that evidence.

Read [optional mechanisms](optional-profiles.md) to decide when to consider mTLS, JWT access tokens or SAML. The guide lists the trust conditions for each option and checks the capabilities the lab advertises.

## Dated records

These records describe what was observed at one revision and date. They stay unchanged where they were published, and they don't guarantee that a hosted deployment still behaves the same way, or that another implementation interoperates with it.

- [5 September 2026 validation](validation-2026-09-05.md): first checks of the applications
- [6 September 2026 validation](validation-2026-09-06.md): hosted delegation and diagnostics
- [Discovery network smoke](../apps/conformance-web/LIVE_SMOKE.md): a local workbench calling the hosted server
- [Authenticated workbench delivery](https://github.com/davlgd/gnap/pull/31#issuecomment-5562455692): hosted approval and denial
- [Biscuit public delivery](https://github.com/davlgd/gnap/pull/32#issuecomment-5562885907): HTTPS acceptance and maintenance
