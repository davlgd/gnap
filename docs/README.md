# Documentation

[Read a protected note](../starters/read/README.md#run-your-first-read) in a new Cargo project with the client, authorization server and resource server. Then try [owner consent and token selection](../starters/next/README.md) or [the same read over local HTTPS](../starters/https/README.md).

[Choose a crate by task](../README.md#use-the-libraries) and [add its dependencies](getting-started.md#add-the-libraries-to-your-application). Use the [architecture guide](architecture.md) to see which checks the SDK performs and which decisions your application makes.

## Applications

- [Delegation lab](../apps/delegation-demo/README.md): consent, token management, and identity in one application
- [Biscuit files](../apps/biscuit-files/README.md): a separate client, authorization server, and resource server
- [Biscuit delivery](biscuit-public-delivery.md): deploy the Biscuit example and run its acceptance checks
- [Diagnostic workbench](../apps/conformance-web/README.md): analyze GNAP messages and probe approved servers

The root [README](../README.md#try-the-applications) links to the hosted instances, which are synthetic sandboxes with volatile state, not production services.

## Build an authorization flow

- [Multiple access tokens](multiple-access-tokens.md): request labelled tokens and manage each one on its own
- [Secondary-device interaction](secondary-device-interaction.md): let the owner approve with a code on another device
- [Push finish](push-finish.md): deliver the interaction result from the server to the client
- [Subject assertions](subject-assertions.md): request and verify identity information about the owner

## Protect a resource

- [Resource-server SDK](resource-server-sdk.md): check opaque tokens with introspection and local proof checks
- [Downstream delegation](downstream-delegation.md): exchange a token for a bounded token for another server
- [Biscuit file profile](../crates/gnap-biscuit/README.md): issue, attenuate, and verify structured tokens

## Test an integration

- [Measure a first integration](first-integration.md) and compare the results with the 0.18.0 review
- [Choose an adapter](architecture.md#choose-what-to-copy) for HTTPS calls or durable nonce reservations
- [Review a change](contract-decisions.md) against callers of all twelve crates
- [Upgrade a CLI reader](cli-compatibility.md) while producers and reports span releases
- [Review the profile choices](profile-decisions.md) before extending a support claim
- [Direction inventory](direction-inventory.md) records how far each call reached with TwigBush, SUNET and Biscuit Go
- [Grant and policy comparisons](upstream-comparisons.md) prepare SUNET and Biscuit Go
- [Interoperability matrix](interop.md) lists the comparisons by direction and the gaps that remain
- [Web-Based Redirection](web-redirection.md) compares the C.1 checks in the CLI, Chromium and both local Node.js exchanges
- [JOSE comparison](jose-interop.md) checks signatures and key rotation between Rust and Node.js
- [Authenticated workbench](authenticated-workbench.md): drive a signed lifecycle against an approved server pair
- [Verification](verification.md): run every check and understand what its result establishes
- [Releasing](releasing.md): review and approve a release, verify packages, publish, recover and tag
- [Application-driven development](ecosystem-development.md): turn integration friction into library improvements
- [GNAP and modern OAuth](gnap-and-modern-oauth.md): compare the design of GNAP with modern OAuth extensions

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
