# Plan an SDK upgrade

This proposal covers SDK releases from [0.10](https://github.com/davlgd/gnap/milestone/7) through [0.24](https://github.com/davlgd/gnap/milestone/21). Keep all GNAP dependencies on the same release. Read the [0.24 review](releasing.md#evidence-for-the-0240-decision) and [migration notes](../CHANGELOG.md) before changing a requirement.

## What a compatible upgrade preserves

For [the upgrade from 0.23.0](contract-decisions.md#upgrade-from-0230), review how your client handles a success response without a grant outcome. Check whether each reader you plan to deploy can read the requests, reports and grant checkpoints your application has saved.

Within one 0.x minor, expect patches to preserve the contracts below. The maintainer decides which guarantees to adopt for 1.0.

Review the [decisions for each crate](contract-decisions.md), [public declarations](releasing.md#compare-the-sdk) and [downstream examples](architecture.md#external-adapters) together. The examples exercise a sample of the interface. Check the [report reader](cli-compatibility.md) and [nine profile choices](profile-decisions.md) separately.

| Crate | Contract to preserve | What the application chooses |
| --- | --- | --- |
| `gnap` | [Feature names and module paths](../crates/gnap/README.md), including the minimal facade and `full` | Which roles to enable |
| `gnap-registry` | Wire names, unknown strings and existing exhaustive matches | How to handle an unknown value |
| `gnap-types` | Public message types, extension data and [JSON forms](support-matrix.md#rust-and-json-compatibility) | Which rights to request |
| `gnap-core` | Grant transitions, wait arithmetic, response constraints and [checkpoint methods](architecture.md#store-recovery) | Time source, storage budget and migration of version 1 records |
| `gnap-crypto` | Public signing and verification interfaces for supported methods | Key custody and method policy |
| `gnap-client` | Session steps, token selection, continuation timing and the blocking transport contract | Transport and callback handling |
| `gnap-as` | Policy and storage traits, revision checks and grant outcomes | Owner identity and durable transactions |
| `gnap-rs` | Authorization results, including denial versus unavailability | Audience and resource policy |
| `gnap-subject` | Assertion interfaces and their typed outcomes | Trusted issuers and disclosure |
| `gnap-biscuit` | File policy decisions and the live status interface | File rights and authority availability |
| `gnap-net` | The public address predicate and its input type | Destination policy and transport |
| `gnap-conformance` | Public library types, commands and [report semantics](verification.md#installed-cli-and-automation) | Which profiles to require |

Use the direct crate or its re-export at the same resolved version. The four shared modules need no role feature. A role module requires its feature, which another dependent can enable. A transitive crate alone does not expose a facade module.

Keep public paths, constructors, fields, exhaustive variants, trait implementations, bounds and associated types usable by existing callers. Treat a dependency type in a public signature as part of that signature. For example, changing the major version of an exposed `serde_json::Value` can force callers to convert their data. Preserve [`Send` and `Sync` on owned grant requests and responses](../crates/gnap-types/tests/compatibility.rs).

Match errors by typed variant or protocol code. Keep a fallback for non-exhaustive types. Human diagnostics, debug formatting, example configuration and internal test fixtures can change. Use the documented JSON representation for interchange. Field order, whitespace and in-memory layout carry no compatibility promise.

For automation, preserve documented options, exit meanings, required JSON fields, finding IDs and their meaning within a report schema. Downstream readers should accept additional fields. Review new findings against your expected set before accepting a result. A renamed ID requires a new schema and a reader migration. A change to the default schema also needs a breaking release.

## Decide how to ship a change

| Change | Release decision | Downstream action |
| --- | --- | --- |
| Add a helper in a new module without changing existing calls | Compatible after consumer checks | Existing calls keep compiling |
| Replace a constructor | Document and deprecate the old path, keeping it through the compatible series | Adopt the replacement before removal |
| Raise the SDK compiler floor from Rust 1.95 | Announce the change for a breaking release | Upgrade the compiler first or stay on the earlier series |
| Add a variant to an exhaustive registry enum | Reserve the promotion for a breaking release | Update matches and compare stored values by wire name |
| Require an extra bound on a transport error | Ship a separate opt-in adapter or wait for a breaking release | Update the error type before adopting the tighter bound |
| Rename a CLI finding | Keep the existing schema and IDs by default, or make the new schema a breaking release | Support both schemas before switching producers |

For a breaking change, release a new minor before 1.0 and a new major thereafter. List affected callers, old and new behavior, the replacement and the supported migration in the changelog.

Rehearse the transition from the preceding published version. Older [upgrade fixtures](upgrading.md#rehearse-the-upgrade) cover selected examples only. Record any change to accepted input or outcomes, even if the Rust signatures stay the same.

## Decide which claims the evidence supports

The [0.9 audit](https://github.com/davlgd/gnap/issues/208) carries forward the [six earlier reviews](releasing.md#evidence-for-the-090-decision). Keep the client and AS interaction results, resource server examples, local peer matrix, RFC review, operational checks and consumer results separate. Recheck each on the integrated revision.

| Scope | Required for these SDK releases | Evidence needed to extend the claim |
| --- | --- | --- |
| Client and AS | Local C.1 and C.2 decisions, browser approval and denial, project peers | The [gnap.net trials](grant-exchanges.md) used simulated consent. Check human consent and confirm push delivery to a separately operated receiver. |
| Resource server | Local Files and Metadata processes and the Node.js Files comparison | The [Files trials](resource-exchanges.md) reached registration with gnap.net and child issuance with iya-sts. Use the child at Metadata and repeat the read after retiring the parent. |
| JOSE | Both local signer and verifier directions | The [outside verifier](jose-interop.md#rust-signs-for-the-outside-verifier) accepted linked rotations. Have an outside AS rotate the key, then use its replacement token at a resource. |
| Biscuit | Local file decisions, restriction and retirement | [Biscuit Go](biscuit-comparison.md) verified Rust tokens. Have a separate file service check a signed read and live status before and after retirement. |
| Deployment | Document the integration contracts and limits of each example | Operator evidence for identity, persistence, recovery and transport |

Use the [exchange results](profile-decisions.md#which-exchanges-have-an-outside-peer) to check which parts of the last column a local trial covered. Check the direction, the peer and the final operation before extending a claim.

Hold the release if required evidence is missing or contradicts a supported behavior. Keep each unavailable [external comparison](interop.md#third-party-coverage) open. It limits the corresponding interoperability claim. If the maintainer makes that comparison mandatory, its absence also holds the release.

The [optional profiles](optional-profiles.md) retain their activation conditions. Exclude native launch, new credential formats and production deployment from the release claims unless a consumer supplies the corresponding evidence. The [0.11 review](https://github.com/davlgd/gnap/issues/236) records remaining decisions on adapter guarantees, migration support, required peers and deployment scope before any 1.0 proposal.
