# Choose another GNAP implementation

Start with the operation you want to test. A client that builds a request, a server that handles it and a reader that checks a saved response answer different questions. Keep the [six earlier comparisons](direction-inventory.md) as a baseline.

The [results by direction](profile-decisions.md#which-exchanges-have-an-outside-peer) show which questions are still open. For a saved reply, see the [Open Payments example](token-management.md#compare-an-open-payments-reply).

## Pick the direction

We reviewed public code on 27 December 2026 and updated these choices after local trials. For your own comparison, agree on the inputs and expected results before you [run the plan](interop.md#third-party-coverage).

| Operation | First choice | Another route to try |
| --- | --- | --- |
| Rust client requests a grant | gnap.net for direct issuance or simulated consent | iya-sts for direct issuance |
| Rust client starts C.1 or C.2 | gnap.net for redirect and both code starts | iya-sts once the owner can sign in |
| Another client requests a Rust grant | [gnap.net](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.Client/GnapClient.cs#L145-L155) for a pending grant | [SUNET JS](https://github.com/SUNET/gnap-client-js/tree/4edb950718d09f7a4825e4e0f5cde8109180bd49) for redirect |
| Rust AS sends a push | [gnap.net callback reader](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.Client/Interaction/GnapInteraction.cs#L85-L110) with a test listener | [Node.js](https://github.com/rcbj/gnap-caep-risc-nodejs/blob/0a839066c3b6c4bbac3cfb7dc26db5311a00aca9/packages/gnap-caep-risc-nodejs/src/client.ts#L290-L303) and [Go](https://github.com/rcbj/gnap-caep-risc-go/blob/4b650ec3bee2993fb5d83a22397c7e495993a6bd/client.go#L331-L350) helpers |
| Rust resource server checks a token | gnap.net with a registered resource | iya-sts to compare active replies |
| Another resource server calls Rust | [gnap.net](https://github.com/mszkb/gnap.net/tree/8d5e9ee113df625067434a7cc3d389bf12a3eb35) as the caller | Search for another caller of all three operations |
| Rust requests registration or derivation | gnap.net for registration, [iya-sts](resource-exchanges.md#check-the-other-routes) for child issuance | [auth-framework](https://github.com/ciresnave/auth-framework/blob/2bb29a3d4954a7535f64eaf7299c9c0f8790400c/src/protocols/gnap.rs#L7460-L7479) for derivation |
| Rust verifies a JOSE rotation | [id-proto-debugger](https://github.com/rcbj/id-proto-debugger/blob/9e8663ef388ac5a158f59d078e15f1c10e6a1cdf/client/src/gnap_client.js#L904-L958) for signed requests | [iya-sts test client](https://github.com/rcbj/iya-sts/blob/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0/tests/protocol/gnap_client.js#L441-L531) from the same owner |
| Rust signs a JOSE rotation | [iya-sts](https://github.com/rcbj/iya-sts/blob/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0/gnap/gnap_proof.ts#L1276-L1348) | [auth-framework](https://github.com/ciresnave/auth-framework/blob/2bb29a3d4954a7535f64eaf7299c9c0f8790400c/src/protocols/gnap_jws.rs#L363-L451) for a second verifier |
| Another implementation reads a Rust Biscuit | Biscuit Go | [Biscuit Java](https://github.com/eclipse-biscuit/biscuit-java/blob/13f8577a16c16066de1fefc85e8be81d1dfb0120/biscuit-core/src/main/java/org/eclipse/biscuit/token/Biscuit.java#L223-L245) for a byte comparison |

In the [grant trials](grant-exchanges.md), we simulated approval and refusal with gnap.net in both directions. With iya-sts, direct issuance worked. All six interactive grants stopped at sign-in with HTTP 400 before consent.

In the [resource trials](resource-exchanges.md), Files returned 200 for a read with a live token from gnap.net and 403 after revocation. With iya-sts, [three reads](resource-exchanges.md#when-an-active-reply-isnt-enough) returned 503 even though introspection reported an active token.

The [JOSE rotation trials](jose-interop.md#what-outside-implementations-verified) used both first choices. The Rust server issued a replacement token. In the other direction, the iya-sts module verified Rust proofs without updating a grant.

To test [push](https://www.rfc-editor.org/rfc/rfc9635.html#section-4.2.2), record who receives the HTTP POST and who checks the interaction hash. With gnap.net, supply the listener yourself. The [pending grant](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.Client/GnapPendingGrant.cs#L72-L90) checks the callback before sending the continuation.

The [gnap.net resource client](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.AspNetCore/ResourceServer/GnapAsRsClient.cs#L61-L150) offers discovery, introspection and registration. Among the projects we reviewed, we found no other resource client that offers all three calls.

Compare the Open Payments profile separately. Pair the [Rafiki token writer](https://github.com/interledger/rafiki/blob/414ae41fd8cddcd040730ddf3bd12eeae221edbb/packages/auth/src/accessToken/model.ts#L37-L48) with a [reader that accepts both management forms](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/tests/Gnap.Core.Tests/InteropRegressionTests.cs#L14-L54). Use [saved templates](template-imports.md) to check a message shape without claiming an authenticated exchange.

## Check the relevant code

The links pin the source, license and recent work on the selected module. Look at the module history before treating a merge, tag or automated dependency update as progress on GNAP.

| Project and revision | License | Relevant source history |
| --- | --- | --- |
| [TwigBush/TwigBush ddbf6323](https://github.com/TwigBush/TwigBush/tree/ddbf6323ed1663527bbc413406b7d6ba495a9108) | [Apache-2.0](https://github.com/TwigBush/TwigBush/blob/ddbf6323ed1663527bbc413406b7d6ba495a9108/LICENSE) | [2025-11-13 router](https://github.com/TwigBush/TwigBush/commit/ddbf6323ed1663527bbc413406b7d6ba495a9108) |
| [SUNET/sunet-auth-server f5ced9ad](https://github.com/SUNET/sunet-auth-server/tree/f5ced9adde1de68af06b08f454bc61e2173c1875) | [BSD-2-Clause](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/LICENSE) | [2026-12-11 GNAP model](https://github.com/SUNET/sunet-auth-server/commit/2550bc88130137356c99a2faf943911a0965aeac) |
| [eclipse-biscuit/biscuit-go v2.2.2 8c959b91](https://github.com/eclipse-biscuit/biscuit-go/tree/8c959b915620ec55e672fdf90bd769c874e70257) | [Apache-2.0](https://github.com/eclipse-biscuit/biscuit-go/blob/8c959b915620ec55e672fdf90bd769c874e70257/LICENSE) | [2026-12-15 library change](https://github.com/eclipse-biscuit/biscuit-go/commit/6dfe5c02a3f46d9d25b4010f1c1b683446d9f8b5) |
| [ciresnave/auth-framework 2bb29a3d](https://github.com/ciresnave/auth-framework/tree/2bb29a3d4954a7535f64eaf7299c9c0f8790400c) | [MIT or Apache-2.0](https://github.com/ciresnave/auth-framework/blob/2bb29a3d4954a7535f64eaf7299c9c0f8790400c/Cargo.toml#L57-L61) | [2026-12-25 multiple tokens](https://github.com/ciresnave/auth-framework/commit/54796de672e92cfc770dcc6003e45b4cbc62dd28) |
| [interledger/rafiki 414ae41f](https://github.com/interledger/rafiki/tree/414ae41fd8cddcd040730ddf3bd12eeae221edbb) | [Apache-2.0](https://github.com/interledger/rafiki/blob/414ae41fd8cddcd040730ddf3bd12eeae221edbb/LICENSE) | [2026-04-13 grant code](https://github.com/interledger/rafiki/commit/faa9dc7854eccb1f0303b8c4c8161dd698dbdaa3) |
| [rcbj/iya-sts 95e31cfd](https://github.com/rcbj/iya-sts/tree/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0) | [BUSL-1.1](https://github.com/rcbj/iya-sts/blob/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0/LICENSE.md) | [2026-12-19 GNAP code](https://github.com/rcbj/iya-sts/commit/82eec4a51b296d7a1c0b8104ad2684f3a86c91a7) |
| [mszkb/gnap.net 8d5e9ee1](https://github.com/mszkb/gnap.net/tree/8d5e9ee113df625067434a7cc3d389bf12a3eb35) | [MIT](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/LICENSE) | 2026-10-03 [client](https://github.com/mszkb/gnap.net/commit/9b4e32b86b637a33d0a9596b86e3125db72b4897), [introspection and registration](https://github.com/mszkb/gnap.net/commit/9bdd5d346bc95f914fdeead505505a7b2904106b) |
| [rcbj/id-proto-debugger 9e8663ef](https://github.com/rcbj/id-proto-debugger/tree/9e8663ef388ac5a158f59d078e15f1c10e6a1cdf) | [MIT](https://github.com/rcbj/id-proto-debugger/blob/9e8663ef388ac5a158f59d078e15f1c10e6a1cdf/LICENSE.md) | [2026-12-12 GNAP client module](https://github.com/rcbj/id-proto-debugger/commit/e0765197dad65be698c964b134dc8ddbc94b03a6) |
| [SUNET/gnap-client-js 4edb9507](https://github.com/SUNET/gnap-client-js/tree/4edb950718d09f7a4825e4e0f5cde8109180bd49) | [Two-clause BSD text](https://github.com/SUNET/gnap-client-js/blob/4edb950718d09f7a4825e4e0f5cde8109180bd49/LICENSE) | [2026-12-02 grant client](https://github.com/SUNET/gnap-client-js/commit/1ec9e6a5ab68300d8966eb6989d491fb921903ac) |
| [rcbj/gnap-caep-risc-nodejs 0a839066](https://github.com/rcbj/gnap-caep-risc-nodejs/tree/0a839066c3b6c4bbac3cfb7dc26db5311a00aca9) | [MIT](https://github.com/rcbj/gnap-caep-risc-nodejs/blob/0a839066c3b6c4bbac3cfb7dc26db5311a00aca9/LICENSE) | [2026-11-30 client](https://github.com/rcbj/gnap-caep-risc-nodejs/commit/20cff8e21e6c13867dbeb322de8a7751869ebb7d) |
| [rcbj/gnap-caep-risc-go 4b650ec3](https://github.com/rcbj/gnap-caep-risc-go/tree/4b650ec3bee2993fb5d83a22397c7e495993a6bd) | [MIT](https://github.com/rcbj/gnap-caep-risc-go/blob/4b650ec3bee2993fb5d83a22397c7e495993a6bd/LICENSE) | [2026-11-30 client](https://github.com/rcbj/gnap-caep-risc-go/commit/8ec57bb178b9b1a343164713013c970f96577c1e) |
| [eclipse-biscuit/biscuit-java 13f8577a](https://github.com/eclipse-biscuit/biscuit-java/tree/13f8577a16c16066de1fefc85e8be81d1dfb0120) | [Apache-2.0](https://github.com/eclipse-biscuit/biscuit-java/blob/13f8577a16c16066de1fefc85e8be81d1dfb0120/LICENSE) | [2026-11-21 authorizer](https://github.com/eclipse-biscuit/biscuit-java/commit/0db9816e617b7178c74409587fa06b7aa778ff10) |

Rafiki's [December dependency update](https://github.com/interledger/rafiki/commit/414ae41fd8cddcd040730ddf3bd12eeae221edbb) came from a bot. Its [token mapping](https://github.com/interledger/rafiki/commit/4a43281f266bac2439665cf48f2675ee08d43b09) dates from August 2024.

The [11 iya-sts commits from 432e5630 to 95e31cfd](https://github.com/rcbj/iya-sts/compare/432e5630c4d973f9198b8f2324ef45608827729b...95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0) kept the GNAP routes intact. The [id-proto-debugger merge](https://github.com/rcbj/id-proto-debugger/commit/9e8663ef388ac5a158f59d078e15f1c10e6a1cdf) covered another protocol.

The [baseline](direction-inventory.md) used Biscuit Go v2.2.2. [Compare the two releases](biscuit-comparison.md#compare-the-two-go-releases). The [original append operation](https://github.com/eclipse-biscuit/biscuit-go/blob/8c959b915620ec55e672fdf90bd769c874e70257/biscuit.go#L222-L227) omits the optional root key ID in the new container. [Version 2.2.3](https://github.com/eclipse-biscuit/biscuit-go/blob/d7eaa59abbf5993d9824aacf0c5818ebf8eca905/biscuit.go#L222-L228) copies it. The [schema update on main](https://github.com/eclipse-biscuit/biscuit-go/blob/5a80b766997000f17c7f2fed9c699037fc5bd75b/CHANGELOG.md#L1-L14) needs a separate comparison.

## Count independent implementations

`rcbj` owns iya-sts, id-proto-debugger and both push helpers. One organization owns both SUNET projects.

Eclipse Biscuit maintains the Go and Java libraries and the Rust `biscuit-auth` library used by `gnap-biscuit`. A successful read in Go shows agreement between two implementations within the same project.

We searched public repositories for GNAP, RFC 9635, RFC 9767, linked proofs and file access. We found Biscuit readers, but no separate service that checks a signed read and live retirement together.

Check the license in the selected revision, including the [iya-sts terms](https://github.com/rcbj/iya-sts/blob/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0/LICENSE.md#L8-L64). Keep third-party sources outside the SDK and record the origin and license of each input with the plan.
