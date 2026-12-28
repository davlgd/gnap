# Follow a grant across two implementations

An approval can produce a token before anyone tries it at a resource. Track those steps separately. On refusal, check both the reply and the pending object in the client.

If a `user_denied` reply offers no new continuation, [stop](https://www.rfc-editor.org/rfc/rfc9635.html#section-5). Discard the old continuation even if the grant still looks pending.

These [local trials](peer-selection.md#pick-the-direction) used the [Rust SDK 0e71ecd2](https://github.com/davlgd/gnap/tree/0e71ecd20cabbb5fbbadaf7bcf346f97a6b09587) with synthetic identities, temporary Ed25519 keys and HTTP Message Signatures. Each side ran its own GNAP code. Test adapters handled transport and timing. When a trial reached consent, they simulated the decision.

We kept the adapters, plans and reports, including the two early stops, outside this repository. You cannot replay the trials or recalculate the counts from this checkout.

## Rust client and gnap.net server

After a successful OPTIONS request, the Rust client sent seven grant requests to [gnap.net 8d5e9ee1](https://github.com/mszkb/gnap.net/tree/8d5e9ee113df625067434a7cc3d389bf12a3eb35). An ASP.NET Core test server handled the requests. A private pipe preserved the method, URI, headers and body. The adapter supplied the authorization policy.

| Start | Return to the client | Result after collection |
| --- | --- | --- |
| Direct grant | No interaction | The first response carried a token. |
| C.1 redirect | Rust checked the redirect URI. | One token and one `user_denied` on separate grants. |
| C.2 user code | Rust checked the captured push. | One token and one `user_denied`. |
| C.2 user code with URI | Rust checked the captured push. | One token and one `user_denied`. |

The adapter followed the interaction links and submitted the decisions. For each of the six interactive grants, Rust sent one continuation five seconds after the grant request on the test clock. The server returned 200 on approval and 403 on refusal.

The four tokens each gave access to the original file. Each revocation returned 204. On the next read, the [Files adapter](resource-exchanges.md) mapped the denial to 403 with an empty body. Each of the eight reads triggered one introspection request.

On refusal the [continuation route](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.AspNetCore/AuthorizationServer/Endpoints/ContinuationEndpoint.cs#L28-L88) authenticates the request and reports the decision before reading the interaction reference. The Rust session finalized without a token. The in-memory callback handler acknowledged each push before Rust checked it.

## gnap.net client and Rust server

The .NET client checked discovery separately. Its grant requests used a configured endpoint. It signed six grant requests and six continuations. The adapter passed the redirect URI directly to the client. The two code modes used HTTPS for push.

Each mode had one refusal and one approval. The client read each bound token without using or revoking it.

### What the client receives on refusal

Rust returned 400 with `user_denied` and no token or continuation. The .NET client reported the error through a typed exception. In all three cases, [the pending object](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.Client/GnapPendingGrant.cs#L41-L60) still held the earlier continuation and reported that it was incomplete.

The client had already [consumed the callback](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.Client/GnapPendingGrant.cs#L85-L87). The exception interrupted [collection](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.Client/GnapPendingGrant.cs#L153-L169) before the response could replace the previous one. The adapter stopped on the error. It sent no second continuation.

### What crossed the HTTPS connection

The Rust server produced the finish body. The adapter sent it unchanged over loopback to its own Kestrel listener. The [.NET parser](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.Client/Interaction/GnapInteraction.cs#L94-L110) and [hash check](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.Core/Models/InteractionFinishCallback.cs#L103-L106) ran before the listener returned 204. The [client](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.Client/GnapPendingGrant.cs#L72-L91) checked the callback again when collecting the decision.

A separate receiver trial repeated the four code cases with fresh grants. Each trial saw four readiness requests and four finish notifications over TLS 1.2. The receiver trial reproduced both approvals and the same two local state differences on refusal.

## Read the gnap.net counts

These plans used Rust 1.98.0, .NET SDK 10.0.405 and ASP.NET Core 10.0.16 on macOS. A check can cover just one field or stage. Several checks can describe one exchange.

| Direction | Matched | Differed | Outside the trial |
| --- | ---: | ---: | ---: |
| Rust client to .NET | 38 | 0 | 2 |
| .NET client to Rust | 57 | 3 | 4 |
| Rust push to .NET helpers | 38 | 2 | 4 |

The first direction left a separate push receiver and a signed subject open. The other two left PS256, opaque subjects, signed subjects and an independently operated listener open. These selected C.1 and C.2 interactions used simulated consent.

## Rust client and iya-sts server

We ran the default GNAP authorization server in [iya-sts 95e31cfd](https://github.com/rcbj/iya-sts/tree/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0) locally with Node.js 24.22.1 and selected product mode. The [server](https://github.com/rcbj/iya-sts/blob/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0/gnap/gnap.ts#L463-L472) handled HTTPS over paired streams. Two native controls each confirmed issuance and revocation.

Two earlier runs stopped before Rust received a grant. We updated the local test certificate before this trial.

The Rust client accepted discovery and received a bound token for a direct grant. Introspection reported it active. The [Files adapter](resource-exchanges.md#when-an-active-reply-isnt-enough) could not authorize the read. Revocation returned 204. The next read returned 403 with inactive introspection.

We tried each of the three interaction starts twice with separate clients. All six grants reached the pending state. The owner sign-in route returned 400 each time, before consent, callback or continuation. The cause remains unknown.

Of 44 checks, 10 matched and 7 differed. The six sign-in failures left 21 checks without a result. The six exclusions cover four code callbacks, a separate push receiver and a signed subject. The code requests omitted a finish. The client never reached its first poll.
