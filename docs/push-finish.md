# HTTP push finish

In the [delegation lab](../apps/delegation-demo/README.md#run), choose **Finish with a server-to-client callback**, then allow or deny the request. The browser opens the consent page. The authorization server (AS) sends the finish reference directly to the client.

The AS sends a POST with the JSON of `Finish::Push` unchanged. The client calls `Session::accept_push` to verify the hash before making the signed continuation available.

The redirect scenario requests one document token without identity disclosure. The [code scenario](secondary-device-interaction.md#combine-codes-push-and-identity) also requests identity. After issuance, continuation closes. The token keeps its own lifecycle for access, rotation and revocation.

This exercise shows [RFC 9635 §4.2.2](https://www.rfc-editor.org/rfc/rfc9635.html#section-4.2.2) over HTTP within one deployment. It covers neither an independent vendor nor the full Secondary Device profile. The lab accepts only its own callbacks.

## Callback ownership and network boundary

Before requesting a grant, the client registers a random 128-bit callback ID. This ID is separate from the browser cookie. Neither the URI nor the callback body appears in the browser status or event list.

One client reference owns each URI. Both policy checks reject unregistered destinations and other clients' URIs.

Once bound to a grant, the URI can't start another one. Continuation must match the registered grant ID. The lab offers no authenticated registration API for external clients.

The sender requires the exact configured origin and callback path, without URL normalization, query, fragment or credentials. For HTTPS, DNS must return one to sixteen addresses. Each must pass `gnap-net::public_ip`.

The sender pins the addresses and verifies TLS against the hostname. It disables proxies, redirects, automatic retries and connection pooling to keep delivery on that route.

The four-second deadline covers DNS and the complete exchange. Connection establishment has a two-second limit. Each request and response body can contain up to 1,024 bytes. The sender refuses a fifth concurrent delivery.

HTTP development mode permits only canonical loopback origins. The destination is fixed, even for `localhost`, with no DNS lookup. This mode can't replace HTTPS. No environment variable accepts an arbitrary target.

## Delivery is separate from consent

Consent is committed before sending. There is one attempt, consumed once from the private outbox. A failed request can't undo that decision, and a browser disconnect doesn't cancel an already queued attempt. A restart loses this state, like every grant of the lab.

The sender reports `delivered` only after a bounded successful HTTP response, `refused_before_send` for a local preflight or capacity refusal, and `uncertain` for other failures or timeouts. A timeout can hide successful receipt: the client may have validated the callback even while the sender reports uncertain delivery. The client's separate `received` flag describes hash validation.

The registry measures five minutes from local registration on a monotonic clock. Consent, delivery attempts and malformed callbacks never extend this window. The SDK measures its own finish deadline in whole Unix seconds, so it can expire while the registry still accepts the URI. The AS continuation wait applies separately.

The receiver returns 204 for the first valid callback. A request to an open URI gets 400 for invalid JSON, a bad hash or an expired SDK deadline. An unknown, expired or consumed registry entry gives 404. For codes, the worker also returns 404 before the owner decides and the AS queues the callback. Both refusals carry `unknown_interaction`.

Oversized bodies receive 413. Registered callbacks share a sixty-attempt rolling minute limit. Unknown IDs don't consume it. Queue saturation and receiver timeouts return 503 without indicating whether the operation completed.

Refreshing `/api/status` only reads local client state. It never substitutes AS polling for a missing finish callback. For redirect with push, the page keeps checking local status while consent is pending, even after the continuation wait ends. When the callback window expires, the page disables approval and denial.

If the callback is lost, wait for expiry or start a fresh grant. Once validated within its window, a callback remains usable for continuation as long as the grant allows.

After approval closes continuation, the page keeps the validated receipt visible and tracks queued delivery to completion.

## Check delivery on a second origin

The [HTTPS tests](../apps/delegation-demo/src/push_finish/https/tests.rs) start a separate callback listener on a temporary loopback port. A test connector trusts only that listener's certificate. With an IP address in the URL, the deployment transport refuses the same HTTPS loopback destination. A separate test pins `callback.example` to the listener. Its certificate covers only that name, which the sender keeps for TLS and the HTTP authority. Both roles use the lab's own implementation.

The tests compare the consent decision, the sender's delivery status and the client's receipt. One case drops the reply after receipt. The client can then continue even though the sender reports uncertainty. Another case changes the proposed destination while keeping the registration intact. No request leaves the sender.

## Evidence

The [transport tests](../apps/delegation-demo/src/push_finish/transport.rs) exercise destination restrictions, full DNS address-set filtering, exact POST bytes, redirects, bounded and chunked responses, and deadlines before and after response headers. The [lab tests](../apps/delegation-demo/src/push_finish/tests.rs) exercise the real HTTP sender and receiver, approval, protected resource access, denial, malformed and replayed callbacks, expiry and destination ownership. The UI tests execute the actual rendering code with a DOM double, not a browser engine. Local loopback evidence doesn't establish hosted TLS delivery.

The normal `--demo` smoke doesn't include this outbound callback path. Against a deployment that you're explicitly authorized to test, run the separate push scenario instead:

```bash
python3 -B tools/smoke_ecosystem.py --demo https://gnap-delegation.cleverapps.io --push-only
```

This creates two synthetic grants, tests approval and denial, and checks resource access and individual revocation. It requires the deployment to reach its own public HTTPS hostname from the AS process. A working browser connection alone doesn't establish that outbound path. The script reports only fixed check names and outcomes, not callback credentials or bodies.
