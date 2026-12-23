# GNAP delegation lab

Open the [hosted lab](https://gnap-delegation.cleverapps.io) or [run it locally](#run). Approve a request for a folder and an archive. Keep only the folder, then try the archive again. The server should refuse that read.

You play the resource owner. The client asks an authorization server (AS) for access and presents a signed request to a resource server (RS). All documents and identities are synthetic. Never submit private data or credentials.

## Run

Use a recent stable Rust toolchain from the repository root. Leave `APP_ORIGIN` unset for local use.

```bash
cargo run --manifest-path apps/delegation-demo/Cargo.toml --locked
```

Open <http://127.0.0.1:8080>. If the port is busy, [use another port](../../docs/getting-started.md#run-an-http-application). Key generation and resource registration can take a few seconds. Wait for **Start** to become available.

### Read the folder

Choose **Start** under **Consent in this browser**. Review the two rights and choose **Allow this exact request**.

Wait for **Continue after the callback** to become available, then select it. Under **Try the access**, choose **Read the folder**. The client should show the synthetic documents.

Choose **Try the archive**. After that read succeeds, select **Keep the folder only** and try both reads again. The folder still opens. The archive is now off limits. Even a fresh signature can't make the previous token work for the folder.

### Change or revoke access

Choose **Ask for the folder and the archive**. While consent is pending, the current token still opens the folder. Approval replaces all earlier tokens. Denial closes continuation but leaves prior tokens usable until they expire or you revoke them.

Polling an approved grant renews its continuation without issuing or extending the access token. To rotate or revoke one token, use that token's controls. The retired-token check presents a fresh valid signature with the old token.

**Revoke the whole grant** sends DELETE to the continuation endpoint. It invalidates every token in the grant. It can also cancel a pending request before consent or callback. Changes to rights require an approved grant.

Try denial and whole-grant revocation separately. Once denial closes the continuation, revoke retained tokens individually.

The client measures the wait from receipt on a monotonic clock and rounds remaining seconds up. Until it ends, the client blocks polling, changes to rights and cancellation. The countdown never triggers any of these actions.

The SDK also checks the system clock. If that clock moves back, the SDK can refuse a request after the countdown reaches zero. Try again once the clock catches up.

### Go back during consent

Press **Back** before you decide. While the request is pending, **Forward** can reopen it.

Go back and revoke the grant or start a request with a code. In browsers with the Navigation API, the lab can then remove the old consent page and any sections leading to it from **Forward**.

This leaves an extra copy of the current section in your history. If **Back** shows the same section again, press it once more to reach the previous page. If you see **This consent page is unavailable**, choose **Return to the lab**.

### Read the exchange trace

Open a row under **Exchanges the client made**. Check the attempted request, response status, declared proof method, signature components, digest algorithm, GNAP fields and named rights. The trace describes what the client sent. It doesn't verify the proof.

The trace keeps the first 64 attempts per session and counts the rest. It records only known routes, methods, status and error codes, rights and labels. It omits free text, token values, signatures, nonces and handles.

Server actions such as introspection, downstream metadata requests and push delivery happen outside the client. See the [SDK guides](../../docs/README.md) to follow those exchanges.

### Request two tokens

Under **More scenarios**, choose **Two tokens in one request**. The client asks for a `documents` token for registered document rights and a `reports` token for `synthetic-reports:read`. A separate server with its own key serves `/resource/reports`.

Allow both or choose **Allow the reports token only**. In the second case, the AS returns an [array with one labelled token](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.2.2). One decision covers the [whole request](https://www.rfc-editor.org/rfc/rfc9635.html#section-2.1.2). Individual labels never wait for separate approval.

Each token has its own rights and management endpoint. Rotate or revoke one and the other keeps working. An action names its token and never substitutes another one. The retired-token check identifies which token it presents.

The reports token fails at the documents server, on the metadata path and as the parent of a derived token. The consent view retains each requested label even when a single slot remains.

After approving only the reports, choose **Ask for the folder only**. The client needs your consent because it has no documents token. You can still read reports while you decide. Approval replaces the reports token with a documents token.

If you approved both, choose **Keep the folder only**. The lab compares each right with the live token of the same label. Narrowing those rights needs no new consent. This policy covers the lab's two fixed labels.

### Read metadata through a second server

Select **Read metadata through a second server**. The documents server (RS1) checks your folder right through introspection. It signs a grant request with `existing_access_token`. The AS maps the task to `archive-metadata:read` at the metadata server (RS2).

The page shows synthetic metadata and the child's advertised lifetime. This [one-hop exchange](../../docs/downstream-delegation.md) grants no archive document access. The opaque child token is bound to RS1's own key. It expires within 60 seconds and no later than its parent.

RS1 signs the read of RS2. RS2 signs its introspection call with a third key. Both servers can introspect. Only RS1 can request a child, and the AS still checks the exact parent and mapping.

The client can't use the child. Neither token works at the other's server. The lab permits one child per exchange, with no interaction, subject, bearer flag, continuation or token rotation for that child.

RS1 attempts a single signed DELETE on the child's management endpoint after the RS2 call, even if the call failed. An uncertain cleanup returns 503. It leaves deletion unconfirmed and triggers no automatic retry.

Retiring the exact parent, including through rotation, revokes its children atomically in AS storage. A read already authorized can still race retirement. Every new read repeats introspection. [Local Biscuit restrictions](../biscuit-files/README.md) work differently.

### Choose a proof method

Set **Proof for the next start** before requesting a grant. The method applies to its resource reads too. Start another grant to change methods. Identity disclosure and push callbacks require HTTP Message Signatures.

**HTTP message signatures** use the application's shared PS256 key. **Detached JWS** and **JWS in the request body** use a fresh EdDSA key per session. The private key stays on the server. The client sends its public key by value.

A bodyless `jws` request carries its proof in `Detached-JWS` under RFC 9635 §7.3.4. Ed25519 signatures are deterministic and the JWS header carries no nonce. Repeating an identical read in the same second would look like a replay.

The client waits for the next second before signing the same read again. It waits at most two seconds on a monotonic clock. If the system clock moved back, the read can fail. Try again when the clock catches up.

The resource servers use HTTP Message Signatures for introspection and for the downstream metadata token.

### Check the local lab

Keep the lab on port 8080 for the smoke test. Run these checks in a second terminal at the repository root.

```bash
cargo test --manifest-path apps/delegation-demo/Cargo.toml --locked
node --test apps/ui/tests/*.test.mjs apps/delegation-demo/tests/ui/*.test.mjs
python3 tools/smoke_ecosystem.py --demo http://127.0.0.1:8080
```

The smoke test creates synthetic sessions over HTTP. It checks consent, callback handling, denial, reads, token rotation and revocation. It also checks browser isolation and refusals of replayed callbacks and unsigned requests.

For an ongoing grant, it polls, narrows rights, requests more with new consent, reads while consent is pending and revokes the grant. SDK consumer tests check that polling preserves the token value and issuance time. The page never exposes token values.

These checks use this project's own implementations. They don't establish third-party interoperability.

Push tests need OpenSSL 3 or later for a temporary HTTPS certificate. Listener tests need both IPv4 and IPv6 loopback. They check socket addresses and local HTTP reachability, including `localhost`. A missing interface is a test environment failure.

The introspection test runs a loopback AS and RS router. It checks distinct client and RS keys, both replay caches, fresh signatures after rotation and revocation, and a 503 response when the AS becomes unreachable.

## Secondary-device flow

Choose **Consent on a second screen** and keep the client page open. Open the code-entry address in another browser profile or private window. Enter the eight-symbol code, review the rights and allow or deny the request.

Return to the first page and poll after the displayed wait. A poll before the owner decides leaves consent pending and the entry page usable. A protected read requires approval.

The **Start** button calls `POST /api/start-code`. It requests only `user_code_uri` and displays the address exactly as returned. A client that knows the entry address can call `POST /api/start-user-code` to request only `user_code`. The lab page displays that code with `/code` at its own origin. Both starts use polling without a finish callback.

The owner's decision reaches the client on its next poll. Until then the first screen can still show a consumed code. The page hides the code when its lifetime ends or continuation closes. Within the [40-action limit](../../docs/secondary-device-interaction.md#try-each-polling-mode), you can still poll an open grant to collect a decision made before expiry. After approval, reducing rights needs no new consent. Expanding them opens a redirect in the client browser.

The entry page uses a separate `gnap_owner` cookie. Neither the code nor an internal grant handle appears in a form URL. Decisions require an Origin matching the configured application, a session-bound form ticket and an explicit POST. Unknown, malformed and expired codes get the same error message. The page never redirects to a client. The lab makes no constant-time lookup claim.

Anyone can play the fictional owner. A code locates a request without establishing identity. Loopback addresses work only on the machine running the app. A physical second device needs reachable HTTPS.

The [6 September hosted validation](../../docs/validation-2026-09-06.md) used two HTTP cookie stores over HTTPS. It covered neither physical devices nor browser rendering. Polling alone covers only part of the C.2 profile.

### Code entry limits

The lab keeps up to 64 owner sessions for ten minutes each. Each allows five submissions, including malformed input, invalid form tickets and consent decisions. A rolling shared budget allows 60 per minute after checking that the session exists and has attempts left.

Reloading preserves the deadline and budget. A wrong origin or a body over 1 KiB fails before code lookup without spending a form attempt. Client starts and grant storage have separate limits.

Save one submission for the decision. You can approve or deny on the fifth attempt. If you spend it looking up the code, wait for the owner session to expire and reload. Check the first screen for a current code.

If a reply is lost, check the first screen. Reloading recovers the ticket and count without using an attempt.

If a submission returns HTTP 429 with `Retry-After: 60`, wait one minute for the shared limit. If the rights are still visible, choose again on that page. You keep the attempt. A 429 without that header means this owner has used all five attempts.

An older tab can spend an attempt with a stale form. After a 403, reload to check the remaining count before entering another code.

The lab never evicts sessions. All 64 slots can stay occupied for ten minutes. Before opening a service to the public, decide how to authenticate owners and admit new sessions.

Consent covers the displayed request and interaction window. An ordinary poll changes the continuation revision while keeping consent valid. The worker coordinates completion and publication so a later poll can't see a finished interaction without its decision.

If polling and completion use the same snapshot, one write can lose the race and fail atomically. The lab never retries it automatically. Check the first screen. If the code is live and you have attempts left, submit it again.

The lab worker looks up the grant behind a code for cleanup and event displays. A separate client has no access to that lookup. With polling, it signs a continuation request once the wait ends. With push, it also needs a callback receiver. It must validate the callback and include the interaction reference in the signed continuation.

The polling tests use two independent HTTP sessions and check a protected read through introspection. They don't automate rendering, establish identity or test an independent peer. See the [SDK guide](../../docs/secondary-device-interaction.md) for code generation, normalization and storage.

### Codes with push

On HTTPS, try [codes with push and identity](../../docs/secondary-device-interaction.md#combine-codes-push-and-identity). **Known address** uses the configured entry page. **Address from server** uses the URI from the offer. Both require HTTP message signatures. Choose a fictional owner on the second screen or refuse disclosure.

While waiting for a callback or continuation, the page refreshes `GET /api/status`. It retries this status read on network failure, a full queue (503) or temporary gateway errors (502 and 504). This refresh never sends a GNAP continuation.

If the cookie names a lost or expired session, the server returns 410. After twenty minutes the browser normally drops the cookie and receives 200 with state `new`. Both clear the offer and stop refreshes.

An action error stays visible until the next action. Start a new request to continue.

## HTTP push finish

Choose **Finish with a server-to-client callback**. After browser consent, the AS sends the finish notification directly to the client. The [push guide](../../docs/push-finish.md) explains callback ownership, DNS pinning, delivery limits and how to distinguish consent from receipt.

Only this deployment's registered callback paths qualify for the single attempt. A lost callback gets no automatic retry or AS polling fallback. Issuance closes continuation. The resource token keeps its own lifecycle. This limited flow covers only part of C.2.

## Optional subject disclosure

On HTTPS, **Disclose a fictional identity** uses a redirect. The two code options above use push. Each requests a single access token, `opaque` and `iss_sub` identifiers and a PS256 `id_token`. Approval releases access and identity together and closes continuation. Denial releases neither. Local HTTP refuses these options.

Identity issuance is restricted to this demo's registered browser-client references, all resolved to its one shared application proof key. A client key supplied by value can't request identity, and presenting a known reference with another key doesn't authenticate it. The separate resource-server identity can't request this subject flow. This demo doesn't offer open client registration.

The AS generates a dedicated in-memory assertion key, separate from every HTTP proof key. The client pins the public verifier, exact HTTPS issuer and GNAP endpoint. It never fetches a key from the assertion.

The client calls `Session::verify_subject` to check signature, audience, session nonce, time and issuer/subject consistency. By local convention the audience is the RFC 7638 thumbprint of the client proof key. The nonce comes from the interaction finish.

The page shows only verified claims. The assertion, nonce and key stay private. An ID Token conveys identity. You still need an access token to read a resource.

Every visitor shares one client key. The redirect scenario uses River. Code consent also lets you choose Sky. Each fictional owner has a random identifier that changes on restart. The client checks that the opaque value matches the signed subject under this local convention. The SDK's signature check alone can't establish that link.

Assertions expire after five minutes. Their `auth_time` records synthetic consent. The sandbox has no user accounts or identity provider. The twenty-minute resource token retains its own lifetime and access checks after the identity expires.

### Test identity in Chromium

Run the [browser test](tests/browser/identity.mjs) from the repository root with Node.js 26, npm, OpenSSL 3 or later and Rust. The first run downloads Playwright Core and its matching Chromium headless shell.

```bash
cd apps/delegation-demo
export PLAYWRIGHT_BROWSERS_PATH="$PWD/target/playwright"
npm ci --prefix tests/browser --ignore-scripts --no-audit --no-fund
node tests/browser/node_modules/playwright-core/cli.js install chromium --only-shell
cargo test --locked --features browser-tests -- identity::tests::browser::identity_redirect --exact
cargo test --locked --features browser-tests -- identity::tests::browser::secondary_device_push --exact
```

Look for one passing test per command. In the redirect test, two browser contexts start separate sessions. One approves the request and sees the verified fictional identity. The other denies it and receives neither identity nor access. The test checks the AS response for `user_denied`. It also alters a hash, crosses callbacks between sessions and replays each return before continuation.

The [fixture](src/identity/tests/browser.rs) serves the page, worker and protocol routes on loopback with preloaded resource references. Node terminates TLS with a fresh in-memory key. Chromium accepts this key for the test and the worker trusts its certificate. The system trust store stays unchanged. The [code test](tests/browser/secondary-device.mjs) uses a separate HTTPS callback receiver and checks both owners. Both roles use this SDK.

## External workbench clients

The [workbench lifecycle](../../docs/authenticated-workbench.md) is off by default. To enable it, set `GNAP_EXTERNAL_CLIENTS` to a JSON array with up to eight entries. Each needs a public RSA PS256 `jwk` and an exact `callback` URI ending in `/lifecycle/callback`.

An empty array disables this flow. Invalid configuration stops startup. Diagnostics name the entry index without printing its contents. The lab rejects private JWK fields.

Each key needs `kty`, `n`, `e`, `alg: "PS256"` and `kid`, with a 2048–4096-bit modulus. The resolver checks the public key and metadata, then verifies the signature with that configured key. A matching `kid` alone grants no authority.

The lab never fetches a key or registers the same key under a second callback. Use canonical HTTPS callbacks without user information, query or fragment. Only an explicit HTTP loopback `APP_ORIGIN` permits an HTTP loopback callback for local tests.

After manual consent, this profile issues one opaque, key-bound `synthetic-folder:read` token for 300 seconds. Supply a client key by value, a single access-token request and a redirect with the configured callback.

Omit labels, flags, token formats, extensions, subjects and user information. This profile excludes multiple tokens, push finish and codes. It allows rotation and individual revocation, with no ongoing grant, expansion or downstream derivation.

Documents accepts exact lifetimes of five or twenty minutes. Reports requires twenty minutes.

Follow the workbench link to `/interact/{handle}` in the same browser profile. The lab shows a consent form. On submission it checks the exact AS Origin and Host, its HttpOnly owner cookie and a one-use ticket.

Keep the original workbench session open. It needs its own cookie to accept the callback. The [HTTP driver](../../tools/smoke_lifecycle.py) keeps the cookies separate and passes the callback to the initiating session.

The choice covers the grant, request, AS nonce and original deadline. The SDK completes interaction in a transaction and creates the callback hash and reference. The workbench receives the callback. A fictional owner makes the decision.

### External consent limits

The form expires five minutes after the initial grant. The SDK's generic response advertises a ten-minute upper bound. Reloading or replacing the owner session can't extend the shorter deadline. The workbench also allows five minutes for finish.

The lab admits 32 live external grants in total and four per public key. Approved grants count while their tokens remain live. It keeps up to 64 external owner sessions for five minutes each, with 120 form requests per minute and four concurrent workers.

A POST counts after the lab finds a live owner session for that handle. Malformed forms and invalid tickets still count. These limits are separate from the internal browser's budget. Restart discards the grants, choices and keys. No Biscuit key participates.

## Deployment contract

Run `gnap-delegation-demo` with `PORT` set to the listening port, 8080 by default. Set `APP_ORIGIN` to the exact public HTTPS origin. Use a lowercase host, omit the default port and supply a nonzero value for any explicit port.

Omit the trailing slash, path, user information, query and fragment. On Clever Cloud, set `APP_FOLDER` to this app directory. Use a **Build M** instance and one runtime instance.

The app has its own workspace and lockfile. Building its path dependencies requires the entire repository.

### Check readiness

`GET /health` returns HTTP 200 with `status: "ok"` and a `bootstrap` value of `"starting"`, `"ready"` or `"failed"`. Wait for `"ready"`. Until then, `/api/start` returns 503 without creating a cookie or grant.

### Configure the listener

For local development only, HTTP loopback relaxes HTTPS discovery under RFCs 9635 and 9767. Both OPTIONS and RS discovery responses carry `GNAP-Development-Only: insecure-loopback-discovery`. Public HTTPS keeps the strict checks.

With HTTP, `127.0.0.1` and `localhost` bind only to IPv4 loopback. `[::1]` binds only to IPv6 loopback. Use an explicit address to avoid relying on fallback from IPv6.

A local proxy must connect over loopback. Neither DNS nor environment overrides can change the interface.

With HTTPS, the app binds `0.0.0.0` for the upstream TLS proxy. The backend still serves HTTP. The proxy and firewall must block untrusted direct access. Host checks alone offer no network isolation.

The app reconstructs signed target URIs from the configured origin and actual request target, never from untrusted `Forwarded`/`X-Forwarded-*` headers. Outbound HTTP only reaches that fixed origin and the protocol's known paths, disables redirects and environmental proxy configuration, and limits response size/time.

API and protocol handlers require a matching Host or HTTP/2 authority. The app rejects malformed or conflicting authorities. For platform probes, `/health` stays available independently of Host.

On another hostname, navigation to `/`, `/interact/{handle}` or `/callback` gets a 307 to the configured origin. It keeps the path and query without using a session.

Other known routes return 421 without redirecting signed requests or forwarding credentials.

A reverse proxy must preserve the original authority. Its backend connection may use HTTP even when the public origin is HTTPS, including HTTP/2 cleartext (h2c) after TLS termination. The app accepts either HTTP scheme on incoming requests, but always derives signed URIs, redirects and the cookie's Secure attribute from `APP_ORIGIN`; forwarded headers don't override that configuration.

### Changing the public hostname

Deploy the authority guard before changing `APP_ORIGIN`. Keep the previous domain attached, add the new domain, then update `APP_ORIGIN` and restart the reviewed revision. Update the diagnostic workbench's AS/RS target allowlists to the new origin as well. Wait for instance replacement to finish before testing: old and new processes can temporarily disagree about the origin.

This doesn't migrate live sessions. Cookies are host-only, and restarting the demo discards its keys, grants and tokens. Visitors must start a new synthetic session; an old browser tab may need to be reloaded, and an old callback can't restore a lost session. Don't broaden the cookie's domain to share it across `cleverapps.io` applications.

After migration, test both the canonical origin and the previous alias:

```bash
python3 tools/smoke_ecosystem.py --demo https://demo.example --demo-alias https://previous.example
```

### Follow the resource checks

One application runs the client, AS and three resource servers. They share administration but exchange real HTTP requests through `gnap_client::Session` and `gnap_as::AuthorizationServer`.

The metadata action adds token derivation. No server enrolls itself or manages existing sets.

For each eligible request the RS fetches `/.well-known/gnap-as-rs` from the configured AS. It then signs a POST to `/introspect` with its own registered key. No RS reads the token store.

The AS returns the presenting client's key for a parent token and RS1's key for a child token. The receiving server uses `gnap_rs::Authorizer` to verify the exact request.

Follow the [RS SDK guide](../../docs/resource-server-sdk.md) to supply the HTTP adapter, replay memory and resource policies.

### Limit outbound requests

The RS adapter accepts only the configured origin, the two AS paths above, `/register-resources`, `/gnap`, `/resource/archive-metadata` and bounded single-segment `/token/{handle}` paths. It refuses other destinations before sending credentials. It verifies TLS certificates and disables redirects and environment proxies.

A blocking worker drives the HTTP client on a private Tokio runtime outside async tasks. It allows two seconds for headers, two seconds per body read and four seconds for each complete exchange. The response limit is 8 KiB.

A folder or archive read needs two internal exchanges for discovery and introspection. Metadata needs seven. It adds a grant POST, an RS2 GET with its own discovery and introspection, and a DELETE.

Separate admission pools let RS1 call RS2 without consuming RS2's worker slots while waiting. The AS has its own pool too. A completed metadata action that exceeded 12 seconds fails. This check can't cancel blocking work in progress.

The lab caches neither metadata nor positive token decisions. It doesn't optimize connection reuse or measure throughput.

### Check the token profile

The lab requires the exact issuer, supported proof key, rights, `iat` and `exp`. RFC 9767 treats the dates as optional. The [local policy](src/introspection.rs) compares those dates with the lifetime for the receiving server.

| Server | Rights | Token lifetime |
| --- | --- | --- |
| Documents | Folder or archive reads | 1,200 seconds internally, 300 for the workbench |
| Reports | `synthetic-reports:read` | 1,200 seconds |
| Metadata | `archive-metadata:read` | 1 to 60 seconds, within the parent's lifetime |

Unsupported flags, key parameters and response extensions fail closed. RFC 9767 permits additional active-response fields that this profile refuses. The lab requires a nonce on HTTP Message Signatures and keeps a separate replay history for JOSE proofs.

### Registering the two resource sets

After the listener starts, an internal task discovers the AS. It signs two registration POSTs for `[synthetic-folder:read]` and `[synthetic-folder:read, synthetic-archive:read]`. The trusted key registry supplies the stable owner `RsId`. A caller's `kid` or identity string alone can't establish ownership.

Both requests require introspection. They omit `token_formats_supported` to leave the choice to this opaque-token AS. Any explicit list without a common registered format, including `[]`, gets HTTP 400.

The SDK deduplicates immutable sets atomically by owner and content. The lab keeps at most two, with no updates, deletion, expiry or recursive references. A reference names rights publicly and grants no access on its own.

The client sends the combined reference at first and on expansion. It uses the folder reference for reduction. Policy resolves both before consent or reduction. Tokens and the page keep the approved leaf rights.

Startup allows six attempts within 120 monotonic seconds, with up to ten seconds between attempts. Every POST uses a fresh nonce. Each exchange keeps the two-second header and read limits and four-second total deadline.

During replacement, transport failures, HTTP 404 or 5xx and `invalid_resource_server` can be temporary. The same applies to missing capabilities in otherwise valid discovery or an acknowledgement from another instance. Other protocol refusals, malformed metadata and unexpected endpoints stop registration.

A response past the startup deadline can't publish references. Browser actions never start or restart registration. Exhausted retries or a permanent failure end the process unsuccessfully with a fixed diagnostic that omits keys and response bodies.

Before publishing the pair, the supervisor checks both references in this AS's resource-set registry, including owner and exact leaves. An acknowledgement from an old process behind the canonical URL can't initialize the new client.

The RS hands the references to the client in process. This application step sits outside GNAP. The client never looks up resource sets. Protected RS reads still have no access to the token store.

Restart discards keys, grants and sets and reruns the bounded bootstrap. Old references stop working. Visitors must start new sessions. The platform may restart a failed process under its own policy.

Liveness stays separate from readiness so a proxy can route bootstrap calls while the instance still blocks browser starts. Public HTTPS deployments need canonical routing and ordinary TLS verification. They have no loopback proxy bypass.

## Security and lifecycle limits

The client starts its five-minute callback timer before sending the request. A shorter lifetime from the AS takes precedence. The page counts time in transit against the remaining window, so a late reply cannot extend consent.

The AS allows ten minutes for interaction. Browser sessions last twenty minutes.

A refused callback keeps the validated reference and grant intact. It never triggers a polling fallback. Once the finish window expires, the client must start a fresh request.

The callback route returns a generic error to keep untrusted callback data out of the response. The SDK distinguishes client timeout, AS expiry and a callback clock value preceding the interaction response. You must supply a reliable clock.

The [deadline tests](src/finish_timeout_tests.rs) advance the callback clock and check both the SDK and the lab's `/callback` route. A valid callback succeeds at 299 seconds and fails at 300. Both route checks inspect the trace before continuation.

### Keys and owner decisions

One ephemeral 2048-bit RSA key represents the application for HTTP Message Signatures. Browser sessions use distinct client references with that key. JOSE sessions have their own keys.

Restart invalidates all keys, grants and tokens. No token values appear in the browser or logs.

Three distinct ephemeral RSA keys identify RS1, RS2 and the reports server. RS1 uses its own key as a client of the downstream grant and resource. The reports server never acts as a client.

You play the resource owner. The lab has no login, user directory, private document upload or identity assurance.

Only two rights open documents. Use `synthetic-folder:read` at `/resource/folder` or `synthetic-archive:read` at `/resource/archive`. The derived `archive-metadata:read` right exposes only a synthetic document count.

The `reports` token carries `synthetic-reports:read`. It opens only a synthetic summary at `/resource/reports`.

Consent covers the stable grant ID, exact current request and committed interaction reference. The AS must complete interaction before the lab records the choice or returns a finish redirect. Policy reads the choice without consuming it before the revision check, so a storage conflict can't erase it.

An earlier approval can't authorize another grant or interaction. A PATCH skips consent only when the requested rights fit the still-live tokens in the snapshot. For labelled tokens, the comparison uses the matching label.

### Browser and worker limits

The lab uses random 128-bit HttpOnly cookies with SameSite and, on HTTPS, Secure. Each HTTP `/api/start` creates a fresh browser identity. Older sessions keep their own retention limits. State-changing POSTs need the exact Origin. The lab checks callback hashes and consumes each callback once per browser session.

The worker refuses an internal start that reuses a live session ID before calling the AS or changing registries. It preserves existing consent and tokens. Grant identifiers are never reused.

| Resource | Limit |
| --- | --- |
| Browser sessions | 64 active, 10 new per minute globally, 40 actions each |
| Client worker | One serial worker with 32 queued commands |
| AS and resource workers | 16 AS or protocol operations, four per RS in separate pools |
| Grant storage | 256 aggregates, then HTTP 503 without evicting live rights |
| Derived grants | Eight active children per exact parent, 256 retained derived grants |

A new request starts with all 40 actions. In the redirect flow, opening the consent link, deciding and returning via the callback each cost one. Polls, reads and refusals in the session worker also count.

Local status checks and incoming push callbacks cost no actions. Decisions on a second screen use the [owner's separate allowance](#code-entry-limits).

At 40 actions you can still inspect the last result. Start a new request to try another action. Starting over leaves the previous grant subject to its own expiry and revocation rules.

Successful child deletion frees an active slot. Maintenance removes retired aggregates. The client worker allows ten seconds for headers and each body read, with a twelve-second deadline per [HTTP exchange](../../docs/verification.md#destinations-and-recipients). A timeout leaves the outcome uncertain.

### Expiry and storage

The consent policy grants 1,200 seconds of access. The AS advertises `expires_in` and records issuance time. Only successful rotation renews that time.

The AS enforces expiry during introspection. Storage can remove expired tokens before the next 30-second background sweep.

The RS checks expiry before and after client proof verification and refuses clock rollback during a read. Browser sessions and pending grants have separate 20-minute limits.

Continuation retention starts at aggregate creation. A rewrite or failed revision check never renews it.

An expired continuation leaves a live token intact. Rotation doesn't extend the browser session. When that session expires, the lab drops its client registration, which can make a token unusable before expiry.

The SDK owns all credential indexes. Aggregate creation, revision-checked replacement and maintenance removal are atomic. The application stores only continuation retention metadata.

A bounded sweep removes expired tokens and empty, expired or revoked aggregates.

The AS rechecks the revision before each introspection decision. Later revocation can race the resource read. The next read repeats introspection. Client-to-AS, RS-to-AS and client-to-RS replay stores are separate.

### Interpret a refusal

Check which endpoint replied and read its error code. A 401 on a resource can occur before introspection, or after the authorization server reports an active token.

| Observation | What to check in this lab |
| --- | --- |
| Resource 401 | Check the token, requested rights, lifetime and proof. Replaying a signed request also fails. |
| Resource 503 | Check the exchange, response format, supported profile and any cleanup of a derived token. |
| `/introspect` 400 | Check the message for `invalid_request` and RS authentication for `invalid_resource_server`. |
| AS 503 | Check storage, maintenance, server configuration and capacity at that endpoint. |
| `invalid_rotation` | Check the rotation policy, token lifetime and whether another write changed the grant. |

Even `{"active":false}` can mean the AS couldn't complete a lookup. A failed lookup produces a fixed operator message. Invalid or colliding writes outside rotation give internal server errors without credential values.

Request/response bodies are limited to 64 KiB. State is in-memory only; there is no durable store, horizontal scaling, rate-limit fairness guarantee or production abuse protection. Never deploy this as a real authorization service.

The lab demonstrates grant negotiation, interaction, continuation, changes with renewed consent, revocation and key-bound access. For an OAuth comparison, include [modern extensions and deployment profiles](../../docs/gnap-and-modern-oauth.md).

See [DEVELOPER_FEEDBACK.md](DEVELOPER_FEEDBACK.md) for the consumer experience and the SDK changes this application suggests.
