# Changelog

## Unreleased

### Check reply formats before upgrading

`gnap-types` now requires JSON objects for `access_token.manage` and `interact.user_code_uri` when present. Version 0.24.0 also accepted positional pairs and treated `null` as omission. [Check live and saved responses](docs/token-management.md#upgrade-from-0240) before upgrading. You can keep the same Rust field names and types when you update the JSON.

Check your `gnap-client` error handlers. If either field is `null` or an array, decoding now fails with `ClientError::Parse`. In 0.24.0, `Session::rotate_token` and `Session::rotate_key` returned `ClientError::Protocol` for `"manage": null`.

`gnap-conformance lifecycle` can now exit 1 where 0.24.0 returned 0 or 2. Use the report to [find the failed step](docs/cli-compatibility.md#compare-reports-across-the-upgrade). It gives a short explanation and leaves out the response body.

Before retrying, [check the grant and any issued tokens](docs/token-management.md#upgrade-from-0240) with the authorization server. Do the same if your client loses a grant, poll, modification or rotation reply or can't read it.

A token may still be active. Starting over can create a second grant. After a [rotation](docs/token-management.md#if-the-client-cannot-read-a-rotation-reply), the client can hold a token the server has replaced.

### Inspect a saved message

Use [`gnap-conformance analyze`](crates/gnap-conformance/README.md#check-a-saved-message-offline) to check one saved message offline. With `--json`, read the workbench's `checks` array. The scenario and server commands keep their `gnap-conformance/1` reports.

For grant requests, grant responses and continuations, the [reader](docs/cli-compatibility.md#read-an-import) no longer passes `message-shape` when the SDK reads the body but the reader cannot verify unique names in each JSON object. It skips checks that depend on those fields.

For token pairs and RFC 9767 imports, `Check::undecided` now distinguishes parser limits and ambiguous names from missing observations. RFC 9767 checks also flag unresolved URLs and unknown registry names. Both cases keep the JSON status `not_tested`.

Resource server discovery and active introspection now [fail malformed IP literals](crates/gnap-conformance/tests/analyze.rs). IPvFuture addresses still leave the check undecided.

The library and workbench now fail `rs-error-shape` for an empty error code in either form. Use a nonempty ASCII code. The [CLI](docs/cli-compatibility.md#read-an-import) returns the report and exits with 1 for an empty code.

### Configure the workbench

Use UTF-8 for `PORT`, the target lists and the origin. Version 0.24.0 treated invalid UTF-8 as an absent setting. The [workbench](apps/conformance-web/README.md) now names the variable and stops before listening.

For an invalid target URL, count positions from zero within the named list. If you embed the app, handle a `String` error instead of `&'static str` from `Probes::from_json`, `Probes::with_resource_targets` and `Lifecycle::from_json`.

An empty `GNAP_LIFECYCLE_TARGETS` array now keeps signed runs off even with spaces or line breaks between the brackets. The 16 KiB limit includes whitespace around the array.

### Try the examples

[Add a write token](docs/multiple-access-tokens.md#add-a-second-right-to-your-first-read) to the first read. Try partial approval. Then grant both rights and check what still works when you revoke either token first.

The [HTTPS example](docs/durable-consumers.md#rotate-a-key-over-https) stops the AS worker before or after it commits a key rotation to SQLite. See which token survives a restart.

### Compare implementations

Follow [grant requests](docs/grant-exchanges.md) and [resource checks](docs/resource-exchanges.md) with gnap.net and iya-sts. The [comparison table](docs/profile-decisions.md#which-exchanges-have-an-outside-peer) also covers JOSE rotation and Biscuit Go. It records where each trial stopped.

## 0.24.0

### Try your first grant

The [first read](starters/read/README.md) shows how a client asks for access and uses a token. The [delegation lab](apps/delegation-demo/README.md) guides you through consent, a protected read and changes to your grant.

The [workbench](apps/conformance-web/README.md) identifies the target of each report. [Biscuit files](apps/biscuit-files/README.md) shows what happened to the selected token and which credential the next request will use.

The workbench starts with a broken continuation. The `gnap-conformance` inspector explains the repeated client and reserves its empty-list warning for empty token lists. Editing a capture clears its previous inspection.

### Upgrade a client

In `gnap-client`, `Step::Pending` now requires a validated continuation. After a start, a return from interaction or a modification, a response with no approval, continuation or GNAP error gives `ClientError::Protocol`. The session keeps its previous local state. A poll on an approved grant can still close continuation without replacing your tokens.

The client refuses an unrequested `interact.finish` or an unusable nonce. Approval or a new interaction retires the old callback. An unchanged pending interaction keeps its [unused reference](docs/contract-decisions.md#upgrade-from-0230) for the next POST.

After a decision such as `user_denied`, the next POST omits the spent reference. The SDK treats `too_fast` as a refusal before processing and retains the reference for that retry.

An ignored field inside an error object could turn a refusal into a parse error in 0.23.0. The client now honors the decision and any new wait even when that field contains a large number or deeply nested JSON.

Late callbacks after approval or a final refusal can now give `ClientError::Usage` on a direct call or redirect. `InteractCallback::from_push` now requires a JSON object.

Without a current finish offer, `accept_push` returns `ClientError::Interaction` for a well-formed push. Before `start`, 0.23.0 returned `ClientError::Usage`. Call [`as_callback_error()`](docs/contract-decisions.md#upgrade-from-0230) to reply with `unknown_interaction`.

Use `Session::usable_token(Some(label), now)` for an exact match. Pass `None` for a single token. Both `usable_token` and `usable_tokens` skip expired tokens and those recorded after `now`.

If a custom transport returns HTTP 204 with a body, `Session::revoke_token` now returns `ClientError::Protocol`. It keeps the token and its signer. Check the [server’s decision](docs/contract-decisions.md#upgrade-from-0230) before trying again.

If a token expires beyond `u64::MAX`, it stays usable through the last second the clock can represent.

With `Session::with_continuation_clock`, `Session::continuation_wait_remaining()` reports the [wait since receipt](docs/getting-started.md#run-a-grant). No offer gives `Ok(None)`. An offer without a clock gives `ClientError::Usage`. At zero, Unix time and callback checks still apply.

### Understand a refusal

The [JSON linter](crates/gnap-types/README.md#inspect-a-message-from-the-command-line) detects conflicting names even when a value is null. It now exits with 1 if `manage` on an issued token or `interact.user_code_uri` is present without a JSON object.

The `gnap-types` decoder identifies a missing error code or a wrong type in a code or description.

The [CLI](crates/gnap-conformance/README.md) gives a short explanation when it refuses an endpoint. The JSON format and exit rules stay the same. An initial HTTP 200 with an empty JSON object now [fails the lifecycle profile](docs/cli-compatibility.md#changes-introduced-in-0240). The command exits with 1 where 0.23.0 returned 2.

The `probe` command now accepts a large number in an ignored error field. A numeric error code or description still fails. The command also rejects `"continue": null`. Both `probe` and `discover` can report a [JSON reader limit](docs/cli-compatibility.md#changes-introduced-in-0240) as inconclusive.

In `gnap-types`, `HttpResponse::has_no_store()` now checks the combined header for a separate directive without an argument. Both the SDK and the signed workbench skip `no-store` inside a quoted value.

The unsigned probe and both demos now preserve cache directives around quoted non-ASCII bytes. Discovery, resource server and token pair imports reject non-object messages and syntax errors even after a number or nesting limit.

The [signed workbench](docs/authenticated-workbench.md#read-the-report) now requires an object in its JSON checks for consent, approval, rotation and denial. It compares readable token values after rotation even when the media type is wrong.

The [Biscuit comparison](docs/upstream-comparisons.md) now reports which process or local decision stopped the check. It filters child output and keeps the eight local decisions separate from the seven shared with Go.

## 0.23.0

The public SDK API is unchanged from 0.22.0. Review the [compatibility decisions for each crate](docs/contract-decisions.md) and the [nine profile choices](docs/profile-decisions.md) before upgrading. These decisions cover 0.23.x. Guarantees for 1.0 remain open.

The [migration exercise](docs/getting-started.md#keep-the-lockfile-and-previous-data) upgrades one sample application from 0.9.0 through 0.22.0. For each SDK version from 0.18.0 onward, the application saves a request, a refusal code and a terminal grant checkpoint in `export.json`. Each later build reads the earlier records and checks how the restored grant behaves.

The [CLI reader guide](docs/cli-compatibility.md) shows which report fields consumers can rely on, how to handle unfamiliar observations and how to overlap producer and reader upgrades. The compatibility checks also compile calls through direct dependencies and the facade for all three protocol roles.

## 0.22.0

The public SDK API is unchanged from 0.21.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.21.0 with one lockfile.

The [offline operator review](docs/operator-review.md) checks redacted observations for one revision and configuration. Rehearse the workflow with synthetic records before collecting evidence for [secondary devices](docs/operator-devices.md), [delivery](docs/operator-delivery.md) and [reservation recovery](docs/operator-reservations.md).

All eight deployment criteria remain partial. The [integration review](docs/operator-review.md#compare-the-separate-integration-review) still checks 76 application contracts separately.

## 0.21.0

The public SDK API is unchanged from 0.20.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.20.0 with one lockfile.

The [comparison inventory](docs/direction-inventory.md) records how far each local exchange reached in another implementation. You can compare [discovery with TwigBush](docs/router-comparison.md) and [interaction requests and finish values with SUNET](docs/interaction-comparison.md).

[Eclipse Biscuit Go reads tokens issued in Rust](docs/biscuit-comparison.md), including two restricted children of the same parent. The six comparisons report unsupported operations separately. A complete grant and deployment behavior remain open.

## 0.20.0

The public SDK API is unchanged from 0.19.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.19.0 with one lockfile.

The HTTPS starter and the delegation lab now share an [outgoing client](starters/https/README.md#reuse-the-outgoing-client) for fixed loopback endpoints. Discovery and introspection share one deadline. The example bounds pending work and shows why a lost reply can leave the outcome of a grant request unknown.

You can [copy the SQLite reservation code](docs/durable-consumers.md#reuse-the-transaction) and [reopen the store on two routes](docs/durable-consumers.md#reopen-the-store-on-two-routes). The exercises use rusqlite 0.44 and check contention, interruption and recovery. Both adapters stay outside the SDK. The first read still runs in memory.

## 0.19.0

The public SDK API is unchanged from 0.18.0. The [installation guide](docs/getting-started.md#add-the-libraries-to-your-application) now lists the direct dependencies and facade features for each role. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.18.0 with one lockfile.

[Read a protected note](starters/read/README.md#run-your-first-read) in a new Cargo project. The example uses the three SDK roles, checks the note after a refused write and signs a fresh request after revocation. A separate exercise covers [consent, continuation and token selection](starters/next/README.md).

The optional [HTTPS example](starters/https/README.md) runs on loopback and checks recovery after an interruption. The [reader checks](docs/verification.md#run-the-introductory-examples) compare fresh projects with the instructions. The [first integration protocol](docs/first-integration.md) separates reproducibility from the time a new reader needs.

## 0.18.0

The public SDK API is unchanged from 0.17.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.17.0 with one lockfile.

The [SQLite examples](docs/durable-consumers.md) follow a grant across process restarts and check how competing writes affect a decision. A loopback HTTP client checks the stored outcome when a response is lost. A separate consumer checks reservations across processes.

The [device guide](docs/device-review.md) explains how to check a push trace against a deployment and its configuration. All eight [operator criteria](conformance/triage/README.md) remain partial. Local runs cannot show how a deployed service delivers a callback or retains state.

## 0.17.0

The public SDK API is unchanged from 0.16.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.16.0 with one lockfile.

You can [compare a synthetic grant and a file policy](docs/upstream-comparisons.md) with two other implementations. The SUNET comparison checks the grant model and request proof. Eclipse Biscuit Go evaluates the file policy from the same recipe.

These comparisons run locally. They leave the server’s grant decision, token exchange between implementations and file retirement outside their scope. The [local matrix](docs/interop.md) still checks all seven directions separately.

## 0.16.0

The public SDK API is unchanged from 0.15.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.15.0 with one lockfile.

The [rotation tests](crates/gnap-conformance/tests/rotation.rs) follow a key change through the next resource request. The [request tests](crates/gnap-as/tests/jose.rs) check how the authorization server handles attached and detached JOSE messages.

A [local comparison](apps/delegation-demo/examples/proof_compare/main.rs) checks signed requests against a separate Node.js reader. The [review by role](conformance/triage/README.md) records 68 more RFC 9635 criteria. Eight criteria still need evidence from operators.

## 0.15.0

The public SDK API is unchanged from 0.14.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.14.0 with one lockfile.

The [client tests](crates/gnap-client/src/session/tests/receipt.rs) check when the polling interval starts. In the delegation lab, [browser tests](apps/delegation-demo/src/identity/tests/browser.rs) exercise consent and refusal. The [callback tests](apps/delegation-demo/src/push_finish/tests/receivers.rs) check both redirect and push before the client sends the interaction reference.

The [lifecycle tests](crates/gnap-conformance/tests/lifecycle.rs) follow access through token replacement and revocation. The [review by role](conformance/triage/README.md) records 60 more RFC 9635 criteria for interaction, continuation and token management.

## 0.14.0

The public SDK API is unchanged from 0.13.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.13.0 with one lockfile.

The [grant tests](crates/gnap-as/tests/initial_request.rs) count fields in a signed request before parsing it into a map. They check how the authorization server handles repeated flags and labels. The [token tests](crates/gnap-as/tests/multiple_tokens.rs) follow each label into the response.

The [delegation lab](apps/delegation-demo/src/identity/tests/device.rs) checks which subject identifiers each client receives. The [review by role](conformance/triage/README.md) records the results for 33 more RFC 9635 criteria, including discovery and error responses.

## 0.13.0

The public SDK API is unchanged from 0.12.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.12.0 with one lockfile.

When a policy supplies two different `sub` values for the same `iss`, the authorization server returns a fixed HTTP 500 diagnostic. It keeps the issuer and subject values out of the response. The [validation error](crates/gnap-types/src/user.rs) still gives the policy author the details.

The [resource server example](docs/resource-server-sdk.md) checks the requests that Files and Metadata sign on each registration attempt. It also checks how Files handles a changed introspection endpoint.

The [review by role](conformance/triage/README.md) now records both criteria for all 49 selected RFC 9767 decisions as full within their stated limits. The checks cover local clients, servers and policies. Operators still need to verify their own deployments.

## 0.12.0

The public SDK API is unchanged from 0.11.0. You can [rehearse an upgrade](docs/getting-started.md#keep-the-lockfile-and-previous-data) from 0.9.0 through 0.11.0 with one lockfile.

New tests cover browser consent, static user codes and the client key that binds a continuation offer. The [proof tests](crates/gnap-as/tests/proof_controls.rs) check key rotation and the creation time of HTTP signatures.

The [review by role](conformance/triage/README.md) tracks the evidence behind each decision that lacked a complete assessment in 0.11.0. For each partial criterion, you can see who can check it and what to observe.

## 0.11.0

The public SDK API is unchanged from 0.10.0. The [upgrade guide](docs/getting-started.md#keep-the-lockfile-and-previous-data) shows how to keep your lockfile, saved requests, CLI reports and grant checkpoints across upgrades.

The [SQLite example](docs/architecture.md#reopen-a-sqlite-store) checks recovery after a process stops before or after a commit. The [installed CLI checks](docs/verification.md#installed-cli-and-automation) now cover a successful token lifecycle, an `invalid_client` response and an unavailable endpoint.

The delegation lab and Biscuit Files enforce [total response deadlines](docs/verification.md#destinations-and-recipients) and reject port zero in advertised origins. Use the actual public port or omit it for the scheme’s default.

The [integration guide](conformance/integration/README.md) lists the evidence each role needs from its operator. The [comparison controls](docs/peer-controls.md) exercise project implementations locally. Third-party interoperability remains unverified.

## 0.10.0

`gnap-core` adds `Grant::checkpoint` and `Grant::from_checkpoint`. Stores can [save and restore the grant state machine](docs/architecture.md#store-recovery) without recording every operation. Existing adapters need no changes.

The [proposed compatibility policy](docs/compatibility.md) covers Rust calls, registry updates and CLI reports. Downstream checks compile generic calls and verify that imports of disabled facade modules fail.

The [role review](conformance/qualification/README.md) distinguishes acceptance from control evidence. The [comparison guide](docs/interop.md#check-an-independent-comparison-offline) explains how to record observations from independently maintained implementations.

## 0.9.0

The public SDK API is unchanged from 0.8.0. The [upgrade guide](docs/getting-started.md#upgrade-from-030-or-later) covers direct and incremental upgrades from 0.3.0, including the 0.7.0 changes to detailed interaction starts and custom Serde types.

The [SDK comparison](docs/releasing.md#compare-the-sdk) tracks public declarations and checks every combination of role features on Rust 1.95. [Downstream tests](docs/architecture.md#external-adapters) exercise wire formats and adapters. The [CLI guide](docs/verification.md#installed-cli-and-automation) documents JSON reports, exit codes and version checks for automation.

## 0.8.0

The [operational guide](docs/operational-controls.md) maps data, retention and deployment checks to each role. The [verification guide](docs/verification.md#operational-checks) covers input limits, competing grant decisions, deadlines, lost acknowledgements and recovery with a fresh session.

Run the [local workloads](docs/verification.md#local-workloads) to measure SDK operations and compare Biscuit decisions under different loads. The examples still use volatile storage. The public SDK API is unchanged.

## 0.7.0

The [review by role](conformance/review/README.md) connects 611 normative occurrences in RFC 9635 and RFC 9767 with role decisions, acceptance procedures and controls. The local replay checks 165 SDK tests and both Appendix C scenarios. The [registry check](docs/verification.md#iana-registries) compares all 110 vendored records with the RFCs before generating Rust.

`gnap-types` reads and writes a detailed interaction start with the required `mode` field. String starts, proof methods and finish methods keep their wire formats.

Rename `method` to `mode` only in start objects written by earlier SDK versions. If an extension already used `mode` as a parameter, agree on a new parameter name before migrating those objects.

If you use `MethodOrObject<T>` with your own name type, implement `gnap_types::polymorphic::NameField` for it. Set `FIELD` to `"method"` to preserve the previous encoding. For a type from another crate, use a local wrapper. The crate provides implementations for `String` and `&str`.

## 0.6.0

The [interoperability matrix](docs/interop.md) compares Rust and Node.js implementations of identity flows, resource access and JOSE proofs. It also records direct HTTP observations of Biscuit file access, attenuation and retirement. Each report identifies the revision, roles and checks for that run.

The [optional profiles guide](docs/optional-profiles.md) explains what the applications advertise and when to consider additional mechanisms. This project maintains all the peers. Interoperability with third-party products remains unverified. The public SDK API is unchanged.

## 0.5.0

The [resource server example](docs/resource-server-sdk.md#run-three-local-processes) runs an authorization server and two resource servers, Files and Metadata, in separate local HTTPS processes. It exercises discovery, resource registration, access challenges, token introspection and delegation from Files to Metadata.

CI checks the example's transcript, including what happens to delegated access when the parent token expires, rotates or is revoked. All three servers use this SDK. The public SDK API is unchanged.

## 0.4.0

`gnap-conformance c2 [--json]` and `gnap_conformance::cli::c2(started)` check both Secondary Device starts with push, approval and denial. The 72 findings cover the SDK client and authorization server in memory. Both `c1` and `c2` now check the returned token value against the server's store.

## 0.3.0

`gnap-conformance c1 [--json]` and `gnap_conformance::cli::c1(started)` check Web redirection with both SDK roles in memory. The report covers approval and denial on `local-sdk-in-memory`. Existing commands keep their endpoint arguments.

`gnap-core` adds `Grant::check_continuation(now)` to check the grant state, continuation offer and wait without changing the grant. `Grant::apply` still checks these conditions.

After authentication, `gnap-as` now returns `too_fast` during the announced wait before it evaluates the continuation content. Once the wait ends, a POST with an interaction reference on an approved grant returns `too_many_attempts`. A wrong reference on a pending grant still returns `invalid_interaction` at that point.

On an approved grant, `too_fast` and `too_many_attempts` close negotiation and preserve issued access. A pending grant can continue with the replacement credential after the new wait.

## 0.2.2

`gnap-conformance lifecycle` now stops using a token for resource reads at the client's conservative deadline. A late refusal leaves the check inconclusive because expiry could explain it. After prior acceptance and confirmed revocation, even a late 2xx fails the check. Cleanup allows for delayed delivery and checks the advertised lifetime after its last exchange.

If a rotation might have succeeded without a usable answer, the report warns about a possible replacement. Check its status at the authorization server even if the previous token has expired.

The CLI rejects missing or empty option values before connecting. Use `--access=--rotate-key` to request a right with the same spelling as an option. The terminal profile lists the checks requested. Grant details describe the actual response, and an approval without the requested token leaves the lifecycle inconclusive.

Resource checks require a presentation key known to the session. A bearer token or an unresolved binding leaves requested reads inconclusive. The client can rotate and revoke a bearer token with its own key. An unresolved token key prevents token management, but grant cleanup can still proceed. Neither case allows a key change.

The CLI counts time spent showing an interaction toward the next poll. Resource proof waits use a bounded relative delay. The new `Clock::sleep_duration` rounds up and calls `sleep_for` by default.

For custom clocks, the new `Clock::precise_elapsed_time` defaults to false. Polling requests the full delay after notification. Cleanup discounts one second from elapsed time before declaring a token expired or revoking a grant. If it can't confirm the wait within its budget, it skips the grant DELETE and reports the uncertainty.

If your clock provides precise monotonic `elapsed_duration` readings, return true from `precise_elapsed_time` to use that precision for polling and cleanup. Override `sleep_duration` for fractional delays and `sleep_for` for whole seconds with interruptible monotonic timers.

## 0.2.1

`gnap-conformance` rejects lifecycle options on `discover` and `probe`. If it can't write the report, it exits with 2. An inconclusive check also gives 2 unless another check failed. Interaction links must use visible ASCII without spaces.

`lifecycle --rotate-key` reports failed discovery as inconclusive. The report counts a refused destination profile once and distinguishes an unavailable continuation from a grant deletion. If the continuation wait outlasts cleanup, the grant may remain active.

`lifecycle` skips the interaction prompt when the profile refuses the poll or the wait exceeds the remaining time. It can still revoke the grant if the profile allows deletion. Even with `wait: 0`, successive polls use distinct signing seconds.

The report warns that a token may remain active when it lacks a management API or cleanup can't confirm revocation. Only HTTP 204 confirms revocation.

`Limits::scenario` allows eight requests plus one per whole second of the requested wait, up to 608 requests. Use the new `Bounded::for_scenario` for the CLI's transport policy. It accepts up to 32 KiB for OPTIONS and discards GET response bodies after checking headers. Existing `Bounded::with_limits` callers keep their configured body limits.

The new `Clock::elapsed_duration` defaults to whole seconds from `elapsed`. If your clock has finer precision, override it with a monotonic duration from the same origin. Cleanup uses that precision to measure the wait from receipt of the continuation.

Polling uses the new `Clock::sleep_for` method. Existing clocks inherit a default that calls `sleep_until`. If your wall clock can change, follow the CLI and override it with an interruptible monotonic timer. Within the requested wait, the CLI allows up to five seconds to recover from a backward clock step.

A timer that wakes on a whole Unix second can return a fraction of a second early. Polling and cleanup can wait another second if it fits their budget. For precise waits, provide a monotonic timer that waits the full duration. Polling tolerates up to 50 ms of scheduling delay at the end of the window.

## 0.2.0

The AS returns `invalid_flag` for repeated flags on a token request. When constructing requests in Rust, use the typed `access_token` field. Serialization rejects duplicate flags and an `access_token` entry in request extensions.

On an initial grant request, a derivation request or a PATCH modification, a malformed sibling no longer hides a repeated flag on another readable token. Other decoding failures return `invalid_request` with a generic description. Use the error code for program decisions.

**Before upgrading from 0.1.1**, check the proof declarations on stored grants and tokens. The SDK now refuses unsupported `httpsig` objects, including `{"method":"httpsig"}`. Affected clients can no longer continue or revoke the grant, rotate the token or revoke it. Introspection reports affected tokens as inactive. Revoke them or let them expire before upgrading, then request fresh grants.

Check registered resource server (RS) keys as well. If the RS sends its identity by value, update the registration and RS identity together before upgrading. They must match exactly. An unsupported declaration causes `invalid_resource_server` on introspection and resource set registration, and `request_denied` on downstream derivation. The RS authorizer reports `Unavailable` for an unsupported by-value identity before contacting the AS.

Use the string `"httpsig"` for PS256. For Ed25519 or P-256 you can also use an object with `method`, `alg` and `content-digest-alg`. See the [supported pairs](docs/support-matrix.md#proofs-keys-and-interaction). Keep the same proof parameters on key rotation.

The shared method object decoder rejects repeated field names, and a parameter cannot override `method`.

The GNAP request verifier now requires SHA-256 in any `Content-Digest` field. The standalone `verify_content_digest` still accepts SHA-512 alone. When integrating your own resolver, check the declaration with `gnap_crypto::httpsig::supports_parameters` alongside your key checks.

Use `Session::with_continuation_clock` to enforce the wait from receipt on POST, PATCH and DELETE. Supply a monotonic clock, for example `move || origin.elapsed()` with `origin` set to `std::time::Instant::now()`. Without this clock, continue to wait from receipt yourself. Existing calls still use `now` for signing, expiry and the original wait check.

Omit `access_token` instead of sending an empty array. A single token structure must contain exactly one entry. Arrays require distinct labels, including on partial approvals. These checks also apply when you construct messages in Rust. Keep typed fields out of extension maps, including those on continuations and their bound tokens. For continuation and management tokens, serialization rejects `key` and `manage` extensions, the `bearer` flag and repeated flags. Send `interact_ref` on continuation only and `existing_access_token` on initial derivation only.

The `message-shape` diagnostic reports empty token arrays as an SDK profile failure. The separate `token_exchange` import checks labels and applies no minimum array length.

Omit `error` on success. A null value fails decoding. An error accompanied by unrelated fields, even null, no longer closes the client session.

A terminal grant error without continuation now leaves the session in `Finalized`. If you implement a grant handler, call `Grant::finalize_on_error` to close negotiation while preserving issued tokens. On an approved grant, `Session::modify_grant` now returns `ClientError::Protocol` instead of `Step::Recoverable` if the AS answers `too_fast` with a continuation. The session keeps the previous continuation, which the AS may already have replaced. A failed grant deletion leaves the token's rotated signer available. Only an empty HTTP 204 confirms revocation.

Use `gnap_client::sign_request_with_key` to verify a new HTTP signature against the supplied public JWK before sending it. For inline `httpsig` keys, `Session::start` and the RS `Authorizer` now require a matching public PS256, P-256 or Ed25519 JWK. Use a configured reference for externally resolved keys. Certificates and unsupported JWK formats fail locally.

Keep `key` out of client and resource server extension maps. The client also reserves `class_id` and `display`. Within `display`, the names `name`, `uri` and `logo_uri` are reserved. Use the typed fields instead.

Use `gnap_client::discover` for an unsigned OPTIONS request to a configured HTTPS grant endpoint. The client checks the exact endpoint and limits the JSON response to `discovery::MAX_DISCOVERY_BYTES`. Omit absent discovery capabilities. `AsDiscovery` rejects nulls in defined fields, repeated top-level fields and extensions that shadow reserved fields.

Use `gnap_client::challenge::ResourceChallenge::parse` to validate a GNAP challenge against configured RS and AS URLs. The parser accepts one HTTP challenge up to `challenge::MAX_CHALLENGE_BYTES`. Review the requested rights before passing the challenge and grant request to `Session::start_from_challenge`. See the [resource-first journey](docs/support-matrix.md#starting-at-a-protected-resource).

## 0.1.1

All twelve SDK crates retain Rust 1.95 as their minimum. The optional Biscuit profile has a breaking API change in 0.1.1.

**Biscuit migration.** Update `biscuit-auth` to 7.0.0. Pass a `biscuit_auth::PrivateKey` to `gnap_biscuit::Issuer::new` in place of the removed `KeyPair`. Use `PrivateKey::new()` for a fresh Ed25519 root and `root.public()` for its public key. Update the root map passed to `VerifiedToken::from_token` to use Biscuit 7's `PublicKey`. This also applies to the `gnap::biscuit` re-export.

For ECDSA signatures, `VerifiedToken::revocation_identifiers` now returns alternate signature forms after the per-block identifiers. The live callback receives the same list. Check every entry for revocation. The authorizer also enforces a 1,000-step Datalog budget.

- Require `serde_json` 1.0.157 or later in the 1.x series and update `httpsig` to 0.0.27 and `sfv` to 0.17.
- Refresh the SDK and application lockfiles, including `url` 2.5.9 and `curve25519-dalek` 5.1.0.
- Clarify that callers wait from receipt of a continuation response before sending the next request.

If you keep a lockfile, check your resolved versions when upgrading. The [verification guide](docs/verification.md#dependencies) covers all four dependency graphs.

The delegation example now reports refusals when you poll, modify or revoke a grant. If the server offers a new continuation, the demo keeps the session open for a retry and shows the new wait. It defaults to five seconds when the server omits `wait`. Local failures leave the original deadline unchanged.

## 0.1.0

Initial public release.
