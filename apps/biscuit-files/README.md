# Biscuit files

A small GNAP application with three independent processes: an authorization server, a resource server and a browser-facing client. The AS uses the SDK's `TokenEncoder` extension to issue real Biscuit tokens. The client can restrict one locally, then prove possession of its key while presenting that exact descendant to the RS.

Try the [hosted client](https://gnap-biscuit.cleverapps.io), or follow [Run locally](#run-locally) for the three-process setup. The [delivery guide](../../docs/biscuit-public-delivery.md) covers deployment and acceptance; the [documentation index](../../docs/README.md) links other SDK guides.

The files are synthetic. The fixed AS policy immediately grants **read notes** and **write draft** for 1200 seconds, initially bound to one configured client key. It doesn't request resource-owner consent or identify a human user. The two rights remain separate: read notes doesn't grant read draft, and write draft doesn't grant write notes.

## Run locally

This standalone application requires Unix and Rust 1.98; its key-file setup relies on Unix permission modes. It doesn't change the SDK's Rust 1.95 contract. Run these commands from the repository root:

```bash
cargo build --manifest-path apps/biscuit-files/Cargo.toml --locked
export KEY_DIRECTORY="$PWD/apps/biscuit-files/.local"
export KEY_SOURCE=directory
apps/biscuit-files/target/debug/as --init-config "$KEY_DIRECTORY"
```

Initialization generates independent RSA client/RS keys and an Ed25519 Biscuit root. It creates a private directory and refuses to overwrite an existing one. It never prints private keys. The directory is ignored by Git.

Set these variables in each of three terminals:

```bash
export KEY_DIRECTORY="$PWD/apps/biscuit-files/.local"
export KEY_SOURCE=directory
export AS_ORIGIN=http://127.0.0.1:18101
export RS_ORIGIN=http://127.0.0.1:18102
export CLIENT_ORIGIN=http://127.0.0.1:18103
```

Start one process per terminal:

```bash
PORT=18101 apps/biscuit-files/target/debug/as
```

```bash
PORT=18102 apps/biscuit-files/target/debug/rs
```

```bash
PORT=18103 apps/biscuit-files/target/debug/client
```

Open [the local client](http://127.0.0.1:18103). Start a session, try both allowed operations and their forbidden counterparts, then restrict the token to notes for 120 seconds. Reading still works; writing draft no longer does. The **Session** panel shows what the client holds and will present next: its restrictive blocks in order, each with the time written in it, its key rotations and remaining key-generation attempts, and whether a retired token or a previous key can be tested. It doesn't say whether the file server will accept a request; the last file server answer shows that: accepted, refused with 401 or 403, or not decided when the file server answers another status, such as 503 when it can't reach the authorization server. The page reads the session state once when it opens, because each read counts against the session's actions. Rotation replaces the authority and restores the original approved rights on the new token. Test the retired descendant: it is denied. Revocation likewise retires the authority and all its descendants.

**Rotate the token** keeps the current presentation key. **Rotate the presentation key** generates a new PS256 key in the client process, stored in this browser session's state, and proves the old and new keys together to the AS. Read again, then use **Sign with the previous key** and **Present the retired token**: both must be refused. The retired-token probe signs with that token's correct old key, so its refusal tests live authority removal, not merely a mismatched signature.

Grant requests still authenticate the configured client identity. A key change can bind its token to another proven public PS256 key without changing that identity, the registered RS key or the Biscuit signing root. Both forms of rotation replace the managed parent authority and restore its originally approved rights; they don't carry a selected descendant's local restrictions onto the new parent.

Attenuation adds only the profile's typed exact-resource and deadline checks, and takes both a file and a duration from 1 to 600 seconds. Restrictions accumulate, so a later block can't undo an earlier one: a block for the notes, then one for the draft, allows neither. A token takes eight blocks at most. This preserves the client key; it isn't delegation to a new key or RFC 9767 downstream token derivation. Token values, management credentials and private keys stay in the client process, not in browser storage or API results. Browser sessions have separate tokens and runtime-generated replacement keys, but share the initial configured client key and synthetic files. This isn't a multi-user identity model. A bounded set of old key handles stays in session memory for the rejection probes, until the session ends.

## A live, one-use resource decision

For each proved, locally authorized file request, the RS calls the AS's fixed `/resource-check` endpoint. It sends three fields: the native authority identifier as unpadded base64url, and the nonce and creation time from the resource signature the Biscuit verifier accepted:

```json
{"authority":"<native authority signature>","nonce":"<accepted resource nonce>","created":1800000000}
```

The RS signs this request with its own PS256 key, through the SDK request-signing helper, without an access token. The AS verifies method, exact URI, body digest, timestamp and a one-use signature nonce against that RS key. The client and RS keys must differ.

The response body has just one field:

```json
{"request_allowed":true}
```

The AS also returns `Biscuit-Check-Nonce`, echoing the separate RS-to-AS HTTP signature nonce, and `Biscuit-Check-Request-SHA256`, containing the unpadded base64url SHA-256 digest of the exact request body bytes. The RS checks both headers and the strict response shape. TLS authenticates the AS in public deployments; these correlation headers aren't signatures and don't replace TLS.

A unique, live token record must match the authority identifier. Under the same lock that protects issuance, rotation and removal, the AS checks its lifetime, derives the token's current presentation-key identity from its RSA public modulus/exponent, and reserves the resource nonce for that key. The reservation isn't scoped to `kid`, an authority or an RS instance: changing any of these mustn't reopen that nonce. The AS trusts its configured RS to supply parameters from a successfully proved, locally authorized request; it doesn't reverify a resource signature here. Changing to different RSA material gives the AS a different nonce scope; returning to an earlier key doesn't erase its retained history. The RS also keeps a stricter process-local global nonce filter as an early rejection step.

The SDK owns the native-identifier and credential indexes. Its atomic grant store publishes replacements only against the revision that was read; a stale snapshot can't restore an old authority. The application retains only grant IDs for cleanup and the 64-authority capacity check, both under the same lock. This adapter is intentionally limited to one token per immediately approved grant without continuation. Expired or closed grants are removed on store access, without clearing the client key's resource reservations.

Unknown, ambiguous, expired or removed authorities, repeated resource nonces, out-of-window creation times and exhausted reservation quotas return false. Failed channel proof, malformed responses, bad correlation, unavailable clocks and transport failure never produce an allowed result. Every response is `no-store`; the RS keeps no positive decision cache. A failed or timed-out file operation can still spend its nonce, so a retry needs a freshly signed request.

This channel combines a one-use request reservation with **authority-wide revocation**, not selective revocation of individual attenuation blocks. Descendants inherit their verified authority's status. No token, descendant identifier, file content or requested path is sent to the AS. It is an application channel, not GNAP introspection or complete RFC 9767 support.

## Deployment boundaries

Use three distinct canonical HTTPS origins without a trailing slash. HTTP is accepted only when an explicit configured origin is loopback. No outbound redirect is followed, and each transport accepts only its configured origin. Incoming Host and URI authority must agree with the role's canonical origin; aliases are refused with 421, not redirected. `Forwarded` and `X-Forwarded-Host` aren't trusted. A TLS-terminating proxy must preserve the original authority; backend HTTP/HTTPS may differ from the public scheme.

Set the advertised origins with `AS_ORIGIN`, `RS_ORIGIN` and `CLIENT_ORIGIN`. Omit the default port and use a nonzero value for any explicit port. Set the listening port separately with `PORT`.

A cleartext HTTP origin with `localhost` or `127.0.0.1` binds only `127.0.0.1`; `[::1]` binds only `::1`. No DNS lookup chooses the listening interface. Prefer `127.0.0.1` as in the local examples; clients using `localhost` must support fallback to IPv4 when they try IPv6 first. A local proxy in front of HTTP mode must connect through that loopback interface. There is no environment override for the bind address.

An HTTPS origin binds `0.0.0.0`, so Clever Cloud's TLS-terminating proxy can reach the backend. The application itself still serves HTTP: the proxy and deployment firewall must prevent untrusted direct access to that backend. The Host/authority guard isn't a network-access boundary and doesn't turn cleartext backend traffic into TLS.

Distribute only these files to each process, through a private, operator-managed directory identified by `KEY_DIRECTORY`:

| Process | Required files |
| --- | --- |
| AS | `root.key`, `client.jwk`, `rs.jwk` |
| RS | `rs.pem`, `root.pub` |
| Client | `client.pem`, `root.pub` |

The shared initialization directory is a local convenience, not a recommendation to mount every key into every deployed process. No role loads another role's private key. Certificate validation remains enabled. Production key custody, registered-client/root/RS key reconfiguration and durable storage remain outside this example; per-token presentation-key rotation is demonstrated here.

For Clever Cloud, select `KEY_SOURCE=environment` and omit `KEY_DIRECTORY`. Configure the three public origin variables as above, using the deployed HTTPS origins. Each application receives only the material listed for its own role:

| Role | Environment variable | Value |
| --- | --- | --- |
| AS | `BISCUIT_AS_ROOT_PRIVATE_KEY_HEX` | Private Biscuit root in hexadecimal |
| AS | `BISCUIT_AS_CLIENT_PUBLIC_JWK` | Complete client public JWK as JSON |
| AS | `BISCUIT_AS_RS_PUBLIC_JWK` | Complete RS public JWK as JSON |
| RS | `BISCUIT_RS_PRIVATE_KEY_PEM` | RS private key as PKCS#8 PEM, with real newlines |
| RS | `BISCUIT_RS_ROOT_PUBLIC_KEY_HEX` | Public Biscuit root in hexadecimal |
| Client | `BISCUIT_CLIENT_PRIVATE_KEY_PEM` | Client private key as PKCS#8 PEM, with real newlines |
| Client | `BISCUIT_CLIENT_ROOT_PUBLIC_KEY_HEX` | Public Biscuit root in hexadecimal |

Supply these values through private deployment configuration, never repository files, commands containing keys, or build logs. Environment mode keeps keys in process memory and writes no key file. Required keys are validated before the listener starts, and errors never include PEM, JWK, hex values or parser details. The AS refuses the same RSA key for client and RS, whatever their `kid` labels.

Private platform variables are still accessible to authorized platform operators and the application process. They aren't a hardware-backed key store. Keep a protected operator backup and use dedicated demonstration keys, never production credentials. The [public delivery guide](../../docs/biscuit-public-delivery.md) describes the three-role configuration and its acceptance checks.

There is no fallback between sources. `KEY_SOURCE=directory` is the default when the selector is absent and still requires `KEY_DIRECTORY`. Environment mode rejects `KEY_DIRECTORY`; directory mode rejects recognized key environment variables. Both modes reject the presence of a recognized key variable owned by another role, without loading its material into a crypto parser. Missing, empty, malformed or oversized material stops startup. Use a clean configuration per role rather than copying one application's environment to another.

Each AS/RS accepts at most four active jobs, including bounded body reading, without an unbounded CPU queue. A worker permit is retained until its blocking job really finishes, even after client cancellation. Inbound bodies and network responses are capped at 32 KiB; file writes at 4 KiB; resource-check request bodies at 384 bytes and accepted decision responses at 64 bytes. A blocking worker drives the asynchronous HTTP client on a private Tokio runtime for each exchange. The worker must run outside asynchronous tasks. The client allows two seconds to receive response headers and two seconds for each subsequent body read. The [response reader](../../docs/verification.md#destinations-and-recipients) cancels the HTTP exchange after four seconds. Inbound body reads time out after three seconds. An oversized inbound body returns 413, a body-read timeout 408, and another body-read failure 400. These failures release admission without invoking the application or exposing the underlying error. The Biscuit verifier adds its own structural and Datalog limits; those aren't hard CPU preemption.

The client has one blocking worker, eight queued commands, at most 64 sessions, 80 actions per session, eight restrictive blocks per token, three key-generation attempts per session and four per minute across sessions, and a 20-minute session lifetime. Each successful answer about a session carries a `session` object of closed values only: `restrictions`, each with a `file` set to `notes` or `draft` and an `until` in Unix seconds; `next_request_uses`, one of `restricted`, `issued` or `none`; `key_rotations`; `key_attempts_left`; `previous_key_testable`; and `retired_token_testable`. It holds no token, key or identifier. Browser mutations require the exact Origin. After session creation, they also require an HttpOnly, SameSite=Strict session cookie, Secure under HTTPS. A timed-out command may still finish; retrying isn't an idempotency guarantee. The AS retains at most 64 live authorities. The AS and RS keep separate atomic proof-nonce stores, each holding at most 4096 entries for 600 seconds. Local proof-nonce stores refuse new proofs when full or rolled back. The AS's additional resource reservations have both a 256-entry per-client-key quota and a 4096-entry global quota. They expire against monotonic `Instant` time after 600 seconds, never by early eviction to make room. Rotation and revocation don't erase that key's reservations. The proxy must also bound connections, headers and ingress rates; these limits aren't a distributed rate-limiting service.

Runtime key generation allows three attempts per browser session and four attempts per process over a rolling minute, counting failures too. The worker executes commands serially, so generation can delay other sessions. The HTTP wait for a key change is 30 seconds rather than the usual five; a timeout doesn't establish that the AS rejected the change. Check session state before deciding what to do next. These are demonstration limits, not GNAP requirements.

Resource `created` must be within 300 seconds of AS time, with a stricter future bound of 90 seconds. This is application policy, not a GNAP requirement. The deployment budgets at most 60 seconds of AS/RS clock offset; the RS accepts 30 seconds of resource-signature skew, with a further 10-second processing and clock-adjustment margin. The tested retention invariant is `600 > 300 + 30 + 60 + 10`. The RS-to-AS channel allows 70 seconds of signature skew. These choices favor refusal over widening a window.

The AS also compares wall time with a monotonic anchor established by its first resource check while holding the reservation lock. A backwards wall clock or a deviation exceeding 10 seconds latches a refusal until the AS is restarted and **every client obtains a new grant**. A forward clock jump of more than 10 seconds relative to that anchor also triggers this latched refusal. Recovery never clears reservations while leaving authorities active. This guard doesn't eliminate every possible clock fault. Arbitrary AS/RS drift outside the stated budget is unsupported; keep host clocks synchronized rather than treating timestamps as a substitute for clock health.

All grants, authorities, nonces, sessions and file contents are in memory. An AS restart makes existing authorities unknown and therefore unusable. A restart of the RS loses its local replay history, but not the AS's resource reservations. Two RS instances at the same public origin likewise share that one-use check. Run a single AS: independent AS instances would not share token records or reservations. File contents themselves aren't replicated, and this isn't durable production storage. A live resource check and the subsequent file operation aren't a distributed transaction; there is a residual race with a concurrent revocation. Authorization is used immediately for that one request, never retained as a reusable capability.

## Verify the example

The acceptance driver exercises these three applications without loading keys or exposing tokens, cookies or response bodies in its report:

```bash
python3 -B tools/smoke_biscuit.py --as http://127.0.0.1:18101 --rs http://127.0.0.1:18102 --client http://127.0.0.1:18103 --consent
```

It creates disposable grants, writes synthetic draft content, checks allowed and forbidden operations, restricts a token locally, rotates its value, changes the presentation key twice and revokes the parent. A second session verifies that new grants still work. Positive descendant reads precede retirement probes; timing limits prevent an expired descendant from being counted as evidence of parent retirement. CI runs the driver against three local processes with fresh ephemeral keys. Its Python tests check the driver itself, not protocol conformance.

Only run it with permission to exercise all three services. It stops at the first failed check, doesn't retry mutations, and makes a best-effort revocation attempt for retained sessions. A transport or timing interruption is reported as `inconclusive`, not a protocol refusal. Network operations use a ten-second socket timeout, or forty seconds for key rotation; these aren't hard end-to-end deadlines. Resource outcomes come from the client application's JSON envelope, not an independent capture of its exchange with the RS. See the delivery guide for optional, disruptive `--maintenance` checks and the remaining evidence limits.

```bash
cargo test --manifest-path apps/biscuit-files/Cargo.toml --locked
cargo clippy --manifest-path apps/biscuit-files/Cargo.toml --all-targets --locked -- -D warnings
```

The lifecycle tests run the actual AS and client SDK with the native Biscuit encoder, real request signatures, correlated rights, attenuation deadlines, rotation and revocation. A separate test starts all three OS processes and uses HTTP. It checks wrong RS credentials, replay, browser boundaries and an AS outage after a successful read. It also replays an exact request after an RS restart, races it against two RS instances at the same public authority, and verifies that AS restart requires a new grant. Retired-token tests generate a new signature, so nonce replay isn't mistaken for successful revocation. That process flow also changes the presentation key twice, checks reads and writes with each adopted key, and refuses previous-key and retired-token probes. Targeted lifecycle tests distinguish wrong-key refusal before the live callback from retired-authority refusal after it, and preserve nonce history across a key cycle even when both keys use the same `kid`.

The [direct file test](../../docs/support-matrix.md#biscuit-file-decisions) starts only the AS and RS. It reads each status from the file service, checks that refused writes preserve the notes and verifies retirement of both the parent and its restricted descendant.

Additional tests exercise canonical authorities and worker admission after an HTTP waiter is canceled, configuration through injected lookups, and redacted malformed-JSON responses. Storage tests cover rotation during a suspended resource decision, stale writes after revocation or removal, atomic capacity enforcement, and unavailable storage. An explicitly signed empty PUT is supported: its `Content-Digest` preserves an empty body through HTTP dispatch, and the RS clears the selected writable file. A zero Content-Length alone doesn't imply message content for an otherwise bodyless management request. Listener tests inspect real socket addresses and start every role with `localhost` and `[::1]` origins while the other roles use HTTPS. These tests need IPv4 and IPv6 loopback interfaces; a runner without either must report that limitation rather than claim this coverage. Local HTTP tests don't validate a hosted TLS setup or certify conformance. The public RSA fixture used by lifecycle tests is the SDK's RFC 9421 fixture; see its [provenance](../../crates/gnap-crypto/tests/README.md).

The application uses Biscuit 7 and keeps the Ed25519 root keys in hexadecimal form. See the [Biscuit profile](../../crates/gnap-biscuit/README.md) for the exact supported grammar, trust rules and dependency boundaries.
