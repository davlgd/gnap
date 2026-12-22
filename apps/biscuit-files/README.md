# Biscuit files

Open the [hosted client](https://gnap-biscuit.cleverapps.io) or [run the three processes locally](#run-locally). Start a session and read the notes. Restrict the token to notes, then try writing the draft. The file server should refuse the write.

The authorization server (AS) grants **read notes** and **write draft** for 20 minutes. These rights are separate. You can't read the draft or write the notes. All files are synthetic. The fixed policy requires neither owner consent nor a human identity.

The AS uses the SDK's `TokenEncoder` to issue a Biscuit bound to the client's configured key. The client can add restrictions locally. For each file operation it proves possession of the key and presents the exact token to the resource server (RS).

## Run locally

Use Unix and Rust 1.98 for this application. The local key files rely on Unix permission modes. The SDK itself requires Rust 1.95. Run the setup from the repository root.

```bash
cargo build --manifest-path apps/biscuit-files/Cargo.toml --locked
export KEY_DIRECTORY="$PWD/apps/biscuit-files/.local"
export KEY_SOURCE=directory
apps/biscuit-files/target/debug/as --init-config "$KEY_DIRECTORY"
```

Initialization generates independent RSA client/RS keys and an Ed25519 Biscuit root. It creates a private directory and refuses to overwrite an existing one. It never prints private keys. The directory is ignored by Git.

Open three terminals at the repository root and set these variables in each.

```bash
export KEY_DIRECTORY="$PWD/apps/biscuit-files/.local"
export KEY_SOURCE=directory
export AS_ORIGIN=http://127.0.0.1:18101
export RS_ORIGIN=http://127.0.0.1:18102
export CLIENT_ORIGIN=http://127.0.0.1:18103
```

Start the AS in the first terminal, the RS in the second and the client in the third.

```bash
PORT=18101 apps/biscuit-files/target/debug/as
```

```bash
PORT=18102 apps/biscuit-files/target/debug/rs
```

```bash
PORT=18103 apps/biscuit-files/target/debug/client
```

### Try both rights

Open [the local client](http://127.0.0.1:18103) and choose **Start a session**. Try **Read the notes** and **Write the draft**. Both succeed. Try writing the notes and reading the draft. The file server refuses both requests.

Choose notes and 120 seconds, then **Add a restrictive block**. Read the notes again and try writing the draft. Only the read still works. A restriction can remove rights without contacting the AS.

### Read the result

Check the last file response to see what the server decided. HTTP 401 or 403 means refusal. A 503 can mean the AS was unreachable. That leaves the access decision unknown.

The session shows which credential the client will use next. It lists the restrictions in order with their deadlines, key rotations, remaining key attempts and available probes. A session can survive token revocation.

The page checks the session once on opening. After a timeout, choose **Check the session state** to see what the client holds. A status check costs one action and cannot recover a lost file response.

A session allows 80 actions, including failed attempts. The last action still shows its result. At **Action limit reached**, choose **Start a session**. Read the last file response first. Starting over or reloading clears it.

### Rotate or revoke the token

Choose **Rotate the token**. The client keeps its presentation key. The new parent restores the original rights without any local restrictions. Try **Present the retired token**. The server refuses the retired descendant.

**Rotate the presentation key** generates a new PS256 key in the client process and proves both keys to the AS. After a successful read, try **Sign with the previous key** and **Present the retired token**. Both requests should fail.

The second probe signs with the retired token's correct old key. It checks live authority removal. Key rotation preserves the configured client identity, the registered RS key and the Biscuit signing root.

Both rotations replace the managed parent. **Revoke the token** retires the authority and all its descendants. Present the retired token again and check that the server refuses it.

### Combine restrictions

Each block sets an exact file and a deadline between 1 and 600 seconds from creation. All blocks must pass. Restricting to notes and then to the draft allows neither file. You can add up to eight blocks per token.

A local restriction preserves the client key. To request a token for another server with a new binding, see [downstream delegation](../../docs/downstream-delegation.md).

The browser never receives tokens, management credentials or private keys. Sessions share the initial key and test files. Each session has its own tokens and replacement keys.

For the probes, the client retains a limited set of old key handles until the session ends.

## A live, one-use resource decision

After checking the proof and local rights, the RS calls the AS's fixed `/resource-check` endpoint. It sends the native authority identifier as unpadded base64url, plus the nonce and creation time from the accepted resource signature.

```json
{"authority":"<native authority signature>","nonce":"<accepted resource nonce>","created":1800000000}
```

The RS signs this request with its own PS256 key, through the SDK request-signing helper, without an access token. The AS verifies method, exact URI, body digest, timestamp and a one-use signature nonce against that RS key. The client and RS keys must differ.

A successful response carries one boolean field.

```json
{"request_allowed":true}
```

The AS echoes the RS-to-AS signature nonce in `Biscuit-Check-Nonce`. It returns the SHA-256 digest of the exact request body bytes as unpadded base64url in `Biscuit-Check-Request-SHA256`.

The RS checks both headers and the strict response shape. Public deployments use TLS to authenticate the AS. The headers correlate responses and provide no signature.

### Reserve a resource nonce

Exactly one live token record must match the authority identifier. Under the lock for issuance, rotation and removal, the AS checks its lifetime and reserves the resource nonce for the current presentation key.

The RSA public modulus and exponent identify the key. Changing `kid`, the authority or the RS instance can't reopen a spent nonce. Different key material creates a different scope. Returning to an earlier key preserves its retained nonce history.

The AS trusts the configured RS to send parameters from a proved, locally authorized request. It doesn't verify the resource signature again. The RS also uses a stricter, process-wide nonce filter for early refusal.

The SDK owns native-identifier and credential indexes. Its atomic grant store compares the revision before replacing a record. A stale snapshot can't restore an old authority. The application keeps grant IDs under the same lock for cleanup and the 64-authority limit.

This adapter supports one token per immediately approved grant without continuation. Store access removes expired or closed grants and preserves resource reservations for the client key.

Unknown, ambiguous, expired or removed authorities return false. So do repeated nonces, out-of-window creation times and exhausted quotas. Failed channel proof, malformed replies, bad correlation, unavailable clocks or transport failures can never authorize access.

Every response carries `no-store`. The RS caches no positive decision. An operation that fails or times out can still spend its nonce. Sign a fresh request before retrying.

Revocation covers the whole authority. Every descendant inherits its status. The lab can't revoke an individual restriction. The AS receives no token, descendant identifier, file content or requested path.

Live revocation uses a one-use reservation. The channel omits GNAP introspection and other RFC 9767 mechanisms.

## Deployment boundaries

Use three distinct canonical HTTPS origins without a trailing slash. Only explicit loopback origins may use HTTP. Each transport accepts only its configured origin and refuses redirects.

Incoming Host and URI authority must match the role's origin. Aliases receive 421. The application ignores `Forwarded` and `X-Forwarded-Host`. A TLS proxy must preserve the public authority even when the backend scheme differs.

Set the advertised origins with `AS_ORIGIN`, `RS_ORIGIN` and `CLIENT_ORIGIN`. Omit the default port and use a nonzero value for any explicit port. Set the listening port separately with `PORT`.

Over HTTP, `localhost` and `127.0.0.1` use IPv4 loopback. `[::1]` uses IPv6. Prefer an explicit address. A local proxy must also use loopback. DNS and environment overrides cannot select another interface.

An HTTPS origin binds `0.0.0.0`, so Clever Cloud's TLS-terminating proxy can reach the backend. The application itself still serves HTTP: the proxy and deployment firewall must prevent untrusted direct access to that backend. The Host/authority guard isn't a network-access boundary and doesn't turn cleartext backend traffic into TLS.

### Distribute keys by role

Use a private directory set by `KEY_DIRECTORY` for each process. Give it only the files for its role.

| Process | Required files |
| --- | --- |
| AS | `root.key`, `client.jwk`, `rs.jwk` |
| RS | `rs.pem`, `root.pub` |
| Client | `client.pem`, `root.pub` |

Only the directory is shared for local trials. Each role reads its own private key. The example verifies certificates and rotates the key used to present each token.

Your deployment must protect keys, manage changes to the registered client, root and RS keys, and provide durable storage.

On Clever Cloud, set `KEY_SOURCE=environment`, omit `KEY_DIRECTORY` and supply the three public HTTPS origins. Give each application only the variables for its role.

| Role | Environment variable | Value |
| --- | --- | --- |
| AS | `BISCUIT_AS_ROOT_PRIVATE_KEY_HEX` | Private Biscuit root in hexadecimal |
| AS | `BISCUIT_AS_CLIENT_PUBLIC_JWK` | Complete client public JWK as JSON |
| AS | `BISCUIT_AS_RS_PUBLIC_JWK` | Complete RS public JWK as JSON |
| RS | `BISCUIT_RS_PRIVATE_KEY_PEM` | RS private key as PKCS#8 PEM, with real newlines |
| RS | `BISCUIT_RS_ROOT_PUBLIC_KEY_HEX` | Public Biscuit root in hexadecimal |
| Client | `BISCUIT_CLIENT_PRIVATE_KEY_PEM` | Client private key as PKCS#8 PEM, with real newlines |
| Client | `BISCUIT_CLIENT_ROOT_PUBLIC_KEY_HEX` | Public Biscuit root in hexadecimal |

Supply these values through private deployment configuration. Keep keys out of repository files, command arguments and build logs. In environment mode the process holds keys in memory and writes no key file.

The application checks the keys before it starts listening. Its errors omit PEM, JWK, hex values and parser details. The AS rejects a shared RSA key for the client and the RS even if their `kid` labels differ.

Private platform variables are still accessible to authorized platform operators and the application process. They aren't a hardware-backed key store. Keep a protected operator backup and use dedicated demonstration keys, never production credentials. The [public delivery guide](../../docs/biscuit-public-delivery.md) describes the three-role configuration and its acceptance checks.

The default `KEY_SOURCE=directory` requires `KEY_DIRECTORY` and rejects known key environment variables. Environment mode rejects `KEY_DIRECTORY`. Neither mode falls back to the other.

Both modes reject key variables for another role before parsing their contents. Missing, empty, malformed or oversized material stops startup. Use separate configuration for each role.

### Worker and request limits

| Resource | Limit |
| --- | --- |
| AS and RS | Four active jobs each, including body reads |
| Client | One blocking worker, eight queued commands |
| Browser | 64 sessions, 80 actions per session, 20 minutes each |
| Request and response bodies | 32 KiB, with 4 KiB for file writes |
| Resource check | 384 bytes per request, 64 bytes per decision response |
| Inbound body | Three seconds |
| Outbound HTTP | Two seconds for headers and each read, four seconds total |

A worker holds its permit until the blocking job ends, even if the caller cancels. It drives a private Tokio runtime outside async tasks. The [response reader](../../docs/verification.md#destinations-and-recipients) cancels the HTTP exchange at its deadline. The verifier's structural and Datalog limits can't preempt CPU work.

An oversized body gets 413, a read timeout gets 408 and other read failures get 400. Each releases admission before application code runs, without exposing the underlying error. The proxy must also bound connections, headers and ingress rates.

Browser changes require the exact Origin. After session creation they also require an HttpOnly, SameSite=Strict cookie with Secure on HTTPS. A command can finish after the caller times out. Check session state before repeating an operation.

### Inspect the session

Each successful session reply contains only known fields. The `session` object omits tokens, keys and identifiers.

| Field | What it shows |
| --- | --- |
| `restrictions` | Each block's `file` (`notes` or `draft`) and `until` in Unix seconds |
| `next_request_uses` | `restricted`, `issued` or `none` |
| `key_rotations` and `key_attempts_left` | Successful changes and remaining attempts |
| `previous_key_testable` and `retired_token_testable` | Which refusal probes are available |

Key generation allows three attempts per session and four per process in a rolling minute, including failures. The serial worker can delay other sessions during generation.

The HTTP wait is 30 seconds for a key change and five seconds otherwise. A timeout leaves the outcome uncertain.

### Replay and clock limits

The AS keeps up to 64 live authorities. The AS and RS each reserve up to 4,096 proof nonces atomically for 600 seconds. Local stores refuse new proofs when full or after clock rollback.

The AS also keeps up to 256 resource reservations per client key and 4,096 globally. They expire after 600 seconds of monotonic time. The AS never evicts them early, even during rotation or revocation.

The AS accepts a resource `created` time up to 300 seconds in the past or 90 seconds in the future. The RS allows 30 seconds of resource-signature skew. The RS-to-AS channel allows 70 seconds of signature skew.

With up to 60 seconds between AS and RS clocks and ten seconds for processing and adjustments, the retention check is `600 > 300 + 30 + 60 + 10`. These limits belong to this deployment.

The AS sets a monotonic reference under the reservation lock on the first resource check. If wall time goes backwards or differs from that reference by more than ten seconds in either direction, it stops approving requests.

Restart the AS and have **every client obtain a fresh grant**. Recovery never clears reservations while leaving authorities active. Keep hosts synchronized. This guard can't cover arbitrary clock faults.

### Restart a service

The [client](tests/processes.rs) loses its sessions on restart. If a check returns HTTP 401, choose **Start a session**.

All state and file contents live in memory. Restarting the AS makes existing authorities unknown. Restarting an RS removes its local replay history but leaves the AS reservations in place. Two RS instances at the same origin share that check.

Run a single AS. Independent instances wouldn't share token records or reservations. File contents aren't replicated. A concurrent revocation can race a file operation after its live check. Each authorization applies immediately to that one request only.

## Verify the example

Run the acceptance driver only with permission to exercise all three services. It creates disposable grants and writes synthetic draft content. Its report omits tokens, cookies and response bodies. It never loads keys.

```bash
python3 -B tools/smoke_biscuit.py --as http://127.0.0.1:18101 --rs http://127.0.0.1:18102 --client http://127.0.0.1:18103 --consent
```

The driver checks allowed and refused operations, adds a restriction, rotates the token, changes its key twice and revokes the parent. A second session confirms new grants still work. Successful descendant reads and timing checks distinguish retirement from expiry.

CI uses three local processes with fresh keys. The Python tests check the driver. Its observations come from the client JSON response. It has no independent capture of the RS exchange.

The driver stops at the first failure, never retries mutations and attempts to revoke retained sessions. Timing or transport interruptions give `inconclusive`. Socket timeouts are ten seconds, or forty for key rotation. They don't bound the complete exchange.

See the [delivery guide](../../docs/biscuit-public-delivery.md) before using the disruptive `--maintenance` checks. Run the application tests and linter from the repository root.

```bash
cargo test --manifest-path apps/biscuit-files/Cargo.toml --locked
cargo clippy --manifest-path apps/biscuit-files/Cargo.toml --all-targets --locked -- -D warnings
```

The lifecycle tests run the AS and client SDK with the native Biscuit encoder and real signatures. They check correlated rights, deadlines, rotation and revocation. They distinguish wrong-key refusal before the live callback from retired authority after it.

A separate HTTP test starts all three processes. It checks wrong RS credentials, replay, browser boundaries and AS outage after a successful read. It replays a request after RS restart, races two RS instances at one authority and requires a fresh grant after AS restart.

That test changes the presentation key twice. It checks each new key for reads and writes, then tests previous keys and retired tokens. Fresh signatures distinguish retirement from nonce replay.

Lifecycle tests also track nonce history across a key cycle with matching `kid` values.

The [direct file test](../../docs/support-matrix.md#biscuit-file-decisions) starts only the AS and RS. It reads each status from the file service, checks that refused writes preserve the notes and verifies retirement of both the parent and its restricted descendant.

Other tests cover canonical authorities, cancellation, worker admission, configuration lookups and redacted JSON errors.

Storage tests cover rotation during a suspended decision, stale writes after removal or revocation, capacity limits and outages.

A signed empty PUT with `Content-Digest` clears a writable file. A zero Content-Length alone doesn't turn a bodyless management request into one with content.

Listener tests check real socket addresses for each role with `localhost` and `[::1]` while the other roles use HTTPS. Report any missing IPv4 or IPv6 loopback interface as a test limitation. Local HTTP results establish neither hosted TLS behavior nor conformance.

The lifecycle tests use the SDK's public RFC 9421 RSA fixture. See its [provenance and notices](../../crates/gnap-crypto/tests/README.md).

The application uses Biscuit 7 and keeps the Ed25519 root keys in hexadecimal form. See the [Biscuit profile](../../crates/gnap-biscuit/README.md) for the exact supported grammar, trust rules and dependency boundaries.
