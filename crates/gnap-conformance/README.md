# gnap-conformance

Selected checks of GNAP ([RFC 9635](https://www.rfc-editor.org/rfc/rfc9635)) and GNAP resource-server ([RFC 9767](https://www.rfc-editor.org/rfc/rfc9767)) messages and servers, as a library and a command line. Each check names the clause it relies on; passing the selected checks isn't conformance, and no report is a certification.

[Read a protected note](https://github.com/davlgd/gnap/blob/main/starters/read/README.md#run-your-first-read) in a new Cargo project with all three GNAP roles.

Install the command with `cargo install gnap-conformance`, or add the library with `cargo add gnap-conformance`.

## Check a saved message offline

Look for `analyze` in `gnap-conformance --help`. The 0.24.0 package on crates.io lacks this command. A local build can include it under the same version number.

Write one [workbench import](https://github.com/davlgd/gnap/blob/main/apps/conformance-web/README.md#prepare-an-import) as a JSON object on standard input. The command uses the same decoder as the web route. It accepts no endpoint and sends nothing. Try this synthetic grant response.

```bash
gnap-conformance analyze --json <<'JSON'
{
  "kind": "grant_response",
  "body": "{\"error\":\"invalid_request\"}",
  "headers": [["Cache-Control", "no-store"]]
}
JSON
```

Both `message-shape` and `response-no-store` pass, so the command exits with 0 despite the GNAP error. The `grant-lifecycle` check stays `not_tested`. One response can't establish consent, token validity or revocation.

For a text report, save the object as `import.json` and run `gnap-conformance analyze < import.json`. Prefer a file for long messages. Your terminal can cut a pasted line before the command sees it.

If your CLI lacks `analyze`, save `import.json` at the root of a [checkout](https://github.com/davlgd/gnap) with the reader and run it there.

```bash
cargo run --quiet --locked -p gnap-conformance -- analyze --json < import.json
```

If the response had no headers, set `headers` to `[]`. The `response-no-store` check fails and the command exits with 1. If you didn't capture the headers, omit the field. The check then reads `not_tested`.

Limit the envelope to 65,536 bytes including whitespace. After JSON unescaping, the `body` string can hold up to 32,768 UTF-8 bytes. Encode CRLF as `\r\n` and preserve repeated header pairs in order.

For an [error sent to a resource server](https://github.com/davlgd/gnap/blob/main/docs/resource-exchanges.md#read-the-status-and-error-code-separately), use `rs_error_response`. Supply a nonempty ASCII code as a string or in the object’s `code` field. If you captured the HTTP status, put `http_status` inside `rs_context`.

Supply the captured `Content-Digest` field separately as `content_digest`. Changing even one byte of the body can invalidate the digest. The `as_discovery` profile skips this check. For `token_exchange`, omit both `headers` and `content_digest`.

Use synthetic data. Reports and diagnostics omit submitted values and parser errors. Keep credentials and personal data out of captures, shell history and pipeline logs.

For automation, `analyze --json` writes the import report with `schema_version`, `kind`, `profile` and `checks`. Each check has an `id` and a `status` of `pass`, `fail` or `not_tested`. The [reader guide](https://github.com/davlgd/gnap/blob/main/docs/cli-compatibility.md#read-an-import) explains how to handle missing evidence.

| Exit | How to read an import |
| --- | --- |
| 0 | At least one check passed. None failed or was undecided. Require a pass for the specific check you need. |
| 1 | At least one check failed. Check for malformed messages and reader limits, even with valid JSON. |
| 2 with a report | No check failed, but one was undecided or none passed. Review the details before acting. |
| 2 without a usable report | Read stderr. An invalid or oversized envelope produces no report. Check arguments and I/O errors too. |

A valid JSON object can exceed the reader's number or nesting limits. For `grant_request`, `grant_response` and `continue_request`, this can fail `message-shape`. Other kinds leave the JSON object check undecided in this case. An array still fails that check.

For those three kinds, `message-shape` fails if the SDK rejects the body. If the SDK reads it but the analyzer can't verify unique names in each object, `message-shape` stays `not_tested`. With no failed check, the command exits with 2.

If a grant includes `manage`, [check the offer](https://github.com/davlgd/gnap/blob/main/docs/token-management.md). The reader distinguishes a missing object from a credential that repeats the resource token.

## Exercise Web redirection locally

Run `c1` from the repository root to check the client and authorization server in memory.

```bash
cargo run --locked -p gnap-conformance -- c1 --json
```

With a binary newer than 0.2.2 that includes `c1`, run `gnap-conformance c1 --json`. Omit `--json` for text. The command accepts no endpoint or network options. Two sessions simulate approval and denial with a virtual clock and direct callbacks.

Each ID names the case (`allow` or `deny`), role (`client` or `as`) and check. Both roles report the eight [Appendix C.1](https://www.rfc-editor.org/rfc/rfc9635.html#appendix-C.1) features and a decision. Missing observations stay inconclusive.

For denial, this scenario requires HTTP 400 and a JSON object whose only member is `error` with the code `user_denied`. The status and the absence of `continue` are local requirements. [Section 3.6](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.6) allows `continue` alongside `error` while the grant is pending and forbids other response fields. [Section 5.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-5.1) shows a refusal with a continuation. The server must withhold access and identity. The client must recognize the refusal and retain no usable access token, continuation, identifier or assertion.

The scenario checks that the client sends the intended grant request without extra fields. Both outcomes require a final JSON response with `Cache-Control: no-store` and no continuation. On approval, the scenario expects HTTP 200 without an error or further interaction. It checks the token value against the server’s store and verifies that the client can use the read token just before its local lifetime ends and stops at expiry. It makes no resource request. An invalid client proof can leave the server's decision inconclusive.

The client sends `httpsig` without parameters and one public `jwk` with `alg` set to PS256. The scenario requires distinct, nonempty signature nonces on the two requests. The SDK follows [§7.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-7.1) for the `jwks` wording in Appendix C. Both roles use redirect start and finish with SHA-256. This local scenario accepts no extension fields in the `interact` response. The client rejects an altered hash and refuses to continue before a valid callback. It accepts the valid callback once and rejects a replay. These checks send no request.

The test pins the AS endpoint, issuer and a separate assertion key. It uses the client's key thumbprint as the ID Token audience and the finish nonce as the assertion nonce. These are local conventions. The client verifies the ID Token. The scenario compares the opaque identifier in the session with the synthetic owner. Browser tests and independent exchanges run separately.

## Exercise Secondary Device locally

From the repository root, run

```bash
cargo run --locked -p gnap-conformance -- c2 --json
```

With a binary newer than 0.3.0 that includes `c2`, run `gnap-conformance c2 --json`. Omit `--json` for text. The command accepts no endpoint or network options.

Four in-memory sessions cover approval and denial for each [Appendix C.2](https://www.rfc-editor.org/rfc/rfc9635.html#appendix-C.2) start. Each requests one mode. For `user_code` the entry URI is agreed in advance. For `user_code_uri` the server must return that URI with the code. The scenario requires the canonical SDK code, resolves it after the announced wait and checks the push destination. It passes the JSON body directly to the client. The client must reject an altered hash, refuse continuation without a valid callback, accept the genuine push once and reject its replay.

The two starts use different client keys and issuers. They share the Web redirection scenario's PS256 proof, single public JWK, SHA-256, token and identity checks. Each approval must bind the opaque identifier and verified ID Token to the synthetic owner. Refusal must withhold access and identity.

The report contains 72 checks. Each ID names the start, decision, role and check, as in `c2-user_code_uri-allow-client-id-token`. The target is `local-sdk-in-memory`. Consent is simulated. The command exercises no browser, HTTP delivery, owner authentication, physical device or independent peer.

## Try the commands on loopback

Start [the delegation lab](https://github.com/davlgd/gnap/blob/main/apps/delegation-demo/README.md#run) on your machine. In another terminal, run each command separately from the repository root.

```bash
endpoint=http://127.0.0.1:8080/gnap
cargo run -q --locked -p gnap-conformance -- discover "$endpoint" --allow-loopback-http
cargo run -q --locked -p gnap-conformance -- probe "$endpoint" --allow-loopback-http --json
cargo run -q --locked -p gnap-conformance -- lifecycle "$endpoint" --allow-loopback-http \
  --access synthetic-folder:read --wait 0
```

Without `--allow-loopback-http`, each command refuses this address before sending a request. The option permits HTTP to `localhost`, `127.0.0.1` or `[::1]` for local tests. It doesn't change the discovery checks.

The grant endpoint and `--resource` URL can each take up to 2,048 bytes. A refusal names the command and explains what to change. Run `gnap-conformance --help` for all commands and options.

- `discover` exits with 1. HTTP 200 and the URL match pass, but `discovery-endpoint` requires HTTPS.
- `probe` exits with 0. The lab refuses the malformed grant. Five checks pass and one is skipped.
- `lifecycle` exits with 2. The lab restricts external clients. The signed grant check stays inconclusive.

## Check a server from the command line

`gnap-conformance` runs selected checks against an authorization server you name, and prints a report. Install it from crates.io. Then use the installed command with an endpoint you have permission to check. The URLs below are placeholders.

```bash
cargo install gnap-conformance
gnap-conformance discover https://as.example/gnap
gnap-conformance probe https://as.example/gnap --json
```

`discover` sends `OPTIONS` to the grant endpoint and checks its discovery document ([RFC 9635 §9](https://www.rfc-editor.org/rfc/rfc9635.html#section-9)), without fetching any link it announces. `probe` sends a malformed initial grant request, which carries no client or proof, and checks the refusal ([§3.6](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.6)). Each command sends only that request, through the bounded transport of this crate: no proxy, redirect, or retry, public addresses pinned, and bounded time and sizes.

`lifecycle` runs one grant from request to revocation with a key it generates in memory, never shown or stored:

```bash
gnap-conformance lifecycle https://as.example/gnap \
  --proof jwsd --alg EdDSA --access read --resource https://rs.example/files --rotate-key
```

Use these options only with `lifecycle`. Choose `httpsig` with PS256, ES256 or EdDSA, or `jws` or `jwsd` with RS256, ES256 or EdDSA. Pass `--access` up to eight times, with a nonempty string or a JSON object for each right. If a right matches a command line option, use the attached form. For example, `--access=--rotate-key` requests the literal right `--rotate-key` without enabling key rotation.

The scenario requests a token with a redirect start and no finish. While the grant is pending, it polls for up to `--wait` seconds (120 by default, at most 600). It never follows the interaction link. It shows the link only if the profile allows the next poll and its delay fits in the remaining time. To appear on standard error, the link must pass the URL checks and contain only visible ASCII without spaces.

Time spent showing an interaction counts toward the next poll's delay. The CLI measures the remaining delay with a monotonic timer. An approval without the requested token leaves the token check inconclusive, even if the AS returned subject information.

With a management API and a usable signing key, the scenario tries to rotate the token's value and then revoke it. Only HTTP 204 confirms revocation. Without a management API, the scenario can't rotate or revoke the token. The report warns if the token may remain active.

With `--rotate-key`, the scenario tries to change the token's key before revocation if the AS announces support and the client knows the presentation key. Discovery accepts up to 32 KiB. Failed discovery leaves key rotation inconclusive. A valid document that omits support or declares it false skips the check.

With `--resource`, the scenario tries a GET after issuance, just before revocation and again after confirmed revocation. Each request uses a fresh proof. A requested read stays inconclusive if the client has no presentation key for the token. In that case the scenario sends no GET.

The client can use its own key to rotate and revoke a bearer token. A bearer token has no presentation key. Even if the AS supports key rotation, `--rotate-key` sends no request to change that key. The check stays inconclusive.

If the AS supplies an explicit token key the session can't resolve, the scenario sends neither a rotation request nor a token DELETE. The token may remain active. The scenario still tries to revoke the grant if it has a usable continuation.

The checks use the HTTP status and discard the body. A refusal after revocation counts only if the resource accepted the same token and key just before revocation. A 2xx after confirmed revocation then fails the check even if it arrives late.

For resource reads, the client counts `expires_in` from the request that obtained the token. The scenario sends each GET inside that window. To establish acceptance before revocation or refusal afterwards, the response must arrive inside it too. A refusal that arrives later could be due to expiry alone.

Cleanup counts the advertised lifetime from receipt, since a slow response can leave the token active after the client stops using it. The report checks that lifetime after the final cleanup response.

If the AS may have rotated the token but the client couldn't confirm the result, check the replacement at the AS. The client can manage only the last token it accepted. That token's expiry tells you nothing about a replacement.

Press Ctrl+C once to let cleanup run. A second interrupt quits immediately. Cleanup has its own budget. It tries to revoke any remaining managed token, then the grant if it still has a continuation.

Cleanup waits up to ten seconds before its first request. If the continuation wait hasn't elapsed when cleanup reaches the grant, the report says it sent no grant DELETE. The grant may remain active.

If the first grant reply is lost or too large, or the client rejects it, a token may still be active. Check the grant status at the AS, including any issued tokens. Without a usable continuation, the scenario can't revoke the grant. The report omits `grant-revocation`.

The scenario contacts only the destinations you supply and the exact continuation and management URIs on the grant endpoint's origin that the AS returns. It reports other origins without following them. A denial by the resource owner ends the scenario without a failure. Other GNAP errors on continuation leave the interaction inconclusive.

## Read the report

For `analyze`, read the [import report](https://github.com/davlgd/gnap/blob/main/crates/gnap-conformance/README.md#check-a-saved-message-offline). The following fields apply to `c1`, `c2` and the three network commands.

For `discover`, `probe` and `lifecycle`, use an HTTPS URL such as `https://as.example/gnap`. The same URL rules apply to `--resource`, as in `https://rs.example/files`.

Use a lowercase public DNS name and a path (`/` for the root). Omit the port, even `:443`. Avoid `.` and `..` path segments.

Use Punycode for non-ASCII domain labels. For example, write `café.example` as `xn--caf-dma.example`.

Use `/` between path segments. Write `/a/b` for two segments or `/a%5Cb` for one with a literal backslash.

Percent-encode spaces and non-ASCII characters in the path. Write `/café menu` as `/caf%C3%A9%20menu`. Also encode double quotes, angle brackets, carets, backticks and literal braces. Write `/files/{id}` as `/files/%7Bid%7D`.

Leave out credentials, query and fragment. The report names the endpoint, so keep sensitive data out of the path.

Each check cites its clause and reports `passed`, `failed`, `inconclusive`, `skipped` or `not_applicable`. Unreached steps in `c1` and `c2` appear as `inconclusive`.

The `lifecycle` command marks unreached token and resource checks as `skipped`. Some findings depend on reaching an interaction or holding a grant. They can be absent.

An initial HTTP 200 with an empty JSON object fails this client profile. So does a callback nonce the client never requested. Check the grant status at the server before retrying.

Use `--json` for the `gnap-conformance/1` schema. The lifecycle profile records the proof, algorithm, number of rights, wait and requested checks. It omits the rights themselves and the resource URI.

Save stdout, stderr and the exit code separately. Use the [report guide](https://github.com/davlgd/gnap/blob/main/docs/cli-compatibility.md) when automating these checks.

| Exit | What to do next |
| --- | --- |
| 0 | Read the scope and skipped checks before relying on a pass. |
| 1 | At least one check failed. Compare its detail and reference with the server behavior. |
| 2 with a report | No check failed, but a check was inconclusive or none passed. Check reachability and server policy. |
| 2 without a usable report | Read stderr. Correct the arguments or output destination before retrying. |

After an interrupted lifecycle, check the grant at the AS before starting again. Passing selected checks doesn't establish conformance.

The CLI uses rustls for HTTPS. On Linux, rustls loads the system's certificate authorities and fails if it finds none. Building the AWS-LC cryptographic backend requires a C compiler.

## Use the library

Call `gnap_conformance::cli::c1(started)` with a Unix timestamp in seconds for the local Web redirection report. Use `gnap_conformance::cli::c2(started)` for Secondary Device.

`analyze` checks one captured message offline, and fetches nothing. The `discovery` and `probe` modules check a captured discovery document and a captured answer to a malformed grant request. The `scenario` module runs the lifecycle scenario over any `HttpTransport`, and `net` provides the command line's bounded transport. The [diagnostic workbench](https://github.com/davlgd/gnap/blob/main/apps/conformance-web/README.md) is a web page over these checks, and the API documentation is on [docs.rs](https://docs.rs/gnap-conformance).

## Verify

Run the tests from the repository root or the unpacked `gnap-conformance` package.

```bash
cargo test -p gnap-conformance --locked
```

Part of [gnap](https://github.com/davlgd/gnap). Rust 1.95 or newer; Apache-2.0.
