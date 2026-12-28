# GNAP diagnostic workbench

Open the [hosted workbench](https://gnap-conformance.cleverapps.io) or [run it locally](#run-and-test). Choose **Load an invalid continuation**, then **Analyze the message**. The report flags `message-shape` because the initial request already identified the client.

Remove `client` and leave `{}`. Editing the input clears the inspection report. Analyze again to see the shape pass. The workbench still needs more evidence to check a signature or a live grant.

Use only synthetic messages. The inspector sends the text to the workbench server. Never paste production credentials, private keys or personal data. A passing check covers only the named rule. No report certifies an implementation.

| Action | What it sends |
| --- | --- |
| [Inspect a message](#tested-scope-and-its-limits) | The sample goes to the workbench. It never follows a URL in the sample. |
| [Probe an endpoint](#bounded-live-asrs-probes) | One unsigned request to a target the operator approved. |
| [Run a lifecycle](../../docs/authenticated-workbench.md) | Signed requests to an approved server pair, with manual consent. |
| [Use the CLI](#check-a-server-from-the-command-line) | `analyze` reads a saved message offline. Local scenarios stay in memory. Server commands contact the selected endpoint. |

Get the endpoint owner's permission before probing or starting a signed run. The [authenticated lifecycle](../../docs/authenticated-workbench.md) uses a separate client key to check resource access, replay, rotation and revocation.

This feature is off by default. When you configure a target, the signed run page links to the current public key. After each workbench restart, ask the authorization server (AS) operator to approve that key.

## Run and test

Use Rust 1.98 for the application and the Node.js version in [mise.toml](../../mise.toml) for UI tests. Run from the repository root. The workbench listens on all IPv4 interfaces. Keep the development port private and put public deployments behind a TLS proxy.

```bash
cargo test --manifest-path apps/conformance-web/Cargo.toml --locked
node --test apps/ui/tests/*.test.mjs apps/conformance-web/tests/ui/*.test.mjs
cargo run --manifest-path apps/conformance-web/Cargo.toml --locked
```

Open <http://localhost:8080>. The inspector and probe share a report. Use `/inspect` and `/probe` for their sections. The signed lifecycle has its own `/lifecycle` page. The health endpoint `/health` returns `ok`.

Set `PORT` to an integer from 0 to 65535 to change the default port of 8080. With `0`, the system chooses a port. The startup message gives its number.

For a [signed run](../../docs/authenticated-workbench.md#approve-the-workbenchs-public-key) directly on loopback, use a fixed port. With `PORT=8080` and `GNAP_WORKBENCH_ORIGIN=http://127.0.0.1:8080`, open <http://127.0.0.1:8080/lifecycle>. The host and port must both match.

Use UTF-8 for `PORT`, target lists and the origin. The workbench stops and names any variable it can't decode.

UI tests run the scripts and shared `apps/ui` helpers with small DOM test doubles. They require no npm dependencies and don't render a browser. The executable embeds static assets.

### Inspect a sample over HTTP

In a second terminal, submit the invalid continuation from the repository root. Expect HTTP 200 and a failed `message-shape` check. A successful HTTP response means the analysis ran.

```bash
curl --fail-with-body http://localhost:8080/api/analyze \
  -H 'Content-Type: application/json' \
  --data-binary @apps/conformance-web/fixtures/invalid-continuation.json
```

### Prepare an import

Use this envelope for a grant response. Keep `body` as a string so the digest check sees the UTF-8 bytes you captured.

The browser form converts line breaks to LF. For a message with CRLF, send the envelope directly to `POST /api/analyze`. Encode each original line break as `\r\n` in the JSON string. Even a single changed byte affects the digest.

```json
{
  "kind": "grant_response",
  "body": "{\"error\":\"invalid_request\"}",
  "headers": [["Content-Type", "application/json"], ["Cache-Control", "no-store"]],
  "content_digest": null
}
```

To check an issued token, [inspect a management offer](../../docs/token-management.md). Try replacing the object with a URL, then compare that result with a token that repeats its own value.

Choose `grant_request`, `grant_response` or `continue_request` for core messages. The workbench also checks AS discovery, eight RFC 9767 messages and pairs of token requests and responses.

For core messages, each name should appear only once per JSON object. If the SDK can read the message but the analyzer can't verify unique names, `message-shape` stays `not_tested`. Read the check for details.

Omit `headers` if you didn't capture them. Send `[]` if none arrived. Keep repeated fields separate. The analyzer doesn't infer a signed request from the headers.

Supply the exact combined digest field in `content_digest`. The `as_discovery` profile skips this check. For `token_exchange`, omit both `headers` and `content_digest`.

Reports give each check a stable ID, scope, status (`pass`, `fail` or `not_tested`), RFC link and advice on failure. They record the source (`import` or `live`), harness version, optional `CC_COMMIT_ID` and UTC Unix observation time.

If the workbench cannot reach a probe target, it returns HTTP 502. The outcome remains inconclusive. Downloads omit the submitted body and raw server replies.

Clearing the report or switching message type prevents late replies from restoring obsolete results. Requests already sent continue.

## Check a server from the command line

Check `gnap-conformance --help` for [`analyze`](../../crates/gnap-conformance/README.md#check-a-saved-message-offline). It reads one saved message offline using the same decoder as `POST /api/analyze`. Add `--json` for the workbench report.

If your CLI lacks `analyze`, save the [example envelope](#prepare-an-import) as `import.json` at the root of this checkout. Run the reader from there.

```bash
cargo run --quiet --locked -p gnap-conformance -- analyze --json < import.json
```

Install the [command](../../crates/gnap-conformance/README.md) with `cargo install gnap-conformance`. Its `discover`, `probe` and `lifecycle` commands take an AS endpoint and print text or JSON. Use the workbench to paste messages or probe a resource server (RS) anonymously.

From this checkout, run `cargo run --locked -p gnap-conformance -- c1 --json` for the [local Web redirection scenario](../../crates/gnap-conformance/README.md#exercise-web-redirection-locally). It simulates consent in memory between SDK roles. It takes no endpoint and runs separately from the workbench.

## Tested scope and its limits

The core imports share `gnap-types` deserialization and validators with the SDK. They check JSON shape, polymorphic fields and the ban on repeating `client` in continuations. They also check selected key, display, finish, continuation, token and subject-identifier rules.

For an AS response, they check captured `Cache-Control: no-store`. If you supply a body digest, `gnap-crypto` checks it against the captured bytes. Missing optional evidence stays `not_tested`.

Even an empty grant response can pass a JSON shape check. A single message can't establish the state of a grant, complete key validity, extension semantics, signatures, replay protection, assertion authenticity or effective rights.

The signed scenario tests selected live outcomes separately. It can't authenticate a pasted message, establish all RFC 9767 behavior or prove interoperability with another vendor.

### AS discovery diagnostics (RFC 9635 section 9)

The `as_discovery` kind checks a captured response without fetching its URLs. Load the synthetic discovery example or POST [the discovery fixture](fixtures/as-discovery.json) to `/api/analyze`.

```json
{
  "kind": "as_discovery",
  "body": "{\"grant_request_endpoint\":\"https://test-as.example/gnap\",\"key_proofs_supported\":[\"httpsig\"],\"key_rotation_supported\":false}",
  "headers": [["Content-Type", "application/json"]],
  "queried_endpoint": "https://test-as.example/gnap",
  "http_status": 200
}
```

Supply `queried_endpoint` (up to 4,096 UTF-8 bytes) and `http_status` (100 to 599) when available. Omitting either leaves that comparison `not_tested`. Malformed JSON or a missing required endpoint still fails.

Non-null discovery context on another message kind fails the import. Discovery imports don't verify digests or signatures. The checks use a separate implementation from the SDK's `AsDiscovery::validate_for` and deserializer.

#### Read the discovery checks

This OPTIONS profile expects HTTP 200. [RFC 9635 §9](https://www.rfc-editor.org/rfc/rfc9635.html#section-9) doesn't require that specific status. The profile checks for one `application/json` Content-Type and a JSON object.

At a number or nesting limit, the reader checks the remaining syntax. Malformed JSON fails, as does an array or number in place of the object. A limit inside a valid object leaves the result `not_tested`. Status and media type checks still run when you supply them.

Duplicate top-level members fail an ambiguity check. RFC 8259 recommends unique names. Dependent checks never choose the last duplicate to resolve the ambiguity.

The `grant_request_endpoint` string needs HTTPS, a host and no fragment. The diagnostic compares it exactly with the queried URL, without normalization. Imports allow a path, query and port.

Even the SDK's development header can't make HTTP loopback satisfy the HTTPS check.

Raw syntax checks reject spaces, literal non-ASCII characters, malformed percent escapes, invalid IP literals and nondigit ports before parsing. They don't exclude all percent-encoded UTF-8 or IDNA hostnames.

Some syntactically unusual inputs exceed the URL parser's coverage. IPvFuture, numeric ports outside `u16` and certain numeric-looking names remain `not_tested`. Exact identity is a separate comparison.

For example, `%FF.example` fits the registered-name grammar but leaves host UTF-8 requirements unresolved. A parser refusal alone can't settle that case. See [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2) and [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2).

The recipient policy rejects user information, including `user@host`, `user:password@host` and `@host`. The finding cites the SHOULD in [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4). This choice adds no GNAP requirement.

#### Review advertised capabilities

Optional capability arrays contain string names. Missing or empty arrays announce nothing and stay `not_tested`. Unknown names also need review. Malformed arrays, including explicit null, fail.

`key_rotation_supported` must be boolean when present. Omission means unsupported. A declaration of true doesn't prove rotation works. The analyzer leaves extra discovery fields unchecked.

The checks reuse `gnap-registry` data. That crate lacks Subject Identifier formats. The eight names in [discovery.rs](../../crates/gnap-conformance/src/discovery.rs) were checked against the official IANA registry on 2026-09-05.

The analyzer never queries IANA. Review unknown names against the [GNAP registries](https://www.iana.org/assignments/gnap/) and [Subject Identifier Formats](https://www.iana.org/assignments/secevent/#subject-identifier-formats). Registration alone establishes neither implementation nor permission for a client.

#### Choose the report format

| Input | Profile | Fields in the report |
| --- | --- | --- |
| Import | `gnap-as-discovery-diagnostics-v1` | `Report` with `kind` and `independence` |
| Live OPTIONS | `gnap-as-discovery-probe-v1` | `ProbeReport` with `target_id`, `role`, `operation` and `limitations` |

Both paths use the same discovery checks. Neither exercises advertised capabilities or the SDK's discovery helper. The [eight RFC 9767 imports](#rfc-9767-imported-message-diagnostics) cover discovery, introspection, errors, registration and derivation.

A [dated network test](LIVE_SMOKE.md) records a local workbench calling a deployed HTTPS AS. It records individual results, the shared cooldown, reproduction commands and remaining fixture limits. It doesn't attest to a revision or certify a deployment.

Consult [RFC 9635](https://www.rfc-editor.org/rfc/rfc9635.html) and [RFC 9767](https://www.rfc-editor.org/rfc/rfc9767.html) for the protocol rules.

## RFC 9767 imported-message diagnostics

These eight imports use direct `serde_json` assertions. They share registry data from `gnap-registry` and the optional digest check from `gnap-crypto`. They never call SDK message validators, send a probe or ask for a private key.

| Import kind | Report profile | Optional `rs_context` fields |
| --- | --- | --- |
| `rs_discovery` | `gnap-rs-discovery-import-v1` | `grant_request_endpoint`, `discovery_url` |
| `introspection_request` | `gnap-introspection-request-import-v1` | None |
| `introspection_response` | `gnap-introspection-response-import-v1` | `token_binding`: `bound` or `bearer` |
| `rs_error_response` | `gnap-rs-error-import-v1` | `http_status`: integer from 100 through 599 |
| `resource_registration_request` | `gnap-resource-registration-request-import-v1` | None |
| `resource_registration_response` | `gnap-resource-registration-response-import-v1` | None |
| `derivation_request` | `gnap-derivation-request-import-v1` | None |
| `derivation_response` | `gnap-derivation-response-import-v1` | None |

For an import that accepts context, open **Optional caller-declared comparison context**. Enter only the comparison fields in **Context JSON object**. For an RS error, try `{"http_status":400}`.

In a saved import, put that object under `rs_context`. Where the table says **None**, omit `rs_context`. Even `{}` is rejected.

Rust callers can use `RsContext` and `TokenBinding`. The analyzer uses the values you declare for comparison. These declarations can't establish network behavior, issuer trust or token properties.

Inapplicable fields fail the import. Each context URL must contain 1 through 4,096 UTF-8 bytes. The workbench never fetches these URLs. Omitting context leaves unobservable conditions `not_tested`. Malformed JSON and contradictions still fail.

### Discover AS services for a resource server

[Section 3.1](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.1) describes AS metadata for the RS. The analyzer requires the document to include the grant endpoint and checks selected HTTPS, host and fragment rules.

Set `grant_request_endpoint` in the context to the URL your client expects. Use an independent source such as the client's configuration. Copying the advertised URL from the document would compare it with itself.

The `rs-discovery-grant-identity` check compares the two strings exactly. Even a trailing slash matters. If you omit the expected URL, the check reports `not_tested`.

Set `discovery_url` to the URL where you read the document. The `rs-discovery-declared-location` check looks for `/.well-known/gnap-as-rs` on the same scheme and authority as the advertised grant endpoint.

The [RS discovery example](fixtures/rs-discovery.json) contains the whole import. In the [HTTP command](#inspect-a-sample-over-http), replace the filename `invalid-continuation.json` with `rs-discovery.json`. Expect HTTP 200 and a report with both comparisons passing.

For the browser, choose **AS discovery for resource servers (RFC 9767)**. Select **Clear inputs and report** to remove the sample and any previous headers or digest. Paste the discovery document alone into **JSON body**.

```json
{
  "grant_request_endpoint": "https://as.example/gnap",
  "introspection_endpoint": "https://as.example/introspect",
  "token_formats_supported": ["biscuit"],
  "key_proofs_supported": ["httpsig"]
}
```

Open **Optional caller-declared comparison context**. Paste these values into **Context JSON object** and select **Analyze the message**.

```json
{
  "grant_request_endpoint": "https://as.example/gnap",
  "discovery_url": "https://as.example/.well-known/gnap-as-rs"
}
```

The two comparisons pass. Add a trailing slash to `grant_request_endpoint` in the context and analyze again. Restore the original URL, then replace `as.example` with `other.example` in `discovery_url` and analyze again. Each edit fails a different check.

A missing introspection endpoint indicates no introspection support. Dynamic resource registration follows the same rule. Capability arrays are optional. Known names can't prove the service works. Unknown names remain `not_tested` pending registry review.

### Check introspection messages

The [request](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.3) needs a token string and RS identity. The analyzer checks their outer shape and optional access. The `proof` name is recommended. Missing `access` is allowed.

The import can't verify a signature or match the original client presentation. Unknown extensions and rights semantics remain `not_tested`. A real AS that can't process a supplied parameter mustn't declare the token active.

The [response](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.3) needs a boolean `active`. An inactive response omits all other members. Active replies need `access` (possibly empty) and `iss` even though the example omits the issuer. Never include a token `value`.

Bound tokens require `key`. Bearer tokens forbid it. Without a deciding flag or declared context the condition stays `not_tested`. Bearer plus key always fails. The analyzer checks key shape and selected metadata types without validating the underlying claims.

An [RS-facing error](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.5) has a single `error` member. Use a string or an object with a `code` field and an optional `description` string. The analyzer requires a nonempty ASCII code in both forms. The description can contain accents.

It looks up the code in the RS error registry. If you recorded the HTTP status, put `http_status` inside `rs_context`. The analyzer can then [check for HTTP 400](../../docs/resource-exchanges.md#read-the-status-and-error-code-separately).

### Check resource registration

The [registration request](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.4) needs an `access` array and a `resource_server` reference or object containing `key`. This check allows empty access. Objects in `access` need a string `type` under RFC 9635 §8 despite its omission in the registration example.

The analyzer checks selected standard dimensions. It leaves local semantics, reference resolution and key validity open. Optional `token_formats_supported` lists registered string names. Unknown values stay `not_tested` pending review.

An empty list can pass the array check without establishing a common format. Omission leaves the format to the AS. The optional boolean `token_introspection_required` can't show whether the AS offers introspection for this RS.

The [response](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.4) needs a string `resource_reference`. This name grants no access. The analyzer imposes no minimum length, ASCII or SDK token-value checks. Optional `instance_id` and `introspection_endpoint` receive only string checks.

A pass can't establish reference resolution, URI syntax, transport, ownership or endpoint usability. The response diagnostic doesn't apply discovery URI checks. Both registration imports reject comparison context and leave extension registration and semantics open.

The report marks `registration-format-compatibility`, `registration-introspection-support` and `registration-authentication-and-state` as `not_tested` because a pasted message can't establish any of them.

Use an authenticated exchange to check the required RS identification and signature. The AS must return an error if no proposed format works or it can't supply introspection when the RS requires it.

### Downstream derivation imports

In [RFC 9767 §4](https://www.rfc-editor.org/rfc/rfc9767.html#section-4), RS1 acts as a client with **its own key**. The AS must determine whether the presented token is appropriate at RS1. Neither a `client` field nor a token string proves these conditions.

#### Request a derived token

Use `derivation_request` for a derived access token. Supply a string `existing_access_token`, a `client` reference or object with a key, and an `access_token` object or array under [RFC 9635 §2.1](https://www.rfc-editor.org/rfc/rfc9635.html#section-2.1).

Every token object needs GNAP `access`. Arrays require unique string labels. A singleton label is optional. Flags must be strings without repetitions. The import leaves unknown flag semantics open.

Optional `subject` and `interact` objects and the `user` object or reference receive outer-type checks only. The import permits interaction and goes beyond the example's single hop and opaque token.

#### Inspect a grant response

Use `derivation_response` for the ordinary grant response. When `access_token` appears, each object needs string `value` and GNAP `access` under [RFC 9635 §3.2](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.2). Multiple tokens need unique string labels.

The response alone can't establish correspondence or an object/array match. Repeated flags fail. A bearer flag with any `key` member fails. Otherwise the key receives only an object or reference check.

The analyzer checks `expires_in` as an integer and `manage` as an object, leaving deadlines and nested management fields open. It checks only the outer types of `continue`, `interact`, `subject`, `instance_id` and `error`. It doesn't validate their combinations.

The `derivation-response-value` check accepts any string, even one outside token68. The encoding check stays `not_tested`. Parent-token string checks also leave format, authenticity and validity open.

Empty rights arrays can pass. Empty token arrays have no items to validate, so per-token checks stay `not_tested`. A response with only continuation, interaction, error or no members can't prove issuance.

#### Read the limits

Both profiles always leave these checks `not_tested`.

| Check | Evidence still needed |
| --- | --- |
| `derivation-proof-and-parent-validity` | Key ownership, signature, replay and the exact valid parent |
| `derivation-parent-rs-suitability` | The AS decision about use at RS1 |
| `derivation-effective-rights-and-audience` | Authority, consent and downstream audience |
| `derivation-revocation-and-lineage` | Parent and child links, expiry and revocation |
| `derivation-grant-exchange` | State, matching, interaction, continuation, errors, keys, formats and extensions |
| `derivation-token-value-encoding` | Token68 encoding and token contents |

Other §4 exchanges may use different rules for subsets and cascading revocation. The analyzer leaves format negotiation open for fields such as `type_token`.

These imports reject comparison context and never ask for a private key. The analyzer checks only the shape of the key, so keep private material out of your sample.

Imported headers can't authenticate these messages. The usual size, duplicate-name and parser limits apply. Compare the synthetic [request](fixtures/derivation-request.json) and [response](fixtures/derivation-response.json) with the invalid [request](fixtures/invalid-derivation-request.json) and [response](fixtures/invalid-derivation-response.json).

The [offline tests](tests/derivation_imports.rs) cover multiple tokens, continuation alone, interaction alone, errors alone, malformed fields and ambiguous input. The fixtures contain test data only.

### Shared import limits

These limits apply to the eight RFC 9767 imports. An imported header can't establish real HTTP or media behavior. RFC examples add no HTTP 200 or single Content-Type requirement.

Each message must be a JSON object. An array or number at the root fails this check. Inside an object, a number or nesting limit leaves the result `not_tested`. Duplicate names at any depth prevent the reader from interpreting the fields.

Discovery and active issuer checks use the recipient policy from RFC 9110 §4.2.4. They reject user information, even an empty prefix before `@`. The finding names this policy and its source.

URL checks reject missing HTTPS or host, fragments, literal spaces, non-ASCII IRI characters and malformed percent escapes. A malformed IP literal such as `[zz]` fails the check.

[IPvFuture](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2) allows forms such as `[v1.a]` that the parser cannot handle. These remain inconclusive, as do large numeric ports and some numeric or percent-encoded hosts.

Try the [synthetic fixtures](fixtures/) for discovery, introspection, RS errors and registration. The `invalid-` examples deliberately fail. The files contain no usable token or private key. To inspect an active response, run the following command.

```bash
curl --fail-with-body http://localhost:8080/api/analyze \
  -H 'Content-Type: application/json' \
  --data-binary @apps/conformance-web/fixtures/introspection-active.json
```

The [RS](tests/rs_imports.rs), [registration](tests/resource_registration_imports.rs) and [derivation](tests/derivation_imports.rs) tests exercise the diagnostics without a deployed AS. Reports record the time of analysis. State, revocation, effective rights, trust, RS authorization and publication stay `not_tested`. Every report has `certification: false`.

## Comparing requested and issued token labels

The `token_exchange` kind uses profile `gnap-token-exchange-import-v1`. In the browser, Analyze sends the `request` and `response` objects in `body` to the workbench server. The CLI compares them locally.

This pair is **not a GNAP wire message**. The server can't verify that both messages belong to the same exchange.

The JSON comparison checks each `access_token` shape, unique string labels in arrays, cardinality and correspondence. Partial approval and reordering are allowed. Even one token issued for an array request stays in an array.

A singleton repeats the requested label. If none was requested, the AS may add one. Reports omit labels and values.

Absent fields and empty arrays can't prove issuance. Empty arrays have no labels to compare. Invalid labels get a separate finding and prevent a correspondence check.

Submit the pair as one JSON object. An array at the root fails even if the reader reaches a limit. Inside an object, duplicate members or a reader limit can leave the comparison inconclusive.

The checks leave authenticity, authority and lifecycle open. A passing label check tells you nothing about the token values, rights, extensions, consent or signatures.

This kind rejects headers, a digest and `rs_context`: the pair isn't one HTTP message with verifiable bytes or headers. The 32 KiB body and 64 KiB upload limits apply. No network request is added. Use synthetic data, not production tokens or authenticated traces.

The browser includes a partial-approval example. Offline fixtures are `fixtures/token-exchange.json` and `fixtures/invalid-token-exchange.json`; `tests/token_exchange_imports.rs` exercises the independent comparison and its HTTP import endpoint. These are synthetic examples, not live exchange evidence.

## Bounded live AS/RS probes

Only configure synthetic endpoints you own or have permission to test. Never use a production endpoint. The workbench relies on your authorization and doesn't verify ownership automatically.

The default `GNAP_TEST_TARGETS` is `[]`, which disables AS probes. To enable them, set up to eight exact, canonical HTTPS grant URLs. Listing an AS enables both rejection and discovery probes.

```bash
GNAP_TEST_TARGETS='["https://your-owned-test-as.example/gnap"]' \
  cargo run --manifest-path apps/conformance-web/Cargo.toml --locked
```

Consent to a target by index from `GET /api/targets`. Only the server sets the role (`as` or `rs`) and URL.

```json
{"target_id":0,"consent":true}
```

Send that JSON to `POST /api/probe`. For an AS target, the workbench sends one credential-free POST with `Content-Type: application/json` and the malformed body `{`. Omitting `operation` selects `"rejection"`.

The report checks for a JSON GNAP error without success fields and looks up the error code. Only a continuation can accompany the error. Omit `continue` if you have no offer to send. A null value fails the check.

The workbench skips unknown fields inside the error. If a number or nesting limit prevents it from reading the response, affected checks show `not_tested`. The server still needs a separate `no-store` directive in `Cache-Control`.

The unsigned probe checks the combined list of cache directives. A quoted argument can contain non-ASCII bytes. The CLI and the signed scenario stop the exchange if the transport can't read a header as text.

The probe prefers HTTP 4xx for a malformed request. RFC 9635 doesn't require that status class. If you see a GNAP error with HTTP 200, check the error code before interpreting the result.

For an AS discovery probe, send this body instead.

```json
{"target_id":0,"consent":true,"operation":"as_discovery"}
```

The workbench sends one OPTIONS to the exact grant endpoint without body, authorization, cookies, proof or Origin.

Denial by middleware, an unsupported method or a redirect fails the status check. The workbench neither follows redirects nor copies raw server values into reports.

The probe uses the same discovery assertions as an import, with the actual status, headers and configured URL. Selecting `as_discovery` for an RS fails before DNS or network access.

### Probe a protected resource

Set `GNAP_RS_TEST_TARGETS` to a JSON array with up to eight exact protected resource URLs. The same URL restrictions apply. One credential-free GET checks for 401 or 403.

This tests a local access policy. Even a server that denies everyone can pass. Valid-token access, proofs, rights, audience, introspection and lifecycle remain untested.

### Probe limits

All three probes share one cooldown and the same destination checks. For both `GNAP_TEST_TARGETS` and `GNAP_RS_TEST_TARGETS`, list exact HTTPS URLs. Use a lowercase public DNS name and a path (`/` for the root).

Omit the port, even `:443`. Leave out credentials, query and fragment. Avoid `.` and `..` path segments. Use individual hostnames without IP literals, wildcards or suffix rules.

Use Punycode for non-ASCII domain labels. For example, write `café.example` as `xn--caf-dma.example`.

Use `/` between path segments. Write `/a/b` for two segments or `/a%5Cb` for one with a literal backslash.

Percent-encode spaces and non-ASCII characters in the path. Write `/café menu` as `/caf%C3%A9%20menu`. Also encode double quotes, angle brackets, carets, backticks and literal braces. Write `/files/{id}` as `/files/%7Bid%7D`.

The workbench resolves once and pins the results. It rejects more than 16 addresses or any private, metadata, special-use or transition address. Some legitimate special-purpose addresses can fail too.

TLS certificate and hostname validation stay enabled. Redirects, environment proxies and decompression are disabled. The limits are two seconds to connect, three for HTTP, four overall and 32 KiB per response.

Each process allows one probe every 60 seconds. Multiple instances need a shared quota before enabling probes at scale.

## Deployment on Clever Cloud

Deploy from the repository root, since dependencies use `../../crates/*`, and build this application's manifest:

```bash
cargo build --release --locked --manifest-path apps/conformance-web/Cargo.toml
```

The executable is `apps/conformance-web/target/release/gnap-conformance-web`. Use a Rust-compatible image with trusted CA roots and DNS. Choose build size **M** and the platform's runtime `PORT`. Configure the approved targets only if you want probes.

For a linked app, set `APP_FOLDER=apps/conformance-web`, `CC_RUST_BIN=gnap-conformance-web` and `CC_HEALTH_CHECK_PATH=/health`. Keep provider identifiers and credentials out of the repository.

## Security and privacy limits

Submit only synthetic data. Imports reach the workbench server. The app has no database, request or body logging, analytics, storage API or persistence. Hosting logs, backups, crash dumps and browser form retention remain outside that guarantee.

SDK errors can contain submitted secrets, so reports omit raw parser messages. The page uses `textContent`, embedded assets, a restrictive content security policy and `no-store`.

Clearing fields and reports leaves browser and hosting history intact.

| Input | Limit |
| --- | --- |
| Upload and body string | 64 KiB and 32 KiB respectively |
| Header pairs | 64, with no CR or LF |
| Header names | 128 bytes each |
| Header values and digest | 4,096 bytes each |
| HTTP handlers | 16 concurrent requests, five seconds each |

Import parsing runs synchronously within its limits. Imports and unsigned probes omit credentials. The lifecycle page uses its own HttpOnly cookie. Its [separate limits](../../docs/authenticated-workbench.md#admission-and-network-limits) cover sessions, credentials, reports and requests.

The lifecycle worker can run for five minutes and outlive its HTTP request. Closing the page doesn't cancel an authorized scenario. Axum and Hyper parse HTTP. Configure connection, header and body deadlines and rate limits on the reverse proxy.
