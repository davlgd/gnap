# Follow a read through introspection

A resource server asks the authorization server whether a token is active for this request. A negative answer and a missing answer lead to different results. Our Files adapter mapped a denial from the Rust authorizer to 403. It returned 503 when the decision was unavailable.

We used the [Rust SDK 0e71ecd2](https://github.com/davlgd/gnap/tree/0e71ecd20cabbb5fbbadaf7bcf346f97a6b09587) with Rust 1.98.0, synthetic data and separate keys for the client and resource server. The first comparison ran [gnap.net 8d5e9ee1](https://github.com/mszkb/gnap.net/tree/8d5e9ee113df625067434a7cc3d389bf12a3eb35) on an ASP.NET Core test server with .NET SDK 10.0.405. The [second](#when-an-active-reply-isnt-enough) used iya-sts.

The commands below run synthetic SDK checks. We kept the trial adapters, plans and reports outside this repository. You cannot replay the exchanges with other servers or recalculate their counts from this checkout.

See [which exchanges have an outside peer](profile-decisions.md#which-exchanges-have-an-outside-peer) for the other directions and what an operator could verify.

## Check the gnap.net destination before sending a token

Files builds the [discovery URL](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.1) from the trusted grant endpoint. It replaces the path with `/.well-known/gnap-as-rs`.

The [descriptor](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.AspNetCore/AuthorizationServer/Endpoints/IntrospectionEndpoint.cs#L164-L206) named the expected `grant_request_endpoint`, which identifies the issuer. Another path returned 404.

We varied the expected grant endpoint and introspection endpoint separately. Each mismatch stopped Files before the introspection POST for that read. A separate import of the captured document showed that either the location or the issuer could fail while the other passed.

## Check what reached gnap.net

The resource server used a signed request for each [introspection](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.AspNetCore/AuthorizationServer/Endpoints/IntrospectionEndpoint.cs#L38-L47). A test adapter counted the calls that reached the route. It simulated an outage by stopping one request before it crossed the pipe.

| Operation | POSTs at the route | Result at Files |
| --- | ---: | --- |
| Read with a live token | 1 | Active, 200 with the original bytes |
| Try a write with the same token | 1 | Inactive for the write, 403 |
| Interrupt delivery | 0 | No reply, 503 |
| Restore delivery and read | 1 | Active, 200 |
| Try an unknown resource server | 1 | Error before token lookup, 503 |
| Read before and after revocation | 2 | Active then inactive, 200 then 403 |
| Read with a second token issued by reference | 1 | Active, 200 |

Seven POSTs reached the route and six reached the token store. The tests counted eleven requests to the configured discovery path. A separate run used trusted endpoints directly. It confirmed active then inactive with two more POSTs, outside the Files decision.

### Register a set of rights

The server already knew the resource server. One [registration request](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.AspNetCore/AuthorizationServer/Endpoints/ResourceRegistrationEndpoint.cs#L46-L62) returned a reference to the requested rights. The adapter’s grant policy resolved it from the server’s store. The second token worked for a read and its revocation returned 204.

We did not repeat the read after that second revocation. Derivation, use of a child at Metadata and its retirement remain open.

## Read the status and error code separately

An unknown resource server reached the [authentication check](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.AspNetCore/AuthorizationServer/Endpoints/IntrospectionEndpoint.cs#L38-L54). The route returned [401 with `invalid_client`](https://github.com/mszkb/gnap.net/blob/8d5e9ee113df625067434a7cc3d389bf12a3eb35/src/Gnap.AspNetCore/AuthorizationServer/Endpoints/ProtocolSupport.cs#L54-L62). Our plan expected 400 with `invalid_resource_server`. Files returned 503 without content.

The report checked the shape, the declared HTTP status and the resource error registry separately. The shape passed. The status failed against [RFC 9767 §3.5](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.5). The registry check left the code untested.

These four controls use synthetic messages. The [CLI test](../crates/gnap-conformance/tests/analyze.rs) repeats each case with an error string and an error object.

| HTTP | Error code | Status check | Registry check | CLI exit |
| ---: | --- | --- | --- | ---: |
| 400 | `invalid_resource_server` | Pass | Pass | 0 |
| 400 | `invalid_client` | Pass | Untested | 2 |
| 401 | `invalid_resource_server` | Fail | Pass | 1 |
| 401 | `invalid_client` | Fail | Untested | 1 |

Run the examples from the root of the checkout that contains this guide. We added the two tests below after the peer comparisons.

Try the first row. This sample shows an error from the authorization server to the resource server. Put the HTTP status in `rs_context` and keep the original body as a string.

```bash
cargo run --quiet --locked -p gnap-conformance -- analyze --json <<'JSON'
{
  "kind": "rs_error_response",
  "rs_context": {"http_status": 400},
  "body": "{\"error\":\"invalid_resource_server\"}"
}
JSON
```

Look for `pass` on both `rs-error-http-status` and `rs-error-code`. Remove the `rs_context` line. The status check now reads `not_tested` because the status is missing. The command still exits with 0.

Restore the original example and change `invalid_resource_server` to `invalid_client`. This time `not_tested` means the registry check is undecided. The [exit code](cli-compatibility.md#read-an-import) changes to 2.

The test below repeats all four rows with both error forms. It also checks `x` and an empty code at HTTP 400, each as a string and as an object.

Expect one passing test covering 12 reports. The code `x` passes `rs-error-shape` and leaves `rs-error-code` undecided. An empty code fails `rs-error-shape`.

```bash
cargo test --locked -p gnap-conformance --test analyze \
  rs_error_status_and_code_are_independent -- --exact
```

The Files plan matched 17 checks. Three checks differed on one introspection reply. The exchange summary, status check and code check all recorded that reply. The adapter returned 503 as expected.

The Files trial excluded derivation. The separate run with configured endpoints matched all four checks.

## When an active reply isn't enough

We repeated the comparison with [iya-sts 95e31cfd](https://github.com/rcbj/iya-sts/tree/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0). A named descriptor returned 200 but matched neither the expected location nor the grant endpoint. We sent no POST using that descriptor. In the same run, we checked the default descriptor against the trusted endpoints.

The [active response](https://github.com/rcbj/iya-sts/blob/95e31cfd70e8b6d0a594c4c973c5287d1abbdfe0/gnap/gnap_rs.ts#L293-L310) included `format` and `grant_id`. The [Rust reader](../crates/gnap-types/src/rs.rs) can preserve these fields. The [resource server profile](resource-server-sdk.md#profile-limits) accepts only `aud`, `nbf`, `sub` and `instance_id` as additional claims.

On three reads the peer reported an active token with the requested rights. Files returned 503 each time. The write and the read after revocation returned 403 with inactive decisions.

We interrupted one additional read before the POST. Files returned 503 without a reply. Once delivery resumed, introspection worked again. Files still returned 503, one of the three reads with an active reply.

### Isolate the profile difference

A separate run used two signed introspection calls with configured endpoints. The typed response matched the expected issuer, key, audience, lifetime and rights before revocation. After revocation it was inactive. This trial made no resource request.

The [synthetic control](../crates/gnap-rs/tests/authorize.rs) holds the key, audience, times and rights fixed. It adds the two fields separately and together. The reader accepts all four responses. Only the original response reaches the application policy and authorizes the read.

```bash
cargo test --locked -p gnap-rs --test authorize \
  reading_an_active_extension_and_authorizing_a_request_are_separate -- --exact
```

In this control, either extension alone leads to an unavailable decision. The live exchange did not identify which check ran first. Agree on a common profile with the issuer before connecting a resource.

### Check the other routes

An unknown resource server received 400 with `invalid_resource_server`. The status, shape and registry checks passed. A separate grant kept the registered reference as a right. Files asked about the described right instead. Introspection returned inactive and Files returned 403. This trial mixed the two representations.

Eleven introspection requests from Files reached iya-sts. Of the 28 checks in that trial, 21 matched and 7 differed. The separate comparison with configured endpoints matched all four checks.

The request to derive a child token returned 200. Issuance matched the plan. Two of the seven differences concern subsequent checks for that token. The trial sent no read request to Metadata, so it did not establish child access or retirement.
