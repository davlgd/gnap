# Compare GNAP discovery with TwigBush

Use these two profiles to see which discovery messages a separate AS can answer. The [Rust caller](../apps/delegation-demo/examples/discovery_peer.rs) passes each SDK request to a [Go adapter](../tools/interop/upstream/twigbush/main.go) over a private pipe. The adapter runs the [TwigBush router](https://github.com/TwigBush/TwigBush/blob/ddbf6323ed1663527bbc413406b7d6ba495a9108/internal/server/router.go#L37-L105) in a separate process with Go's HTTP test recorder. No listener, network service or TLS connection is involved.

## Prepare the Go cache

Save the [source archive](https://codeload.github.com/TwigBush/TwigBush/tar.gz/ddbf6323ed1663527bbc413406b7d6ba495a9108) outside the checkout. Use the original compressed bytes. Set `twig` to its absolute path and `work` to a private working directory. Review the [Apache-2.0 license](https://github.com/TwigBush/TwigBush/blob/ddbf6323ed1663527bbc413406b7d6ba495a9108/LICENSE) and the [module requirements](https://github.com/TwigBush/TwigBush/blob/ddbf6323ed1663527bbc413406b7d6ba495a9108/go.mod).

Use Go 1.24.4 or later and the [application tools](verification.md#applications). Keep the same Go module cache through preparation, planning and execution. Both Go comparisons can share one `GOMODCACHE`. Check the archive digest before extracting a copy and downloading dependencies.

```bash
(
  set -e
  pin=f12b9298b31a8f4c469d321597295d5db221a9e3127c09b848c071e73827a206
  printf '%s  %s\n' "$pin" "$twig" | shasum -a 256 --check
  mkdir "$work/router-source"
  tar -xzf "$twig" -C "$work/router-source" --strip-components=1
  cd "$work/router-source"
  export GOENV=off GOWORK=off GOTOOLCHAIN=local
  go mod download
  go mod verify
)
```

Pass `--router "$twig"` to the [direction inventory](direction-inventory.md). For either profile on its own, pass `--source "$twig"` to the [individual driver](../tools/compare_directions.py).

The [provider](../tools/twigbush.py) unpacks the verified archive again for each run. It builds a separate module beside the receiver. The module uses a child import path to access Go's internal server package. Its only replacement points to the pinned source directory.

The driver disables the Go proxy and toolchain downloads. It checks the module, license, dependency versions and checksums, and records the graph digest.

In the plan, `<work>/gnap-discovery-router` is the temporary Go executable. Each invocation accepts one discovery request without headers or a body. The router and SDK transport must agree on method, exact URL, status, media type and response body digest.

## Client discovery

In `gnap-client-discovery/1`, [discover](../crates/gnap-client/src/discovery.rs) sends OPTIONS to `https://as.example/grants` and then to the same URL with `?test=1`. Each request returns HTTP 200 and one `application/json` content type. The comparison checks the seven [advertised fields](https://github.com/TwigBush/TwigBush/blob/ddbf6323ed1663527bbc413406b7d6ba495a9108/cmd/as/main.go#L20-L30) against the response and the SDK result, including list order and the absence of extra fields.

| Field | Observed value |
| --- | --- |
| `grant_request_endpoint` | Exact requested URL, including any query |
| `interaction_start_modes_supported` | `redirect`, `user_code` |
| `interaction_finish_methods_supported` | `redirect` |
| `key_proofs_supported` | `httpsig`, `jws` |
| `sub_id_formats_supported` | `public`, `pairwise` |
| `assertion_formats_supported` | `jwt` |
| `key_rotation_supported` | `true` |

For a mismatch, inspect `actual` in the comparison report. It identifies the first advertised field that was missing, different, ignored or changed. When the SDK refuses a response, the report records the HTTP status, media category, JSON shape and SDK decision. It omits raw header values and response bodies.

Two synthetic Rust controls change a copy of the second response. The SDK keeps an added extension and refuses the endpoint after the query is removed. Neither control contacts Go. If the second response has no JSON object to copy, both controls remain `unsupported`.

If the SDK receives an object but refuses it, the controls can still run. Check the original fields before interpreting their results. The extension must be new and the original endpoint must include the expected query. A different starting point counts as a mismatch.

A transport failure leaves no response to copy. Discovery alone cannot confirm proof, consent, issuance or rotation.

## Resource discovery

In `gnap-rs-discovery/1`, the [resource authorizer](../crates/gnap-rs/src/lib.rs) sends one GET to `https://as.example/.well-known/gnap-as-rs`. The router returns HTTP 404. The SDK reports `AuthorizationError::Unavailable` and sends no POST.

The local control uses the same signed read, token, keys and authorizer settings. A Rust AS issues the token for `files:read` during setup. It answers the GET with 200 and the signed introspection POST with 200 and `active: true`. The authorizer accepts the read. Only the unsigned discovery GET reaches Go.

Read the HTTP status and the SDK decision separately. If the router returns 405, the report marks the GET as `mismatched` and still records the SDK decision. Every decision needs a recorded request. In the local control, a POST also needs a successful discovery GET.

To try introspection with TwigBush, first obtain discovery metadata with the configured grant and introspection URLs. You also need a registered identity and a live token at the receiver.

Registration and derivation belong to the application. Compare the [local Files scenarios](resource-server-sdk.md#run-three-local-processes) with the [separate trials](resource-exchanges.md) that reached introspection with gnap.net and iya-sts.
