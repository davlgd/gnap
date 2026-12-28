# Authenticated workbench scenario

Open `/lifecycle` on a [configured workbench](#approve-the-workbenchs-public-key). Approve a folder read in the [delegation lab](../apps/delegation-demo/README.md#external-workbench-clients). Check that the signed read succeeds, the replay fails and a fresh signature works.

Use only synthetic data and get the endpoint owner's permission. To [try denial](#what-the-owner-approves), start another run after the cooldown. The checks cover this scenario alone and offer no certification.

One operator runs two processes. The workbench acts as the client. The lab hosts the authorization server (AS) and resource server (RS). The RS signs its introspection requests with its own key.

The two processes exchange HTTP messages. They share neither private keys nor a grant store.

## Approve the workbench's public key

Signed runs are off by default. Set `GNAP_WORKBENCH_ORIGIN` to the workbench's origin, such as `https://workbench.example`. Use a lowercase host. For HTTPS, omit the port, even `:443`. Leave out credentials, query, fragment and path, including any trailing slash.

For loopback HTTP targets, use a loopback HTTP origin. If you connect directly, choose a fixed `PORT` and open the page at that exact origin. With `PORT=8080`, use `http://127.0.0.1:8080` for both the origin and the browser. With `PORT=80`, omit `:80` from the origin.

Set `GNAP_LIFECYCLE_TARGETS` to a JSON array of up to four approved AS and RS pairs. Keep the array within 16 KiB, including whitespace. An empty array keeps signed runs off and needs no origin.

Give each pair only the six string fields below. Choose a name of 1 to 80 bytes without control characters.

Replace the example origins. The lab serves the folder and grant endpoint at the same origin.

```json
[
  {
    "name": "Synthetic document service",
    "grant": "https://as.example/gnap",
    "continuation": "https://as.example/continue",
    "interaction": "https://as.example/interact/",
    "management": "https://as.example/token/",
    "resource": "https://as.example/resource/folder"
  }
]
```

For each HTTPS target, use a lowercase public DNS name and include a path. Use `/` for the root. Avoid `.` and `..` path segments. Omit the port, even `:443`. Leave out credentials, query and fragment.

For origins and targets, use Punycode for non-ASCII labels. Write `café.example` as `xn--caf-dma.example`.

Use `/` between path segments. Write `/a/b` for two segments or `/a%5Cb` for one with a literal backslash.

Percent-encode spaces and non-ASCII characters in the path. Write `/café menu` as `/caf%C3%A9%20menu`. Also encode double quotes, angle brackets, carets, backticks and literal braces. Write `/files/{id}` as `/files/%7Bid%7D`.

Use distinct URLs for the grant, continuation and resource. Keep each target URL within 2,048 bytes.

End the interaction and management prefixes with `/`. Each takes one segment of 1 to 128 ASCII letters, digits, `-` or `_`.

The workbench expects the lab's synthetic document. Operators approve each target. Other applications need a profile that specifies their own test data and expected results.

### Register the client with the lab

Start the workbench to generate a 2048-bit RSA key for PS256. The workbench's `/api/lifecycle/key` endpoint returns the public JWK, thumbprint and callback URI. It exposes no private key or GNAP discovery metadata.

From the repository root, get the public registration without starting a grant.

```bash
python3 -B tools/smoke_lifecycle.py \
  --workbench https://workbench.example --registration-only
```

Set `GNAP_EXTERNAL_CLIENTS` on the lab to the public JSON array the command prints. Restart the lab. It accepts up to eight distinct public keys, each with one exact callback. Invalid configuration stops startup without printing its contents.

The lab [checks the key](../apps/delegation-demo/src/external_client/tests.rs) against the registered RSA material, algorithm and `kid`. It never fetches a key from the workbench or a supplied URL. An external key grants no internal client identity.

**Register the new public key after each workbench restart.** The private key and sessions live only in memory. The AS refuses the new key until you explicitly approve it.

## What the owner approves

Choose the pair on `/lifecycle`. Authorize the whole run, including refused requests, rotation and revocation. Select **Start, then decide at the authorization server**. Follow **Continue to the authorization server**.

The lab shows a fixed client description and the requested right, `synthetic-folder:read`. It never renders client-supplied HTML. Choose **Allow synthetic folder read** or **Deny**.

Decide within five minutes of the initial grant. This local deadline leaves the SDK's longer advertised window unchanged. Reloading the form doesn't extend your time.

### Return to the workbench

For external consent, `GET /interact/{handle}` shows the form without recording a decision. The form page limits its referrer to the lab origin. The `Referer` header omits the handle.

The lab requires a POST with an `Origin` that matches its own. It requires the owner's separate cookie and a single-use ticket. It binds the decision to the stored grant and interaction.

With `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`, the lab returns an HTML page that takes you back automatically. If you stay on that page, follow **Return to the workbench**. Neither path sends a `Referer` header.

For other valid submissions, the lab sends HTTP 303 with the callback in `Location`. Both paths need the original workbench session. After verifying the callback, the workbench redirects to `/lifecycle`.

### Check the granted right

The lab requires a redirect start and redirect finish to the approved callback. Approval yields one opaque token for 300 seconds, implicitly bound to the client's key. The grant closes after the decision. You can still rotate or revoke the token.

The lab rejects requests for extra rights, multiple tokens or identity assertions in this profile. It also excludes push, user codes, downstream derivation and ongoing grant changes.

The Documents server accepts only 300-second external tokens and 1,200-second internal tokens. The Reports and Metadata servers keep their own policies for other resources.

## What the scenario checks

The workbench uses `gnap-client` to sign requests, keep grant state and verify the callback. [Separate checks](../apps/conformance-web/src/lifecycle/oracle.rs) inspect response bytes, headers and outcomes without SDK message validators.

After approval, look for these results in **Observed checks**.

1. A signed read returns the synthetic document.
2. The RS refuses the identical request with the same nonce and timestamp.
3. The RS refuses a signature from a different key with the same `kid`.
4. A fresh signature with the live token permits another read.
5. After rotation, the old token fails and the new token works.
6. After revocation, the RS refuses a fresh request with the retired token.

A service that always denies access fails the positive checks. After denial, the workbench expects `user_denied` without a token or continuation. It skips resource and token operations.

### Read the report

A completed run can include failures. A network error, timeout or unsupported response leaves the run inconclusive. Earlier failures still count. Check counts don't measure RFC coverage.

The JSON checks for consent, approval, rotation and denial now require an object. An array or a number fails these checks, even if a large value or deep nesting prevents the workbench from reading its contents.

Inside an object, the reader checks the remaining syntax before reporting a limit as `not_tested`. Malformed JSON still fails. A failed resource read can leave the other checks running. An unreadable value alone can't establish whether rotation changed the token.

After rotation, the workbench compares the token values whenever it can read both. A wrong media type still fails the JSON and profile checks and stops the run. For `Cache-Control`, use a separate `no-store` directive without an argument.

Each check gives its ID, explanation and status (`pass`, `fail` or `not_tested`). The report gives the target ID, UTC observation time, harness version and revision when available.

Downloads omit tokens, proofs, raw responses, owner tickets, callback references and the pending interaction link. The application logs no request bodies. Browser history and hosting infrastructure can retain data.

## Admission and network limits

The [workbench](../apps/conformance-web/src/lifecycle.rs) shares one 60-second cooldown across all signed runs and unsigned probes in the process.

| Limit | Scope |
| --- | --- |
| 4 active workers | One workbench process |
| 8 reports | One workbench process |
| 5 minutes | Work and callbacks for one run |
| 10 minutes | Report and workbench session cookie |
| 16 requests | One worker, including cleanup |
| 4 seconds | DNS, connection and body reads for one exchange |
| 8 KiB | Each response body |

The workbench sets an `HttpOnly` cookie with `SameSite=Lax` and adds `Secure` on HTTPS. Lax permits the top-level return from the AS. A callback can't advance another session.

The [transport](../crates/gnap-conformance/src/net.rs) permits only configured methods and destinations, including bounded management paths. It disables redirects, proxies and automatic retries. It never inspects a grant with GET.

Every HTTPS lookup must yield at most 16 addresses, all public. The transport pins them for that request and verifies the TLS hostname. Only explicit development configuration permits HTTP on loopback. A public request can't enable it.

The workbench measures the AS's continuation wait from receipt of the response. It waits five seconds if the AS omits `wait`. It can't run this scenario with a wait above 30 seconds.

The [lab](../apps/delegation-demo/README.md#external-consent-limits) limits external grants, grants per key and owner sessions separately. HTTP 503 can indicate exhausted capacity. Local limits alone can't protect a distributed deployment.

Closing the browser doesn't cancel a run. Short grants limit exposure if an outage prevents cleanup.

## Check both decisions

With the operator's permission, run the [Python driver](../tools/smoke_lifecycle.py) from the repository root. It submits the owner's form with a separate cookie jar. The workbench never submits that form.

```bash
python3 -B tools/smoke_lifecycle.py \
  --demo https://as.example --workbench https://workbench.example --choice allow
```

After the cooldown, repeat with `--choice deny`. Look for `"status": "pass"` and the selected choice in each JSON result. The driver also checks that the workbench rejects an unrelated session and a repeated callback.

[CI](../.github/workflows/ci.yml) exercises approval and denial in Chromium separately from the Python checks. The browser follows the HTML return page. The Python driver checks the HTTP 303 response without rendering a page.

Report local, CI and hosted observations separately. These runs don't directly verify authenticated introspection, recovery after restart, arbitrary rights, Biscuit, interoperability with another vendor or complete C.1 or C.2 coverage.
