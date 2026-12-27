# Read a token management offer

A grant response can tell the client how to rotate or revoke an access token. The client needs two things from the issuer. The management URI identifies the endpoint. A separate token lets the client use it.

If the issuer sends only a URL, check which profile you both support. Ask for the [RFC 9635 management object](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.2.1). Never copy the resource token into the missing field or invent a credential.

## Inspect a synthetic response

Select **Grant response** in the [workbench](../apps/conformance-web/README.md) and paste this example in the JSON body field. Leave the optional inputs empty and choose **Analyze the message**.

```json
{
  "access_token": {
    "value": "example-read",
    "access": ["read"],
    "manage": {
      "uri": "https://as.example/manage",
      "access_token": { "value": "example-manage" }
    }
  }
}
```

Look for two passes, `message-shape` and `issued-token-constraints`. The report leaves the cache policy untested because we supplied no headers. The workbench makes no request to the URI.

To repeat this in a checkout, save the body as `reply.json`. The first command accepts it directly. The second wraps the same UTF-8 bytes for the CLI. Keep real credentials out of both tools.

```bash
cargo run -q --locked -p gnap-types --example lint -- response reply.json
python3 -c 'import json, sys
body = sys.stdin.buffer.read().decode("utf-8")
print(json.dumps(dict(kind="grant_response", body=body)))' < reply.json |
  cargo run -q --locked -p gnap-conformance -- analyze --json
```

With the [installed reader](verification.md#installed-cli-and-automation) on your path, end the pipeline with `gnap-conformance analyze --json`.

### Change one field

Try each edit on a fresh copy. A refusal here describes the reader's response to a message. The report cannot identify the issuer.

| Change to the token | Reading the response | Validating the token |
| --- | --- | --- |
| Omit `manage` | Pass | Pass without a management offer |
| Use the URL alone | Fail | Skipped |
| Use `null` or an array of the two values | Fail | Skipped |
| Set `manage.access_token.flags` to `"durable"` instead of `["durable"]` | Fail | Skipped |
| Repeat a flag in the management token | Fail | Skipped |
| Keep the object and set the inner value to `example-read` | Pass | Fail because the credential is reused |

On a parse failure the report omits `issued-token-constraints`. In Rust, decode the reply, then call `AccessTokenResponse::validate` on the issued tokens. The [lint example](../crates/gnap-types/README.md#inspect-a-message-from-the-command-line) and the client session perform both steps.

For an array of labelled tokens, check every entry. The [client tests](../crates/gnap-client/tests/multiple_tokens.rs) put an invalid offer second. A new session adopts neither token. Calling rotate or revoke then stops locally. The valid control sends one DELETE with the separate management token.

For a complete Rust example, follow the [client session](../crates/gnap-as/examples/flow.rs#L286-L324) as it rotates a token, reads the new management URI and revokes the replacement.

The **Grant response to a derivation request** profile answers a narrower question. Its `derivation-response-token-optionals` check looks only at the outer type of `manage`.

Even an empty object passes that check. Choose **Grant response** to inspect the credential.

## Upgrade from 0.24.0

Test a grant and a continuation with each authorization server, even if your application saves no replies. Check the original JSON in live and stored responses. In 0.25.0, `manage` and `interact.user_code_uri` must be objects whenever present.

The 0.24.0 reader could turn an array of two values into a named object or treat `null` as an omitted field. Saving a decoded reply again can hide both problems.

If a continuation reply uses either form, `Session::continue_grant` returns `ClientError::Parse` and keeps the previous local state. The server may already have issued a token and consumed the interaction reference or continuation token.

Check the grant with the server operator before retrying. A new attempt can fail while the issued token remains active.

For [interaction by code and URI](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.3.4), send `{"code":"ABCD","uri":"https://as.example/enter"}` in `user_code_uri`. Both values are strings. An unrelated extension can still use the same names.

To compare both readers, run the [external consumer](releasing.md#compare-the-sdk) from the repository root with Rust 1.95.0 installed. Look for six passing `wire` tests in each run. One checks what happens to the same reply fields across the two versions.

```bash
python3 -B tools/check_contracts.py --published 0.24.0
python3 -B tools/check_contracts.py
```
