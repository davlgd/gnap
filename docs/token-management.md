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
| Omit `manage` at issuance | Pass | Pass without a management offer |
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

## Compare an Open Payments reply

The [Rafiki token formatter](https://github.com/interledger/rafiki/blob/414ae41fd8cddcd040730ddf3bd12eeae221edbb/packages/auth/src/accessToken/model.ts#L37-L48) writes a URL in `manage`. Its [grant test](https://github.com/interledger/rafiki/blob/414ae41fd8cddcd040730ddf3bd12eeae221edbb/packages/auth/src/grant/routes.test.ts#L243-L257) expects a string. Check the profile with the issuer.

We kept the adapter, plan and reports for this comparison outside the repository. The reader checks below use separate fixtures. They do not replay the Rafiki trial.

Five unmodified functions from [Rafiki 414ae41f](https://github.com/interledger/rafiki/tree/414ae41fd8cddcd040730ddf3bd12eeae221edbb) formatted synthetic [access](https://github.com/interledger/rafiki/blob/414ae41fd8cddcd040730ddf3bd12eeae221edbb/packages/auth/src/access/model.ts#L36-L46), a token and [three grant replies](https://github.com/interledger/rafiki/blob/414ae41fd8cddcd040730ddf3bd12eeae221edbb/packages/auth/src/grant/model.ts#L130-L205) in isolation.

Rafiki specifies [Node.js 24](https://github.com/interledger/rafiki/blob/414ae41fd8cddcd040730ddf3bd12eeae221edbb/package.json#L6-L10). We checked the six messages separately on 24.22.1 (Linux). Their SHA-256 digests matched those from Node.js 26.13.0 (macOS). Only the macOS run included the Rust readers. Neither run started a Rafiki service.

The 0.24.0 crates and the [Rust SDK 3e078a16](https://github.com/davlgd/gnap/tree/3e078a167d95182404895ffc0a993e0166ffb111) read the same bytes with Rust 1.98. Both parsed the pending and continuation replies. Both stopped at the URL in the issued reply, before token validation. The newer diagnostic names the required object and its two fields.

Three local edits changed only `manage`. Omitting it and supplying a distinct credential both passed. Reusing the resource token passed parsing and failed validation. Across all six inputs, each reader reported 12 passes, 2 failures and 43 untested checks.

## Upgrade from 0.24.0

Test a grant, a continuation and a token rotation with each authorization server. Include grant modification and key rotation if you use them. Check the original JSON even if your application saves no replies.

In 0.25.0, `manage` and `interact.user_code_uri` must be objects whenever present. The 0.24.0 reader could turn a two-item array into an object or treat `null` as an omitted field. Saving a decoded reply again can hide both problems.

### If the client cannot read the reply

If the first reply uses either form, `Session::start` and `Session::start_from_challenge` return `ClientError::Parse`. The session has no token, management offer or continuation. It cannot revoke a token the server may have issued.

Starting again can create a second grant while the first token is still active. Check with the server operator before retrying.

### After a continuation or modification

If the reply cannot be decoded, `Session::continue_grant` and `Session::modify_grant` return `ClientError::Parse` and keep the previous state. The server may have replaced the continuation token or issued an access token the session cannot see or revoke.

The [interaction reference](https://www.rfc-editor.org/rfc/rfc9635.html#section-5.1) is valid only once. If the POST included one, calling `continue_grant` again can resend the same reference even if the server has already accepted it.

A [modification](https://www.rfc-editor.org/rfc/rfc9635.html#section-5.3) uses PATCH without an interaction reference. The server can issue a separate token and revoke the earlier one even if `usable_token` still returns it.

Check the outcome with the server operator before retrying either request.

### If the client cannot read a rotation reply

Before you call `Session::rotate_key`, keep a clone of the replacement signer handle. The server may bind the token to the new key even if the session cannot read the reply and drops its handle.

A successful [token or key rotation](../crates/gnap-client/tests/key_rotation.rs) requires a `manage` object in the reply. The [management URI](https://www.rfc-editor.org/rfc/rfc9635.html#section-6.1-7) can stay the same.

If `manage` is an array or `null`, `Session::rotate_token` and `Session::rotate_key` return `ClientError::Parse`. In 0.24.0 a pair could work. A null value already failed with `ClientError::Protocol`.

After either rotation fails to decode, the session keeps the old token, management offer and signing key. Even if `usable_token` still returns the old token, the server may already have replaced it. Check with the operator before retrying.

### Compare the readers

For [interaction by code and URI](https://www.rfc-editor.org/rfc/rfc9635.html#section-3.3.4), send `{"code":"ABCD","uri":"https://as.example/enter"}` in `user_code_uri`. Both values are strings. An unrelated extension can still use the same names.

To compare both readers, run the [external consumer](releasing.md#compare-the-sdk) from the repository root with Rust 1.95.0 installed. Look for six passing `wire` tests in each run. One checks what happens to the same reply fields across the two versions.

```bash
python3 -B tools/check_contracts.py --published 0.24.0
python3 -B tools/check_contracts.py
```
