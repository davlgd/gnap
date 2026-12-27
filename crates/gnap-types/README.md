# gnap-types

Use these Rust types to parse and serialize GNAP requests, responses, access descriptions, tokens and resource-server messages.

[Read a protected note](https://github.com/davlgd/gnap/blob/main/starters/read/README.md#run-your-first-read) in a new Cargo project with all three GNAP roles.

Browse the [API documentation](https://docs.rs/gnap-types) or [see what survives a JSON round trip](https://github.com/davlgd/gnap/blob/main/docs/support-matrix.md#rust-and-json-compatibility).

## Decode a grant request

In a binary project, run `cargo add gnap-types serde_json`. Copy this to `src/main.rs` and run `cargo run`.

```rust
use gnap_types::GrantRequest;

fn main() {
    let request: GrantRequest = serde_json::from_str(
        r#"{"client":"my-client","access_token":{"access":["read-notes"]}}"#
    ).unwrap();
    assert!(request.access_token.is_some());
}
```

Some diagnostics name the field and the RFC rule. Others come from Serde. A missing client key gives a missing-field error without an RFC reference. Parser errors can include submitted values. Keep them out of shared logs.

An extra `x-project` member on a grant request survives in `GrantRequest::extra`. Inside an error object, `GnapError` drops the same member. A code without a description serializes as a string.

## Inspect a message from the command line

Run `lint` from a source checkout or an unpacked package. Pipe in one JSON message or give a file name after `request` or `response`.

```bash
echo '{"client":"my-client"}' | cargo run -q -p gnap-types --example lint --locked -- request
echo '{"error":"user_denied"}' | cargo run -q -p gnap-types --example lint --locked -- response
cargo test -p gnap-types --locked
```

For requests, the example checks the JSON shape, inline key format, display URIs and interaction finish fields. An unknown finish method can omit its URI. Check that the server supports the method before using it.

For responses, it checks issued token fields, the continuation URI and conflicting field names. Omit unused standard fields at the top level. Writing `null` still includes the name.

For example, `access_token` cannot appear with `error` or `interact`. Only a pending grant can combine `error` with `continue`. A single response cannot tell the linter whether that grant is pending.

If a token includes `manage`, [supply an object](https://github.com/davlgd/gnap/blob/main/docs/token-management.md) with a URI and a separate management token. The reader checks every token in a list.

For `interact.user_code_uri`, supply an object with `code` and `uri` strings. The example checks the field types and leaves URI validation to your application.

Exit 0 means the selected checks passed. Exit 1 means a shape check failed. Exit 2 means the example couldn't read the input, use the arguments or write its result.

Use [the import analyzer](https://docs.rs/gnap-conformance/latest/gnap_conformance/fn.analyze.html) for a captured message and its HTTP headers. Use [a client session](https://docs.rs/gnap-client/latest/gnap_client/session/struct.Session.html) to match replies to requests and track grant state. The linter checks neither signatures nor authorization.

See the [integration guide](https://github.com/davlgd/gnap/blob/main/docs/getting-started.md) for the client, AS and RS roles built on these types.

Part of [gnap](https://github.com/davlgd/gnap). Rust 1.95 or newer; Apache-2.0.
