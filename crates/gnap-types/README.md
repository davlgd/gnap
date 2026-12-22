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

The parser handles objects, references, single values and lists. Errors identify the field and the rule.

Message shape isn't authorization. Signature verification, grant-state rules and application-specific rights checks belong to other layers.

## Inspect a message from the command line

From a source checkout, or an unpacked package:

```bash
echo '{"client":"my-client"}' | cargo run -q -p gnap-types --example lint --locked -- request
cargo test -p gnap-types --locked
```

See the [integration guide](https://github.com/davlgd/gnap/blob/main/docs/getting-started.md) for the client, AS and RS roles built on these types.

Part of [gnap](https://github.com/davlgd/gnap). Rust 1.95 or newer; Apache-2.0.
