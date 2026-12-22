# gnap-registry

The 23 IANA registries defined for GNAP by RFC 9635 and RFC 9767, generated from vendored official CSV files. Value registries provide enums; field-name registries provide slices of field names.

[Check what changes when a name becomes registered](https://github.com/davlgd/gnap/blob/main/docs/support-matrix.md#upgrade-a-registry-enum). To see a registered proof method in use, [read a protected note](https://github.com/davlgd/gnap/blob/main/starters/read/README.md#run-your-first-read).

Its [API documentation](https://docs.rs/gnap-registry) is on docs.rs.

## Use a registry value

In a binary project, run `cargo add gnap-registry`. Copy this to `src/main.rs` and run `cargo run`.

```rust
use gnap_registry::KeyProofingMethod;

fn main() {
    let known = KeyProofingMethod::from("httpsig");
    assert!(known.is_registered());

    let extension = KeyProofingMethod::from("example-proof");
    assert!(!extension.is_registered());
    assert_eq!(extension.as_str(), "example-proof");
}
```

Unregistered values are retained rather than discarded. Recognizing a name doesn't implement its protocol behavior; the consuming application decides which values it supports.

## Work from source

Run the tests from the repository root or the unpacked `gnap-registry` package.

```bash
cargo test -p gnap-registry --locked
```

Generated Rust is included in the package; consumers don't need to download IANA data or run the generator. Maintainers can reproduce it, byte for byte, using the [registry workflow](https://github.com/davlgd/gnap/blob/main/docs/verification.md#iana-registries).

Part of [gnap](https://github.com/davlgd/gnap). Rust 1.95 or newer; Apache-2.0.
