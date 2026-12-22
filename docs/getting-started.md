# Getting started

[Run your first read](../starters/read/README.md#run-your-first-read) with Rust 1.95 or later in a new Cargo project. Obtain a grant, read a note, try a write and check the note stays unchanged. The example uses the three SDK roles from crates.io and generates its keys locally.

[Choose a crate by task](../README.md#use-the-libraries) or [add the libraries for your role](#add-the-libraries-to-your-application). Use a checkout for the narrated examples and upgrade checks below. The HTTP applications have their own toolchain requirements.

## Run a grant

Run `flow` from the repository root. It follows a request through owner approval, callback validation, continuation, token rotation and revocation. It simulates transport, policy and owner decisions. Only the SDK client and authorization server participate. The example ends before the client calls a resource server.

```console
$ cargo run -p gnap-as --example flow

1. The client asks for access (§2)
   It signs the request with its own key; there is no client secret.
  --> POST https://as.example/gnap
  <-- 200 continue, interact

   The AS wants a resource owner to approve. State: pending
   Send the user to: https://as.example/interact/value0002

2. The resource owner approves, elsewhere (§4)
   Once the RO has answered, the AS creates the interaction reference,
   binds it to this grant, and hashes it with both nonces (§4.2.3).
   Send the user back to: https://client.example/callback?hash=5Z8LxOdZ3jYe4SxnkiyTKfqhKFTNopPBLDeVC_MijO8&interact_ref=value0004
   Hash validated; the client will pass the reference on.
   A forged one is refused: untrusted interaction callback: the interaction hash does not validate; the client MUST NOT send the interaction reference to the AS (RFC 9635 §4.2.1)

3. The client continues, and gets its token (§5)
   It must wait out the `wait` period first; calling early earns
   a too_fast error from the AS.
  --> POST https://as.example/continue
      Authorization: GNAP value0003
  <-- 200 access_token

   State: approved. Token issued, good for:
     - Reference("dolphin-metadata")

4. The client manages the token it was issued (§6)
   Management URI: https://as.example/token/value0006
  --> POST https://as.example/token/value0006
      Authorization: GNAP value0007
  <-- 200 access_token
   Rotated: a new value, the same rights (§6.1-M05)
     - Reference("dolphin-metadata")
   And a new management URI to carry on with (§6.1-M04): https://as.example/token/value0010
  --> DELETE https://as.example/token/value0010
      Authorization: GNAP value0009
  <-- 204 (no body)
   Revoked: the AS answered 204, the token is gone (§6.2)

Before revoking it, the client could have called a resource server with
that token (§7.2). This in-memory example does not call a resource server.
```

Read [the example's source](../crates/gnap-as/examples/flow.rs) from top to bottom to see what each protocol message looks like.

## Try smaller examples

Run these examples from the repository root. They belong to the crates that define them. Adding the crates as dependencies to your own project doesn't install their examples.

```bash
cargo run -p gnap-as --example jwk_client --locked
cargo run -p gnap-crypto --example sign --locked
cargo run -p gnap-biscuit --example file_access --locked
```

- [`jwk_client`](../crates/gnap-as/examples/jwk_client.rs) sends a public key by value, then gets, rotates, and revokes a token
- [`sign`](../crates/gnap-crypto/examples/sign.rs) builds a signed request and verifies it
- [`file_access`](../crates/gnap-biscuit/examples/file_access.rs) attenuates a Biscuit token, then refuses it once its parent is revoked

In `jwk_client`, the policy approves a fixed right, since possessing a key isn't an identity. `file_access` runs no GNAP grant.

To check the shape of a message, pipe its JSON to the `lint` example:

```bash
echo '{"client":"c","access_token":[{"access":["a"]},{"access":["b"]}]}' \
  | cargo run -q -p gnap-types --example lint --locked -- request
```

This request is refused on purpose: several requested tokens need labels. The shape check verifies neither signatures nor authorization.

## Add the libraries to your application

Choose a role below. Start in a new Cargo project and replace the entire empty `[dependencies]` section of `Cargo.toml` with the block for that role. Keep all SDK dependencies on the same [crates.io](https://crates.io/crates/gnap) release.

Copy each file as written for direct imports. For `gnap`, follow the changes below each block.

### Build a client

Copy the [client example](../crates/gnap-client/src/intro.rs) into `src/main.rs` and run `cargo run`. The client signs a request and checks the fixed reply.

```toml
[dependencies]
gnap-client = "0.23"
gnap-crypto = "0.23"
gnap-types = "0.23"
serde_json = "1"
```

For the facade, replace the three SDK lines with `gnap = { version = "0.23", features = ["client"] }`. Keep `serde_json`. Replace the import prefixes `gnap_client`, `gnap_crypto` and `gnap_types` with `gnap::client`, `gnap::crypto` and `gnap::types`.

Implement `HttpTransport::send`, provide a signer, and create a `Session` for the grant endpoint of the authorization server. The [`jwk_client` example](../crates/gnap-as/examples/jwk_client.rs) connects it to a real authorization server without a network.

Handle approval, pending interaction and recoverable errors carrying a continuation. Validate a callback through the session before you continue the grant. Pass consistent timestamps and configure a finish timeout. After a transport failure, establish whether the server committed the operation before deciding whether to retry.

Try [consent and token selection](../starters/next/README.md) to see how to continue a grant and select a live token by label. The [local HTTPS example](../starters/https/README.md) adds a transport and bounded workers. The [delegation lab](../apps/delegation-demo/README.md) also handles browser sessions.

### Build an authorization server

The [constructor example](../crates/gnap-as/src/intro.rs) uses a resolver that recognizes no clients. Copy the example into `src/main.rs` and run `cargo run`. It checks for `invalid_client` and the cache directive.

```toml
[dependencies]
gnap-as = "0.23"
gnap-crypto = "0.23"
gnap-types = "0.23"
gnap-registry = "0.23"
```

For the facade use `gnap = { version = "0.23", features = ["server"] }`. Change `gnap_as` to `gnap::server`, including imports. Use `gnap::crypto`, `gnap::types` and `gnap::registry` for the other components.

Supply the policy, key resolver, storage, nonce generator and endpoint URIs to `AuthorizationServer`. Route requests without changing the signed method, URI, headers or body. Read the [storage contract](https://docs.rs/gnap-as) before replacing the in-memory store.

Your policy authenticates the resource owner, decides the approved rights, and chooses the lifetimes: proving a client's key doesn't authorize its request. The default encoder issues opaque reference tokens, and a trusted [`TokenEncoder`](../crates/gnap-as/src/encoding.rs) can issue another format, as Biscuit files does with a matching verifier.

To serve `gnap-rs`, choose a finite lifetime in `Policy::token_lifetime`. Its default leaves the expiry out of the introspection response. [Compare the policy choices](../starters/read/README.md#check-the-policy-choices) and check the [RS profile limits](resource-server-sdk.md#profile-limits) with the resource server operator.

### Build a resource server

Start with [a policy based on rights](resource-server-sdk.md#write-the-access-policy). The [policy checks](../starters/read/README.md#check-the-policy-choices) show when an active response still fails the [RS profile checks](resource-server-sdk.md#profile-limits).

For a variant that also requires an agreed subject, copy the [read helper](../crates/gnap-rs/src/intro.rs) into `src/lib.rs` in a library project. Run `cargo check`. The helper needs a caller, a transport and an issuer that provides `sub` and a finite expiry.

```toml
[dependencies]
gnap-rs = "0.23"
gnap-client = "0.23"
gnap-crypto = "0.23"
gnap-types = "0.23"
```

For the facade use `gnap = { version = "0.23", features = ["client", "rs"] }`. Use `gnap::rs`, `gnap::client`, `gnap::crypto` and `gnap::types` throughout. The helper imports `gnap::client::HttpTransport`, so enabling only `rs` won't compile it.

Choose the path that matches your agreement with the authorization server:

- Opaque tokens: the [resource-server SDK](resource-server-sdk.md), with authenticated introspection
- Biscuit tokens: the [file-profile verifier](../crates/gnap-biscuit/README.md), shown in the [Biscuit files application](../apps/biscuit-files/README.md)

A token format doesn't replace the checks of the request proof, the rights, the lifetime, and revocation. The [architecture](architecture.md) shows how the responsibilities split, and the [support matrix](support-matrix.md) gives the exact profiles.

## Upgrade from 0.3.0 or later

Update the facade and every direct SDK requirement together. Check `cargo tree -d` for duplicate SDK crates. A 0.3.0 `gnap-types` value can't pass as the matching type from the 0.8.0 facade. Keep your old lockfile for comparison, resolve the new requirements, review the lockfile changes and run your tests with `--locked`.

For an incremental upgrade, repeat those steps at each minor release. The seven role features and `full` remain available. The [API comparison](releasing.md#changes-since-030) covers the additions. If you parse CLI reports, check the command and finding IDs. The C.2 command first appeared in 0.4.0.

When moving from 0.3.0 through 0.6.0 to 0.7.0 or later, make these changes together with the version change. For an incremental upgrade, do this at the 0.7.0 step. Earlier versions lack `NameField` and reject the new detailed start.

- Change a detailed `interact.start` entry such as `{"method":"custom"}` to `{"mode":"custom"}`. Keep string entries, proofs and finish methods as they are. In Rust the field of `StartMode::Detailed` is still named `method`.
- To serialize or deserialize a custom name in `MethodOrObject<T>`, implement `gnap_types::polymorphic::NameField` on your type. Set `const FIELD: &'static str = "method";` to keep its old encoding. Wrap a foreign type locally. See the [compilable example](../compatibility/upgrade.rs).

Coordinate the switch with peers. A peer still on 0.6.0 or earlier can't read the new objects. If an extension already uses `mode`, agree on a new parameter name with its owner first.

Drain pending work and stop the old version. Back up stored requests, migrate only known start objects and then start the new version. Rolling back the binary alone leaves it unable to read the new objects. Preserve revocations and other decisions made since the backup when recovering state.

### Rehearse the upgrade

Run these commands from the checkout with Rust 1.95.0 installed through rustup.

```bash
python3 -B tools/check_upgrade.py
cargo +1.95.0 run --locked -p gnap-conformance -- c1 --json
```

The [runner](../tools/check_upgrade.py) checks 22 consumers across 0.3.0 through 0.23.0 and the workspace. It checks that omitting the trait breaks both Serde calls on newer versions. A separate project mixes the 0.8.0 facade with `gnap-types` 0.3.0 and must fail at the assignment. Each project resolves third-party dependencies afresh. Its own lockfile pins the direct and transitive SDK packages under test.

Inspect `c1-deny-as-decision` and `c1-deny-client-decision` in the local CLI report. Both should pass. The server returns `user_denied` and the client retains neither access nor a continuation. This synthetic exercise uses volatile state. Test your own storage and recovery procedures separately.

### Keep the lockfile and previous data

Start with the exact published versions of `gnap` and `gnap-types` at 0.9.0. Enable the facade's `server` and `conformance` features. Save your manifest and lockfile, a representative request and both local CLI reports before each step. The [example consumer](../compatibility/migration.rs) implements the public `Policy` trait. It passes a direct `GrantRequest` to the facade and preserves the detailed start and extension through JSON.

Edit both exact requirements to 0.10.0 in the same manifest. Keep the existing lockfile in place. Resolve with `cargo metadata --format-version 1 --all-features`, review the diff and run `cargo build --locked`. The request needs no conversion. Check the producer version in each saved `gnap-conformance/1` report against the version that wrote the file. Compare commands, finding IDs and outcomes across versions. The runner also checks each fresh capture against the [reviewed observations](../tools/normative_profiles.py).

Enable `checkpoint` from 0.10.0 onward. The example stores a pending grant, restores it and checks the five-second wait. A checkpoint omits the surrounding storage records. See [store recovery](architecture.md#store-recovery) for the application responsibilities. There is no 0.9.0 checkpoint reader. Keep backups and plan how to preserve newer decisions before any downgrade.

Repeat both edits for each release from 0.11.0 through 0.23.0. The command below checks all fifteen versions with Rust 1.95.0. Save its results outside the checkout.

```bash
logs=$(mktemp -d)
python3 -B tools/check_migration.py --output "$logs/published"
```

The [runner](../tools/check_migration.py) first tries a copy with only the facade upgraded. The assignment must fail with Rust error E0308. Each successful step reads every earlier generation and retains the manifests, lockfiles, JSON and available checkpoints. A failed run may leave partial evidence. Check the exit status and save the log with the output.

From 0.18, each writer saves an application record in `export.json`. Its `export/1` envelope holds the writer version, a request with an extension, the refusal code and a terminal grant checkpoint. Each reader evaluates the typed decision again and checks that the restored grant refuses a start that succeeds on a fresh grant.

Every later reader tries ten changes to private copies of each earlier export. For example, it must report a missing file, a changed destination, a malformed checkpoint or a checkpoint that restores a pending grant. The original must still pass.

The reader checks the restored grant's state and behavior. Different valid checkpoints can give the same result. The runner compares file digests separately to confirm that earlier records stay unchanged.

The [CLI checks](cli-compatibility.md#rehearse-the-transition) separately exercise both reports. They check that the reader accepts compatible additions and rejects incompatible changes to the report format.

The envelope belongs to this application. It excludes live keys, token storage, database indexes, concurrent writes and recovery across a process interruption. Test those paths with your own storage. The [separate SQLite exercises](durable-consumers.md) show how to compare committed results.

### Rehearse a private candidate

The [migration runner](../tools/check_migration.py) checks published versions through 0.23.0. No later candidate is configured. The runner rejects `--stage` until you select a candidate in `CANDIDATE`. The [inventory tests](../tools/tests/test_migration_lock.py) keep any future candidate separate from the published sequence.

Once a candidate is selected, repeat the two edits against the [prepared directory source](releasing.md#test-the-unpacked-crates). Use a stage outside the checkout with `build/package/*.crate`, `vendor/` and an `inventory.json` array listing each of the twelve SDK archives by package `name` and hexadecimal `sha256`. Set `revision` to the full commit embedded in the archives.

These SDK steps require no third-party dependency changes. Cargo can silently select older patches when the staged workspace lacks the consumer’s locked versions. The runner reports every added or removed package version, source and checksum outside the SDK and stops on any difference. Keep the failed log and review the differences.

In another copy, the runner adds the verified `gnap-types` and `gnap-registry` packages from the last published step. It advances only the facade. Expect a single E0308 at the `GrantRequest` assignment. It then aligns the direct dependency and checks the same program in the same offline Cargo environment. This diagnostic leaves your original stage and the application history untouched.

Keep all fifteen lockfiles from the same published run. The candidate run starts from its 0.9.0 lockfile with `--locked` and verifies that the file stays byte-identical through that first step. Use the same seed with both toolchains.

Prepare a private copy of the stage for the migration. Set `stage` to that copy. Add any missing third-party packages from the published consumer’s lockfile without replacing existing files. Run these commands from the repository root after the published run above.

```bash
consumer=$(mktemp -d)
mkdir "$consumer/src"
cp "$logs/published/0.23.0/Cargo.toml" "$logs/published/0.23.0/Cargo.lock" "$consumer/"
cp compatibility/migration.rs "$consumer/src/main.rs"
cargo +1.95.0 vendor --offline --locked --versioned-dirs \
  --manifest-path "$consumer/Cargo.toml" "$consumer/vendor"
for package in "$consumer"/vendor/*; do
  name=$(basename "$package")
  case "$name" in gnap-*) continue ;; esac
  if [ ! -e "$stage/vendor/$name" ]; then
    cp -R "$package" "$stage/vendor/"
  fi
done
python3 -B tools/check_migration.py --stage "$stage" --revision "$revision" \
  --seed-lock "$logs/published/0.9.0/Cargo.lock" --output "$logs/candidate"
```

Repeat with `--toolchain 1.98.0` and a new output directory. Both runs replay the fifteen published steps and build the candidate offline with a fresh Cargo home and target directory. The consumer must resolve all ten SDK dependencies from the prepared source. These observations cover the synthetic application and its saved forms. Test your own adapters and data before switching.

## Run an HTTP application

Each application has its own manifest:

```bash
cargo run --manifest-path apps/delegation-demo/Cargo.toml --locked
```

Open the address that the application prints. The [delegation lab](../apps/delegation-demo/README.md#run), the [workbench](../apps/conformance-web/README.md#run-and-test), and [Biscuit files](../apps/biscuit-files/README.md#run-locally) explain their configuration. Use only synthetic data with any of them.
