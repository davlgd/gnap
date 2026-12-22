# gnap

Use these Rust libraries to request access, negotiate a grant and protect a resource. They implement parts of the [Grant Negotiation and Authorization Protocol (GNAP)](https://www.rfc-editor.org/rfc/rfc9635) and its [resource-server connections](https://www.rfc-editor.org/rfc/rfc9767).

**Try GNAP.** [Read a protected note](starters/read/README.md#run-your-first-read) in a new Cargo project. Check that the note survives a refused write, then revoke access and try another read. All three roles run in memory with Rust 1.95 or later.

**Build a role.** [Choose the dependencies](docs/getting-started.md#add-the-libraries-to-your-application) for a client, authorization server or resource server.

**Maintain the SDK.** [Run the checks](docs/verification.md) and [review a change](CONTRIBUTING.md) against the supported profiles.

> [!WARNING]
> **Experimental, unaudited libraries.** The crates are pre-1.0 and haven't had an independent security review. A minor version can change the public API and raise the minimum supported Rust version.

## What the libraries support

Sign requests with HTTP Message Signatures (`httpsig`) using PS256, ES256 or Ed25519. Both GNAP profiles require `httpsig` with PS256. The `jws` and `jwsd` methods support RS256, ES256 and EdDSA.

A resource server can check an opaque token through authenticated introspection. For file access, a client can also restrict a Biscuit token locally before presenting it.

The [support matrix](docs/support-matrix.md) gives the limits and tests of each capability. GNAP defines its own delegated authorization API. Read [GNAP and modern OAuth](docs/gnap-and-modern-oauth.md) to compare it with OAuth extensions.

## Try the applications

| Application                                                    | What to try                                                                            | Run it yourself                                         |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| [Delegation lab](https://gnap-delegation.cleverapps.io)        | Approve document access, change a grant's rights, request several tokens, rotate them  | [Setup and scenarios](apps/delegation-demo/README.md)   |
| [Biscuit files](https://gnap-biscuit.cleverapps.io)            | Restrict a token locally, read and write with distinct rights, revoke the parent token | [Three-process setup](apps/biscuit-files/README.md)     |
| [Diagnostic workbench](https://gnap-conformance.cleverapps.io) | Inspect GNAP messages, or exercise an operator-approved authorization server           | [Setup and diagnostics](apps/conformance-web/README.md) |

These sandboxes use synthetic data and keep state in memory. Never submit personal data or production credentials. Active tests require the endpoint owner's permission and a target the operator approved.

## Follow a grant in a checkout

Run the narrated example from a checkout to follow owner approval and token management.

```bash
git clone https://github.com/davlgd/gnap.git
cd gnap
cargo run -p gnap-as --example flow --locked
```

It requests access, simulates the resource owner's approval, validates the callback, obtains a token, then rotates and revokes it. It uses the real SDK roles over an in-memory transport, without starting an HTTP server.

The SDK workspace requires Rust 1.95 or newer. [Getting started](docs/getting-started.md#run-a-grant) shows the transcript and links to the HTTP applications, each with its own toolchain requirements.

## Use the libraries

Choose your HTTP framework and runtime. Supply the transport, trust rules and authorization policy. The examples keep state in memory. Your deployment handles storage and user authentication.

| Crate                                         | Purpose                                                                              |
| --------------------------------------------- | ------------------------------------------------------------------------------------ |
| [`gnap-client`](crates/gnap-client)           | Build and sign grant requests, follow interaction and continuation, manage tokens    |
| [`gnap-as`](crates/gnap-as)                   | Negotiate grants, and expose token management and the opt-in resource-server APIs    |
| [`gnap-rs`](crates/gnap-rs)                   | Authorize resource requests with authenticated introspection and local proof checks  |
| [`gnap-biscuit`](crates/gnap-biscuit)         | Issue, attenuate, and verify the Biscuit file-access profile                         |
| [`gnap-subject`](crates/gnap-subject)         | Issue and verify identity assertions bound to an issuer, an audience, and a session  |
| [`gnap-types`](crates/gnap-types)             | Parse and serialize GNAP messages and their supported extensions                     |
| [`gnap-crypto`](crates/gnap-crypto)           | Sign and verify request proofs, content digests, and interaction hashes              |
| [`gnap-core`](crates/gnap-core)               | Apply grant-state transitions and response constraints                               |
| [`gnap-registry`](crates/gnap-registry)       | Use the 23 GNAP IANA registries, generated from vendored copies                      |
| [`gnap-net`](crates/gnap-net)                 | Filter public IP addresses at the network boundaries of an application               |
| [`gnap-conformance`](crates/gnap-conformance) | Check messages and servers, as a library and the `gnap-conformance` command          |
| [`gnap`](crates/gnap)                         | Reach the libraries through one dependency, with a feature per role, none by default |

Compare the [library roles](docs/architecture.md) and [optional proof methods and token formats](docs/optional-profiles.md).

### Build the API reference

Find the [crates on crates.io](https://crates.io/crates/gnap) and the [full API on docs.rs](https://docs.rs/gnap/). To build the complete reference locally, run this command from the repository root.

```bash
cargo doc --workspace --all-features --no-deps --locked
```

Open `target/doc/gnap/index.html`. Use the sidebar to reach the other eleven crate indexes.

To see the default facade, omit `--all-features`. Only `types`, `registry`, `crypto` and `core` appear there. [Choose a role](docs/getting-started.md#add-the-libraries-to-your-application) to enable its module in your own project.

## Documentation

The [guide index](docs/README.md) groups examples by task. The [evidence ledger](conformance/README.md) maps RFC requirements to reproducible tests. For version changes, check the [changelog](CHANGELOG.md) and [upgrade guide](docs/upgrading.md).

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md) to propose a change, check it and prepare for review. Follow the [reporting instructions](CONTRIBUTING.md#propose-a-change) for integration feedback. Report potentially exploitable defects privately.

## License

[Apache-2.0](LICENSE).
