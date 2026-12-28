# Verification

This guide lists every check of the repository, the command that runs it, and what its result establishes. Run the commands from the repository root. The [CI workflow](../.github/workflows/ci.yml) is the authoritative list: each section below matches one of its jobs, and a repository ruleset lets a pull request merge only once they all pass.

A passing check proves less than it seems. A test between this project's own roles shows that they agree with each other, not that an independent implementation would. A transport failure isn't an authorization refusal, and local HTTP isn't hosted TLS.

## Formatting, documentation, and commits

CI runs these first, and starts the costly jobs only once they pass. They use the tools pinned in [`mise.toml`](../mise.toml): review the file, trust it with `mise trust`, then run `mise install`.

```bash
cargo fmt --all --check
rustfmt --edition 2024 --check compatibility/registry.rs compatibility/wire.rs
rustfmt --edition 2024 --check compatibility/recovery.rs compatibility/calls.rs
rustfmt --edition 2024 --check compatibility/read_{helper,approval}.rs crates/gnap-{as,client,rs}/src/intro.rs
for starter in read next https; do
  cargo fmt --manifest-path "starters/$starter/Cargo.toml" --check
done
for app in delegation-demo conformance-web biscuit-files; do
  cargo fmt --manifest-path "apps/$app/Cargo.toml" --check
done
mise run lint:docs
mise run lint:commits
```

`cargo fmt --all` skips the standalone starters and applications. `lint:docs` runs markdownlint on tracked Markdown files, then lychee offline. Links to this repository on GitHub resolve against your working tree. Check external URLs and prose separately. `lint:commits` checks your branch's commits against [`commitlint.config.mjs`](../commitlint.config.mjs).

## Rust lint, tests, and documentation

```bash
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo doc --workspace --no-deps --all-features --locked
```

The workspace turns on clippy's `pedantic` and `nursery` groups, and CI fails on any warning. The tests read the [protocol vectors](../vectors) and the [state-machine model](../vectors/state-machine.json): exploring a finite set of sequences checks the chosen model and inputs, not every possible history. CI also runs every example, because they document the libraries as much as they test them.

The workspace runs the tests in `lint` because [its manifest](../crates/gnap-types/Cargo.toml) sets `test = true`. Run the client and server tests in `jwk_client` separately. The commands below include that check and run all six examples.

```bash
cargo run -p gnap-client --example c1_peer --locked
cargo run -p gnap-as --example flow --locked
cargo test -p gnap-as --example jwk_client --locked
cargo run -p gnap-as --example jwk_client --locked
cargo run -p gnap-biscuit --example file_access --locked
cargo run -p gnap-crypto --example sign --locked
echo '{"client":"example-client"}' | cargo run -p gnap-types --example lint --locked -- request
```

### Installed CLI and automation

Install the CLI under a fresh directory. The [consumer check](../tools/check_cli.py) runs it outside the checkout, exercises the five scenario and server commands with local fixtures and prints the C.1 capture.

Where Python provides `os.openpty`, the check also runs `analyze --json` on a pseudo-terminal. It waits for the prompt, sends a short import and checks the warning about long lines, exit code and report kind.

The check then sends an oversized import and malformed JSON in separate sessions. After one Ctrl-D, each run must exit with code 2, leave stdout empty and report the expected reason on stderr. The check fails if any input remains unread.

The [template tests](../tools/interop/check_template_reader.py) compare the exit code and each check's name and status for four synthetic imports. They try a grant request with and without a client reference, then two token formats in resource server discovery.

```bash
prefix=$(mktemp -d)
cargo install --locked --debug --root "$prefix" --path crates/gnap-conformance
GNAP_CONFORMANCE_BIN="$prefix/bin/gnap-conformance" \
  python3 -B -m unittest -v tools.interop.check_template_reader
python3 -B tools/check_cli.py --binary "$prefix/bin/gnap-conformance" > "$prefix/current.json"
GNAP_CONFORMANCE_BIN="$prefix/bin/gnap-conformance" cargo test --locked \
  --manifest-path apps/conformance-web/Cargo.toml --test cli_import -- --include-ignored
python3 -B tools/check_cli.py --verify compatibility/c1-0.8.0.json
```

The [import tests](../apps/conformance-web/tests/cli_import.rs) compare `analyze --json` with the library and `POST /api/analyze` in memory. They cover decoding, label mismatch, [`manage` and `interact.user_code_uri`](token-management.md#upgrade-from-0240), headers, body bytes, both size limits and a parser limit.

In a report, only the observation time can differ. To run these tests with the standalone workbench, supply the installed binary and include ignored tests as shown above.

The last command checks the [published 0.8.0 example](../compatibility/c1-0.8.0.json) without executing it. The example wraps the exit status and both decoded streams in a repository-specific object. Parse its `stdout` as one JSON document.

With `--json`, the [CLI](../crates/gnap-conformance/README.md#read-the-report) writes only the inner report to stdout. Keep diagnostics on stderr separate. Use the JSON fields for automation because help, text layout and diagnostic wording can change.

| Commands | Arguments and scope |
| --- | --- |
| `-h`, `--help`, `-V`, `--version` | Print usage or version and exit successfully. No report. |
| `analyze` | Read one [import envelope](../crates/gnap-conformance/README.md#check-a-saved-message-offline) from stdin. Optional `--json` prints a workbench report. No network. |
| `c1`, `c2` | Optional `--json` only. In-memory SDK checks. C.1 starts in 0.3.0 and C.2 in 0.4.0. |
| `discover`, `probe` | One grant endpoint. Check the OPTIONS response or the refusal of a fixed malformed request. |
| `lifecycle` | One grant endpoint. Select `--proof`, `--alg`, repeated `--access` or `--access=value`, `--resource`, `--rotate-key` and `--wait`. The profile describes the plan, even when a step never runs. |

The three endpoint commands accept `--json` and an explicit `--allow-loopback-http` for local tests. The installed check observes one POST to the probe fixture, unavailable discovery and a lifecycle without a reachable AS. It checks the start time against each live invocation and requires empty stdout on a usage error.

The [installed reader](../tools/check_cli.py) also checks two lifecycle exchanges on loopback. A successful run makes seven requests. It reads a file before and after token rotation and observes refusal after revocation. Key rotation stays skipped. The other run sends five literal access references in one POST. An `invalid_client` response leaves the grant inconclusive and the remaining steps skipped.

The reader checks the request sequence, requested access and which synthetic token each call presents. It also checks the producer, profile, finding IDs, outcomes and streams. It recomputes the summary and exit status. A lifecycle fixture timeout fails the check even if the client received a complete reply. A client may close a file read early after receiving the status.

The checker looks for a synthetic marker in stdout and stderr. It supplies the marker as an invalid option and in the right and resource arguments of the unavailable lifecycle. The successful fixture embeds it in both access tokens and both management tokens. The check detects the literal marker. Transformed values and other output need separate review.

The historical C.1 fixture retains its original byte digest. For release checks install from the [unpacked CLI archive](releasing.md#test-the-unpacked-crates) and run the same reader from outside that directory.

For `gnap-conformance/1`, read the tool and version, command, target, start time, optional lifecycle profile, scope, findings and summary together. A finding's ID, outcome, reference and detail qualify that result. Check all expected IDs once and recompute the five counts. Unknown schemas, missing observations, contradictory summaries and unexpected producer versions require review.

Any failed finding gives exit 1. Otherwise an inconclusive finding or zero passes gives 2. Other reports give 0. Skipped and inapplicable findings don't count as passes. Usage or output errors can also give 2 without a usable report. Require evidence for the specific operation before accepting a successful exit.

The [Appendix C consumer](../tools/normative_profiles.py) pins the IDs, references and details for live profiles. C.1 in 0.3.0 has the same 36 IDs as 0.8.0, but its approval check predates the AS store comparison.

For the saved example, `--verify` checks the exit status, empty stderr and the SHA-256 digest of the original stdout, including its timestamp and wording. It checks that specific capture independently of changes to live reports. The ledger, normative review, peer matrix and operational reports use internal schemas and separate verifiers.

### Secondary Device in memory

Run [the local C.2 scenario](../crates/gnap-conformance/README.md#exercise-secondary-device-locally). Expect 72 distinct results across two starts, two decisions and two roles. The [binary tests](../crates/gnap-conformance/tests/cli.rs) compare the text and JSON views. Check HTTP delivery and the browser separately.

### Local Web redirection peer

Use the Node.js version in [mise.toml](../mise.toml) for `c1_peer`. The [Rust client](../crates/gnap-client/examples/c1_peer.rs) exchanges messages over pipes with a [Node.js test AS](../crates/gnap-client/examples/c1_peer.mjs). Both processes generate temporary keys.

The harness pins two issuer keys before the first request. The simulated owner chooses a response after the initial grant request.

Node checks the two HTTP signatures over the actual request bodies and headers. It also checks altered bodies, signatures and continuation credentials. It computes the callback hash, the key thumbprint and the PS256 assertion independently. Rust checks the callback, a changed hash, replay, explicit refusal and the returned identity.

Seven exchanges cover two synthetic owners, two clients and two issuers. They include signed assertions with a different audience or nonce. The client also checks the wrong issuer, the wrong key and both sides of expiry. The test compares the opaque identifier with the expected owner separately from the signed subject.

This project maintains both sides. The peer accepts one signature serialization and uses the [local trust conventions](subject-assertions.md). This checks the Rust client against a separate implementation in one direction. It leaves the reverse direction, third-party peers, browser navigation and HTTPS untested by this example.

### Record a peer comparison

For one comparison, run the [comparison tool](../tools/peer_evidence.py) on a committed checkout. Keep the report outside the source tree. Use the same checkout and tool versions for verification. Run the [interoperability matrix](interop.md) for all comparisons, including the file service. The verifier prints the recorded outcome to standard error.

Each replay gives Cargo a fresh directory for build and target files. The tool checks the revision and tool versions before and after the comparison. It also checks root build files and crate and application build scripts even when Git ignores them. You still need a trusted local toolchain and environment.

```bash
report=$(mktemp)
python3 -B tools/peer_evidence.py c1-rust-client > "$report"
python3 -B tools/peer_evidence.py c1-rust-client --verify < "$report"
```

The `gnap-peer/1` report lists each role, implementation, owner and revision. It records the environment, command, policy and observation boundary. A pass requires the exact sequence and a successful exit. Diagnostics go to standard error. The report excludes raw output, keys and wire messages.

The case labels depend on the comparison. The Rust client names the participants and expected outcome. The Node.js client names the flow, start where relevant and decision. Each `files-node-rs` label names a stage. The [stage table](resource-server-sdk.md#compare-files-with-the-node-peer) lists its expected observations. JOSE labels give the method, algorithm and direction. Biscuit labels identify the [two HTTP tests](support-matrix.md#biscuit-file-decisions).

An unavailable runner, unsupported comparison, failed process or transcript mismatch gives no passing observations. A missing required program means unavailable. For `files-node-rs`, check the report's `openssl` field. Files requires OpenSSL 3 or later. LibreSSL and earlier OpenSSL versions also give `unavailable`. The C.1 comparison runs without OpenSSL.

Reserve unsupported for an explicitly excluded capability. Verification compares the record with the local contract. It cannot authenticate the author or prove execution. Rerun the comparison to reproduce it.

For an external fixture, record its source, immutable revision, license and redistribution terms before importing it. Keep the notice and digest with the synthetic inputs. For a live peer, obtain the owner's approval for the endpoint, operations and data sharing first. Agree on trust anchors and cleanup. Add a separate adapter and expected cases for each direction you can observe.

Use `identity-node-client` in both commands to compare the [Node.js client](web-redirection.md#check-the-rust-as-with-a-nodejs-client) with the Rust AS. Check two C.1 outcomes and four [C.2 push outcomes](secondary-device-interaction.md#check-a-separate-push-receiver). Cargo and the AS send diagnostics to standard error.

## Minimum supported Rust version

Install Rust 1.95.0 with the rustfmt component through rustup. The [upgrade rehearsal](upgrading.md#rehearse-the-upgrade) checks the direct and facade APIs together, including the interaction start migration and the expected compiler errors.

```bash
cargo +1.95.0 build --workspace --locked
python3 -B tools/public_api.py
python3 -B tools/check_contract_decisions.py
python3 -B tools/check_profile_decisions.py
rustup run 1.95.0 python3 -B tools/check_registry_upgrade.py
python3 -B tools/check_upgrade.py
rustfmt +1.95.0 --edition 2024 --check compatibility/migration.rs
python3 -B tools/check_migration.py --output "$(mktemp -d)/published"
python3 -B tools/check_consumers.py
python3 -B tools/check_starters.py --ci
python3 -B tools/check_contracts.py
rustfmt +1.95.0 --edition 2024 --check compatibility/restart/main.rs
python3 -B tools/check_restart.py
python3 -B tools/check_recovery.py
python3 -B tools/integration_review.py examples
```

The [registry rehearsal](support-matrix.md#upgrade-a-registry-enum) checks how a new variant affects a downstream match and stored JSON. The [in-place upgrade](upgrading.md#keep-the-lockfile-and-previous-data) preserves the consumer’s data across published versions. The release rehearsal adds a separate offline build from candidate archives.

The build and declaration inventory use the workspace lockfile. The [consumer checks](releasing.md#compare-the-sdk), [external adapter tests](architecture.md#external-adapters), [store recovery tests](architecture.md#store-recovery) and [SQLite restart test](architecture.md#reopen-a-sqlite-store) resolve third-party dependencies afresh. Each consumer uses its own lockfile with the local SDK or the exact published SDK versions under test. The [packaging toolchain](releasing.md#choose-the-toolchain) has separate requirements.

Run the [three SQLite tests](durable-consumers.md) against the SDK in your checkout. Compare the four continuation traces and check the results for competing decisions, grant recovery and nonce retention.

### Run the introductory examples

The [starter check](../tools/check_starters.py) reads the [installation guide](getting-started.md#add-the-libraries-to-your-application), crate introductions, READMEs and standalone projects. CI checks the inventory and compiles both RS imports at the compiler floor.

For the [first read](../starters/read/README.md#run-your-first-read), the checker copies three files, runs the program and ten tests, and checks formatting. It adds each extension separately to the original test file.

The [three approval tests](../compatibility/read_approval.rs) exercise the [policy from the guide](multiple-access-tokens.md#add-a-second-right-to-your-first-read). They check label and right pairs and partial approval. After revoking either token, the tests check that the resource server refuses that token and still accepts the other.

The other extension [calls the RS helper](../compatibility/read_helper.rs) with and without a synthetic subject.

Install both Rust toolchains with rustfmt and the [local HTTPS prerequisites](../starters/https/README.md#run-the-example). Use Cargo's standard crates.io sources. The full check resolves third-party dependencies afresh and verifies the published SDK archives and their recorded revisions.

```bash
python3 -B tools/check_starters.py --toolchain 1.95.0
python3 -B tools/check_starters.py --toolchain 1.98.0
```

Expect 19 recipes per toolchain. Three check the RS function as a library. Thirteen run assertions from the examples. The three starters compare their output with the guides and run 14, 3 and 7 tests respectively.

Both CI and the full check also run the first read with only `Cargo.toml` and `src/main.rs` in a separate project. Two more projects share a Cargo package name and must print different results to rule out reuse of a cached executable.

Record the SDK version, command, status and output for each run. Keep [private rehearsals](releasing.md#test-the-starters-before-publication) separate. Automated checks measure reproducibility. Use the [first integration protocol](first-integration.md) to record time spent following the instructions.

### Check the adapters together

Install the [SQLite prerequisites](durable-consumers.md) as well as the HTTPS tools. Check the [shared modules](architecture.md#choose-what-to-copy) from the repository root.

```bash
python3 -B tools/check_reservations_apps.py --toolchain 1.95.0
python3 -B tools/check_reservations_apps.py --toolchain 1.98.0
```

Check the Cargo and rustc versions and the published SDK version. Two projects copy just the [outgoing client](../starters/https/README.md#reuse-the-outgoing-client). Both run the deadline test, once with `gnap-client` and once with the facade's `client` feature.

Check the two lockfile digests for the reservation projects. Five storage scenarios and five pairs of competing processes exercise the transaction. A new copy of the HTTPS starter reads a note. The delegation lab reads a folder with the workspace SDK. Compare each HTTP status with [both verifier decisions](durable-consumers.md#reopen-the-store-on-two-routes).

Run the [resource server tests and transcript check](#applications) separately on Rust 1.95.0 and 1.98.0. Select each toolchain for both Cargo commands that use `--example resource_servers`. Record the Cargo and rustc versions for each run. Expect twelve tests and the same fifteen lines of output on both toolchains.

CI runs the copied note test with `--ci`. The workspace checks cover the process scenarios and the delegation lab separately. Each store lives in a temporary directory. Review deployment retention and recovery with the people who operate the database.

### Test a rotation across restarts

On Unix, use Python 3.11 or later. Install Rust 1.95.0 and 1.98.0 through rustup with rustfmt for both. Check the [HTTPS prerequisites](../starters/https/README.md#run-the-example).

Run both commands from the repository root. The [runner](../tools/check_https_rotation.py) builds a separate project with the published SDK.

```bash
python3 -B tools/check_https_rotation.py --toolchain 1.95.0
python3 -B tools/check_https_rotation.py --toolchain 1.98.0
```

Look for nine SDK packages, six tests of the copied modules and seven [rotation cases](durable-consumers.md#rotate-a-key-over-https). Keep the lockfile digest from each run. CI runs all seven cases with Rust 1.95.0.

The runner checks what discovery advertised, how many nonces the AS reserved, whether the reply arrived, the stored revision and the change of process. It removes the temporary databases when the run ends.

## Claims about the RFCs

```bash
python3 -B -m unittest discover -s tools/tests -v
python3 -B tools/check_quotes.py
python3 -B tools/check_getting_started.py
python3 -B tools/check_package_assets.py
python3 -B tools/conformance_ledger.py check
python3 -B tools/conformance_ledger.py run-tests
python3 -B tools/conformance_ledger.py discovery-tests
```

The checks in this section use Python 3.11 or newer with its standard library.

`check_quotes.py` compares double-quoted prose near RFC references in Rust line comments with the RFC text. It checks passages of at least five words and 20 characters. It downloads missing RFC texts.

The checker reads `.rs` files in `src`, `tests` and `examples` under `crates/*/`, `apps/*/` and `starters/*/`. It skips symbolic links and ignores quotation marks in inline code.

The checker normalizes whitespace, quotation marks, emphasis and line-break hyphenation. It accepts an explicit `[...]` elision. Paraphrases, section references and protocol conformance need separate review.

`check_getting_started.py` runs the `flow` example and compares its output with the transcript in [Getting started](getting-started.md). `check_package_assets.py` checks that each crate carries its license and README, that every file it includes with `include_str!` or `include_bytes!` sits inside the crate, and that its test fixtures match their canonical copies.

`conformance_ledger.py check` verifies the vendored RFC sources, evidence receipts and generated inventory offline without writing files. Its `run-tests` command checks only the ledger tooling.

The `discovery-tests` command runs six independent assertions on a discovery response. Use the bundled synthetic fixture by default or supply a reviewed capture for a dated observation of one server. This check alone can't establish conformance.

The [ledger guide](../conformance/README.md) explains the inventory, the applicability decisions and the evidence receipts.

Run `python3 -B tools/sdk_evidence.py --export` with committed sources to exercise six Rust tests in isolation. Feed the local JSON to `python3 -B tools/sdk_evidence.py --verify-export` on standard input. [CI](../conformance/README.md#sdk-results-in-ci) adds `--github-run ID/ATTEMPT` when verifying its export before sharing it in the job summary. A match shows that the result fits the checkout. It doesn't authenticate the run.

To keep a private SDK receipt, run `python3 -B tools/sdk_evidence.py` without an option. It runs the same tests and prints the path of a new receipt. Pass that path to `python3 -B tools/sdk_evidence.py --verify` on the same revision. The [SDK receipt](../conformance/README.md#local-sdk-assertions) records a local observation and cannot support claims in `evidence.json`.

The [review by role](../conformance/review/README.md) reconciles the 611 normative occurrences with individual decisions. Run `python3 -B tools/normative_index.py check` to validate the tables. The separate replay runs the selected Rust cases and both Appendix C scenarios against committed sources. It records the toolchain and checks each role independently.

Run `python3 -B tools/qualify.py check` to check the acceptance and control rows for each selected decision, the cited excerpts and the topic seals. This command checks sources only. Reviewers judge what each assertion covers.

Run `python3 -B tools/triage.py check` on committed sources to follow the [incomplete criteria from 0.11.0](../conformance/triage/README.md). Check each hold before recommending a release.

Run `python3 -B tools/integration_review.py check` to reconcile the 76 [integration procedures](../conformance/integration/README.md). Run `python3 -B tools/scope_review.py check` to review the [profile choices](../conformance/integration/scope.md) for all 620 assignments and seven guidance entries.

Both commands work offline. Collect deployment evidence separately for the environment you plan to use.

Compare the [report](../conformance/qualification/README.md) with a fresh SDK replay. Run direct SDK, browser and process checks separately.

Use the [device review](device-review.md) for push delivery on a physical client. Keep the deployed revision and configuration with the private observations.

Run `python3 -B tools/check_operator_review.py` on committed sources to rehearse the [operator review](operator-review.md). Expect eight partial criteria and 31 synthetic records. The separate integration assessment must still hold all 47 obligations.

For `Unexpected stderr from operator_review inventory`, run `python3 -B tools/operator_review.py inventory` in a private terminal. Git can warn on success. Keep local paths private, address the warning and repeat the rehearsal.

## Operational checks

Review [who sees each value](operational-controls.md) for your profile. The Python suite checks the control headings, owners, retention, data, procedures and follow-up fields. It compares assigned sections with both pinned RFCs. A missing check fails even when the next control has one. Read the procedures yourself to judge their adequacy.

### Public input corpus

Run `cargo test --workspace --locked` for the SDK and the [application suites](#applications) for host routes. These deterministic cases run in normal test builds. Set fixture sizes independently of implementation constants so even a one-byte policy change needs an explicit decision.

| Input and public entry point | Cases and observations |
| --- | --- |
| [Grant JSON](../crates/gnap-types/tests/vectors.rs) | 14 vectors, six accepted and eight refused. For each accepted input, round-trip null and object extensions inside zero to four array layers. Compare all 60 results with the input. |
| Grant request decoder | Refuse a duplicate client and a misplaced continuation field. Round-trip 125 and 126 nested extension arrays inside the request object. Check the recursion error at 127 and 128 arrays. |
| Repeated extension names | Decode raw JSON directly. A grant request keeps the last value of a repeated extension. AS discovery rejects the duplicate. Send each name only once. |
| [Challenge](../crates/gnap-client/tests/challenge.rs) and [discovery](../crates/gnap-client/tests/discovery.rs) | Six size cases at 8,191, 8,192 and 8,193 bytes. Check metadata and one OPTIONS call per discovery case. At 8,192 bytes also reject a change of host case in either URI for the expected reason. Also exercise ambiguous fields and destinations. |
| [JWK import](../crates/gnap-crypto/tests/key_types.rs) | Nine cases around 1,024 bytes for the key ID and an operation, and 32 entries for the operation list. Count UTF-8 bytes. |
| [Content digest](../crates/gnap-crypto/tests/content_digest.rs) | Seeds 0x35 and 0x67, lengths zero through 64 and two algorithms. Check 260 matches and 260 changed bodies alongside malformed Base64 and published vectors. |

At the AS, [pending continuation checks](../crates/gnap-as/tests/interop.rs) distinguish a premature retry from invalid content after the wait. Check replacement of the continuation, preservation of the reference and an empty token set before successful completion. On an [approved grant](../crates/gnap-as/tests/ongoing.rs), a terminal refusal closes continuation while existing access can remain usable.

Also run [RS requests](../crates/gnap-rs/tests/authorize.rs), [identity assertions](../crates/gnap-subject/tests/id_token.rs), [Biscuit files](../crates/gnap-biscuit/tests/file_profile.rs) and [diagnostic imports](../crates/gnap-conformance/src/rs_import.rs). Use the routes below for callbacks, owner forms and workbench envelopes. Decode only after the host has bounded incoming fields and body bytes, including decompression. The nesting refusal reflects the current JSON decoder. Set independent connection, time, concurrency and allocation budgets at deployment.

### Clocks and cleanup

Run the SDK suites with the supplied timestamps. Check host timeouts, protocol deadlines and local clock tolerances separately.

| Clock owner | Boundary and check |
| --- | --- |
| Client and AS | [Client receipt](../crates/gnap-client/src/session/tests/receipt.rs) starts a separate monotonic wait when configured. Test POST, PATCH and DELETE before, at and after the deadline, a delayed replacement and the largest wait. The [AS](../crates/gnap-as/tests/interop.rs) independently checks its stored wait. |
| Client session and AS | A callback has its own [client window](../crates/gnap-client/tests/flow.rs). A [code](../crates/gnap-as/tests/user_codes.rs) issued at 1,000 resolves at 1,599 and expires at 1,600. Check again at 1,601, remove the expired record and complete the later session. |
| Verifier | Check both inclusive [proof clock limits](../crates/gnap-rs/tests/authorize.rs) and one second beyond. Keep a [nonce pair](../crates/gnap-as/tests/nonce_pairs.rs) through both skew windows. Verifiers for the same authority can share replay memory. |
| Identity consumer | At the [assertion verifier](../crates/gnap-subject/tests/id_token.rs), expiration at 1,300 excludes that second. A configured ten-second margin moves the cutoff to 1,310. |
| Issuer and RS | [Stored lifetime](../crates/gnap-as/tests/storage.rs) includes issuance and excludes expiration. Check arithmetic overflow and refusal on a backward RS clock during authorization. Proof tolerance doesn't extend access. |
| Deriving AS | Limit a [child](../crates/gnap-as/tests/derivation.rs) to its parent's remaining lifetime. Check refusal when the commit clock reaches parent expiration during the operation. |

The client restarts a full receipt wait when attaching a new clock. It must preserve the issued token's deadline. Repeat the lab and Biscuit tests for record restoration and clock failure.

Check [lost responses and storage](architecture.md#store-recovery). A process restart requires the operator's recovery procedure.

### Local workloads

Run `python3 -B tools/measure.py` from a clean checkout and keep its JSON output outside the checkout. The [collector](../tools/measure.py) builds seven optimized test binaries in a fresh directory, checks the exact test and observations, and records the revision and environment.

Each invocation starts a fresh process. Warm-up exercises the host and filesystem caches. Before timing, the RS read, opaque introspection and derivation fixtures generate a fresh 2,048-bit RSA key per process. Each Biscuit process generates a fresh root key.

Each fixture prepares the initial input before timing. The timed handlers include resolver and policy calls. The RS read builds its authorizer and performs scripted discovery and introspection within the interval.

Keep the default run free of latency thresholds. To exercise a local cutoff, pass `--biscuit-p95-us 1` for a deliberately small one-microsecond threshold. The collector records each Biscuit batch above that p95 limit as failed, preserves its distribution and exits unsuccessfully. This option leaves the Datalog budget unchanged.

The collector runs serial batches in `CASES` order, then the Biscuit repeat and parallel batches. Each wave starts one process per worker. The collector checks input sizes within each batch and stops scheduling work in that batch after a failed wave.

Completed Biscuit batches must match the first complete batch in both input and decoded token sizes. A mismatch fails the comparison while retaining each distribution.

The report lists selected inherited build variable names without values. It includes `CARGO_INCREMENTAL` when set and omits the two build directories the collector overrides. Before comparing machines, check compiler flags and Cargo configuration separately.

The [local report](measurements/01302b7.json) for [01302b7](https://github.com/davlgd/gnap/commit/01302b7c2eb4ceb3dcda5348d2943f9b58524ead) used Rust and Cargo 1.100.1, Darwin 27.2 arm64 and an Apple M3 Pro with 12 logical CPUs. Each serial batch had three warm-ups and 30 measured cases. Times below are microseconds rounded to one decimal. Percentiles use nearest rank, so p99 is the maximum at this sample size.

| Operation | Input bytes | Minimum | p50 | p95 | p99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| PS256 verification | 656 | 47.6 | 52.3 | 79.4 | 109.2 |
| Grant issuance | 1,136 | 78.0 | 85.5 | 100.3 | 101.6 |
| Redirect acceptance | 101 | 1.2 | 1.8 | 2.6 | 3.4 |
| Opaque introspection | 712 | 91.4 | 96.2 | 113.1 | 119.0 |
| Metadata derivation | 706 | 178.1 | 182.8 | 216.3 | 220.7 |
| Child introspection | 713 | 84.9 | 88.0 | 91.8 | 99.3 |
| RS read authorization | 563 | 1,420.4 | 1,437.4 | 1,531.7 | 1,546.8 |
| Biscuit authorization | 1,966 | 91.0 | 115.8 | 127.7 | 127.8 |
| Biscuit repeat | 1,966 | 88.4 | 97.1 | 200.9 | 215.3 |
| Biscuit with two workers | 1,966 | 92.9 | 108.3 | 124.3 | 134.5 |

The first serial batch still shows start-up drift after three warm-ups. The first eight PS256 samples fall from 79.4 to 58.0 microseconds. The first sample sets p95, well above the 52.3 microsecond median.

Inspect the sample order before interpreting upper percentiles as steady-state latency.

The [previous run](measurements/f30b29c.json) followed Cargo's artifact order and listed `CARGO_TARGET_DIR` even though the collector replaced its value. Keep those observations separate from the table.

Count method, URI, header names and values and body bytes without HTTP framing. The callback input is the URI alone. AS handlers process signed inputs. The RS read includes request signing for introspection with a scripted transport. Measure the real network separately. The [separated example](resource-server-sdk.md) checks downstream reads over local HTTPS.

The Biscuit case uses a verified two-block token of 1,080 decoded bytes. It times a signed GET decision including proof, policy and a local live-state callback. Both nonce and live-state callbacks always accept. The downstream fixture shares one key across RS identities.

The second serial median was 16.1% lower than the first. Its p95 rose 57% to 200.9 microseconds. The first 17 repeat samples stayed below 100 microseconds and the last 13 ranged from 113.1 to 215.3. The lower median hides that late increase.

With two concurrent process slots, six warm-ups and 60 measurements, the maximum was 5.2% higher than the first serial maximum. Scheduling and setup can overlap across processes. These runs cannot attribute a delay to the evaluator alone.

The [evaluation budget](../crates/gnap-biscuit/src/lib.rs) remains 20 ms, 128 facts, ten iterations and 1,000 steps. The time limit is cooperative. A generic refusal doesn't diagnose a timeout.

The collector reports a 15-second process timeout separately from a test failure and discards the batch distribution if either occurs, even during warm-up. No sample failed or timed out in this run.

An [earlier attempt](measurements/cpu-preflight.txt) stopped before sampling because the host restricted CPU metadata. The linked diagnostic omits local paths and the stack trace. The collector now falls back to the machine architecture.

The [cleanup workload](../crates/gnap-as/tests/storage.rs) runs eight cycles on one store. Each cycle creates 64 indexed grants, checks each identity and access alias, removes the grants and confirms their absence. The 64 nonce entries grow to 65 at the inclusive retention boundary, then fall to two on the next insertion one second later. The simulated clock advances past both remaining reservations before the next cycle. These are state counts. Resident memory, saturation, storage latency and hosted capacity remain unmeasured.

Investigate any failed case or retained grant. If p95 doubles across two comparable batches, repeat on an idle host before changing capacity. This is a local investigation threshold. Establish deployment budgets with representative traffic before enforcing latency in CI.

### Repeat the Biscuit example

Run `python3 -B tools/check_biscuit.py --count 5` from a clean checkout. For each run, save standard output in a fresh file and keep build diagnostics separate. The first JSON line records the commit, toolchain, lockfile digest, trial count, process timeout and the inherited [build variable names](#local-workloads) the runner tracks.

The runner checks the source revision before and after each successful build. It checks the revision again at the end of the run. Discard the comparison if any of those checks fail.

Compare the header with the [local workload report](#local-workloads). Both record the operating system, release and architecture in `platform`, the processor description in `cpu` and the logical processor count in `logical_cpus`.

Expect five runs of [file_access](../crates/gnap-biscuit/examples/file_access.rs) in each of the development and release profiles. Each process creates its own keys and uses the system clock. The two phases report the result, live decision and elapsed nanoseconds inside authorization. Look for `Ok(())` with `allowed`, then `Err(Denied)` with `revoked`.

A refusal before the live callback reports `unreached` and fails the example even after revocation. A first request can also report `Err(Denied)` with `allowed`. In that case the callback approved the request and a [final time check](../crates/gnap-biscuit/src/lib.rs) refused it. Both results fail the run.

The final five rows cover [sample_biscuit](../crates/gnap-biscuit/tests/file_profile.rs) in the release profile. The fixture checks one allowed operation at a fixed time. Compare those timings separately from the example's timings.

Any failure makes the command fail even if later trials pass. Successful repetitions cannot identify the cause of an earlier refusal.

### Integrated operational review

On the proposed revision, install the browser dependencies and export `PLAYWRIGHT_BROWSERS_PATH` as for the [browser journeys](../apps/delegation-demo/README.md). Run the [operational review](../tools/operational_review.py) with local loopback available. Set `REPORT` to a new file outside the checkout.

Use an absolute, existing directory for `PLAYWRIGHT_BROWSERS_PATH`. The collector also recognizes Playwright's `0` setting for a browser installed under the driver. It excludes that cache from the copy and gives the child processes its absolute path on the host.

If the setting is empty or absent, Playwright chooses its default cache. An explicit directory check runs before copying sources. Only the live browser tests establish that Chromium starts.

```bash
python3 -B tools/operational_review.py > "$REPORT"
python3 -B tools/operational_review.py --verify "$REPORT"
```

Both commands require every file in the recorded Git revision to be present as a regular file with its committed contents, including documentation. They also reject uncommitted changes and untracked files visible to Git in `crates`, `apps`, `tools`, `vectors`, `registries` and the build inputs listed in the [checkout check](../tools/peer_evidence.py). Remove local build overrides even if Git ignores them.

Both commands check [build overrides](../tools/operational_review.py) by name. Unset compiler, wrapper, target, incremental, Rust flag and profile overrides, including target-specific flags, runners and linkers. The collector supplies its own build and target directories. Check host configuration separately. This comparison cannot establish that two machines produce identical binaries.

The collector checks the tracked bytes again while copying them into a fresh directory. It checks the installed and copied Playwright driver versions against the tracked package manifest. The browser and its installation remain host dependencies. Keep the checkout and those dependencies unchanged during the run.

The collector checks the toolchain again inside the copy and compares Node.js and OpenSSL in the lab directory before building. The browser journeys require OpenSSL 3 or later. The Python suite checks that the twelve selected Rust functions and the browser feature still exist in the source. Only the live run confirms that Cargo executes each selection.

The collector requires twelve named observations. It runs one Rust test at a time with a single test thread so that slow successes retain the expected output format. Each selection allows 15 minutes for compilation and five minutes for the test command. The collector shares a one-hour budget across those commands.

The `--verify` command checks the revision, complete inventory and exact test output in a trusted local report. The OS name, architecture and versions of Python, Node.js, OpenSSL, rustc and Cargo must match the verifying environment. The `--verify` command cannot authenticate the file. Repeat the run to establish a new observation.

| Boundary | Required observations |
| --- | --- |
| AS and client | A single approval or cancellation, an independent grant after expired-code cleanup, a new session after lost acknowledgement and each method at the receipt deadline |
| RS and delegation | Policy refusal before acceptance, registration retry without duplicate sets, one cleanup attempt despite downstream failure |
| CLI and workbench | After interruption, check one successful grant DELETE if a grant was created and no further request if interrupted at OPTIONS. A rejected import keeps its synthetic marker out of the response. |
| Browser | Redirect and Secondary Device journeys exercise approval and denial in Chromium. |
| Biscuit | Interrupt the AS, observe unavailable service, restart it, refuse old access and obtain new access in a fresh session. |

Run `cargo test --workspace --locked` for the CLI binary tests. The interruption case above simulates the signal at the scenario layer. Record the same revision for the release review and CI.

Also run the full application suites, the workbench import and download, the [separated HTTPS example](resource-server-sdk.md), the [peer matrix](interop.md) and the [audit backlog](gnap-audit/backlog.md). A missing cleanup or recovery observation blocks the review even when the approval cases pass.

Use the [support matrix](support-matrix.md) for supported combinations and [operational controls](operational-controls.md) for deployment checks. The local results cover synthetic identities, configured peers and volatile adapters. Confirm upstream deadlines, time synchronization, durable recovery, certificate policy and log deletion on the intended deployment. Neither hosted capacity nor third-party interoperability follows from these checks.

### Destinations and recipients

Run the SDK and application suites. Distinguish the address classifier in [gnap-net](../crates/gnap-net/src/lib.rs) from the caller that opens a connection. Confirm your deployment uses authenticated TLS, approved DNS and a trusted proxy. Use loopback exceptions only for explicit local fixtures.

| Path | Recipient and configured limits | Related checks |
| --- | --- | --- |
| SDK client and RS | Operator transport, pinned issuer and exact endpoint | [Discovery](../crates/gnap-client/tests/discovery.rs) and [authorization](../crates/gnap-rs/tests/authorize.rs) |
| Lab client | Configured AS and resource servers in one browser session, ten seconds for headers and each chunk, twelve seconds total | [Session trace](../apps/delegation-demo/src/trace_session_tests.rs) and [AS and RS budgets](../apps/delegation-demo/src/main.rs) |
| Push | Registered destination, one attempt, four seconds, 1,024 response bytes | [HTTP](../apps/delegation-demo/src/push_finish/transport.rs) and [TLS](../apps/delegation-demo/src/push_finish/https/tests.rs) |
| Introspection | Configured AS, two seconds for headers and each chunk, four seconds total, 8,192 response bytes | [Local HTTP](../apps/delegation-demo/src/introspection_tests.rs) and [response budget](../apps/delegation-demo/src/introspection.rs) |
| Biscuit | Fixed role origins, two seconds for headers and each chunk, four seconds total, 32 KiB bodies | [HTTP checks](../apps/biscuit-files/tests/http_guards.rs) and [response budget](../apps/biscuit-files/src/http.rs) |
| CLI | Exact admitted calls, up to 608 scenario calls plus two cleanup calls | [Transport tests](../crates/gnap-conformance/src/net.rs) |
| Workbench | Operator targets, one shared start per minute, four lifecycle runs | [Probes](../apps/conformance-web/src/probe.rs) and [lifecycle](../apps/conformance-web/src/lifecycle/tests.rs) |

The [shared response reader](../apps/response.rs) starts a monotonic timer immediately before sending one request. It covers connection setup, response headers and the full body. Progress restarts only the shorter chunk timer. At the deadline the synchronous worker drops the exchange and reports a transport error. A remote action might already have completed.

The budget excludes admission, client construction, protocol waits and subsequent requests. A system DNS lookup can finish in the background. The reader runs on a dedicated worker or blocking task, outside async request handlers. Each call uses a private runtime with connection pooling disabled.

Run the four loopback tests for the lab grant endpoint, resource reads, introspection and Biscuit. Each test checks a timely reply, a stalled read and a stream with regular progress. The peer observes cancellation and the same worker serves a fourth call.

```bash
cargo test --locked --manifest-path apps/delegation-demo/Cargo.toml response_budget_releases_worker
cargo test --locked --manifest-path apps/biscuit-files/Cargo.toml response_budget_releases_worker
```

The lab checks a callback against an exact origin and session. The push fixture counts one attempt on a slow reply and distinguishes an untrusted certificate from a refused destination. The introspection and Biscuit adapters return the redirect status without following it. The Biscuit test counts requests and reads replies just below, at and above 32 KiB.

The diagnostic CLI allows 32 KiB discovery responses. Ordinary lifecycle replies have an 8 KiB limit. The lifecycle transport has a separate 16-call budget in the workbench. A full worker pool can refuse admission before contacting a service. Check the [registration retry policy](../apps/delegation-demo/README.md) separately from callback delivery and grant changes.

### Workbench disclosure

The [Chromium check](../apps/delegation-demo/tests/browser/workbench.mjs) uses the local workbench from the HTTP application step in [CI](../.github/workflows/ci.yml). Install Chromium as for the [lab browser tests](../apps/delegation-demo/README.md). Run the workbench with connectors disabled on port 18082 and capture its output in a fresh file. Set `PLAYWRIGHT_BROWSERS_PATH` to the same installation and `WORKBENCH_LOG` to that file.

```bash
node apps/delegation-demo/tests/browser/workbench.mjs "$WORKBENCH_LOG"
```

The test puts a synthetic reference in the editor. The analysis route receives the exact body and checks its digest. The second submission uses an object in the editor's headers field where the server expects an array.

Check the HTTP 400 message on the page, the empty results and the disabled download. The editor ignores the error body, so the test repeats the same request to inspect it.

The marker must stay out of the response, download, rendered results, console, other observed requests, cookies, web storage and process output sampled during the check.

Clearing the page removes the input, rows, tally and summary and disables the download. Chromium also replays the report and a refusal after Clear while analysis is pending. Neither response should repopulate the page.

The check looks for the literal marker. It makes no claim about transformed values, proxy logs, browser history, all application paths or later log writes. Repeat the operator review for each additional sink.

## Applications

### Try the first steps with a keyboard

The [Chromium journeys](../apps/delegation-demo/tests/browser/first-steps.mjs) start at 390 × 844. Install the [browser dependencies](../apps/delegation-demo/README.md#test-identity-in-chromium) and use the local services and ports from [CI](../.github/workflows/ci.yml). Keep the workbench targets empty for this exercise.

```bash
node apps/delegation-demo/tests/browser/first-steps.mjs lab
node apps/delegation-demo/tests/browser/first-steps.mjs workbench
node apps/delegation-demo/tests/browser/first-steps.mjs files
```

Test approval, denial and code entry on port 18081. At 320 px, check that each right fits on one line on both screens. After the decision, the lab waits for you to continue before it requests the result.

After approval, choose **Keep the folder only** to retire the first token. Read the folder again and test the retired token. The 401 belongs to that test. The response below it belongs to the folder read.

Rotate the current token, revoke its replacement and poll the grant. Polling should leave the client without access.

Approve only the reports in a [two-token request](../apps/delegation-demo/README.md#request-two-tokens). Reload the page, then ask for the folder only. You must decide again. After approval, read the folder and check that the client no longer holds the reports token.

On port 18082, inspect the broken continuation. Filter the report and download it. Replace the body with `{}`. The old report should disappear. Analyze again and check that the shape passes. Some checks still need more information.

Try an invalid header. In the discovery example, type `200e` as the status. The workbench should stop before sending it. Leave the field empty to skip the status check. Without configured targets, both pages should explain why a live run is unavailable.

Use the three Biscuit processes on ports 18085 through 18087. Read the notes, restrict the token and verify that the server refuses a draft write. Rotate, revoke and present the retired token. The last file answer should survive token management.

The browser test then uses a synthetic cookie unknown to the client. A separate [process test](../apps/biscuit-files/tests/processes.rs) restarts the client. In both cases, the old session is gone. Starting a new one should restore the first read.

### Return from a signed consent form

For this test, configure the [signed scenario](authenticated-workbench.md). Follow the CI setup for the lab on port 18083 and the workbench on port 18084. Register the workbench key and its exact callback before starting the lab.

Use a fresh pair or wait a minute after the last run. The two choices share the normal cooldown.

```bash
node apps/delegation-demo/tests/browser/first-steps.mjs allow
sleep 60
node apps/delegation-demo/tests/browser/first-steps.mjs deny
```

Chromium follows the link in the same browser profile. The form must send the lab origin with no interaction path in the referrer. The callback must return without a referrer. Check for 19 passing observations on approval and seven on denial.

The two origins share one host. Cookies can cross ports, so isolation between sites remains untested.

The [HTTP driver](../tools/smoke_lifecycle.py) uses a separate owner cookie jar. It checks that a stranger cannot use the callback and that a second visit fails.

### Check the application workspaces

Each application is a separate workspace with its own lockfile and tested toolchain, documented in its guide. The delegation lab needs OpenSSL 3 or later on `PATH` for the [HTTPS push tests](push-finish.md#check-delivery-on-a-second-origin) and the [three-process example](resource-server-sdk.md#run-three-local-processes). Check `openssl version` before running the suite. Biscuit files needs Rust 1.98 and Unix, because its key files rely on Unix permission modes.

```bash
node --test apps/ui/tests/*.test.mjs apps/conformance-web/tests/ui/*.test.mjs apps/delegation-demo/tests/ui/*.test.mjs apps/biscuit-files/tests/ui/*.test.mjs
for app in delegation-demo conformance-web biscuit-files; do
  cargo clippy --manifest-path "apps/$app/Cargo.toml" --all-targets --locked -- -D warnings
  cargo test --manifest-path "apps/$app/Cargo.toml" --locked
done
cargo test --manifest-path apps/delegation-demo/Cargo.toml --locked --example resource_servers
(
  set -o pipefail
  cargo run --manifest-path apps/delegation-demo/Cargo.toml --locked --example resource_servers |
    python3 -B tools/check_resource_servers.py
)
```

Run the [peer comparison commands](#record-a-peer-comparison) with `files-node-rs` in place of `c1-rust-client`. Check the [eight stages](resource-server-sdk.md#compare-files-with-the-node-peer) with OpenSSL 3 or later and the Node.js version in [mise.toml](../mise.toml).

CI checks [the transcript](../tools/check_resource_servers.py) for readiness and scenario outcomes. Rust assertions check each exchange. The checker prints each recognized line immediately and rejects missing, changed or extra lines. With `pipefail`, a failure in either program fails the command.

Run the [project controls](peer-controls.md) and the [matrix](interop.md) on the same committed checkout. Keep their reports separate. The controls exercise the local adapters. The matrix covers five comparisons. Use `jose` or `biscuit` for individual reports.

```bash
controls=$(mktemp)
matrix=$(mktemp)
python3 -B tools/peer_controls.py > "$controls"
python3 -B tools/peer_matrix.py > "$matrix"
python3 -B tools/peer_matrix.py --verify < "$matrix"
```

After building the applications, run the [two Rust senders](../tools/check_peer_inputs.py) offline. Expect both lines below. The grant check accepts a 4,096-byte fixture and rejects one more byte. It also checks the endpoint.

The file check compares the recipe and all eight local decisions, including retirement.

```bash
python3 -B tools/check_peer_inputs.py
```

```text
Checked the grant fixture, byte limit and endpoint
Matched the file policy recipe and all eight local decisions
```

For the [six upstream comparisons](direction-inventory.md), prepare two separate Python environments for SUNET and a shared Go module cache. CI checks the original senders, the Go file adapter and comparison records. Keep each complete offline run separate from CI. Inspect the cases and their attribution, including unsupported operations.

Run the [JOSE comparison](jose-interop.md) with the Node.js version in [mise.toml](../mise.toml). Check the exit status and all twelve results for the two directions.

```bash
cargo run --quiet --locked --manifest-path apps/delegation-demo/Cargo.toml --example jose_peer
```

To inspect the requests the client sends, run the [proof comparison](../apps/delegation-demo/examples/proof_compare/main.rs). A [Node.js reader](../tools/interop/proof-compare/reader.mjs) checks the declared key, covered fields and body digest on HTTP signatures.

It also checks the protected headers of attached and detached JWS proofs. The project maintains both sides of this comparison.

```bash
set -o pipefail
cargo run --quiet --locked --manifest-path apps/delegation-demo/Cargo.toml --example proof_compare |
  diff -u tools/interop/proof-compare/expected.txt -
```

A successful run matches all [nine results](../tools/interop/proof-compare/expected.txt) and prints no diff. Two cover HTTP signatures through key rotation and revocation. Six cover JOSE grants and resource requests, including 78 proofs that each omit one header member. The ninth checks that the client refuses a PS256 declaration for JWS before sending.

CI then starts the applications on the loopback interface and drives them with [`smoke_ecosystem.py`](../tools/smoke_ecosystem.py), [`smoke_lifecycle.py`](../tools/smoke_lifecycle.py), and [`smoke_biscuit.py`](../tools/smoke_biscuit.py). These scenarios use plain HTTP, so they don't exercise certificate validation.

CI also checks the delegation lab with the browser feature enabled. Follow the [Chromium setup and test commands](../apps/delegation-demo/README.md#test-identity-in-chromium). In `apps/delegation-demo`, run Clippy with the same feature.

```bash
cargo clippy --locked --all-targets --features browser-tests -- -D warnings
```

Check that both `identity::tests::browser::identity_redirect` and `identity::tests::browser::secondary_device_push` run and pass. The second test covers each code start with approval and denial. Both tests use isolated Chromium contexts and temporary certificates on loopback HTTPS. They leave the system trust store unchanged.

The applications and `gnap-conformance` make HTTPS requests through rustls, which loads the certificate authorities of the system on Linux and fails if it finds none. Install the system CA bundle in a deployment image, and a C compiler, which the AWS-LC backend needs to build. Check an outbound HTTPS request from the target image before you deploy. The other SDK crates don't depend on this stack.

## IANA registries

```bash
python3 -B tools/check_registry.py
python3 tools/generate_registry.py
python3 tools/fetch_registries.py
python3 tools/generate_registry.py
```

Run the first two commands offline. The [registry check](../tools/check_registry.py) compares every CSV column with the pinned RFC XML, including the addition to the grant request registry in RFC 9767 §5.2. It also checks the generator's input lists and the distinct names it reads, in order. Regenerate the Rust file and compare it with the committed copy. CI requires both checks to pass.

Run the last two commands in a disposable checkout. They replace the CSVs and regenerate Rust from current IANA data. CI warns if the download fails, checks any files that changed and skips regeneration on incomplete input.

CI compares changed records before regeneration so the diagnostics survive a generator failure. Matching records in a different order or format produce a notice. A failed comparison or a change to the generated Rust produces a warning. After a successful download, generation must pass. Review the CSVs, generated Rust and registration together.

On 2026-12-14 a [local comparison](iana-2026-12-14.txt) found changes to the references in all 23 CSVs. IANA changed 107 references, adding a space after RFC and reformatting the two section numbers for `bearer`. Both citation formats pass the check. The 110 records retained the same names and types and produced identical Rust. The vendored copies remain unchanged.

Read the registration tables alongside the protocol text. RFC 9767 §5 announces five registries. Sections 5.3 through 5.9 define seven. Table 4 reverses the order of strings and objects in the description of `access` in §3.4.

RFC 9635 Table 10 lists an object for `error`. Section 3 also describes a string. The SDK [reads both forms](../crates/gnap-types/src/error.rs). The Appendix C profiles say `jwks` while §7.1 describes a single `jwk`. See the [support matrix](support-matrix.md) for the key formats each role handles.

The generator emits names for nine enums and fourteen field lists. Neither the name projection nor the comparison of registrations exercises a parser, a proof method or a server.

## Dependencies

CI skips these checks because the external advisory database can change independently of this repository. Install [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) with `cargo install --locked cargo-deny`. Run it on all four workspaces with the policy in [`deny.toml`](../deny.toml).

```bash
cargo deny check
for app in delegation-demo conformance-web biscuit-files; do
  (cd "apps/$app" && cargo deny check)
done
```

On 2026-12-15, local `cargo deny check` runs passed the advisory, license, source and ban policies for all four [lockfiles at 7eb7f3a](https://github.com/davlgd/gnap/commit/7eb7f3a1c96767e6cda25c10674f6ade69d306a5). Each run used [RustSec revision e6a4960](https://github.com/RustSec/advisory-db/commit/e6a4960f44887d97ef7978baf51dbfcb12c89ef2).

The earlier Cargo audit result covers the [lockfiles from 2026-12-12](https://github.com/davlgd/gnap/commit/b7b280f3cfbb40c60bc53ce499d8bc3e806c21f0). It reported no vulnerabilities or warnings with the [RustSec database revision used that day](https://github.com/RustSec/advisory-db/commit/9af89d8dc6de67777f9d58b78106c8add835ea2b).

Migrating to `biscuit-auth` 7.0.0 removed `crypto-bigint` 0.5.5, `curve25519-dalek` 4.1.3 and `proc-macro-error2` 2.0.1 from the SDK and Biscuit files lockfiles. The [changelog](../CHANGELOG.md) explains how to update callers.

## Hosted acceptance

The [delegation lab](../apps/delegation-demo/README.md), the [authenticated workbench](authenticated-workbench.md), and the [Biscuit delivery guide](biscuit-public-delivery.md) describe opt-in scenarios against deployed applications. Run them only against a target you're authorized to test, with disposable state and synthetic data. The maintenance mode of Biscuit interrupts the shared service, and needs explicit operator actions.

Record the revision, the environment, and the observed outcome. A result the client reports isn't an independent capture of what crossed the wire. The [documentation index](README.md#dated-records) lists the dated observations already published.
