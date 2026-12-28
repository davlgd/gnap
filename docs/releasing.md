# Releasing the crates

This guide releases a new version of the twelve SDK crates on crates.io. Users add them as registry dependencies, as [Getting started](getting-started.md#add-the-libraries-to-your-application) shows. The HTTP applications are examples, not packages of the release.

Publishing is a separate decision of the maintainer. Don't upload a package, create a release tag, or change registry ownership while you check the packages. A published version is effectively permanent, as Cargo's [publishing guide](https://doc.rust-lang.org/cargo/reference/publishing.html) explains.

## Review the release

Compare `main` with the release issues. Ask an independent reviewer to check how the changes interact, including failure paths outside the individual diffs. Follow the [reporting and review process](../CONTRIBUTING.md#open-a-pull-request) and [merge rules](../CONTRIBUTING.md#review-and-merge) for each fix.

Run the [integrated operational review](verification.md#integrated-operational-review) on the proposed revision. Check the report for cleanup and recovery. Keep the report and any failed attempts with the other local results.

Check that the release issues are closed, CI passed on the exact `main` revision and every review finding has a recorded resolution. Give the maintainer the revision, results and limits. Wait for explicit approval of that revision and confirm who will push the release commit.

Create the release commit directly on the approved `main` revision. If `main` advances before you can do so, repeat the combined review and obtain approval of the new revision.

In the release commit, set the version in all twelve crate manifests and the internal dependency requirements in the root `Cargo.toml`. Update only the SDK crate versions in the SDK lockfile and those of all three applications. Handle third-party dependency upgrades in a separate pull request before the release review. Complete the [changelog](../CHANGELOG.md) entry for the new version.

Keep the [installation instructions](getting-started.md#add-the-libraries-to-your-application) and registry examples on the published version until all twelve new crates are available on crates.io.

Before pushing, verify the release commit's parent. Run the [local checks](../CONTRIBUTING.md#check-your-change) and the [application checks](verification.md#applications). The latter use `--locked` in each application workspace, so a stale application lockfile fails the check. Verify each command's result, since a later success in the loop can hide an earlier failure.

Run `mise run lint:commits` while the release commit is ahead of `origin/main` and confirm its subject appears in the output. CI checks commit subjects only on pull requests. Never force a push past a concurrent change.

Review the release commit as a new revision. Wait for its CI and complete all the [publication checks](#publish) below on that commit. If the revision changes before the first upload, repeat the review and checks. The maintainer decides separately when to publish.

For 0.10 through 0.25, use the [proposed compatibility policy](compatibility.md). Repeat the checks on each integrated revision and report any change in scope. Record the results and exact commit on the release review issue in the corresponding [milestone](https://github.com/davlgd/gnap/milestones).

### Evidence for the 0.25.0 decision

Use one merged revision for the [integrated review](https://github.com/davlgd/gnap/issues/403). Repeat the [0.24.0 checks](#evidence-for-the-0240-decision) with the [published 0.24.0 baseline](https://github.com/davlgd/gnap/issues/393#issuecomment-8104809715). Keep the source revision, resolved SDK versions and CI run together.

| Question | Evidence to compare |
| --- | --- |
| Can a newcomer add a right? | Revisit each [trial](first-integration.md), including the refused write, partial approval and token selection. The guide tests each token as the first to revoke. The reader also tried revoking both tokens. Keep human timing separate. |
| What if a rotation reply never arrives? | At [v0.25.0](https://github.com/davlgd/gnap/tree/v0.25.0), the [HTTPS cases](durable-consumers.md#rotate-a-key-over-https) used the published 0.24.0 SDK. They compared a new database connection with a restarted worker before and after commit. |
| What does the client keep? | Record the [workspace rotation tests](../crates/gnap-client/tests/key_rotation.rs) separately. Check the token and signing key after a transport failure or an unreadable reply. |
| Which JSON forms does the SDK accept? | Compare [live and saved reply shapes](contract-decisions.md#upgrade-from-0240) in 0.24.0 and the workspace. Check the [new CLI and workbench](verification.md#installed-cli-and-automation) against the library. |
| How far did another implementation get? | Compare the [six baseline plans](direction-inventory.md#read-the-results-by-operation) and [later trials](profile-decisions.md#which-exchanges-have-an-outside-peer). Check the last operation observed in each direction and credit the adapter separately. |

Revisit the [nine profile choices](profile-decisions.md). Record whether each still applies and the [limits on each claim](compatibility.md#decide-which-claims-the-evidence-supports) alongside the release decision.

Keep the [eight operator criteria](operator-review.md) separate from the [integration procedures](../conformance/integration/README.md). A local test can't establish device delivery or production behavior.

[Version 0.25.0 is published](https://crates.io/crates/gnap/0.25.0). The [release checks](https://github.com/davlgd/gnap/issues/403#issuecomment-8166214551) cover the twelve SDK crates. The [handoff](profile-decisions.md#which-exchanges-have-an-outside-peer) lists the evidence that still requires another integrator or operator.

### Evidence for the 0.24.0 decision

Use one merged revision for the [integrated review](https://github.com/davlgd/gnap/issues/393). Compare the actual checkout with the [published 0.23.0 baseline](https://github.com/davlgd/gnap/issues/368#issuecomment-7934562147). Keep [public starters](verification.md#run-the-introductory-examples) on published dependencies. Record the resolved versions separately from the checkout revision.

| Area | Evidence to compare |
| --- | --- |
| First integration | Replay the first read, follow-up, local HTTPS and [installed CLI](verification.md#installed-cli-and-automation). Match cases by name, result and output. Explain additions, omissions and refusals. |
| Guides and applications | [Read the rendered guides](../CONTRIBUTING.md#write-documentation). Try all [three applications](verification.md#applications) at 320, 390, 768 and 1,440 px. Check labels and warnings. Look for a clear result and next step after each action, including refusals. |
| Rust callers | Compare the [twelve crate decisions](contract-decisions.md#check-the-twelve-crates), declarations and deprecations. Check Rust 1.95, every feature combination, [dependency types](contract-decisions.md#compare-types-before-you-upgrade) and all nine [exhaustive matches](support-matrix.md#upgrade-a-registry-enum). |
| Behavior and migration | Replay [client outcomes](contract-decisions.md#upgrade-from-0230) and check [saved requests and checkpoints](upgrading.md#keep-the-lockfile-and-previous-data). Compare [CLI reports](cli-compatibility.md) separately from workbench advice. Identify each reader and writer. |

Separate the [published upgrade results](upgrading.md#rehearse-the-upgrade) from workspace checks. This review uses the actual SDK and applications without staging a private release candidate. Record the revision for each local result, independent review and CI run.

[Version 0.24.0 is published](https://crates.io/crates/gnap/0.24.0). The [release checks](https://github.com/davlgd/gnap/issues/393#issuecomment-8104809715) required the evidence above, passing CI and a resolution for each review finding. The maintainer decides separately when to release 1.0.

### Evidence for the 0.9.0 decision

Record the result on [the integrated review](https://github.com/davlgd/gnap/issues/166). Use one merged revision for the local results and its push CI. Keep [package rehearsal](#test-the-unpacked-crates) results under the exact staged revision. Record failures and reruns separately. A total alone can't establish which roles or scenarios ran.

| Scope | Evidence to inspect |
| --- | --- |
| Client and authorization server (0.4) | [Local C.1](../crates/gnap-conformance/README.md#exercise-web-redirection-locally) and [C.2](../crates/gnap-conformance/README.md#exercise-secondary-device-locally), approval and denial, the browser checks and all eleven [regression groups](gnap-audit/roadmap.md). Check the issued result and terminal state. |
| Resource servers (0.5) | [RFC 9767 by role](support-matrix.md#local-rfc-9767-coverage-by-role), Files and Metadata, plus [Biscuit decisions](support-matrix.md#biscuit-file-decisions) including retirement. |
| Peers (0.6) | Check every direction of the [local matrix](interop.md#what-each-direction-checks). Delete one direction from a copy and require verification to fail even with all other results intact. |
| RFC review (0.7) | Reconcile the [role decisions](../conformance/review/README.md), ledger, registry and current [RFC Editor errata](https://www.rfc-editor.org/api/v1/errata.json) for both RFCs. Keep interpretations separate from the pinned text. |
| Operators (0.8) | Review [cleanup and recovery](verification.md#integrated-operational-review), disclosed data and local workload measurements. Record platform and tool versions with the results. |
| SDK and CLI consumers (0.9) | Check [public declarations](#compare-the-sdk), [external adapters](architecture.md#external-adapters), [upgrades](upgrading.md#rehearse-the-upgrade), [installed commands](verification.md#installed-cli-and-automation) and all twelve packages. |

Hold the recommendation if required evidence is missing, revisions disagree or a release blocker remains. Review every finding, including those outside the patch. Repeat the checks on the actual release commit after the maintainer decides.

Before 1.0, decide which Rust APIs, features, compiler floor, wire representations and report fields will carry compatibility guarantees. Decide how changes will be deprecated and which migration paths will be maintained. The declaration index and successful examples alone can't establish those guarantees.

Agree with the maintainer on [third-party comparisons](interop.md#third-party-coverage), persistence tests and deployment evidence. Record the [six plans and their outcomes](direction-inventory.md) separately from local peer checks. Keep the revision, plan digests, environment, controls and outstanding exchanges together. [Optional mechanisms](optional-profiles.md) need use cases and acceptance tests. The scope of 1.0 remains open.

## Choose the toolchain

The SDK declares Rust 1.95 as its minimum. Workspace publishing needs Cargo 1.90 or newer. Use Rust 1.98 on Unix for the full release checks, including the [Biscuit files application](verification.md#applications). Cargo 1.98 is the tested version for packaging. The [mise tasks](../mise.toml) below use the Cargo on your `PATH`, without installing a toolchain. The asset check needs Python 3.11 or newer.

## Compare the SDK

Review the [0.3.0 declaration index](../compatibility/0.3.0.txt) and the [changes since that version](../compatibility/changes.txt) with Rust 1.95.0 installed through rustup. Build with the workspace lockfile, then check the declarations and compile fresh consumers outside the workspace.

```bash
cargo +1.95.0 build --workspace --locked
python3 -B tools/public_api.py
python3 -B tools/check_consumers.py
```

Only `gnap` declares features. Its default and minimal configurations expose `core`, `crypto`, `registry` and `types`. The [consumer check](../tools/check_consumers.py) compiles one direct import per component crate, the default facade, all 128 subsets of the seven role features with defaults disabled, and `full`. All combinations are supported. The [facade table](../crates/gnap/README.md) maps each feature to its crate, including `server` to `gnap-as`.

The [indexer](../tools/public_api.py) reads rustdoc HTML with all features enabled. Each line names a public path and a declaration, re-export, inherent method or implementation heading. Rustdoc inlines some private-module exports at the public path. The index merges identical headings and omits links, synthetic and blanket sections, associated types in implementations and the link from a method to its implementation.

An unchanged index can hide a change to an associated constant or to the type behind a short name. Moving a method to an existing implementation with tighter bounds can make it unavailable to some callers without changing its heading. Removing one of two identical headings can also go unnoticed.

The index can miss the loss of an auto trait such as `Send` or `Sync` because rustdoc lists those implementations in the omitted synthetic section. Alongside the 131 successful import checks, the runner requests every disabled facade module and checks each primary import diagnostic. The 128 subsets and default together require 455 such diagnostics. A transitive crate can still be present.

The [contract runner](../tools/check_contracts.py) builds [external calls](../compatibility/calls.rs). The compiler checks the generic adapters, the JSON extension accessor and the `Send + Sync` bounds on owned grant messages. The binary exercises typed errors. From 0.18 it also checks a borrowed transport, competing writes and a resource decision. Version 0.24.0 adds a labelled read after partial approval.

Run all eight binaries with each toolchain and review the [decisions for each crate](contract-decisions.md). Use `--toolchain 1.98.0` for the second run. Expect 20 cases on 0.24.x, 0.25.0 and the workspace, 18 from 0.18 through 0.23 and 15 from 0.7 through 0.17.

The [wire tests](../compatibility/wire.rs) use the same inputs to compare [response fields](token-management.md#upgrade-from-0240). The temporary consumer enables `wire-024` for every published 0.24.x version. That test records how the earlier reader rewrites arrays and nulls. Version 0.25.0 and the workspace require a refusal.

Check which calls and assertions ran against the [support matrix](support-matrix.md) before relying on these counts.

### Changes since 0.3.0

| Version | Difference and action |
| --- | --- |
| 0.3.0 | Baseline of 2,004 distinct records across twelve crates. |
| 0.4.0 to 0.6.0 | 2,005 records. The additional `gnap_conformance::cli::c2` also appears under `gnap::conformance`. Both Appendix C checks inspect issued tokens. |
| 0.7.0 to 0.9.0 | 2,010 records. The new `NameField` trait and four implementations accompany tighter Serde bounds on `MethodOrObject<T>`. Follow the [0.7.0 migration](../CHANGELOG.md#070) for custom types and detailed interaction starts. |
| 0.10.0 through 0.23.0 | 2,012 records. `Grant::checkpoint` and `Grant::from_checkpoint` add [grant recovery](architecture.md#store-recovery). Existing stores can keep their current behavior. |
| 0.24.0, 0.25.0 and workspace | 2,014 records. `Session::usable_token` selects an unexpired token. `Session::continuation_wait_remaining` reads the [wait since receipt](getting-started.md#run-a-grant). |

No public path was removed. The compiler floor and feature map stayed the same. The change to detailed starts affects stored JSON as well as messages. A parser and serializer built together can agree with each other while disagreeing with an earlier release.

On macOS arm64, we matched 72 archive checksums for 0.3.0 through 0.8.0 to Cargo's crates.io resolutions and their source revisions to six release tags. On the same platform, the [publication check](../tools/check_published.py) matched twelve archives each to [0.9.0](https://github.com/davlgd/gnap/commit/e8ba9dbd6c6047428472801e0159ecf5ddcd9e84), [0.10.0](https://github.com/davlgd/gnap/commit/202760835cc52a1d77d42e605c4704c4f39204ac) and [0.11.0](https://github.com/davlgd/gnap/commit/5f395693d1d7677179e6225d1e51c1b61fa11a72). The workspace and post-publication checks compare features and compiler floors with the inventory.

Both checks enable every feature of each temporary consumer. Before each pin, the runner compares the names, versions and sources of every locked SDK package with Cargo's graph. A difference stops the check.

The workspace check uses paths to the local crates. The published check pins direct and transitive SDK packages in each temporary lockfile, including for the installation examples. The mixed upgrade case keeps two SDK versions.

Each `--locked` import check uses that consumer's lockfile. Cargo resolves third-party dependencies afresh for each new consumer, so results can change on the same SDK commit.

```bash
python3 -B tools/check_consumers.py --published 0.3.0
```

To reproduce the baseline, pass a verified 0.3.0 checkout to `python3 -B tools/public_api.py --print index`. Keep that baseline fixed. Review the impact of each difference from `python3 -B tools/public_api.py --print delta` before saving its output as `compatibility/changes.txt`. Record migrations in the changelog.

## Check the package contents

Start from a clean, reviewed revision whose CI passes:

```bash
python3 -B tools/check_package_assets.py
cargo package --workspace --list --locked
cargo package --workspace --locked
```

The asset check verifies each crate's README, documentation URL, inherited SPDX license, embedded-file paths, and its exact copies of the canonical licenses and test fixtures. It doesn't inspect every build input, nor scan for secrets. The copies are listed in [`package-assets.json`](../tools/package-assets.json): update a canonical file and its copies together.

Check the actual list of files, tests and examples. Git ignore rules alone don't define what to publish. Keep the provenance notices for the public RFC test keys. Never use those keys as deployment credentials.

Cargo writes the archives under `target/package`. In a workspace, [`cargo package`](https://doc.rust-lang.org/cargo/commands/cargo-package.html) verifies the new versions together through a temporary local registry without uploading anything.

This check compiles the libraries but skips their tests and examples. Run those from the unpacked archives without sibling source directories, so a stray reference to another crate's files can't succeed.

### Rerun after a change of code

The temporary registry keeps its extracted sources in your Cargo home. Since the crates keep the same name and version from one run to the next, a later run can reuse those extractions, and verify a crate against an outdated sibling. When you rerun after changing the code without changing the version, give Cargo a fresh home rather than deleting cache directories:

```bash
CARGO_HOME="$(mktemp -d)" cargo package --workspace --locked
```

Cargo downloads the dependencies again, leaving your cache alone. The prefix also works for `mise run publish:dry-run`.

### Test the unpacked crates

If a rehearsal needs unpublished version numbers, use a disposable clone at the reviewed revision. Change only the twelve crate versions, eleven internal requirements and corresponding entries in the four lockfiles. Save the exact diff and both revisions. Keep that clone local and untagged. Never substitute its results for checks on the eventual release commit.

Compare the archives with the file lists and the staged sources. Check each original manifest against its source, then check the normalized manifest for name, version, license and registry requirements. Compare the embedded revision with the staged one. Check each internal dependency checksum in the packaged lockfiles against the corresponding archive.

To test without a checkout supplying missing files, give each archive its own directory outside the clone. Use another clean Cargo home and target directory. One way to provide the unpublished siblings is a Cargo directory source.

Run `cargo vendor --locked --versioned-dirs` in the staged workspace with a new, absolute destination. Save the source replacement configuration Cargo prints in the new Cargo home's `config.toml`.

Add a separate extraction of each SDK archive to the vendor directory. Give each a `.cargo-checksum.json` with the archive's SHA-256 in `package` and a `files` map from each extracted relative path to its SHA-256. Keep the originals intact.

In each original extraction run the following commands offline. Run the example tests only for packages that have examples.

```bash
cargo test --offline --locked --all-features
cargo test --offline --locked --all-features --examples
RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --all-features --no-deps
```

Run each of the [six examples](verification.md#rust-lint-tests-and-documentation) from the package that owns it. Set `CARGO_NET_OFFLINE=true` and pass `--locked` to Cargo. Give `lint` a valid request such as `{"client":"example-client"}`.

Require `cargo test --offline --locked --test specification` to pass in the intact `gnap-core` extraction. Repeat it in three disposable copies. Give every invocation its own empty `CARGO_TARGET_DIR` and disable any shared Cargo build directory. Otherwise Cargo can reuse a test executable from another copy.

In the first copy, remove `tests/fixtures/state-machine.json`. Check that compilation fails on the missing file. That failure confirms the test uses the fixture in the package.

Put the second copy beside the intact extraction under the same parent. In `tests/specification.rs`, change the `include_str!` argument to `../../../vectors/state-machine.json`. Confirm that this resolves to the same location from both test directories. Compilation must fail on that path. This checks that specific route back to the workspace.

For the third copy, put the edited package in `crates/gnap-core` under a separate temporary directory. Put the canonical file at `vectors/state-machine.json` under that directory. The five tests must now pass. Check that the compiler's `.d` file lists the redirected path and that the intact build lists the packaged fixture.

Install the [CLI](verification.md#installed-cli-and-automation) in a fresh directory from the unpacked `gnap-conformance` package.

```bash
prefix=$(mktemp -d)
cargo install --locked --offline --debug --root "$prefix" --path .
```

Run the staged checker against `"$prefix/bin/gnap-conformance"` from outside the clone. Record its exit status and C.1 capture separately from the historical example check.

Restore normal Cargo settings before running the [dependency checks](verification.md#dependencies) in all four workspaces and the [dry run](#rehearse-the-release).

### Test the starters before publication

First [run the introductory examples](verification.md#run-the-introductory-examples) against the published SDK. Keep those results. When the [migration runner](../tools/check_migration.py) has a private candidate, repeat the same cases against the staged packages.

Use the [migration rehearsal](upgrading.md#rehearse-a-private-candidate) to prepare the archive inventory, directory source and full revision. Work on a separate copy of the stage. Include the third-party dependencies of the [HTTPS starter](../starters/https/Cargo.toml) in the directory source.

You can use Cargo's `vendor --locked --versioned-dirs` in a fresh copy of the published starter after generating its lockfile. Copy only missing third-party versions. Match the directory checksums to that lockfile. Keep the staged SDK packages intact.

Set `stage` to the prepared directory outside the checkout and `revision` to the commit in all twelve archives.

```bash
python3 -B tools/check_starters.py --stage "$stage" --revision "$revision" --toolchain 1.95.0
python3 -B tools/check_starters.py --stage "$stage" --revision "$revision" --toolchain 1.98.0
```

Only the SDK requirements in temporary manifests change. Each candidate run uses a fresh offline Cargo home. Compare the project names, actions and test counts with the published run. In separate copies, omit a starter and change one archive. Require the inventory and checksum checks to stop the respective runs before accepting the rehearsal.

## Review before an upload

- Check the crate names and the registry owner just before the release
- Check the package versions and the internal dependency requirements together
- Review the versions, licenses, advisories, and yanked releases of the dependencies
- Test a fresh consumer on the supported Rust version, and read the generated API documentation
- Keep the links of each crate README absolute, so they work from a registry page
- Check that the public description matches the [support matrix](support-matrix.md)

Account details stay out of public files. A path dependency also carries the version of the crate it names, such as `version = "0.2.1"`, which Cargo uses on the registry, as its [dependency rules](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#multiple-locations) explain.

The [verification guide](verification.md#dependencies) describes the dependency checks for all four workspaces. The pinned lockfile doesn't validate the dependency resolution of a new consumer, so test a fresh one. Review warnings rather than suppressing them to get a clean release. Publishing a crate doesn't establish GNAP conformance or provide production identity and storage services. Public release evidence names the reviewed revision and the checks you ran.

## Rehearse the release

Rehearse the whole workspace without uploading:

```bash
mise run publish:dry-run
```

This runs `cargo publish --workspace --registry crates-io --locked --dry-run`, which orders the crates by dependency and verifies the new versions together. It builds the archives and can contact the registry, but uploads nothing: it isn't an offline check, nor a guarantee that the registry will accept them. It keeps Cargo's clean-tree and lockfile checks, and reports yanked dependencies and future compiler incompatibilities, which a successful run doesn't resolve. See [`cargo publish`](https://doc.rust-lang.org/cargo/commands/cargo-publish.html).

To print the commands without running even the Cargo dry run, use `mise run --dry-run publish:dry-run`.

## Publish

Only the maintainer publishes the crates. Coding agents and CI must never upload a crate, including on a retry.

Before any upload, confirm that the [release review](#review-the-release), CI, [package checks](#check-the-package-contents), [upload review](#review-before-an-upload) and [rehearsal](#rehearse-the-release) passed for the same release commit. Record its full identifier with the results.

Before the first upload and each retry, repeat the [dependency checks](verification.md#dependencies) with current advisory data. Verify the result for each of the four workspaces. Stop and review any new finding before uploading.

Immediately before publishing, including on each retry, check that `git rev-parse HEAD` matches that identifier and `git status --porcelain` prints nothing. On any mismatch, stop and restore the reviewed checkout.

Once all checks pass, the maintainer runs the following task for the initial publication.

```bash
mise run publish
```

The task asks for confirmation, with *no* as the default, then runs `cargo publish --workspace --registry crates-io --locked`. It publishes the SDK members at the versions of their manifests, without the applications or a tag, and no other task triggers it.

Workspace publication isn't atomic. If an upload or index wait fails, check which versions reached crates.io before retrying. Resume only from the same reviewed commit. Publish only the missing crates with `cargo publish -p <crate> --registry crates-io --locked` once their dependencies are available. Never use `--no-verify` to get past a failing check.

If the sources must change after any crate was uploaded, stop. Record the incomplete version and uploaded crates in the [changelog](../CHANGELOG.md) for the next revision. The maintainer decides whether to yank those versions. Leave the incomplete release untagged and start a new [release review](#review-the-release) for a new workspace version and release commit.

To publish by hand or to recover, use an order in which each crate's dependencies, development ones included, come first.

| Order | Crates |
| --- | --- |
| 1 | `gnap-registry` and `gnap-net` |
| 2 | `gnap-types` |
| 3 | `gnap-core` and `gnap-crypto` |
| 4 | `gnap-subject` |
| 5 | `gnap-client` |
| 6 | `gnap-as`, `gnap-rs`, and `gnap-biscuit` |
| 7 | `gnap-conformance`, with `gnap-as` and `gnap-subject` at runtime and `gnap-rs` in tests |
| 8 | `gnap`, which re-exports all the others |

Recompute this order when the dependencies change, and check that each dependency is visible on the registry before you publish a crate that needs it.

Once all twelve crates are published, verify their versions, package contents and docs.rs builds. With the maintainer's approval, tag the exact commit used for all uploads and confirm who will push the tag. Publish the release notes for that tag.

After publication and tagging, add the release to `PUBLISHED` in version order in the [consumer runner](../tools/check_consumers.py). Keep all earlier patch versions. For a new patch, keep the same minor version in all six installation forms. Pass the full patch version and commit to the publication check.

Also append the version and the full commit ID of the tagged release to `RELEASES` in the [migration runner](../tools/check_migration.py). Set `CANDIDATE` to the next version chosen for a private rehearsal, or to `None` if none is planned. The [migration tests](../tools/tests/test_migration_lock.py) check that the published versions match `PUBLISHED` from 0.9.0 onward and that any candidate is newer.

Update the [installation instructions](getting-started.md#add-the-libraries-to-your-application), registry examples and upgrade counts. Keep historical fixtures unchanged. Make these edits and any later [changelog](../CHANGELOG.md) corrections in a separate commit.

Run these checks with the published version and its full release commit. For example, to check 0.25.0 from the checkout that lists it last:

```bash
python3 -B tools/check_published.py 0.25.0 81870efa3da7701091aec2470925ec78d6dedd80
python3 -B tools/check_consumers.py --published 0.25.0
python3 -B tools/check_contracts.py --published 0.25.0
python3 -B tools/check_upgrade.py
```

The [publication check](../tools/check_published.py) compares the twelve archives with Cargo’s crates.io checksums, checks their recorded source revision and path, and reads each versioned docs.rs page. It validates the direct and facade manifests for all three roles. It compiles two sets of client imports in separate projects. Only the direct import check includes `serde_json`.

Use Cargo 1.95.0’s standard crates.io cache without source replacements. The runner checks the exact sparse or Git index directory name for that Cargo version. It checks the published files and metadata but can't authenticate the author or reproduce a build.
