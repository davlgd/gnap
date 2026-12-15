# Releasing the crates

This guide releases a new version of the twelve SDK crates on crates.io. Users add them as registry dependencies, as [Getting started](getting-started.md#add-the-libraries-to-your-application) shows. The HTTP applications are examples, not packages of the release.

Publishing is a separate decision of the maintainer. Don't upload a package, create a release tag, or change registry ownership while you check the packages. A published version is effectively permanent, as Cargo's [publishing guide](https://doc.rust-lang.org/cargo/reference/publishing.html) explains.

## Review the release

Review the combined changes on `main` against the issues selected for the release. Ask an independent reviewer to challenge interactions between changes, including failure paths outside the individual diffs. For each additional fix, follow the [reporting and review process](../CONTRIBUTING.md#open-a-pull-request) and the [merge rules](../CONTRIBUTING.md#review-and-merge).

Run the [integrated operational review](verification.md#integrated-operational-review) on the proposed revision. Check the report for cleanup and recovery, then keep it with the other local results.

Check that the release issues are closed, CI passed on the exact `main` revision and every review finding has a recorded resolution. Give the maintainer the revision, the verification results and any remaining limits. Wait for explicit approval of that revision and confirm who will push the release commit.

Create the release commit directly on the approved `main` revision. If `main` advances before you can do so, repeat the combined review and obtain approval of the new revision.

In the release commit, set the version in all twelve crate manifests and the internal dependency requirements in the root `Cargo.toml`. Update only the SDK crate versions in the SDK lockfile and those of all three applications. Handle third-party dependency upgrades in a separate pull request before the release review. Complete the [changelog](../CHANGELOG.md) entry for the new version.

Keep the [installation instructions](getting-started.md#add-the-libraries-to-your-application) and registry examples on the published version until all twelve new crates are available on crates.io.

Before pushing, verify the release commit's parent. Run the [local checks](../CONTRIBUTING.md#check-your-change) and the [application checks](verification.md#applications). The latter use `--locked` in each application workspace, so a stale application lockfile fails the check. Verify each command's result, since a later success in the loop can hide an earlier failure.

Run `mise run lint:commits` while the release commit is ahead of `origin/main` and confirm its subject appears in the output. CI checks commit subjects only on pull requests. Never force a push past a concurrent change.

Review the release commit as a new revision. Wait for its CI and complete all the [publication checks](#publish) below on that commit. If the revision changes before the first upload, repeat the review and checks. The maintainer decides separately when to publish.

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

The index can miss the loss of an auto trait such as `Send` or `Sync` because rustdoc lists those implementations in the omitted synthetic section. The 131 checks compile imports. They don't call every method or check that disabled roles are absent. Review calls and wire behavior against the [support matrix](support-matrix.md).

### Changes since 0.3.0

| Published versions | Difference and action |
| --- | --- |
| 0.3.0 | Baseline of 2,004 distinct records across twelve crates. |
| 0.4.0 to 0.6.0 | 2,005 records. The additional `gnap_conformance::cli::c2` also appears under `gnap::conformance`. Both Appendix C checks inspect issued tokens. |
| 0.7.0 and 0.8.0 | 2,010 records. The new `NameField` trait and four implementations accompany tighter Serde bounds on `MethodOrObject<T>`. Follow the [0.7.0 migration](../CHANGELOG.md#070) for custom types and detailed interaction starts. |

No public path was removed. The compiler floor and feature map stayed the same. The change to detailed starts affects stored JSON as well as messages. A parser and serializer built together can agree with each other while disagreeing with an earlier release.

On macOS arm64, we matched 72 archive checksums to Cargo's crates.io resolutions and their source revisions to six release tags. Only the workspace check compares features and compiler floors with the inventory.

The published check pins the direct SDK dependencies to the selected release. The workspace check uses paths to the local crates. Both resolve transitive dependencies afresh in temporary consumer projects. Each `--locked` import check uses that consumer's new lockfile. Upstream changes can affect this result even on the same SDK commit.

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

Review the actual file list, tests and examples included, rather than assuming that the ignore rules of Git make a complete publication policy. The RFC-derived test keys are public fixtures that keep their provenance notices, and must never become deployment credentials.

Cargo writes the archives under `target/package`. In a workspace, it verifies the new versions together through a temporary local registry, without uploading anything; see [`cargo package`](https://doc.rust-lang.org/cargo/commands/cargo-package.html). This verification compiles the libraries, but doesn't run their tests and examples: run those from the unpacked archives, without the sibling source directories, so that a stray reference to another crate's files can't succeed.

### Rerun after a change of code

The temporary registry keeps its extracted sources in your Cargo home. Since the crates keep the same name and version from one run to the next, a later run can reuse those extractions, and verify a crate against an outdated sibling. When you rerun after changing the code without changing the version, give Cargo a fresh home rather than deleting cache directories:

```bash
CARGO_HOME="$(mktemp -d)" cargo package --workspace --locked
```

Cargo downloads the dependencies again, leaving your cache alone. The prefix also works for `mise run publish:dry-run`.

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

Immediately before publishing, including on each retry, check that `git rev-parse HEAD` matches that identifier and `git status --porcelain` prints nothing. On any mismatch, stop and restore the reviewed checkout. Once all checks pass, the maintainer runs the following task for the initial publication.

```bash
mise run publish
```

The task asks for confirmation, with *no* as the default, then runs `cargo publish --workspace --registry crates-io --locked`. It publishes the SDK members at the versions of their manifests, without the applications or a tag, and no other task triggers it.

Workspace publication isn't atomic. If an upload or index wait fails, check which versions reached crates.io before retrying. Resume only from the same reviewed commit. Publish only the missing crates with `cargo publish -p <crate> --registry crates-io --locked` once their dependencies are available. Never use `--no-verify` to get past a failing check.

If the sources must change after any crate was uploaded, stop. Record the incomplete version and uploaded crates in the [changelog](../CHANGELOG.md) for the next revision. The maintainer decides whether to yank those versions. Leave the incomplete release untagged and start a new [release review](#review-the-release) for a new workspace version and release commit.

To publish by hand or to recover, use an order in which each crate's dependencies, development ones included, come first:

1. `gnap-registry` and `gnap-net`
2. `gnap-types`
3. `gnap-core` and `gnap-crypto`
4. `gnap-subject`
5. `gnap-client`
6. `gnap-as`, `gnap-rs`, and `gnap-biscuit`
7. `gnap-conformance`, with `gnap-as` and `gnap-subject` at runtime and `gnap-rs` in tests
8. `gnap`, which re-exports all the others

Recompute this order when the dependencies change, and check that each dependency is visible on the registry before you publish a crate that needs it.

Once all twelve crates are published, verify their versions, package contents and docs.rs builds. With the maintainer's approval, tag the exact commit used for all uploads and confirm who will push the tag. Publish the release notes for that tag.

After publication and tagging, update the [installation instructions](getting-started.md#add-the-libraries-to-your-application) and registry examples if their version requirements changed. Make those edits and any later [changelog](../CHANGELOG.md) corrections in a separate commit.
