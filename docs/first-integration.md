# Measure a first GNAP integration

Can someone new to this SDK read a protected note and check that a refused write left it unchanged? The [first read](../starters/read/README.md#run-your-first-read) targets **under 15 minutes** from opening the guide to that result. The [initial review](https://github.com/davlgd/gnap/issues/329) had no unaided human trial. The target remains unmeasured.

## What counts as a completed read

Start outside a Cargo workspace with Rust installed. The reader needs access to the published crates and the guide. The exercise requires no checkout, service account, running server or existing keys.

Follow one client through a finite grant and a signed GET. Check the returned note, a signed PUT refused with the same grant and a fresh GET that returns the original bytes. Stop the timer at that second successful read. Check the rest of the [expected output](../starters/read/README.md#run-your-first-read) separately, including the refusal after revocation.

A successful build or an import of the three roles leaves the task incomplete. So does [the narrated grant](getting-started.md#run-a-grant), which ends before a resource request. Keep incomplete trials and record the first missing observation.

## Starting point in 0.18.0

The local review on 21 December 2026 used the [published SDK](https://github.com/davlgd/gnap/commit/bfbba1b5f272b030fdc74d90a1839e67e4833d0a) and the [installation guide after publication](https://github.com/davlgd/gnap/blob/b6b14d4ce4f1ebe884f4adfcd55d92a65946b817/docs/getting-started.md#add-the-libraries-to-your-application). The direct client manifest worked. Six of ten introductory blocks needed more direct dependencies when starting with the named crate alone.

For example, the reviewer created a binary with `cargo new`, added `gnap-rs` and copied the [resource helper](https://github.com/davlgd/gnap/blob/bfbba1b5f272b030fdc74d90a1839e67e4833d0a/crates/gnap-rs/src/lib.rs#L26-L53) into `src/main.rs` alongside an empty `fn main() {}`. The first `cargo build` reported E0432 and E0433. Adding `gnap-client`, `gnap-crypto` and `gnap-types` fixed the imports. The equivalent facade needed both `client` and `rs`. Compiling the helper alone never called it.

The reviewer consulted the [server policy](https://github.com/davlgd/gnap/blob/bfbba1b5f272b030fdc74d90a1839e67e4833d0a/crates/gnap-as/src/policy.rs#L157-L166) and [resource checks](https://github.com/davlgd/gnap/blob/bfbba1b5f272b030fdc74d90a1839e67e4833d0a/crates/gnap-rs/src/token.rs#L66-L104) to assemble the three roles. An active response lacked expiry. A finite lifetime exposed a second mismatch over the subject. [Using the agreed right](../starters/read/README.md#check-the-policy-choices) allowed a read. A separate instrumented application checked the refused write and unchanged note.

On macOS with Apple silicon and Rust 1.95.0, one automated run of the earlier minimal application took 9.668 seconds. Cargo reported a 9.40-second build. The run used cached registry packages, an empty build directory, three jobs and a locked dependency graph. It checked the read and refused write only. It excluded downloads, reading and editing.

## Repeat the trial

Record each unaided reader separately. Keep assisted trials, local automation and CI results separate. For a human trial, include reading, edits, downloads and builds in elapsed time. Record the phases individually where observable. Mark unknown durations as unknown and avoid counting overlapping phases twice.

| Record | What to keep |
| --- | --- |
| Starting point | Guide URL and revision, operating system, CPU and Rust and Cargo versions |
| Cache | Whether registry packages and build outputs were already present |
| Steps | Commands, files copied or edited, errors, corrections and undocumented lookups |
| Timing | Elapsed time, time following the guide, downloads, compilation and execution |
| Result | Grant, read content, write refusal, unchanged content and the separate revocation check |

For an automated replay, copy all three files into a fresh project. Compare all seven lines, check formatting and run the [policy tests](../starters/read/README.md#check-the-policy-choices) with the generated lockfile. Record the resolved SDK versions and sources.

As a separate control, copy only `Cargo.toml` and `src/main.rs` into another project with its own build output. Compare the same seven lines. This control runs the program alone.

At release review, compare the edits, errors and extra lookups with the starting point. Report automated reproducibility even if the human target still lacks evidence. Keep only synthetic observations and omit credentials, subjects and callback data.
