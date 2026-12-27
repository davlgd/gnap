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

## From one right to two with 0.24.0

On 27 December 2026 a coding agent started from the [public README](https://github.com/davlgd/gnap/blob/bb1ee9002bf2a548525bd18ceaf29c7f5e8a71b2/README.md) with a task and no previous findings. It worked outside the checkout on Apple silicon with macOS, Rust and Cargo 1.95.0. Both the registry cache and the build directory started empty.

The first page fetch failed. After a DNS error the reader retrieved the raw README at the same revision. Cargo and the public index agreed on 0.24.0. Both examples produced the seven lines in their respective guides. All ten first-read tests and three continuation tests passed.

Copying the three files and running the first example took 10.340 seconds locally, including dependency resolution and compilation. A later locked, offline run took 0.295 seconds. Reading overlapped the build. Human completion time remains unmeasured.

### What the reader had to work out

The examples use different features. The reader kept the first manifest for the resource server and took consent and label selection from the second. It generated rustdoc for the published crates to find the fields of `TokenApproval` and `Decision::ApproveTokens`, the session methods and the continuation type.

The first read took no extra dependency edits this time. The detour came when combining the examples. The reader adapted the fixed clock, matched each label to a right and checked the policy against a request with those rights swapped. It consulted public examples and rustdoc without reading the SDK implementation.

### What the application did

A separate application used the SDK client, authorization server and resource server in memory. It simulated the owner's choice, transport delay and clock. The [second example](../starters/next/README.md#wait-from-receipt) separately scripts a replacement delay and a lost reply.

| Exercise | Local observation |
| --- | --- |
| Read and refuse a write | GET returned eight bytes. PUT returned 403. The stored bytes and the next GET matched the original. |
| Approve only `view` | The response held one labelled token. Asking for `edit` returned none and sent no PUT. Omitting the label selected `view`. |
| Approve both rights | PUT with `edit` returned 204. GET with `view` returned the exact 18 bytes written. |
| Revoke either token first | A fresh request using the retired token returned 403. Its sibling still worked until its own revocation. |
| Wait five seconds | A reply arrived three seconds after sending. At second seven the client waited locally. At second eight it continued. |

Count the resource status, stored bytes and introspection result separately. A successful write can return 204. A [repeated signed request](../starters/read/src/tests.rs) can get 403 while the token is active.

The application passed six tests. The first run of the negative controls reused a build directory across copies. A second reviewer rebuilt each copy separately and confirmed all eight changes failed at the intended assertion. The [trial record](https://github.com/davlgd/gnap/issues/394#issuecomment-8115912071) explains which step needed a guide.

## Repeat with the revised guide

A second coding agent independently tried the task using a clean copy of the proposed guide at local revision `69641ef`. It used the same published SDK and Rust version, a populated registry cache and fresh offline builds.

The reader copied the [two-right policy](multiple-access-tokens.md#add-a-second-right-to-your-first-read) and the two tests at that revision into `src/tests.rs`. All 12 tests in that project and all three continuation tests passed. The reader needed neither rustdoc nor SDK internals. Both programs kept their seven output lines.

An extra `cargo metadata` check needed a package missing from the offline cache when resolving all targets. Filtering to `aarch64-apple-darwin` worked with the original lockfiles. The guide itself ran without that command.

### Two checks the reader added

The reader tried each revocation order on a fresh grant. The test kept a copy of each synthetic token so it could sign a new request after the session stopped selecting that token.

After revoking `edit`, PUT returned 403 and `view` still read `42`. After revoking `view` first, GET returned 403 and `edit` still wrote `13`.

Each DELETE returned 204. After both removals the server refused both operations and kept the last content. The guide now includes [three tests](../compatibility/read_approval.rs) that cover the first removal in each order.

The reader also combined the [consent example](../starters/next/src/consent.rs) with the [independent clocks](getting-started.md#run-a-grant) in the grant walkthrough. The SDK server made the decisions in memory. The reader controlled the passage of time.

| Client clock | Server clock | Observation |
| --- | --- | --- |
| 4 s | 4 s | One second remained. The client sent nothing. |
| 5 s | 4 s | The server returned HTTP 400 with `too_fast` and a new five-second wait. |
| 9 s | 8 s | One second remained. The client again sent nothing. |
| 10 s | 9 s | The server returned HTTP 200. The grant was approved. |

A local replay ran all 17 tests, including the reader's two additions. Four changes to the copies checked the selected label, stored bytes and both clocks. Each broke the intended assertion. The restored copies passed. The unaided human target remains open.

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
