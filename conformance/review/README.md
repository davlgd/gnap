# GNAP review by role

Use this index to find who must act, under which condition, and what to check. The [support matrix](../../docs/support-matrix.md) describes the capabilities of each product. The [historical audit](../../docs/gnap-audit/README.md) records the 0.2.2 assessment. The [ledger](../README.md) keeps its own block inventory and dated discovery evidence.

## Read the results

The two [pinned RFCs](../NOTICE.md) contain 611 markers in scope, across 339 blocks and 553 sentence identifiers. The index excludes 11 terminology markers per RFC. It keeps all 417 obligations, 57 recommendations and 137 options in the planning baseline. RFC 9635 accounts for 542 markers and RFC 9767 for 69.

Each occurrence belongs to one of 24 work groups. Nine additional role assignments bring the number of decisions to 620. Select a topic below for the acceptance procedure, control, source and limit for each role. Follow the case labels to the test name and exact excerpt. A dash in a TSV cases column means the row has no linked Rust test.

| Topic | Markers | Selected | Contract | Excluded | Design | Divergence | Cases |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| [Grants and rights](142.tsv) | 82 | 56 | 16 | 8 | 2 | 0 | [19](142-cases.tsv) |
| [Web and native interaction](143.tsv) | 94 | 62 | 23 | 8 | 3 | 0 | [30](143-cases.tsv) |
| [Device, push and identity](144.tsv) | 97 | 66 | 24 | 6 | 1 | 1 | [25](144-cases.tsv) |
| [Continuation](145.tsv) | 71 | 65 | 3 | 3 | 0 | 0 | [13](145-cases.tsv) |
| [Tokens and rotation](146.tsv) | 76 | 69 | 2 | 2 | 2 | 2 | [28](146-cases.tsv) |
| [Keys and proofs](147.tsv) | 93 | 83 | 2 | 8 | 4 | 0 | [42](147-cases.tsv) |
| [Discovery and resource servers](148.tsv) | 94 | 67 | 6 | 16 | 0 | 6 | [39](148-cases.tsv) |
| [Registries](149.tsv) | 4 | 0 | 0 | 0 | 4 | 0 | [4](149-cases.tsv) |
| Total | 611 | 468 | 76 | 51 | 16 | 9 | 200 |

A **selected** decision gives the expected behavior of a project profile. A [**contract**](../integration/README.md) gives the named integrator a procedure to run. **Excluded** records why the condition does not arise in that role. **Design** assigns a duty to a specification author or registrant. **Divergence** describes where the selected behavior differs from the text and why.

These decisions describe scope. A linked test can cover just a control or one part of a procedure. Of the 468 selected decisions, 137 have no Rust case link. Check the cited source and perform the remaining steps separately. The [unmarked guidance](guidance.tsv) covers selected extension, polling, update and registration advice outside the marker counts.

Read the same decisions by actor below. Signer and verifier rows apply to every role that uses that proof. A method designer or registrant can supply an extension specification independently of an implementation.

| Actor | Selected | Contract | Excluded | Design | Divergence |
| --- | ---: | ---: | ---: | ---: | ---: |
| AS | 237 | 52 | 33 | 0 | 7 |
| client | 141 | 21 | 15 | 0 | 0 |
| RS | 22 | 3 | 3 | 0 | 2 |
| signer | 46 | 0 | 0 | 0 | 0 |
| verifier | 21 | 0 | 0 | 0 | 0 |
| proof method | 1 | 0 | 0 | 6 | 0 |
| registrant | 0 | 0 | 0 | 8 | 0 |
| API designer | 0 | 0 | 0 | 2 | 0 |

## What changed since the audit

Filter the index by `historical_assessment`. The 23 former Review entries now have eight selected decisions, ten exclusions, two contracts, one design duty and two divergences. The twelve original Gap entries include six for dynamic client identifiers, two for native launch and two for RS credential issuance. Those ten remain outside the selected profiles.

The two continuation gaps have checks on the actual server path. For a signed POST before the wait expires, `wait-order` requires `too_fast`. With a current credential at the pending deadline it expects `invalid_interaction` for a wrong reference, then accepts a valid one. After approval, `wait-reference` checks `too_many_attempts`. Check [lost replies and credential replacement](145-cases.tsv).

The [web client](../../docs/web-redirection.md) sends string starts. The model also accepts an object with a string `mode`. Proof objects use `method`. The application owns native launch. A changed grant can require fresh consent even before the previous callback arrives. After the new offer, the client rejects the old callback and the AS rejects the old handle and reference.

The [device flow](../../docs/secondary-device-interaction.md) checks two starts with push. Applications own delivery and owner authentication. The lab has no account history for the recommended update timestamp. The [subject guide](../../docs/subject-assertions.md) explains the separate checks for trusted assertions and approved claims.

For [multiple tokens](../../docs/multiple-access-tokens.md), distinguish managing one binding from continuing the grant. The AS returns alternate public keys by value and can refuse a repeated deletion once the binding is gone. Check both proofs together on key change. Never combine properties of different signatures to satisfy the policy for a single candidate.

For [resource access](../../docs/resource-server-sdk.md), review a response alongside the authenticated RS and its rights. The RS omits the recommended proof hint for JOSE presentations. The example can return 403 without a challenge for a denied signed write. Four HTTPS requirements have an explicit loopback development exception. A deployment needs protected endpoints.

A registration can admit several JSON types. The [registry check](../../docs/verification.md#iana-registries) compares all records before projecting distinct names. Unknown data can be preserved in an open object even when a malformed registered property fails decoding.

For each selected decision, use the [criterion review](../qualification/README.md) to compare the acceptance evidence with the control. It identifies partial observations and checks outside the Rust test inventory.

## Reproduce the review

Run these commands from a committed checkout with Python 3.11 or newer and the [verification toolchain](../../docs/verification.md). The first two commands work offline. The replay builds the locked SDK in a temporary directory and needs the dependencies available to Cargo.

```bash
python3 -B tools/normative_index.py check
python3 -B tools/normative_index.py index
result=$(mktemp)
python3 -B tools/normative_review.py run > "$result"
python3 -B tools/normative_review.py verify < "$result"
```

Look up `rfc9635:section-2.1.1-5:bcp14-2` under `occurrences`. Follow its block to the XML text and its AS case to the precise assertion. Repeated flags require `invalid_flag`. The client serialization check cannot establish which error the AS sends. For a breakdown of the decisions by topic and role, consult the `groups` entry in the index.

The 200 labels select 181 distinct Rust tests. The runner requires each selected test exactly once per Cargo target. Its two in-memory Appendix C scenarios also require 36 Web and 72 Secondary Device findings. Each role, start and decision has eight capability findings and a decision check. The client can implement a working subset under Appendix C. These scenarios exercise the full list, interpreting `jwks` as one `jwk` with `alg` under §7.1.

The C.2 receiver observation combines finish and hash checks. Polling alone cannot supply it. The [browser checks](../../docs/verification.md#applications) exercise actual delivery separately. See the [interoperability matrix](../../docs/interop.md) for exchanges across implementations maintained by this project.

The `execution` field retains the successful test harness output of each run, both validated JSON reports and the process exit codes. There is one run per Cargo target plus a separate `gnap-as/rs#identity` run for the RS test. The tests and both Appendix C commands share a 25-minute budget. Each `cargo test` or `cargo run` invocation gets at most ten minutes within that budget.

The RS test emits the reference seen by the policy after proof verification and the active flag from that same exchange. The runner requires exactly one such observation. The `cases`, `links` and `profiles` fields annotate these results with the reviewed mappings.

Verification reads those outputs again and checks the test names, findings and RS observation before comparing the digests, revision, platform and tool versions. It does not rerun or authenticate the execution. A matching local result cannot establish third-party interoperability or serve as a published receipt. Run the [six SDK assertions and ledger](../../docs/verification.md#claims-about-the-rfcs) independently.

## Maintain the index

The TSV files use literal tabs and one record per line. Quotes are part of Rust excerpts. Keep one decision per occurrence and role. Reuse a case label within its topic only when its assertion or control applies. The index records the current matching lines inside the named test. For a delegated assertion the excerpt can be the helper call. The review fingerprints pin the named function bodies. The replay digest also covers helper sources. Read delegated helpers such as `journey` separately and check the limit before relying on a case.

After a change, compare the affected decisions, source text, list children and test bodies. Check the refusal and the positive control. Run `python3 -B tools/normative_index.py fingerprints` and compare the output with [reviewed.json](reviewed.json). Replace the file from that output only after reviewing every changed entry. The digests detect drift and cannot decide whether a change is correct.

The index locates a test by indentation. Keep the closing brace alone at the indentation of the function declaration. Indent multiline fixtures so a brace in the data cannot look like the end of the function. The index checks the following line for common ambiguities. Review the boundary in the source when changing a fixture.
