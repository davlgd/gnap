# Check the evidence for one role

Start with the [review by role](../review/README.md). Find the occurrence and role you need. Read its acceptance procedure, control and limits. Look up the same pair in the corresponding table here, such as [144.tsv](144.tsv) for Secondary Device. The checker requires both rows for all 468 selected decisions. If neither criterion has evidence, record two `missing` rows and explain each gap. Other roles without a pair remain unreviewed.

## Read the scope

`full` means the cited assertion covers that criterion under the stated conditions. `partial` identifies the part it checks and the part still open. `missing` means the review gives no evidence for that criterion. A link to a Rust test alone establishes none of these outcomes.

For example, find `rfc9635:section-3.3.4-5:bcp14-1` for the client. The [Chromium test](../../apps/delegation-demo/tests/browser/secondary-device.mjs) checks the displayed address against the URI returned with the code. A second browser context opens the displayed address.

The [C.2 test server](../../apps/delegation-demo/src/identity/tests/browser.rs) offers `/code/entry` for `user_code_uri`. For `user_code`, the client supplies its known address, `/code`. The control checks which address appears for each mode. Both paths serve the same owner page. Reloading the offered address preserves the owner session. The [application test](../../apps/delegation-demo/tests/ui/requested_rights.test.mjs) also checks the two modes in a simulated DOM.

Compare `rfc9767:section-3.1-3.6.1:bcp14-2` for the AS in [148.tsv](148.tsv). In 0.9.0, `rs-publish` checked format omission only when registration was enabled. The same test inspected a different field in the disabled response. Check which response each assertion inspects before crediting both.

## Verify the report

Run the static check from the repository root with Python 3.11 or later. It checks excerpts and reviewed fingerprints without starting a browser or building the SDK.

```bash
python3 -B tools/qualify.py check
```

For execution evidence, save the [SDK replay](../review/README.md#reproduce-the-review) as `$result`. Use a committed checkout with the [ledger history](../README.md) available. Keep the report outside the checkout.

```bash
report=$(mktemp)
python3 -B tools/qualify.py report --sdk "$result" > "$report"
python3 -B tools/qualify.py verify --sdk "$result" < "$report"
```

Check both exit codes. The report binds all decisions to its top-level revision. Each criterion has an `execution` field. Only a verified SDK replay supplies a passing result for a linked Rust case or an Appendix C role. A passing test can still cover only part of a criterion. Without `--sdk`, every execution remains `unobserved`.

For other sources, inspect the cited excerpt and its helpers, then follow `reproduce` separately. Keep the results with their revision, environment and limits. Verification checks the report against this checkout and the supplied replay. It cannot authenticate execution or establish interoperability. The seven guidance entries and historical block ledger have separate inventories outside the 620 role decisions.

## Review a change

Edit one topic table. Copy the occurrence and role exactly from the [review tables](../review). Provide an `acceptance` row and a `control` row. Use tabs between fields. State what the assertion checks, how to reproduce it and what remains open.

- Use `rust` with `case:LABEL` for a Rust case linked to that role.
- Use `sdk` for a direct Rust source under `crates/`. It requires a separate run and receives no replay credit.
- Use `@case` in `excerpt` or `reproduce` to reuse the case literal or command.
- For another excerpt in the named test, quote a unique fragment of one line.
- For Appendix C acceptance, use `cli` with a role reference such as `profile:c1:AS`.
- Give one exact finding ID for that role in `excerpt`. Inspect the full role list.
- For other sources, give a repository path and a unique excerpt. Append `#N` to the path to specify line N.
- Distinguish `browser`, `application`, `process` and `cli` checks from `contract` and `independent` records.
- For `missing`, use `none` for the kind and a dash in each remaining field except the limit. Explain the gap.

For a direct SDK command with `--exact`, the checker looks for the excerpt inside the named Rust function. It uses the [same indentation convention](../review/README.md#maintain-the-index) as the index. It checks the final function name within the cited file. Review the package, target and module path separately.

The two Chromium commands name Rust tests. The checker requires the delegation demo command with `browser-tests` and matches each exact selector to its expected browser script. Read the driver and its helpers to see which assertions the journey reaches. For commands without an exact selector, check the selected tests and their calls yourself.

Read the cited tests and compare both criteria with the actual assertions. A digest only identifies the reviewed material. After review, print the fingerprint for the changed topic and replace that topic's `.sha256` file with the output. Repeat the static check.

```bash
python3 -B tools/qualify.py seal 144
```
