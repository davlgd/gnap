# Upgrade a reader of GNAP CLI reports

Save the exit code, stdout and stderr separately when you run the [installed CLI](verification.md#installed-cli-and-automation). If `--json` produces a report, parse stdout as one JSON document. Help, text layout and stderr are for people. An interactive run can print instructions on stderr.

## Read an import

If [`analyze --json`](../crates/gnap-conformance/README.md#check-a-saved-message-offline) rejects the envelope, it exits with 2 and leaves stdout empty. With a report, exit 2 means no check failed, but at least one was undecided or none passed.

Use a separate reader for import reports. Expect `schema_version: 1`, `observation.source` set to `import` and `certification` set to `false`. Match `kind` and `profile` to the input. Check `observation.harness_version` against your installed version.

Require the relevant ID once in `checks` and read its `status`. For example, a `token_exchange` report can pass both label checks but fail `token-exchange-label-correspondence`. A missing comparison gives no evidence that the labels match.

A valid JSON object can exceed the reader’s number or nesting limits. For `grant_request`, `grant_response` and `continue_request`, `message-shape` fails if the SDK rejects the body. For example, `{"extra":1e309}` [gives exit 1](../crates/gnap-conformance/tests/analyze.rs) for a `continue_request`.

When the SDK skips a field and the reader can’t verify unique names, `message-shape` stays undecided. For other kinds, the same limit leaves the [JSON object check](../crates/gnap-conformance/README.md#check-a-saved-message-offline) undecided. Both give exit 2 unless another check fails.

A `grant_response` such as `{"extra":{"page":1,"page":2}}` has two values for the same name. The [import reader](../crates/gnap-conformance/tests/import.rs) leaves `message-shape` undecided. Checks that depend on those fields, such as `issued-token-constraints`, are absent.

With a captured `Cache-Control: no-store`, the [command exits with 2](../crates/gnap-conformance/tests/analyze.rs). Supply `"headers": []` for a response that came without headers and `response-no-store` fails, giving exit 1.

Both missing evidence and undecided checks appear as `not_tested`. Missing headers leave the cache check unobserved. An [unknown registry name](resource-exchanges.md#read-the-status-and-error-code-separately) can leave a check undecided. Use the exit code alongside the report. With no failures, an undecided check gives 2 even if another check passed.

For `rs_error_response`, an empty code fails `rs-error-shape` and gives exit 1. An unknown code such as `future_error` can pass the shape check while `rs-error-code` stays undecided. Check the [HTTP status](resource-exchanges.md#read-the-status-and-error-code-separately) separately.

The text view marks undecided checks. The [import JSON](../apps/conformance-web/tests/cli_import.rs) keeps the workbench format. Read `detail`, `reference` and any `remediation` for guidance. Avoid parsing the wording or treating a successful exit as proof of grant state.

## Read the machine fields

For `c1`, `c2`, `discover`, `probe` and `lifecycle`, choose the reader by `schema`. Check the producer, command and requested scenario before you accept a result. Their [public report](../crates/gnap-conformance/src/cli.rs) uses `gnap-conformance/1`.

| Field | What to check |
| --- | --- |
| `schema`, `tool`, `version` | Require the supported schema, `gnap-conformance` and the version that wrote the report. |
| `command`, `target`, `scope` | Match the operation, the endpoint or `local-sdk-in-memory`, and the limits of the checks. |
| `started` | Read Unix seconds as an unsigned 64-bit integer. Check a fresh timestamp against the invocation. |
| `profile` | Only `lifecycle` supplies this plan. Match `proof`, `alg`, `access`, `resource`, `rotate_key` and `wait`. |
| `findings` | Require each `id` once in this array. Read `id`, `outcome`, `reference` and `detail` as strings. |
| `summary` | Recount each outcome. Require all five nonnegative integer counts, including zeros. |

Read `profile.access` as the number of rights and `wait` as seconds. The `proof` and `alg` strings name the requested method and algorithm. The `resource` and `rotate_key` flags describe requests even when a step never runs.

A check that meets its expectation reports `passed`. A deviation reports `failed`. An undecided check reports `inconclusive`. A missing prerequisite can lead to `skipped`. A check outside the scenario reports `not_applicable`.

For unreached steps, `c1` and `c2` use `inconclusive`. The `lifecycle` command uses `skipped` for its fixed steps. Conditional findings such as `interaction-outcome` and `grant-revocation` can be absent.

Any `failed` finding gives exit 1. Otherwise, an inconclusive finding or zero passes gives 2. Other reports give 0. [Usage and output errors](../crates/gnap-conformance/README.md#read-the-report) can also give 2 without a usable report. Require a result for the operation you need even when the command exits successfully.

## Compare reports across the upgrade

In 0.25.0, [`lifecycle`](../crates/gnap-conformance/tests/scenario/reply_shapes.rs) exits 1 if `access_token.manage` is an array or `null`. The failed finding is `grant-request` on the first grant reply or `interaction-outcome` on a poll. Both leave `token-issued` as `skipped`.

In 0.24.0, `"manage": null` on issuance could pass `grant-request` and `token-issued` but leave `token-rotation` and `token-revocation` `inconclusive`. The CLI warned that the token might remain active and exited 2.

A two-item array could pass in 0.24.0, even on rotation. It now fails `token-rotation` or `key-rotation` in the corresponding reply. A null value already failed that check. [Confirm the token’s status](token-management.md#if-the-client-cannot-read-a-rotation-reply) with the authorization server before retrying.

The scenario offers only a redirect. If the first grant reply sets `interact.user_code_uri` to `null`, `grant-request` now fails before the prompt. In 0.24.0 the reader treated it as an omitted field.

### Changes introduced in 0.24.0

In 0.24.0, an initial HTTP 200 with only `{}` makes the `lifecycle` finding `grant-request` fail. In 0.23.0 it was inconclusive. An explicit GNAP refusal still leaves this check inconclusive. Check the grant at the server before retrying.

For `probe`, a large number such as `1e309` in an ignored error field no longer turns a valid refusal into a failure. The same number in place of the error code or description fails the check. Both fields take strings.

A continuation alongside an error must be an object. Sending `"continue": null` now fails the check. If an extension exceeds a reader limit, the probe still checks the error, required continuation fields, token value and flags.

When the JSON reader can't represent a number in `wait`, `probe` can't tell whether it gives a valid delay. This can lead to an `inconclusive` result, as can an unreadable extension that the SDK keeps.

An extra field beside `error` and `continue` always fails the refusal check. After a reader limit, the probe skips the contents of these extra fields. The separate JSON finding can remain inconclusive.

For `discover`, a number or nesting limit inside a valid JSON object can change exit 1 to 2. An array or number in place of the object still gives 1. So does a later syntax error or a wrong HTTP status.

When checking `Cache-Control`, send `no-store` on its own or as a separate directive in a list. A quoted argument containing those words won't count. A directive with its own argument such as `no-store=1` now fails to satisfy this check.

## Match the local observations

The [downstream reader](../compatibility/migration.rs) requires successful local `c1` and `c2` reports. It ignores finding order. For example, `c1-deny-client-decision` passes when the client recognizes `user_denied` and keeps neither access nor a continuation.

Web redirection uses `c1`. Secondary Device uses `c2-user_code` or `c2-user_code_uri`. Each ID joins the case, decision, role and check with hyphens. Each case covers `allow` and `deny` for both `as` and `client`.

The [eight capability checks](../tools/normative_profiles.py) end in `start`, `finish`, `sha256`, `httpsig`, `jwk`, `ps256`, `opaque` and `id-token`. The `decision` check cites RFC 9635 section 3.2.1 for approval or 3.6 for denial. Expect 36 C.1 findings and 72 C.2 findings.

The reader checks the scope, references and a digest of the sorted ID-to-detail map. Exchanging IDs between distinct details changes this digest even if the references match. The [compatibility proposal](compatibility.md) preserves meaning. This fixture also flags changes in wording.

## Overlap producer and reader releases

Let readers ignore extra fields at the report, summary and finding levels. Keep checking every required field and its type. Review new findings before accepting them. The local reader rejects `profile` because it identifies a lifecycle plan.

Use a new schema to remove, rename or retype a required field, rename an ID, or change an observation's meaning. Preserve documented options and exit behavior through the compatible series. Record the replacement and migration window in the changelog.

Ship readers for both schemas first. Keep the old format as the default until a [breaking release](compatibility.md#decide-how-to-ship-a-change). Migrate producers once all consumers can read the new format. Retain the old reader while you need archived reports. The current CLI emits only schema version 1.

## Rehearse the transition

Follow the [upgrade rehearsal](upgrading.md#keep-the-lockfile-and-previous-data) from 0.9.0. The [producer check](../tools/check_cli.py) requires the exact reviewed fields and empty stderr on successful local runs. The [migration runner](../tools/check_migration.py) keeps the original reports for each later reader.

The [producer check](../tools/normative_profiles.py) rejects repeated JSON keys before the runner saves a report. The Rust reader assumes this check passed. It detects repeated finding IDs across observations. Its JSON parser keeps only the last value of a repeated key within one object. Check key uniqueness before importing a report from another source.

The runner tries private copies with the compiled reader. Extra fields and reordered findings must pass. An unsupported schema, missing field, duplicate observation or changed ID, outcome or count must trigger the expected refusal. The original pair must pass again. The [control tests](../tools/tests/test_cli_reader.py) check inputs, both streams and exit codes. The refusal text belongs to this rehearsal.

The [0.8.0 example](../compatibility/c1-0.8.0.json) wraps both streams and the exit code. Its separate check preserves the original stdout bytes. The CLI itself prints only the inner report with `--json`.

Use dedicated readers for [workbench reports](../apps/conformance-web/README.md), application state and private [device records](device-review.md) such as `gnap-device/1` traces. A local C.2 result can't establish delivery to a physical device.
