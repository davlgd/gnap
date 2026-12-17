# Follow up a role decision

Find the occurrence and role in the [criteria table](criteria.tsv). Each row tracks one acceptance check or control that needed evidence in [0.11.0](https://github.com/davlgd/gnap/commit/5f395693d1d7677179e6225d1e51c1b61fa11a72). The table keeps the original extent when the current assessment changes. Read the [qualification](../qualification/README.md) for what each assertion covers under the stated condition.

## Read the groups

We count a pair once, even when both criteria need work. A missing criterion takes precedence over a partial one. The groups stay fixed to help you compare revisions.

| Group in 0.11.0 | Pairs | Incomplete criteria | Scope |
| --- | ---: | ---: | --- |
| Partial obligations | 123 | 155 | 122 markers. Section 7.3 assigns one to both the AS and the RS. |
| Gaps | 17 | 23 | Ten obligations, four recommendations and three options. Six also have partial acceptance. |
| Other partial decisions | 37 | 43 | Ten recommendations and 27 options. |

The [review](../review/README.md) assigns 620 roles. Of the 468 selected pairs, 291 start with two full criteria. The checker requires those pairs and every full counterpart in the table to retain that assessment. The other 152 assignments and seven guidance entries keep their own scope.

## Check the current revision

Run these commands in a committed checkout with the full ledger history. Keep the report outside the checkout and check each exit status.

```bash
python3 -B tools/triage.py check
report=$(mktemp)
python3 -B tools/triage.py report > "$report"
python3 -B tools/triage.py verify < "$report"
```

The report joins all 177 pairs to both current criteria. Look up a key such as `rfc9635:section-7.3-1:bcp14-1@RS`. Read the condition, source, procedure, assertion and limit together. The separate [SDK replay](../review/README.md#reproduce-the-review) records execution. A full criterion applies only to the reviewed assertion.

`report` preserves open work even on a hold. `verify` compares the complete report with a fresh calculation at the same revision. Both `check` and `verify` exit unsuccessfully and list the affected criteria if a selected obligation lacks evidence for a control or acceptance, or has a confirmed defect. Hold the release recommendation until you resolve the blocker and repeat the review.

## Decide the next action

The key identifies the protocol role. The owner takes the next action in `observation` and compares its result with the expectation there.

| Disposition | Owner | Evidence to collect |
| --- | --- | --- |
| `evidence` | `sdk` or `application` | Exercise the named operation under matched conditions. Inspect the result directly. |
| `defect` | `sdk` or `application` | Reproduce an implementation mismatch and link the failing case. Check the repair with the same case. |
| `comparison` | `reviewer` | Recalculate independently or run a separate fixture. Record who maintains each participant. |
| `deployment` | `integrator` | Check delivery, storage or recovery in the operating environment. |
| `closed` | — | Read the assertion and its limits in the report. |

A partial assertion alone gives no evidence of an implementation defect. A project fixture cannot establish third-party interoperability. The [operator procedures](../integration/README.md) apply separately.

The checker assigns `hold` to an obligation with missing evidence or a confirmed defect. Other open obligations have `high` priority. Recommendations have `normal` priority and options have `optional` priority. Keep each condition in view when selecting work.

When you review an assertion, update the [qualification](../qualification/README.md#review-a-change) first. Match `current` to that extent. Keep the original key, criterion, strength and baseline. For a full criterion set `disposition` to `closed` and use a dash for the owner and observation. Commit the changes together and repeat the checks.

## Reproduce the baseline

In a separate checkout at `v0.11.0`, run the following from the repository root. Compare the two lines with `INVENTORY` and `INCOMPLETE` in the [checker](../../tools/triage.py). The first covers all roles, conditions, strengths, scope decisions and guidance. The second covers the 221 incomplete selected criteria. Keep these fingerprints fixed when you update evidence.

```bash
python3 -B - <<'PY'
from tools import normative_index as idx, qualify
report = qualify.report(idx.ROOT, None)
assert report["revision"] == "5f395693d1d7677179e6225d1e51c1b61fa11a72"
fields = ("occurrence", "role", "topic", "strength", "condition", "applicability")
rows = report["decisions"]
inventory = sorted([row[f] for f in fields] for row in rows)
print(idx.fingerprint([inventory, report["guidance"]]))
open_items = sorted(
    [row["occurrence"] + "@" + row["role"], row["strength"], c, row[c]["extent"]]
    for row in rows if row["applicability"] == "selected"
    for c in qualify.CRITERIA if row[c]["extent"] != "full"
)
print(idx.fingerprint(open_items))
PY
```
