# Review eight deployment criteria offline

The [operator reviewer](../tools/operator_review.py) compares a set of redacted observations with one committed revision and one configuration. It runs locally with Git and Python 3.11 or later. It never contacts a deployment.

Start at the root of a clean checkout with full Git history. The inventory looks up the source commits of earlier receipts.

Use the [criterion tracker](../conformance/triage/criteria.tsv) to follow the eight partial criteria. The inventory identifies each by its role key and either `acceptance` or `control`. A single requirement can have both. The integrator owns each decision.

| Review | What to keep | What to compare |
| --- | --- | --- |
| [Device delivery](operator-devices.md) | 16 client records and one trace document | Six criteria on push, receipt and display |
| [Continuation](operator-delivery.md) | Five pairs of client and store observations | A lost reply and the decision to retry |
| [Verifier](operator-reservations.md) | A profile snapshot and eight observations | A single reservation across workers and restarts |

The [nine profile divergences](../conformance/integration/divergences.tsv) and the [76 integration procedures](../conformance/integration/README.md) have separate reviews. A local SDK run exercises project code. A synthetic rehearsal checks the forms. An operator must establish which records came from the deployment and whether they cover its configuration.

## Rehearse the workflow

Use a new private directory outside the checkout. The commands below run in Bash. Keep the same shell through the example.

```bash
umask 077
work=$(mktemp -d)
configuration="$work/configuration"
printf '%s\n' '{"sample":"offline"}' > "$configuration"
python3 -B tools/operator_review.py inventory > "$work/questions.json"
review() {
  python3 -B tools/operator_review.py "$1" --source "$source" \
    --configuration "$configuration" --directory "$folder" "${@:2}"
}
source=synthetic
folder="$work/example"
review rehearse > "$work/rehearsal.json"
cat "$work/rehearsal.json"
```

Check the revision and configuration digest. Compare `scope.json` in the new directory with the questions and the declared source. Inspect `manifest.json`. It lists the digest of each record under its group and case. Retain the printed `manifest_sha256` separately. Set `pin` to that lowercase digest before the next command.

```bash
review assess --sha256 "$pin" > "$work/result.json"
cat "$work/result.json"
```

Expect exit 0, source `synthetic`, 31 consistent records and eight criteria whose extent remains `partial`. Check the 16 device timelines with the [independent trace command](device-review.md#verify-the-records) as well.

```bash
python3 -B tools/device_review.py --source synthetic \
  --configuration "$configuration" --traces "$folder/devices/traces.json"
```

Run `python3 -B tools/check_operator_review.py` to repeat the example in a fresh directory. It also checks three altered inventories, eight unanswered questions and the separate integration holds below. CI runs this command.

## Collect operator observations

Only an authorized operator should collect deployment records. Use a private, trusted directory with no concurrent writers during review. Keep it outside Git, shared logs and build artifacts. Remove identifiers, request bodies, tokens, credentials, codes, URLs and personal data. Treat even digests and case outcomes as private.

In the same shell, point `configuration` at a separate nonempty redacted configuration file. Include the deployment revision, enabled profiles, delivery channels, timing policy and store topology. Keep its exact bytes. The reviewer binds their digest. The operator must compare the settings with the deployment and with the declared profile snapshot.

```bash
source=operator
folder="$work/observations"
review template
```

The command creates an unanswered set in a new directory. Inspect `scope.json` before filling the three groups. Follow the individual guides above. Keep the attribution, names and case assignments. Device observations use `physical-device` inside the trace document and the client records. Enter the digest of every completed client record in the matching trace.

Use only the supplied filenames. Write each record as one UTF-8 JSON object, with unique keys, finite numbers and at most 32 nested containers including the outer object. The size limit is 262,144 bytes per file, including the configuration. Use regular files and directories. A missing observation stays unanswered. Mark a linked profile inactive only when the verifier snapshot explicitly disables it.

## Pin and assess the records

Check the raw records, source, clock, capture method, sequence and redaction before recording a digest. Stop editing before sealing.

```bash
review seal > "$work/seal.json"
cat "$work/seal.json"
```

Sealing writes a manifest once. It makes no decision about the records. Check its entries against the files. A null digest indicates an absent record. Keep the manifest digest with your review notes and set `pin` to this new value. Never reuse the example digest. A digest can reveal a later change. It cannot certify who made the observation.

```bash
review assess --sha256 "$pin" > "$work/operator-result.json"
```

Read both the exit status and the report. An inconsistent result takes precedence over an unanswered case.

| Result | Operator action |
| --- | --- |
| `failed` | Reconcile the named contradiction with both observers. |
| `incomplete` | Collect the missing evidence or keep the decision on hold. |
| `inactive` | Check the disabled linked profile against the configuration. |
| `consistent` | Inspect the underlying records and assess the limits of the sample. |

An assessment exits 1 on a failed or incomplete review. A changed input, wrong pin or malformed directory stops the review before a report can be issued. Invalid arguments exit 2. Use a new directory and review the new digest after any correction. Exit 0 on an assessment means the declared observations agree. A human must still decide whether the evidence is sufficient.

## Compare the separate integration review

Use the same checkout and configuration. This example starts with an empty integration form.

```bash
python3 -B tools/integration_review.py template \
  --configuration "$configuration" > "$work/integration.json"
python3 -B tools/integration_review.py assess --configuration "$configuration" \
  --records "$work/integration.json" > "$work/holds.json"
```

Expect exit 1 and 47 obligations on hold among 76 unanswered contracts. Check that the revision and configuration digest match. The delivery contract covers every configured channel. Device records alone cannot answer it.

Before proposing an extent change, identify the exact criterion, compare both observations with its acceptance and control requirements, and have an independent reviewer check the attribution and limits. Follow the [qualification procedure](../conformance/qualification/README.md) separately. Neither command changes the tracker or approves a deployment.

Retain only authorized evidence under the operator's retention policy. After a rehearsal, discard its private directory and records. Check that the directory is the one you created for this run. Keep the operator's original snapshot and any required audit records separate.
