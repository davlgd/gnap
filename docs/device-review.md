# Check push delivery on a physical device

Use this procedure to review the [Secondary Device client](secondary-device-interaction.md#compare-the-roles) in an environment you operate. You need a physical client that receives push callbacks, a separate owner screen and an authorized test sender. The [local lab](push-finish.md) receives callbacks on a server. Two browser windows there can't establish receipt on a device.

The [reviewer](../tools/device_review.py) checks a private record of events offline. It can't authenticate a device, observe a callback or approve a deployment. The [review](../conformance/review/144.tsv) pairs an acceptance criterion with a control for each of three client requirements. Keep all six [qualification entries](../conformance/qualification/144.tsv) partial until an integrator inspects the supporting evidence.

## Prepare one review

Use synthetic accounts and a fresh grant for every run. Record the deployed build, client, receiver, sender, policies, clock and test controls in a redacted configuration snapshot. List the active callback channels so you can check each one later. Keep the same receiving device and snapshot across runs. Keep the records private and follow the [retention guidance](operational-controls.md#interaction-and-callback).

Run Python 3.11 or newer from the committed checkout you deployed. Set `configuration` to the snapshot path and `source` to `physical-device` for direct device observations. Use `synthetic` for a rehearsal with invented records. The reviewer compares its own bytes with the commit. You must check the actual build separately.

```bash
traces=$(mktemp)
python3 -B tools/device_review.py --source "$source" --configuration "$configuration" --template > "$traces"
```

The form contains 16 runs. Each names the expected source, Git revision, SHA-256 digest of the snapshot, code mode, decision and delivery case. Both files must be nonempty and fit within 262,144 bytes each. Keep the snapshot byte for byte. Start a new review if the revision, receiver or configuration changes.

## Observe each grant

Request push, an opaque identifier and an ID Token. Exercise both `user_code` and `user_code_uri`. For each mode, repeat every delivery case with approval (`approve`) and denial (`deny`) on the owner screen. Keep the sender's decision, delivery attempt and response separate from the receiver's observations. A lost acknowledgement can hide a successful receipt.

Start a monotonic clock on the client when it receives the continuation offer. Set `wait_seconds` to the [effective wait](../crates/gnap-types/src/message.rs) in whole seconds, five if omitted. Check each value against the corresponding offer. Choose a positive wait so you can test both sides of the deadline. Keep the interaction and callback windows open long enough for both tests.

Record `events` as ordered pairs of event name and elapsed milliseconds on that clock. Use nonnegative integers. Preserve the observed order within a millisecond. Monitor the client from receipt of the offer through the result, including unexpected requests or disclosures. Keep failed runs separately. Stop the review if the trace has gaps.

| Mode | First event | What you check on screen |
| --- | --- | --- |
| `user_code` | `display_known` | The offered code and the address the client already knows |
| `user_code_uri` | `display_offered` | The offered code and the exact address from the offer |

### Observe genuine delivery

For `early`, let the client accept the callback strictly before the wait ends. For `late`, hold delivery until strictly after the wait ends. Check that the client sends no continuation while either condition remains unmet. Send the original callback to the registered receiver and compare the following events in order.

| Event | Evidence to inspect |
| --- | --- |
| `push` | The callback arrived on the receiving device for this grant. |
| `hash_verified` | The client parsed the push JSON and verified its hash against the pending grant. |
| `received` | The client accepted the callback and recorded receipt. |
| `signed_post` | The client sent a signed POST with the accepted reference. The authorization server verified the proof. |

The POST must follow receipt in a later millisecond and may occur exactly when the wait ends. With coarser observations, repeat the run with more time between steps. Check that the client has neither identity form before the continuation response.

On approval, record `approved`, then both `opaque` and `id_token_verified` in either order. Check the opaque identifier and the [verified assertion](subject-assertions.md) against your synthetic scenario. On refusal, record `user_denied`, then `no_identity`. Neither form may appear. This synthetic example shows the `events` for an early approval with a five-second wait.

```json
[
  ["display_known", 10],
  ["push", 3000],
  ["hash_verified", 3001],
  ["received", 3002],
  ["signed_post", 5000],
  ["approved", 5100],
  ["opaque", 5101],
  ["id_token_verified", 5102]
]
```

### Observe missing and altered callbacks

Hold the callback at your test sender. After the client displays the code, confirm the committed decision with the sender. Mark that instant on the client clock as `approval_confirmed` or `denial_confirmed`.

For `withheld`, keep the callback at the sender. For `altered`, send the test callback with an incorrect hash. Record `push`, then `hash_rejected`. Confirm that the client parsed the JSON and refused the callback because the hash did not match.

Watch the receiver and outbound requests past the wait and past the last control event. Record `no_receipt_post_or_identity` at the end only if all three stayed absent throughout. Include signed and unsigned requests in this check. Retain the observation interval. It bounds what you can establish about absence.

## Verify the records

Keep a separate redacted record for each run with its date, configuration, revision, case, observations and method. Remove codes, callback addresses, references, credentials, personal data and assertion bodies. Enter the lowercase SHA-256 digest of each private record in `record_sha256`. Compare each digest and event with the retained record yourself. The tool checks digest format and uniqueness.

```bash
report=$(mktemp)
python3 -B tools/device_review.py --source "$source" --configuration "$configuration" --traces "$traces" > "$report"
```

An unanswered form exits with status 1 and leaves the report empty. The first diagnostic reads `run 1: invalid private record digest`. A successful report identifies the declared source, revision, configuration digest, trace file digest and 16 runs. Its scope reads `Trace consistency only. No device or deployment verified.` The [tests](../tools/tests/test_device_review.py) exercise both source labels using synthetic records.

## Review the deployment separately

Run the [operator review](operator-devices.md) alongside the trace command. It checks the bytes of each retained client record against the reported digest and compares the events with the reported timeline.

Run the [integration review](../conformance/integration/README.md#collect-evidence) with the same revision and configuration. First check the procedure inventory.

```bash
python3 -B tools/integration_review.py check
```

```text
76 integration procedures checked. No deployment observations.
```

Inspect all 76 contracts. The client delivery contract `rfc9635:section-2.5.2-2.4.1:bcp14-2@client` covers each configured channel. Inspect the records for every channel before answering it. The device report supplies no contract answers.

Check all 47 obligations have answers. Remove the delivery answer from a private copy and repeat the assessment. Expect a nonzero exit and that key in `hold`. The [integration tests](../tools/tests/test_integration_review.py) withhold a client record despite a related SDK pass.
