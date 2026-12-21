# Compare device traces with the records you kept

Use the [operator review](operator-review.md) to compare a [Secondary Device trace](device-review.md) with the exact bytes of each redacted record. The original reviewer checks the trace and its declared digests. The [additional check](../tools/operator_devices.py) reads all 16 records and compares their observations with the corresponding runs.

Rehearse first. For a deployment, use an authorized test sender, a separate owner screen and one physical client. Keep all files private. Remove codes, addresses, references, credentials, assertion bodies and personal data.

## Observe all 16 grants

Follow the [device procedure](device-review.md#observe-each-grant) with a fresh grant for every run. Ask the owner to approve one grant and deny another for each delivery. Repeat all eight cases for each code mode.

| Delivery | What to observe on the client |
| --- | --- |
| `early` | Accept the genuine push before the wait ends. Send the signed POST only after receipt and once the wait ends. |
| `late` | Receive the genuine push after the wait ends. Send the signed POST after receipt. |
| `withheld` | Confirm the owner decision while the sender holds the callback. Observe no push, receipt, continuation or identity. |
| `altered` | Confirm the decision. Observe one push, successful JSON parsing and rejection of the changed hash. Observe no receipt, continuation or identity. |

Start the client clock when the continuation offer arrives. Monitor continuously through the last event. For both controls, extend the observation past the wait and past the last control event. A missing observation leaves the outcome unknown.

## Fill each private record

The template supplies `devices/traces.json` in the existing `gnap-device/1` format. It also supplies one `gnap-device-record/1` file per case, such as `devices/user_code-approve-early.json`. Keep the fields for each case exactly as supplied.

| Field | What to enter or check |
| --- | --- |
| `schema`, `case`, `mode`, `decision`, `delivery` | Check the form against the grant and the owner decision. |
| `source`, `revision`, `configuration_sha256` | Check the deployed revision and configuration. The device source is `physical-device` for operator records and `synthetic` for rehearsals. |
| `date`, `method` | Use a calendar date like `2026-03-15` and `client-log`, `observation` or `both`. Use `fixture` for synthetic records. |
| `wait_seconds`, `events` | Record the positive wait in whole seconds and the ordered event pairs from the device procedure. Use elapsed milliseconds. |
| `checks`, `interval` | Use JSON booleans for comparisons and integers for times and counts. |

Compare the displayed code with the offer. For `user_code`, compare the address with the known entry address. For `user_code_uri`, compare it with the exact address in the offer. Record both comparisons even when you withhold the callback.

For every delivered push, record `json_parsed_ms` between arrival and the hash check, including either endpoint. Preserve that order within a millisecond. Compare the hash against the pending grant. Enter `verified` for a genuine callback or `rejected` for the altered one.

For genuine deliveries, compare the accepted and returned references. Check the server’s signature verification. Approval releases one opaque identifier and one verified ID Token. Denial releases neither. Count all signed and unsigned continuation POSTs.

Set `start_ms` to zero and `end_ms` to the last event time. In this synthetic early approval, the client parses the push at 3,001 milliseconds. It verifies the ID Token at 5,102 milliseconds.

```json
{
  "checks": {
    "code_matches": true,
    "address_matches": true,
    "json_parsed_ms": 3001,
    "pending_grant_hash": "verified",
    "accepted_reference_returned": true,
    "signature_verified": true
  },
  "interval": {
    "start_ms": 0,
    "end_ms": 5102,
    "pushes": 1,
    "receipts": 1,
    "continuation_posts": 1,
    "opaque_ids": 1,
    "id_tokens": 1
  }
}
```

## Compare the records

Enter the same wait and events in the matching trace run. Set `record_sha256` to the lowercase SHA-256 digest of the final record bytes, including whitespace. Then follow the operator review to bind the files and assess the directory. An edited record can still have a valid timeline while its digest differs.

Leave `wait_seconds`, `interval.start_ms`, `interval.end_ms` or `checks.json_parsed_ms` at `null` when the form includes that field and the value is unknown. Use `[]` if you lack the event list. Each recorded event needs a nonnegative integer time in milliseconds.

The reviewer checks the times available in either account. For example, a trace showing arrival at 3,000 milliseconds contradicts a record showing JSON parsing at 1 millisecond, even if the record lacks events.

A partial timeline must still allow a positive wait in whole seconds. A consistent trace cannot fill in a missing answer. If the trace fails, the other records need a valid trace before they can pass. The [tests](../tools/tests/test_operator_devices.py) compare changed bytes, different valid sequences and shortened control intervals.

The tool checks declarations. The deployment owner must inspect the client, sender and records for gaps. Keep the six criteria partial pending that review. Assess each configured channel in the [integration review](device-review.md#review-the-deployment-separately).
