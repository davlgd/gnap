# Check a verifier's nonce reservations

Use the [operator review](operator-review.md) to compare nine private records with the [verifier's acceptance criterion](../conformance/triage/criteria.tsv). Choose one verifier and all the workers that share its reservation store. Use a separate review for each independent store.

The [local SQLite exercise](durable-consumers.md#check-nonce-retention) and the synthetic rehearsal use the same timing. Inspect verifier decisions and committed rows independently. Keep nonce values, proofs, keys and worker identities out of the records.

## Describe the verifier

Open `reservations/snapshot.json` in the private template. Every record keeps its `schema` (`gnap-operator-reservations/1`), `case`, `revision`, `configuration_sha256` and `source`. Fill only `observation`. The rehearsal uses this snapshot.

```json
{
  "store": "local",
  "hosts": 1,
  "workers": 2,
  "skew_seconds": 300,
  "window_seconds": 600,
  "single": ["ed25519"],
  "linked": ["ed25519+ed25519"]
}
```

Choose `local` for one host, `shared` for a common service or `replicated` for a store with replicas. Count the participating hosts and independent writer processes. Include at least two writers and at least one per host.

List every enabled HTTP signature algorithm in `single`. Use `ed25519`, `es256` or `ps256`. List each rotation in `linked`, with the previous algorithm first. For example, `ps256+es256` describes a change from RSA to P-256. The reviewer checks each combination separately.

If you don't support linked proofs, set `linked` to `"disabled"`. Also set `observation` to `"disabled"` in both `linked-contention.json` and `linked-interruption.json`. Only these two cases can become `inactive`. Keep every other case and at least one single proof.

## Check the time window

Use integer seconds relative to the first reservation. Let *S* be `skew_seconds` and *W* be `window_seconds`. Date the original proof *S* seconds ahead. It remains current through second *2S*. Use a positive retention window that covers at least those *2S* seconds.

For each case below, map every enabled single and linked combination to its observations. Count only the reservations under test. Expect one row for a single nonce and two rows for a pair. This example fills `reserve.json` for the snapshot above.

```json
{
  "ed25519": {"at": 0, "created": 300, "decision": "reserved", "stored": 1},
  "ed25519+ed25519": {"at": 0, "created": 300, "decision": "reserved", "stored": 2}
}
```

Record what you observed even if it differs from the expected results below. Use `replay` only when the store refused a repeat. Check the callback separately from the verifier's overall refusal and confirm row counts through another connection.

| Case | What to record |
| --- | --- |
| `reserve` | At second 0, record the proof's creation second, decision and committed row count as above. |
| `reopen` | Expect true for `new_process`, `same_store` and `same_proof`. Check for a `replay` decision and the same `stored` count. |
| `retention` | In `same_proof`, list `[second, "replay"]` at 0, *S* and *2S*, once per distinct second. Record `first_seen` as 0 and the unchanged `stored` count. |
| `expired` | At *2S + 1*, record `at`, `same_proof` as true, `store_calls` as 0 and the unchanged `stored` count. Use `expired` for a single proof's `decision` and `rejected` for the pair's generic refusal. |
| `cleanup` | In `removed`, list `[second, count]` at *W* and *W + 1*. Expect zero, then the full original count. Set `kept_newer` to the number of newer test rows left. |

Also fill `retention.fresh_same_nonce` with `[W, "replay"]` for a current proof using the same nonce or pair. This tests the full retention window even when it outlasts the original proof.

At *W*, reserve one additional single proof with a different nonce, even when testing a pair. Check that cleanup preserves this one new row. Record `kept_newer` as 1.

At *W + 1*, record `cleanup.fresh_same_nonce` as `[second, "reserved", count]` for a new proof reusing the released values. Repeat it immediately and record `repeat` as `[second, "replay", count]`. Check expiry before cleanup when both fall in the same second.

## Compare the writers

Run `contention` for single proofs. Run `linked-contention` and `linked-interruption` separately for enabled pairs. Keep the same map from each proof combination to its observations.

Number workers from 1 through `workers`. Confirm that all processes started reserving before the first one finished. Record each writer once as `[ordinal, decision, rows added]`. Check that one won and the others added nothing.

The example shows one entry in `linked-contention.json`. Competing pairs share a replacement nonce and have different previous nonces. Check for partial writes while the first transaction is open and count committed rows after all writers finish.

```json
{
  "ed25519+ed25519": {
    "overlap": true,
    "writers": [[1, "reserved", 2], [2, "replay", 0]],
    "committed": 2,
    "shared": "replacement",
    "partial_visible": false
  }
}
```

For single proofs, keep only `overlap`, `writers` and `committed`. Use the same nonce in every process and expect one new row in total. Check the writer reports against a separate read of the final state.

In `linked-interruption`, record `interrupted` as `after-first-write` for a trial that stopped before commit. Count the new rows `visible` during the transaction and `reopened` after restart. Both counts must be zero. Expect `retry` to report `reserved`, `reopened_after_commit` to count two rows and `repeat` to report `replay`.

## Keep the deployment decision with the owner

Leave the whole `observation` field at `null` if the case is unknown. If you have observations for only some profiles, omit the missing profiles from the map. A profile entry with a null value is invalid.

The [reader](../tools/operator_reservations.py) flags a missing worker or profile as `incomplete`. A partial pair, contradictory result or incorrect boundary is `failed`. Compare the [controls](../tools/tests/test_operator_reservations.py) with the original private observations before accepting any result.

Have the owner check the declared topology, process independence, actual overlap, clocks and cleanup policy. Review failover, backup restoration and power loss separately. For a replicated store, inspect each replica and the state after promotion.
