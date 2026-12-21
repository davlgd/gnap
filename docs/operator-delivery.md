# Decide whether to retry a continuation

A lost reply can hide a committed token. Stop the client while the outcome remains unknown. Retry only after the authorization server (AS) confirms that the first attempt didn't commit and the same continuation remains pending. Keep that continuation and sign a new request with a fresh proof. Never resend a signed request.

Use the [operator review](operator-review.md) to compare five private records for the [client's lost reply control](../conformance/triage/criteria.tsv). Each record covers a separate synthetic grant with one requested token. Use an authorized test environment and keep the client, AS, retry policy and store configuration fixed.

## Compare the five cases

Start each run with a completed interaction and a pending continuation. Check the first signed continuation POST, the committed grant and its indexes, then the client's decision. An HTTP error alone can't establish rollback.

| Case | First reply | What you observe before the client decides |
| --- | --- | --- |
| `normal` | HTTP 200 | The AS committed one token. Match the receipt and accept. |
| `before` | Lost | The writer stopped before commit. The first check after restart confirms the pending grant. Retry once. |
| `after` | Lost | The writer stopped after commit. After restart one token exists. Stop without a receipt. |
| `outage` | Empty HTTP 503 | The write rolled back. Check the pending grant and restored writes before one retry. |
| `recovered` | Lost | The first check after restart is inconclusive. Hold until a later check confirms the pending grant. Retry once. |

Before retrying, rule out any writer that can still commit the first attempt. Compare the HTTP 200 receipt with the single issuance. Count all attempts on both sides through the retry window, including repeats by a gateway.

The [local HTTP and SQLite exercise](durable-consumers.md#decide-whether-to-retry) covers the first four cases. Its outcome route serves a local test outside GNAP. The [HTTPS starter](../starters/https/README.md#follow-one-request) loses the reply to an initial grant and sends no retry. Neither run establishes what happens in your deployment.

## Record the observations separately

Open each `delivery/<case>.json` in your private template. Keep `schema` (`gnap-operator-delivery/1`), `case`, `revision`, `source` and `configuration_sha256`. Fill the other three fields from the two observers. The synthetic rehearsal uses these values for `recovered`.

```json
{
  "client": {
    "posts": [
      [10, 30, "signed-continuation", "lost"],
      [80, 100, "fresh-proof-same-continuation", "http-200"]
    ],
    "decisions": [[50, "hold"], [70, "retry"], [120, "accept"]],
    "retries": 1,
    "received": 1,
    "receipt": "matched"
  },
  "store": {
    "posts": [15, 85],
    "interruption": ["restart", 25, 35],
    "commit_ms": 90,
    "outcomes": [
      [0, "pending", 1, 0],
      [40, "unknown", null, null],
      [60, "pending", 1, 0],
      [110, "issued", 2, 1]
    ]
  },
  "end_ms": 210
}
```

Use nonnegative integer milliseconds on one monotonic test clock that survives the AS restart. Record each effect strictly after its cause. If you can't order two events, retain the incomplete run and repeat with finer observations. Set `end_ms` after the last decision, when observation ends on both sides.

### Follow the client

In `client.posts`, record each continuation as `[send time, result time, request, response]`. Use `signed-continuation` for the first request. Use `fresh-proof-same-continuation` only after checking the new signature, fresh nonce and unchanged pending continuation. Use `http-200`, `empty-503` or `lost` for the reply. For a loss, record when the client detected it.

Pair each store check after the baseline with one later entry in `decisions` as `[time, action]`. Use `hold` while waiting for an outcome or for writes to recover. Use `retry` before another POST, `accept` for a confirmed receipt and `stop` for issuance without a receipt.

Count retries in `retries` and token receipts in `received`. Set `receipt` to `matched` after a successful private comparison, `unchecked` while you wait for confirmation or `none` without a receipt.

If the retry reply is lost or returns an empty 503, check the store again. If it confirms issuance, record `stop`, zero receipts and `none`. The review stays `incomplete` with `missing-receipt`. Never send a third POST.

Use a separate synthetic grant to demonstrate a retry with a matching receipt. Only the `after` case expects issuance without a receipt.

### Check the authoritative store

Record each arrival at the AS in `store.posts`. In `interruption`, use `null` for an uninterrupted run or `["restart", writer stopped, store reopened]` for a stopped writer. Record the stop before the client detects the loss. Reopen the same store in a fresh process after that loss and before checking the outcome.

For an outage, use `["outage", write failed, writes restored]`. Record the failure before the empty 503 and restoration after it. Use `null` for the restoration time if writes remain unavailable through `end_ms`.

In `outcomes`, record `[check time, state, grant revision, cumulative issuances]`. Use revision 1 for the pending grant and 2 for issuance. Record the baseline before the first POST. Confirm each later state through an authoritative read. Compare the original grant and indexes before recording `pending`. Count every issuance, even after token removal.

Record the actual commit in `commit_ms`, after the successful POST reaches the AS and before its reply or interruption. Every observation of `issued` requires this time, even if the client lost the reply. Use `null` only if you observed neither a commit nor an issuance. Check the result privately without copying identifiers, tokens, signatures, proofs or callback data into any record.

## Keep unresolved outcomes on hold

For each inconclusive check, record `[time, "unknown", null, null]` and a later `hold`. Repeat this pair while uncertainty lasts. Only the latest check can support a retry. If the last check remains inconclusive, the [reviewer](../tools/operator_delivery.py) reports `incomplete` with `unknown-outcome`.

Reads can succeed during a write outage. If the grant is `pending` but writes remain unavailable when the client decides, record `hold`. If this is the last decision, the result stays `incomplete` with `writes-unavailable` even if writes return later. After each hold, check the grant again before deciding. Retry only after confirming both the pending continuation and restored writes.

For example, the client can hold at 37 ms after an inconclusive check at 35 ms. A new check shows `pending` at 40 ms. If writes return at 45 ms, the client can decide to retry at 50 ms.

Leave `client` or `store` null if that observer is absent. Missing evidence leaves the review `incomplete` unless the observations contradict each other. For example, a decision to stop before the store reopens fails even when the last read is missing.

A retry without a known pending grant, contradictory times, a silent repeat or duplicate issuance yields `failed`. Compare your records with the [controls](../tools/tests/test_operator_delivery.py). Even for a consistent result, verify the clocks, sources and [recovery procedure](operational-controls.md#authorization-server-and-storage).
