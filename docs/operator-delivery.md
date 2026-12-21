# Decide whether to retry a continuation

A lost reply can hide a committed token. Stop the client while the outcome remains unknown. Retry only after the authorization server (AS) confirms that the first attempt didn't commit and the same continuation remains pending. Keep that continuation and sign a new request with a fresh proof. Never resend a signed request.

Use the [operator review](operator-review.md) to compare five private records for the [client's lost reply control](../conformance/triage/criteria.tsv). Each record covers a separate synthetic grant with one requested token. Use an authorized test environment and keep the client, AS, retry policy and store configuration fixed.

## Compare the five cases

Start each run with a completed interaction and a pending continuation. Check the first signed continuation POST, the committed grant and its indexes, then the client's decision. An HTTP error alone can't establish rollback.

| Case | First reply | What you observe before the client decides |
| --- | --- | --- |
| `normal` | HTTP 200 | The AS committed one token. Match the receipt and accept. |
| `before` | Lost | The writer stopped before commit. After restart the same continuation is pending. Retry once. |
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

Pair each store check after the baseline with a later entry in `decisions` as `[time, action]`. Use `hold` for uncertainty, `retry` before another POST, `accept` for a confirmed receipt and `stop` for issuance without receipt. Count retries in `retries` and token receipts in `received`. Set `receipt` to `matched` after a successful private comparison or `none` without a receipt.

### Check the authoritative store

Record each arrival at the AS in `store.posts`. In `interruption`, use `null` for an uninterrupted run or `["restart", writer stopped, store reopened]` for a stopped writer. Record the stop before the client detects the loss. Reopen the same store in a fresh process after that loss and before checking the outcome.

For an outage, use `["outage", write failed, writes restored]`. Record the failure before the empty 503 and restoration after it. Reads can succeed during a write outage. The client can hold while the outcome remains unknown. Wait for writes to recover before deciding to retry. Use `null` for the restoration time if writes remain unavailable through `end_ms`.

In `outcomes`, record `[check time, state, grant revision, cumulative issuances]`. Use revision 1 for the original pending grant and 2 for the single transition to issuance. Record the pending baseline before the first POST. Confirm every later state through an authoritative read. Compare the original grant and indexes before recording `pending`. Count all issuances, even if a later change removed a token.

Record the actual commit in `commit_ms`, after the successful POST reaches the AS and before its reply or interruption. A stopped writer can leave one issuance and zero receipts. Check the stored result privately without copying identifiers, tokens, signatures, proofs or callback data into any record.

## Keep unresolved outcomes on hold

While the outcome remains uncertain, record `[time, "unknown", null, null]` and a later `hold`. Use `null` for an unobserved commit and `unchecked` for an unverified receipt. Leave `client` or `store` null if that observer is absent. A contradiction in either record takes precedence over missing evidence from the other observer.

The [reviewer](../tools/operator_delivery.py) marks unresolved cases `incomplete`. A retry without a known pending state, contradictory times, a silent repeat or duplicate issuance yields `failed`. Compare the [controls](../tools/tests/test_operator_delivery.py) with your own records. A consistent declaration still needs the operator to verify the clocks, the source of each observation and the [recovery procedure](operational-controls.md#authorization-server-and-storage).
