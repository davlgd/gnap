# Review an integration

Use the [role index](../review/README.md) to find what the SDK leaves to your deployment. The [contracts](contracts.tsv) keep all 76 assignments from 0.9.0. The AS owns 52, the client 21 and the RS three. Of those assignments, 47 are obligations, 19 recommendations and ten options. Each `selected` reference names a related assertion by occurrence and role. Read it alongside the contract when extending an SDK result to your deployment.

[Review the profile choices](scope.md) to check exclusions, design duties, divergences and both discovery views.

## Exercise the examples

Run these commands from the repository root with Python 3.11 or newer. The first checks the handoffs against the [criterion review](../qualification/README.md). The second builds a separate Cargo consumer with Rust 1.95 and the workspace SDK.

```bash
python3 -B tools/integration_review.py check
python3 -B tools/integration_review.py examples
```

Expect 76 procedures, then one test each for `client`, `rs` and `authorize`. Inspect what the corresponding adapter actually does.

| Role and contract | Example and limit |
| --- | --- |
| Client [§2.5.2](../review/143.tsv) | The [client](client.rs) allocates two finish nonces. Both pass validation. A reused value also passes, so the caller owns freshness. |
| AS [§3.3](../review/148.tsv) | The [AS](../../crates/gnap-as/tests/rs.rs) answers a signed introspection request. Varying one constraint at a time changes the active result. You supply the rights policy. |
| RS [§3.2.1](../review/146.tsv) | The [RS](../../crates/gnap-rs/tests/authorize.rs) can deny a still active token. A scripted AS answer and a fixed clock isolate the local decision. |

## Collect evidence

Use one committed checkout with full history. Give `configuration` the path to a private, redacted snapshot identifying the deployed build, policies and operating environment. Keep the same snapshot for both commands. The first prints a template bound to that snapshot and the reviewed revision.

```bash
records=$(mktemp)
python3 -B tools/integration_review.py template --configuration "$configuration" > "$records"
report=$(mktemp)
python3 -B tools/integration_review.py assess --configuration "$configuration" --records "$records" > "$report"
```

An empty template produces a nonzero exit and 47 entries in `hold`. For each key in `contracts`, check the role, condition and preconditions. Run the acceptance and control procedures in the intended environment with synthetic data. Compare the observed result with `expected`. Keep the evidence named in `retain` with the configuration digest, key, date, method and decision. Follow the [operating guide](../../docs/operational-controls.md) for private data.

Add one member to `records` per answered key and run the assessment again. For example, key `rfc9635:section-2.5.2-2.6.1:bcp14-1@client` asks the client to establish nonce freshness. Its value has two fields. Set `record_sha256` to the lowercase SHA-256 digest of your private evidence file and choose an `outcome` below.

| Outcome | What the reviewer must read |
| --- | --- |
| `observed` | Both procedures reached the expected results under the recorded conditions. |
| `inactive` | The trigger is absent. Keep the reason and the configuration that establishes it. |
| `failed` | Identify the disputed behavior and retain both results. |

Omit unanswered keys. Any failure or unanswered obligation holds the deployment review. Review unresolved recommendations and options against your own requirements. The tool checks the record format and identifies missing answers. It cannot authenticate observations, inspect private files by digest or approve a deployment.

Pass `--sdk` with the [local replay](../review/README.md#reproduce-the-review) to `assess` to include linked SDK outcomes. The report retains the five previously reviewed contract pairs, including their gaps. The remaining 71 have procedures without criterion reviews. An SDK pass leaves the deployment answer unchanged. Establish identity, callback delivery, reachability and operational guarantees independently in the environment you intend to use.
