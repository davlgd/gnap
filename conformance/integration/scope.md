# Review the profile choices

Run the [scope check](../../tools/scope_review.py) from the repository root with Python 3.11 or newer. It reads the pinned RFCs, compares all 110 records in the 23 registries and joins the review tables by occurrence and role.

```bash
python3 -B tools/scope_review.py check
```

```text
{'selected': 468, 'contract': 76, 'excluded': 51, 'design': 16, 'divergence': 9}
57 recommendations and 7 separate guidance entries
No discovery capture supplied
```

## Read the decisions

The 620 assignments retain their [original classifications](../review/README.md). Read the 468 selected decisions with their [acceptance and control evidence](../qualification/README.md). Take the 76 [integration procedures](README.md) to the operator. Review the remaining choices when you change the configuration or add a consumer.

For each [exclusion](exclusions.tsv), compare the trigger with the model, registry entry and runtime behavior. A dash means the review cites no specific registry entry. The checker compares the discovery column with the expected view for all 51 occurrence and role pairs. It includes exclusions without a discovery switch. The report shows the related capability for clients and resource servers separately.

A registered value like `app` can appear in the model without a launcher. An advertised redirect says nothing about cross-device handoff. Revisit [deferred features](../../docs/optional-profiles.md) with a named consumer and a reproducible use case.

Read each [divergence](divergences.tsv) against the configuration and role it names. Four HTTPS obligations have development exceptions on loopback. Five recommendations have explicit reasons for a different choice. The report also indexes 28 selected recommendations by their scope limits, 19 contracts by their expected results, one exclusion by its runtime limitation and four design duties by their decisions.

Of the [16 design duties](design.tsv), two apply to the local API catalogue. The other fourteen guide new specifications or registrations. The project introduces no new GNAP start, finish or proof method. Follow the [registry checks](../../docs/verification.md#iana-registries) to regenerate Rust in a disposable copy. Compare the bytes and review the [current errata](../../docs/releasing.md) separately from the pinned text.

The seven [guidance decisions](guidance.tsv) have anchors instead of requirement identifiers. Review them separately when extending messages, changing continuation or updating the grant request registry. They add no roles to the 620 assignments.

## Compare discovery responses

Run the [application checks](../../docs/verification.md#applications) against a disposable lab. Keep both original JSON responses from the [two discovery routes](../../docs/optional-profiles.md#check-the-advertised-configuration) on the same origin. Give `pair` the path to one JSON object with the `OPTIONS /gnap` body under `client` and the `GET /.well-known/gnap-as-rs` body under `resource`.

```bash
report=$(mktemp)
python3 -B tools/scope_review.py report --discovery "$pair" > "$report"
```

The report includes a digest of the parsed pair, the decisions and their rationales. The command above requires HTTPS. For HTTP on `127.0.0.1`, `localhost` or `[::1]`, add `--development`. This flag rejects HTTPS and all other hosts.

The offline comparison checks the lab’s exact fields, list order and endpoint consistency. It ties five AS decisions to the start modes, finish methods, subject formats, assertion formats and token formats. The other exclusions describe how a related capability applies to that role. The checker cannot infer those runtime decisions from a capture. Only the live checks observe the routes, response headers and development labels.

In a copy, replace `redirect` with `app`. The start count stays unchanged. Expect the checker to refuse the announcement for `rfc9635:section-3.3-2.4.1:bcp14-1@AS`. Restore the pair and repeat the check before investigating another change.
