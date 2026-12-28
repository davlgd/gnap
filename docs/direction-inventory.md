# Review the six upstream comparisons

Use the [inventory](../tools/direction_inventory.py) to see how far an SDK call reached in another implementation. Run it from a clean Git checkout. You need local build tools and synthetic inputs. None of the comparisons contacts a hosted GNAP service.

The [local matrix](interop.md#what-each-direction-checks) covers seven directions and 35 observations. This project maintains both peers in each of them. The six plans below use code maintained by three other projects. This project still supplies the adapters, inputs and controls.

## Read the results by operation

Read the last column in the context of each comparison. Other trials went further. With gnap.net, the [grant trials](grant-exchanges.md) reached approval and refusal with simulated consent. The [Files trials](resource-exchanges.md) covered discovery, introspection and registration.

With iya-sts, we obtained a [child token](resource-exchanges.md#check-the-other-routes). We still need a read at Metadata and another after retirement. For the limits of each trial, see the [results by direction](profile-decisions.md#which-exchanges-have-an-outside-peer).

| SDK operation | Receiver and observed boundary | Next step for this comparison |
| --- | --- | --- |
| Discover the AS | [TwigBush](router-comparison.md#client-discovery) returns seven fields on both OPTIONS requests. The Rust client also checks two synthetic variations. | Use the returned endpoint for a grant. |
| Request a grant | [SUNET](upstream-comparisons.md#grant-model-and-proof) reads the model, checks the signed request and refuses its unsigned counterpart. | Have the AS issue a grant and consume its response. |
| Start C.1 | [SUNET](interaction-comparison.md) requires `access_token` for the redirect request. A paired request that adds it round-trips. | Complete a redirect, the owner's decision and continuation. |
| Start C.2 | SUNET makes the same distinction for `user_code` and `user_code_uri`. | Receive the finish at a separate push receiver and collect the decision. |
| Calculate the finish | Both helpers agree on four values across two inputs and two algorithm choices. | Match the callback to an actual pending session. |
| Discover the AS with `gnap-rs` | [TwigBush](router-comparison.md#resource-discovery) returns 404. The authorizer stops before the first POST. A local AS authorizes the same read. | Obtain a usable descriptor from a separate AS. |
| Introspect | Only the local control returns an active result. | Check an authenticated active, inactive and unavailable response. |
| Register | The comparison makes no registration call. | Register the resource and use its returned reference. |
| Derive | The comparison makes no derivation call. | Use the child at Metadata, then check retirement. |
| Rotate a JOSE key | [Separate trials](jose-interop.md#what-outside-implementations-verified) used an outside signer and verifier. The six plans here skip rotation. | Have an outside AS rotate the key, then use its replacement token at a resource. |
| Compare file policy | [Eclipse Biscuit Go](upstream-comparisons.md#file-policy) issues its own tokens and checks seven decisions. | See the next row for the corresponding checks on Rust tokens. |
| Read Rust Biscuit bytes | [Biscuit Go](biscuit-comparison.md) decodes and verifies three tokens. All seven policy decisions match. | Send a signed file request, check live status and repeat after parent retirement. |

The file policy and byte comparisons answer different questions. Neither establishes possession or a live decision by a separate file service. A recorded 404 describes the pinned router. It establishes no general rule about another GNAP server.

## Prepare the inputs

Use Go 1.24.4 or newer for the router. Keep the same checkout, tool versions and Go module cache throughout. Download the dependencies once during setup. The comparisons then run offline.

1. Follow [the grant and file policy setup](upstream-comparisons.md#prepare-the-tools). Keep `work`, the sources in `$work/sunet` and the Python interpreter in `peer`.
2. In the same shell, prepare [the second SUNET environment](interaction-comparison.md#prepare-the-receiver). Keep `interaction_peer` separate from `peer`.
3. Prepare the [router archive and dependencies](router-comparison.md#prepare-the-go-cache). Keep the original file at `$twig`. Review the [Biscuit prerequisites](biscuit-comparison.md) as well.

Record and verify the [local matrix](interop.md) on this revision. It uses local processes and loopback sockets.

```bash
export CARGO_NET_OFFLINE=true
python3 -B tools/peer_matrix.py > "$work/matrix.json"
python3 -B tools/peer_matrix.py --verify < "$work/matrix.json"
```

Check the exit codes of both commands and confirm that all seven directions passed in the local matrix. If either command fails, keep the output and use a new directory for the next attempt.

## Review the plans

The inventory checks the 28 selected grant dependencies and 25 interaction dependencies in separate Python environments. Each plan records the selected versions and a digest over the installed files covered by their wheel records. The checks exclude entry points outside the installation and the records themselves.

The shell function below keeps the receiver arguments identical across all three commands.

```bash
direction_inventory() {
  python3 -B tools/direction_inventory.py "$1" "$work/plans" \
    --sunet "$work/sunet" --grant-python "$peer" \
    --interaction-python "$interaction_peer" --router "$twig" "${@:2}"
}
direction_inventory plan
```

Read each `plan.json` and `fixture.json` under `$work/plans`. Check the owners, immutable revisions, licenses, command arguments, dependencies and [expected cases](../tools/direction_profiles.py). The `pending.` entries name operations the receiver cannot exercise here. Keep the digest of `plans.json` printed by the command in a separate review record. Set `pin` to that reviewed digest.

## Run and verify

Use a fresh report directory. With these plans, both commands return **1** because six operations remain unsupported and complete exchanges remain open. Exit **2** signals a problem with the inputs or tools. A missing executable or a failed process can also produce a report marked `unavailable`. Read the cases even when the exit code is the one you expected.

```bash
(
  set -e
  for action in run verify; do
    result=0
    direction_inventory "$action" --sha256 "$pin" --matrix "$work/matrix.json" \
      --reports "$work/reports" > "$work/inventory-$action.json" || result=$?
    test "$result" = 1
    test -s "$work/inventory-$action.json"
  done
  cmp "$work/inventory-run.json" "$work/inventory-verify.json"
)
```

Read the six reports under `$work/reports` alongside the inventory. The counts include each comparison's controls.

| Plan | Observed | Unsupported |
| --- | ---: | ---: |
| `gnap-grant-model/1` | 5 | 0 |
| `gnap-biscuit-policy/1` | 7 | 0 |
| `gnap-client-discovery/1` | 4 | 0 |
| `gnap-rs-discovery/1` | 5 | 3 |
| `gnap-interaction-model/1` | 10 | 0 |
| `gnap-biscuit-bytes/1` | 13 | 3 |

Expect no missing, mismatched or unavailable result. The inventory separates named local controls, decisions on the received bytes and operations without a complete exchange. A missing case, a different receiver or a changed plan invalidates the record. Verification checks consistency. It cannot authenticate who ran the software.

For one new profile, use [the individual driver](../tools/compare_directions.py) with `plan`, `run` and `verify`. Pass `--source "$twig"` for discovery, `--source "$work/sunet" --python "$interaction_peer"` for interaction and neither option for Biscuit. Use the individual plan digest with `--sha256` for the last two commands. For verification, add `--matrix "$work/matrix.json"` and pass the report on standard input.

## Keep operational evidence separate

The [criterion tracker](../conformance/triage/criteria.tsv) still assigns eight partial criteria to the integrator. Six ask for physical device observations across push delivery, receipt and display. The other two require the outcome of a lost continuation reply and an atomic reservation across the configured verifier workers.

A real deployment has its own identity checks, callback delivery, clock, retention, recovery and outbound network policy. Review those [operator decisions](operational-controls.md) with the people who operate the system. Keep private captures out of comparison records. These observations cannot clear a deployment hold or supply a hosted result.
