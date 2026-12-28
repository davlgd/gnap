# Compare interaction requests and finish values with SUNET

Use `gnap-interaction-model/1` to compare six SDK request bodies and four finish values with [SUNET Auth Server](https://github.com/SUNET/sunet-auth-server/tree/f5ced9adde1de68af06b08f454bc61e2173c1875). The comparison runs the [grant model](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/src/auth_server/models/gnap.py#L185-L232) and [finish helper](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/src/auth_server/utils.py#L130-L176) locally. Keep the [five grant and proof checks](upstream-comparisons.md#grant-model-and-proof) separate.

## Prepare the receiver

Start at the root of a clean checkout. Follow [the preparation guide](upstream-comparisons.md#prepare-the-tools) to fetch the pinned SUNET source and cache the Rust dependencies for `delegation-demo`. Keep the same `$work` directory and its `$work/sunet` checkout.

Use a separate CPython 3.13 environment. The helper imports `aiohttp`, which the proof comparison doesn't need. The [selector](../tools/upstream_source.py) keeps `aiohttp[speedups]` and its dependencies with the versions and hashes from SUNET's [requirements](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/requirements.txt).

```bash
python3 -B tools/upstream_source.py --interaction "$work/sunet" > "$work/interaction.txt"
uv --no-config venv --python 3.13 "$work/interaction-env"
interaction_peer="$work/interaction-env/bin/python"
uv --no-config pip install --python "$interaction_peer" --only-binary=:all: \
  --require-hashes -r "$work/interaction.txt"
uv --no-config pip check --python "$interaction_peer"
```

Check that uv installs 25 packages and reports `All installed packages are compatible`. The [adapter](../tools/interop/upstream/interaction.py) checks installed files against the wheel records. It skips the records themselves and scripts outside the package directory.

## Review and run the comparison

Run the remaining steps offline. The plan uses `python` for the interpreter you pass with `--python` and `sunet-auth-server/src` for the source directory under `--source`.

```bash
profile=gnap-interaction-model/1
python3 -B tools/compare_directions.py plan "$profile" "$work/interaction" \
  --source "$work/sunet" --python "$interaction_peer"
```

Review `plan.json` and `fixture.json` in the plan directory. Check both revisions, the [BSD-2-Clause license](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/LICENSE), package versions, file digests, commands and cases. Keep the printed SHA-256 digest in a separate review record and set `pin` to that value.

```bash
python3 -B tools/compare_directions.py run "$profile" "$work/interaction" \
  --source "$work/sunet" --python "$interaction_peer" --sha256 "$pin" > "$work/interaction.json"
```

Expect ten `observed` rows, including three model refusals. The [tests](../tools/tests/test_sunet_interaction.py) check that omitting a result, swapping bodies or changing a finish value prevents a complete match.

## Read the observations

The [client](../apps/delegation-demo/examples/interaction_peer.rs) calls `Session::start` with a client reference. Its transport captures the POST body without sending HTTP. The ephemeral key and headers stay in Rust. The [driver](../tools/sunet_interaction.py) checks each JSON body and pipes it unchanged to SUNET's model.

| Start | Finish | Requested hash | Identity only | Identity and read access |
| --- | --- | --- | --- | --- |
| `redirect` | `redirect` | Omitted | Missing `access_token` | Preserved |
| `user_code` | `push` | Omitted | Missing `access_token` | Preserved |
| `user_code_uri` | `push` | `sha3-512` | Missing `access_token` | Preserved |

Both variants request an opaque identifier and an ID Token. The SDK can send an identity-only grant. SUNET's model requires `access_token`. Each refusal must name that field alone. Adding only the read request lets the model retain the whole JSON object, including the interaction and token request.

The driver compares the [Rust helper](../crates/gnap-crypto/src/hash.rs) and SUNET helper with the default SHA-256 and explicit `sha3-512`. Each computes both values for a synthetic grant endpoint with a query and for the [RFC example](https://www.rfc-editor.org/rfc/rfc9635.html#section-4.2.3). For the example, both results must also match the [published values](../crates/gnap-crypto/tests/fixtures/interaction-hash.json).

To try browser navigation, consent, push delivery, continuation and issuance with SUNET, agree on a request profile and run the peer. The [gnap.net trials](grant-exchanges.md) reached continuation and issuance with simulated consent.
