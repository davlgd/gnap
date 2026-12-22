# Compare a grant and file policy with other implementations

Use these two local comparisons to check the same synthetic inputs with software maintained outside this project. The [driver](../tools/compare_upstream.py), both adapters and the inputs belong to this repository. Each run records the checkout, upstream revision and tools. Keep these records separate from the [seven local directions](interop.md#what-each-direction-checks).

| Direction | Implementation | What the comparison can show |
| --- | --- | --- |
| Rust client to SUNET | [Auth Server](https://github.com/SUNET/sunet-auth-server/tree/f5ced9adde1de68af06b08f454bc61e2173c1875), [BSD-2-Clause](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/LICENSE) | Grant request model and HTTP signature |
| Rust client to Go file policy | [Eclipse Biscuit Go v2.2.2](https://github.com/eclipse-biscuit/biscuit-go/tree/8c959b915620ec55e672fdf90bd769c874e70257), [Apache-2.0](https://github.com/eclipse-biscuit/biscuit-go/blob/8c959b915620ec55e672fdf90bd769c874e70257/LICENSE) | Seven decisions on rights and restrictions |

For discovery, interaction requests, finish values and the original Rust token bytes, follow the [direction inventory](direction-inventory.md). It uses the two comparisons here alongside four additional profiles.

## Prepare the tools

Start at the root of a clean Git checkout. Use the [application tools](verification.md#applications), Go 1.23 or later and uv with Python 3.13 for SUNET. Keep your regular Python for the driver. Preparation downloads the pinned sources, wheels and dependencies. Review them before running local code.

```bash
work=$(mktemp -d)
git init -q "$work/sunet"
git -C "$work/sunet" fetch --depth 1 https://github.com/SUNET/sunet-auth-server.git \
  f5ced9adde1de68af06b08f454bc61e2173c1875
git -C "$work/sunet" checkout -q --detach FETCH_HEAD
python3 -B tools/upstream_source.py "$work/sunet" > "$work/selected.txt"
uv --no-config venv --python 3.13 "$work/env"
peer="$work/env/bin/python"
uv --no-config pip install --python "$peer" --only-binary=:all: \
  --require-hashes --no-deps -r "$work/selected.txt"
uv --no-config pip check --python "$peer"
cargo fetch --locked --manifest-path apps/delegation-demo/Cargo.toml
cargo fetch --locked --manifest-path apps/biscuit-files/Cargo.toml
```

The [source check](../tools/upstream_source.py) reads the tracked SUNET source bytes, license and requirements at the pinned revision. It selects 28 dependencies with their original wheel hashes. Keep the environment outside the SUNET tree and leave its source directory unchanged.

```bash
(
  set -e
  cd tools/interop/upstream/biscuit
  export GOWORK=off GOTOOLCHAIN=local
  go mod download
  go mod verify
  go test -count=1 -v -mod=readonly ./...
  git diff --exit-code -- go.mod go.sum
)
```

The [Go tests](../tools/interop/upstream/biscuit/main_test.go) check the parent lifetime even with a later restriction. They also distinguish a policy refusal from an execution error. The comparison checks the published module path, version and [checksum](../tools/interop/upstream/biscuit/go.sum) and refuses replacement modules.

## Review both plans

The driver uses private pipes for the comparisons. It disables online Cargo resolution and the Go module proxy. It checks the local Go compiler in the adapter directory with the same toolchain settings as the comparison. Each version check has a 30-second limit.

The commands below print one SHA-256 per plan.

```bash
python3 -B tools/compare_upstream.py plan gnap-grant-model/1 "$work/grant" \
  --sunet "$work/sunet" --python "$peer"
python3 -B tools/compare_upstream.py plan gnap-biscuit-policy/1 "$work/files"
```

Read each `plan.json` and `fixture.json` before you continue. Check the owners, revisions, command arguments, licenses, fixture digests, environment, direction and expected cases. Keep both lowercase plan digests in a separate review record. Set `grant_pin` and `files_pin` from that record. Don't take the digests from the output of the comparison you're assessing.

### Grant model and proof

The [Rust client](../apps/delegation-demo/examples/grant_peer.rs) builds a read request with an ephemeral Ed25519 key. The [SUNET adapter](../tools/interop/upstream/sunet.py) supplies in-memory settings and a local ASGI request. It uses SUNET's [grant model](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/src/auth_server/models/gnap.py) and [proof verifier](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/src/auth_server/proof/httpsig.py) without starting the service.

Expect both models to preserve the valid JSON object, reject a missing client and reject a scalar `actions` value. Both verifiers must accept the signed POST and refuse the same POST without the two signature fields. These five observations leave routing, issuance, consent, C.1 and C.2 open. If the receiver rejects the grant model, both proof cases remain unevaluated.

### File policy

The [Rust control](../apps/biscuit-files/examples/policy_peer.rs) emits its recipe and checks the full local transcript. The driver compares the recipe with the reviewed bytes before passing it to the [Go adapter](../tools/interop/upstream/biscuit/main.go). Each library issues its own synthetic parent and attenuates it locally.

Compare the [seven decisions](peer-controls.md#biscuit-file-policy), including the refused photo and the exclusive deadline. The Go adapter translates the two file rights and time checks. The HTTP proof, issuer, audience and live retirement checks stay on the Rust side. This comparison cannot establish token format compatibility or live status interoperability.

Run `python3 -B tools/check_peer_inputs.py` to check both Rust senders without starting Go or SUNET. The file sender checks eight decisions, including `retired-notes`. The [comparison driver](../tools/compare_upstream.py) starts the Go receiver only after the recipe and all eight decisions match.

Save stderr separately for each attempt. A process failure names the stage and distinguishes a timeout from an unsuccessful exit. For example, `expected original-notes` identifies the next missing result. Only a matching sender diagnostic can report `original-notes denied no-live`. That means the local check denied access without a live decision. It doesn't establish why.

## Execute and verify

Keep the same checkout and tool versions. Save both reports and check each exit code. Both receivers run locally.

```bash
python3 -B tools/compare_upstream.py run gnap-grant-model/1 "$work/grant" \
  --sunet "$work/sunet" --python "$peer" --sha256 "$grant_pin" > "$work/grant.json"
python3 -B tools/compare_upstream.py run gnap-biscuit-policy/1 "$work/files" \
  --sha256 "$files_pin" > "$work/files.json"
```

Reproduce the [local matrix](interop.md) on the same checkout. Its loopback cases need local sockets. Use the generic plan verifier for the grant and require the established policy profile for the files.

```bash
python3 -B tools/peer_matrix.py > "$work/local.json"
python3 -B tools/peer_matrix.py --verify < "$work/local.json"
python3 -B tools/independent_peers.py --matrix "$work/local.json" \
  --plan "$work/grant/plan.json" --sha256 "$grant_pin" \
  --fixture "$work/grant/fixture.json" < "$work/grant.json"
python3 -B tools/independent_peers.py --matrix "$work/local.json" \
  --plan "$work/files/plan.json" --sha256 "$files_pin" \
  --fixture "$work/files/fixture.json" --require-profile gnap-biscuit-policy/1 < "$work/files.json"
```

Expect `observed=5` for the grant and `observed=7` for the policy. Inspect any disagreement. The report marks omitted cases as missing and keeps the other decisions. Unknown cases or contradictory decisions invalidate the record.

A missing executable or timeout makes the comparison unavailable. A missing case, unsupported feature, mismatched decision or invalid record also prevents success. Preserve failed attempts separately from later runs.

The [five project controls and six recipes](peer-controls.md) keep their own inventory. The five open entries in the local matrix describe its limits. A separate report covers only the direction, versions and inputs it names. Check the source ownership and execution record independently.
