# Check a saved test template

A test suite can build part of a request at runtime. If the offline reader rejects a template, compare it with the request the sender builds.

## Repeat the comparison

Use Python 3.11 or later and [install a CLI build with `analyze --json`](verification.md#installed-cli-and-automation). Set `READER` to that executable and `SDK` to the full commit you built. The script records the commit you supply and hashes the executable separately.

Try the installed reader on four synthetic messages first. This checks the same exit codes and check names as the full comparison. Run it from the GNAP repository root.

```bash
GNAP_CONFORMANCE_BIN="$READER" python3 -B -m unittest -v tools.interop.check_template_reader
```

Open the [25 December suite](https://github.com/ciresnave/auth-framework/blob/2bb29a3d4954a7535f64eaf7299c9c0f8790400c/tests/conformance/gnap/vectors.json#L1-L55) in a separate checkout of [auth-framework](https://github.com/ciresnave/auth-framework/tree/2bb29a3d4954a7535f64eaf7299c9c0f8790400c). Set `INPUTS` to its `tests/conformance/gnap` directory. Return to the GNAP repository for this command.

```bash
python3 -B tools/interop/template_imports.py \
  2bb29a3d4954a7535f64eaf7299c9c0f8790400c "$INPUTS" \
  --reader "$READER" --sdk "$SDK"
```

For the [21 December suite](https://github.com/ciresnave/auth-framework/blob/32a8d099460bdd218820f09dea867663d626c819/tests/conformance/gnap/vectors.json), set `INPUTS` to the same directory in that revision. Keep both results with the commit you tested.

```bash
python3 -B tools/interop/template_imports.py \
  32a8d099460bdd218820f09dea867663d626c819 "$INPUTS" \
  --reader "$READER" --sdk "$SDK"
```

The [script](../tools/interop/template_imports.py) checks each file's SHA-256 digest before parsing its JSON. The [upstream license](https://github.com/ciresnave/auth-framework/blob/2bb29a3d4954a7535f64eaf7299c9c0f8790400c/Cargo.toml#L57-L61) applies to those files. The reader runs offline. Its comparison report contains check names, outcomes and provenance.

## Read the results

Both transaction suites report version 12. The 25 December revision keeps all 54 vectors from 21 December and adds two. Both revisions use the same 33 resource server vectors in suite version 2.

Each run selects eight imports and compares 74 checks. The exit codes below come from the reader.

| Input | Copies | Reader exit | What to look for |
| --- | ---: | ---: | --- |
| Original request template | 3 | 1 | `message-shape` fails without a client. |
| Same request with a client reference | 3 | 0 | The shape passes. The proof stays untested. |
| Reconstructed discovery with `opaque` | 1 | 2 | The format check stays undecided. |
| Same discovery with `biscuit` | 1 | 0 | The format name appears in the registry. |

The script exits with 0 when all eight imports have status `observed`, including the expected refusals. Exit 1 means at least one import needs attention. Find its status in the report.

| Status | What to check |
| --- | --- |
| `missing` | Check the path to the executable. |
| `unavailable` | Check that the reader runs, supports `analyze --json` and finishes within ten seconds. |
| `mismatched` | Compare the report format, check results and reader exit code with the expected values. |

When the script exits with 2, read the diagnostic on standard error. Check the reader path and the full SDK commit. The script needs read access to itself and the executable to compute their digests.

If the diagnostic names a JSON file, check `INPUTS`. If its digest differs from the pin, switch to the matching checkout.

### Find the missing field

Inspect `tx-access-direct`, `tx-continue-offered` and `tx-subject-only`. The [earlier driver](https://github.com/ciresnave/auth-framework/blob/32a8d099460bdd218820f09dea867663d626c819/tests/gnap_conformance.rs#L349-L366) and the [current driver](https://github.com/ciresnave/auth-framework/blob/2bb29a3d4954a7535f64eaf7299c9c0f8790400c/tests/gnap_conformance.rs#L375-L391) add a client key at runtime. The control adds only a synthetic client reference, so it leaves key presentation, proof and grant state untested.

### Check the format name

The [resource server fixture](https://github.com/ciresnave/auth-framework/blob/2bb29a3d4954a7535f64eaf7299c9c0f8790400c/tests/conformance/gnap/rs-vectors.json#L5-L41) lists assertions about a discovery document. Rebuild the four fields it gives, including the introspection and registration endpoints. Leave `key_proofs_supported` absent. The suite uses a [test authenticator](https://github.com/ciresnave/auth-framework/blob/2bb29a3d4954a7535f64eaf7299c9c0f8790400c/tests/gnap_rs_conformance.rs#L28-L39) in its own driver.

[RFC 9767 §3.1](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.1) requires registered names in `token_formats_supported`. On 27 December 2026, [IANA](https://www.iana.org/assignments/gnap/gnap.xhtml#gnap-token-formats) listed `biscuit` and had no entry for `opaque`. The token value remains [opaque to the client](https://www.rfc-editor.org/rfc/rfc9767.html#section-2.2).

Both an unknown format and an absent proof list appear as `not_tested` in JSON. The exit code changes only when the format changes. Neither import tests how a server issues tokens or enforces access.
