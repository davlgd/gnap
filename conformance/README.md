# Conformance ledger

The ledger is a reproducible **inventory of the RFC sources, with an account of the evidence** against each of them. It doesn't claim the workspace completes GNAP. Start with [the generated report](REPORT.md). The ledger covers the official source material of RFC 9635 and RFC 9767, including recommendations, optional mechanisms and the full C1/C2 capability lists. It doesn't shrink the inventory to implemented features.

## Reproduce and verify

Python 3.11 or newer; standard library only. Run from the repository root:

```bash
python3 -B tools/conformance_ledger.py check
python3 -B tools/conformance_ledger.py run-tests
```

`check` is offline and read-only. It verifies vendored XML hashes, regenerates the inventory in memory, checks decisions/evidence, and compares both generated artifacts byte-for-byte. It returns nonzero for a mismatch or invalid input. `run-tests` actually executes the ledger's named regression tests and writes an ignored local receipt to `conformance/runs/self-tests.json`. These tests verify **the accounting tool**, not GNAP implementations; their results can't be mapped to GNAP clauses. For conventional test output without a receipt:

```bash
python3 -B -m unittest discover -s conformance/tests -v
```

To reproduce generated files, or retrieve the same pinned public sources:

```bash
python3 -B tools/conformance_ledger.py generate
python3 -B tools/conformance_ledger.py fetch
python3 -B tools/conformance_ledger.py check
```

`fetch` only retrieves the two exact RFC Editor URLs in [sources.lock.json](sources.lock.json), with TLS, no redirects and a 4 MB/source limit. Both downloads must match the pinned SHA-256 values before either source is replaced. It doesn't update the lock, apply errata, or silently adopt a changed upstream document. Review a source-lock update as a separate change. `report` prints the generated report.

## Data and counting model

- `sources/`: the complete, unmodified official XML documents, described in [NOTICE.md](NOTICE.md)
- `clauses.json`: the generated, anchored **source blocks**
- `decisions.json`: the reviewed applicability decisions, separate from observations
- `evidence.json`: the mappings to named assertions in real execution receipts
- `runs/`: local test receipts, which Git ignores

Each source block keeps its original BCP14 occurrences, its source link, its section and field context, and the capability list that immediately follows it. The terminology boilerplate stays, with its explicit exclusion reason, and each marker belongs to exactly one block.

The first inventory contains 339 normative source blocks, not 339 reviewed atomic obligations. RFC 9635 supplies 553 marked keywords (542 normative plus 11 terminology occurrences); RFC 9767 supplies 80 (69 plus 11). These numbers count the pinned sources, not a percentage of implemented behavior. The original inventory had all 339 blocks with `unresolved` applicability and `not_run` evidence. Two section 9 blocks now have reviewed AS applicability; all other blocks remain unresolved. The historical discovery scenario below exercises six assertions for those two blocks without completing them. Only a receipt matching the current sources can support an active evidence mapping. No private historical coverage decisions or documents were imported.

Each occurrence retains its original keyword. BCP14 synonyms are normalized only for the separate `strength`/`polarity` fields: `REQUIRED` and `SHALL` are mandatory, `RECOMMENDED` is a recommendation. A MUST and SHOULD in the same paragraph don't collapse into one rank. Their full paragraph and source anchor remain available for future atomic decomposition. The eight list items of each Appendix C profile are retained even though they contain no BCP14 markup themselves. C2's first item contains two required start modes. Source wording, including `jwks`, is retained literally; interpretation and errata mustn't be hidden inside extraction.

IDs use the RFC number and the official XML `pn` anchor, not a counter derived from how sentences happened to be split. Updating extraction logic doesn't renumber later paragraphs. A change to the pinned source still requires review; anchors aren't a promise that arbitrary future source versions are equivalent.

This does **not** prove that markup alone captures every normative implication. Cross-references, conditional behavior, negative cases, security recommendations, inherited list requirements and deployment duties need human review. Keeping the source blocks intact avoids pretending that this review is done.

## Applicability isn't evidence

Two decisions contextualize the AS discovery response. A reviewed decision has this shape, for illustration only:

```json
{
  "clause_id": "rfc9635:section-appendix.c.1-1",
  "applicability": "applicable",
  "review": "reviewed",
  "rationale": "The selected AS deployment targets C1; every listed capability remains to be evaluated.",
  "condition": "AS claims the C1 profile",
  "role": "as",
  "profile": "C1-AS"
}
```

Applicability is `unresolved`, `applicable` or `condition_false`. The latter two require `reviewed`, a nonempty rationale and condition, and an explicit role and profile. The ledger supports one contextual decision per source block, and duplicate or conflicting decisions fail. It has no completion engine across several deployments or profiles. All source blocks remain visible regardless of decisions. `condition_false` must reflect an actual RFC condition that doesn't hold in the declared context, not the fact that implementation is missing. Reviewer judgment is essential: a schema validator can't establish that a rationale is true.

Appendix C permits a functioning client subset in its stated circumstances; it doesn't give an AS the same exception. An optional protocol mechanism can have mandatory rules when selected. Biscuit being a project target is separate from whether GNAP mandates a token format. The public [support matrix](../docs/support-matrix.md) remains the product/capability inventory; this ledger doesn't replace it.

## Real execution receipts, not comments as evidence

`run-tests` uses Python unittest discovery and records every named result: `pass`, `fail`, `error`, `skipped`, `expected_failure`, `unexpected_success`. An empty suite, missing outcome, source outside the repository or duplicate case ID fails closed. A class or module setup failure that prevents full accounting yields no valid receipt. The receipt records source-module/tool hashes, Git revision and dirty-worktree flag, plus UTC Unix start/end times. It contains no raw failure output; test console output should use synthetic data only.

Future independently authored Python wire scenarios can live under `conformance/scenarios/` and use the same real runner:

```bash
python3 -B tools/conformance_ledger.py run-tests \
  --directory conformance/scenarios \
  --scope gnap-scenarios \
  --output conformance/runs/wire-scenarios.json
```

The discovery suite now uses the dedicated `discovery-tests` command below to bind mandatory capture provenance as well as actual execution. Qualified module names and receipts recording the discovery scenario source also require that binding; changing an import prefix can't turn discovery into a generic scenario. The generic runner remains an extension point for other scenarios and refuses to relabel tests outside this scenario directory as GNAP evidence. It executes trusted repository Python code; **never expose it as an arbitrary public command or upload runner**.

Each future `evidence.json` claim has a `clause_id`; a `run`, which names a JSON receipt under `conformance/runs/` or a reviewed public receipt under `conformance/receipts/`; a `case_id`; and a description of the `assertion`. The validator requires a reviewed applicable decision, the actual named case result, and unchanged recorded source hashes. It also checks that the named class/method is still declared in the recorded Python module using AST parsing, without importing or executing tests during `check`. This first adapter supports directly declared unittest methods; inherited/dynamically generated case declarations need a future adapter rather than being counted blindly. Reading a GNAP receipt also verifies that every case module resolves under `conformance/scenarios/`; changing a tooling receipt's `scope` field can't relabel its tests as GNAP evidence. The recorded hash of `tools/conformance_ledger.py` is mandatory and must match the current tool; after changing the runner, rerun the suite instead of trusting its old receipt. It refuses unknown IDs, missing receipts, tooling receipts and source-only `by: test/vector/analysis` claims. Skips and expected failures are inconclusive, never passes; a failure is never hidden by another passing observation. Even successful execution is reported only as `passing_observation_not_completion`: this source-block inventory has not yet reviewed every atomic obligation or whether an assertion is sufficient.

Receipts are **trusted local execution records, not cryptographic attestations**. An operator can edit a JSON file or write a meaningless test. Review remains necessary. This first runner hashes test modules and itself, not every dependency or deployed server; target revision, toolchains, configuration, redacted wire artifacts and dependency provenance must be added before live results support a release claim. The discovery adapter below now binds capture/configuration and helper hashes, but doesn't attest remote code. Stale, unrelated, source-only and skipped evidence mustn't become conformance claims. Only the Python unittest runner supplies receipts accepted for claims in `evidence.json`. The [local SDK adapter](#local-sdk-assertions) records six Rust tests separately. There is no adapter for nextest, JUnit or workbench runs.

## First executable group: discovery response, RFC 9635 section 9

The default command is entirely offline and uses a **synthetic** document:

```bash
python3 -B tools/conformance_ledger.py discovery-tests
```

It executes six directly declared tests in `conformance/scenarios/test_as_discovery.py`, using independent Python JSON/URI assertions, not SDK validators or the web workbench's verdict:

| Source block | Named assertions, in class `DiscoveryResponse` |
| --- | --- |
| `rfc9635:section-9-2` | `test_options_response_media_type`, `test_response_is_json_object` |
| `rfc9635:section-9-3.2.1` | `test_endpoint_required_string`, `test_endpoint_absolute_host_without_fragment`, `test_endpoint_https`, `test_endpoint_matches_exact_request` |

The endpoint block contains four BCP14 occurrences and its string type comes from field context. They aren't collapsed into a completed atomic obligation. The first block retains the client's MAY separately from the AS response MUST. Both decisions contextualize AS applicability only; the extraction's block review state and all other section 9 blocks remain unresolved. Required field checks don't assert that every optional discovery capability works.

HTTP 200 isn't among these six normative assertions. Duplicate JSON names make dependent interpretation inconclusive, as `skipped`, not an invented GNAP MUST failure. The JSON object and `Content-Type: application/json` requirements are explicit in [RFC 9635 section 9, paragraph 2](https://www.rfc-editor.org/rfc/rfc9635.html#section-9-2) (vendored XML lines 7216–7220), not inferred from a diagnostic profile. Missing Content-Type fails; repeated Content-Type metadata is ambiguous, so skipped, without asserting a separate GNAP header-cardinality MUST. URI grammar doesn't impose the web diagnostic's separate userinfo safety policy. Registry/capability lists, optional rotation metadata, capability execution, sections 9.1/9.2, transport conformance and C1/C2 completion are outside this slice; none is silently excluded from the inventory.

### Operator-only capture, explicitly opt-in

Only use a public discovery endpoint you operate or are authorized to test:

```bash
GNAP_DISCOVERY_LIVE=1 \
GNAP_DISCOVERY_ENDPOINT=https://your-owned-as.example/gnap \
python3 -B tools/conformance_ledger.py capture-discovery

python3 -B tools/conformance_ledger.py discovery-tests \
  --capture conformance/runs/discovery-capture.json
```

The collector rejects CI environments. The CI job never invokes it. It sends one credential-free OPTIONS, with no proxy or redirect following, validates TLS for the configured DNS name and connects to a pinned public IPv4 address. One subprocess owns the entire DNS/TLS/HTTP exchange and is killed and reaped at the five-second wall-clock deadline, including slow headers and chunk metadata. Socket timeouts are additional safeguards, not the total deadline. The body limit is 32 KiB. A mixed private/public DNS answer is refused. The first collector doesn't support IPv6-only targets, explicit ports, query components or IP literals: these are conservative collector limits, not GNAP exclusions. Capture data can never cause a request: only the operator's explicit environment value is eligible for network collection. No received code or command is executed.

The capture preserves the response body as exact base64-encoded bytes and its SHA-256, exact queried endpoint, effective UTC Unix capture time, status, and only Content-Type headers. Cookies, authentication headers and other headers are discarded. The **body isn't redacted**, since altered bytes would no longer be the response tested. Discovery is public metadata; the operator must review the body before publishing and mustn't publish a response containing secrets. Errors don't reflect captured values. `remote_revision` is always `unknown`: TLS and a deployment URL aren't an attestation of remote source code.

### Replay provenance and publication

Two independent fields prevent conflating evidence types:

- `capture_origin=synthetic`: an oracle fixture, refused as evidence about a server
- `capture_origin=live`: a response acquired from a server at the recorded time
- `execution_mode=capture_replay`: the six assertions ran offline against those bound bytes
- `execution_mode=live`: reserved for an acquisition during the execution interval

A replay of a live capture is **historical**, not a current network test, and `capture_replay` is the only execution mode this adapter publishes. The two-command workflow above never emits `live`, and can't acquire network data during a CI replay.

Receipts bind the capture file hash, original body hash, exact endpoint, capture time, collector configuration/hash, scenario/helper sources and ledger runner. Source or capture changes invalidate the receipt. The JSON is untrusted data. `check` imports the versioned, trusted repository capture helper to validate it; it never imports or executes code supplied by a capture or receipt. Receipts remain trusted local records, not forgery-proof cryptographic attestations. This format can't prevent a dishonest edit of every hash and provenance field.

Publication deliberately takes two commits, coordinated by the maintainer:

1. Commit the reviewed capture in `conformance/captures/` with the final sources, and no evidence claim
2. From that clean commit, replay and emit the public receipt:

   ```sh
   python3 -B tools/conformance_ledger.py discovery-tests \
     --capture conformance/captures/as-discovery.json \
     --publish --output conformance/receipts/as-discovery.json
   ```

3. Map only the executed case IDs to the two reviewed blocks in `evidence.json`, regenerate and check the report, then commit

Public receipts require a known clean source revision and matching source and capture blobs from that actual Git commit, not merely a supplied `dirty: false`. The capture's path and hash are also mandatory in `source_files`. The subsequent artifact commit can differ. The claims CI checkout fetches history so offline `git show` can verify the earlier commit. `runs/` stays ignored; `receipts/` and reviewed `captures/` are publishable and checked on a fresh clone. Don't map an ignored local run in the public evidence file. Active receipts are checked against both current source files and their recorded source commit. CI checks them offline and generates its own separate synthetic oracle receipt, without converting either into a new current network observation.

The archived [receipt](archive/receipts/gnap-delegation-discovery-2026-09-05.json) replays the [reviewed capture](captures/gnap-delegation-discovery-2026-09-05.json) from `https://gnap-delegation.cleverapps.io/gnap`, captured at UTC Unix `1788645193` on 5 September 2026. The receipt records the exact replay time and clean source commit. It is preserved byte for byte after the scenario changed; it is no longer an active evidence mapping and isn't checked against the current source tree. Its recorded sources remain available at commit `f8e7093992f6a07032ea3af9a7fc9f17f4d58afb` in Git history. A scenario, helper or runner change requires a fresh replay receipt, not a new network capture or a change to the historical capture time.

The earlier [replay receipt](archive/receipts/gnap-delegation-discovery-replay-2026-09-06.json) was produced on 6 September from the corrected scenario at clean commit `a470b42c9915130dcf086d3d7730afb71ea0c803`. It reuses the exact same capture from 5 September: no new network observation was made. It remains preserved, but its cases are no longer the active mappings in `evidence.json`.

That older body holds only the public grant endpoint, announced `httpsig` proof and `key_rotation_supported: false`. The six response assertions don't establish capability execution or the remote revision. A passing replay is only `passing_observation_not_completion`, contextualized by its capture time and endpoint; the ledger still gives no global percentage, nor certification.

The [receipt](archive/receipts/gnap-delegation-discovery-2026-09-06.json) of 6 September replays a [new live capture](captures/gnap-delegation-discovery-2026-09-06.json), acquired at UTC Unix `1788712167` after the two applications were redeployed. The body also announces the `redirect`, `user_code` and `user_code_uri` start modes. Six cases ran from clean commit `18987d2dcecb5695b8f947cae5b4aca4c24f0896` and supported the same six assertions on the same two blocks; no additional obligation was counted as completed. It is preserved byte for byte, like the earlier replay receipt, since the report generator changed on 10 November.

The active [receipt](receipts/gnap-delegation-discovery-replay-2026-11-10.json) replays that same capture of 6 September from clean commit `b4e16eaf70f36e015fe13d595a1328abf9c3d1fc`, where only the report's layout changed: no new network observation was made, and the six cases support the same six assertions on the same two blocks. See the [dated validation record](../docs/validation-2026-09-06.md) for separate HTTPS application observations and their limits. The receipt still reports `remote_revision: "unknown"`, not a remote-code attestation.

## Local SDK assertions

Run [the SDK adapter](../tools/sdk_evidence.py) from a checkout with committed SDK and evidence sources. It executes six Rust tests for repeated flags, HTTP signature parameters and continuation waits. The command prints a new path in `conformance/runs/`. Pass that path to `--verify` to check the receipt again on the same revision.

```bash
python3 -B tools/sdk_evidence.py
```

Each case links an exact test name, role, profile, precondition and assertion to the relevant sentence and keyword occurrences. The adapter checks occurrence IDs and keywords against the pinned RFC inventory. Sentence labels and roles come from a manually reviewed table. The tool does not compare them with the RFC text. A test can exercise part of a sentence or a stricter SDK rule.

The adapter compares each input file byte for byte with the recorded Git revision and copies the sources into a fresh build directory. Local edits hidden by Git index flags or line-ending conversions can prevent a run. It records the Git revision, source hashes, local environment and Rust harness output. Verification rejects stale inputs, failures, skipped cases and unexpected test names. It checks consistency only. A receipt is unsigned and anyone with write access could fabricate one.

Keep previous files unchanged when you rerun a case. These local runs leave the discovery history and [published report](REPORT.md) unchanged. They establish neither interoperability nor completion of an RFC clause.

## SDK results in CI

The [claims job](../.github/workflows/ci.yml) runs the six cases in a fresh build. It checks the export and adds the JSON to the job summary only on success. Share the JSON with a link to the run and its attempt.

Check out the recorded revision. A clone can lack the temporary pull request merge commit. Run `git fetch origin <revision>` with its SHA while available. Prefer `main` for lasting evidence. Use a fresh file each time.

```bash
result=$(mktemp) &&
  RUSTFLAGS="-D warnings" python3 -B tools/sdk_evidence.py --export > "$result" &&
  python3 -B tools/sdk_evidence.py --verify-export < "$result"
```

The export writes each target to standard error before running it, then prints the private receipt path on the same stream. On failure it names the targets and any selected tests the harness marked `FAILED`. If Cargo fails without test output, check the build and downloads.

The export suppresses Cargo diagnostics and keeps harness output private because they can contain sensitive data. CI discards the receipt with the runner. For details, rerun locally without `--export`. Both examples treat compiler warnings as errors, as CI does. Your Rust version may differ from the runner's.

```bash
RUSTFLAGS="-D warnings" python3 -B tools/sdk_evidence.py
```

Cargo prints build and download errors to the terminal. The receipt records the exit code and test output for each target.

To check a CI result offline, copy the JSON from the summary into a UTF-8 file. Preserve the indentation and LF line endings, including the final newline. Pass `--github-run` with the run ID and attempt from GitHub, for example `--github-run 125/2`. Without it, `--verify-export` expects a local result.

The `sdk-observations-v1` format records the origin, Git revision, reviewed cases and their outcomes. Its `sources_sha256` hashes the adapter's sorted JSON map of repository paths to SHA-256 digests, including the runner, lockfile and pinned RFC sources. The verifier regenerates the expected bytes from the checkout and rejects any difference. It doesn't execute Rust tests or authenticate the run. To replay, run `--export` again and compare the results, allowing for the different origin.

These observations belong outside `receipts/` and `evidence.json`. They leave the discovery report unchanged.

## Next steps

Review source blocks into atomic obligations with conditions and preserved links; add named independent positive/negative wire scenarios and their executed receipts; then connect workbench reports. Complete C1/C2, RFC9767 behavior, security reviews and deployment evidence remain substantive work, not accounting checkboxes. There is intentionally no overall percentage or certificate badge.
