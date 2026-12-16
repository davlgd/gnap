# Compare GNAP implementations

Run the [matrix](../tools/peer_matrix.py) on a committed checkout with the [verification tools](verification.md#applications). Use Python 3.11 or later, the Node.js version in [mise.toml](../mise.toml), OpenSSL 3 or later and the Rust toolchain for the applications. Keep the report outside the repository. The command starts temporary local processes and needs permission to listen on loopback.

```bash
report=$(mktemp)
python3 -B tools/peer_matrix.py > "$report"
python3 -B tools/peer_matrix.py --verify < "$report"
```

Check both exit codes. CI prints the report when the runner produces one, even if a comparison fails. Verification checks consistency with the checkout and tool versions. It cannot authenticate execution. The `revision` field identifies the checkout. On a pull request, check the tested merge revision before comparing it with your branch. Each [peer record](verification.md#record-a-peer-comparison) includes the command, role owners and revisions, environment, policy and synthetic inputs.

## What each direction checks

This project maintains every implementation in the table. Node.js peers use independent implementations with built-in cryptography. The Rust roles share the SDK. A passing row means that all its listed checks agreed in this run.

| Sender or client | Receiver or service | Observations |
| --- | --- | --- |
| Rust client | Node.js AS | [Seven C.1 exchanges](verification.md#local-web-redirection-peer) across two owners and two issuers |
| Node.js client | Rust AS | [C.1 approval and denial](web-redirection.md#check-the-rust-as-with-a-nodejs-client) with pinned identity |
| Rust AS | Node.js push receiver | [Four C.2 outcomes](secondary-device-interaction.md#check-a-separate-push-receiver) over pipes, without polling |
| Node.js Files | Rust AS, client and Metadata | [Eight stages](resource-server-sdk.md#compare-files-with-the-node-peer) from discovery to a downstream read |
| Node.js signer | Rust verifier | [Six combinations](jose-interop.md#nodejs-signs-and-rust-verifies) with grant and rotation |
| Rust signer | Node.js verifier | [Six combinations](jose-interop.md#rust-signs-and-nodejs-verifies) with ordinary and linked proofs |
| Rust client | Rust file service | [Two HTTP process tests](support-matrix.md#biscuit-file-decisions) for rights, retirement and outage |

The Biscuit tests use the SDK client directly and exercise the client application's HTTP routes. The runner starts the Biscuit adapter with its own Python interpreter. The report records the Python version and uses `python3` in the command to keep local paths out of the report.

Before starting each comparison, the runner prints its name to standard error. Each replay has 570 seconds for the build and the exchange. On Unix the runner stops the comparison's process group at the deadline, records a failure and continues with the remaining comparisons. The Files supervisor has its own nine-minute deadline.

A peer disagreement can make the driver exit with a nonzero status. The matrix records this as `failed`, just as it does for a build error or a missed deadline. Read standard error for the cause. The status `mismatch` means that the driver exited with zero but printed an unexpected transcript.

A missing tool or an operating system error during the run gives `unavailable`. The report format reserves `unsupported` for an explicitly excluded capability. A direction without a report is `missing`. Only `passed` contributes checks. Each status applies to every direction in that comparison.

Removing a direction invalidates the matrix even if its reverse passed. A successful local run leaves the comparisons in `unverified` open. See [optional mechanisms](optional-profiles.md) for the capabilities the examples omit.

## Third-party coverage

We considered [SUNET Auth Server](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/README.md) as a separate AS. Its documented flow issues JWT access tokens. Our C.1 and C.2 peers request identity alone with pinned assertions. We have no agreed fixture for this combination or authorized endpoint for a live exchange. We reviewed the documentation only.

The Rust client needs a separate C.2 AS. Rust Files needs an independent AS for registration, introspection and derivation. No third-party verifier has checked our Biscuit file policy or JOSE rotation fixtures. These gaps limit any claim of interoperability beyond the project.

Run the [comparison controls](peer-controls.md) for a Rust C.2 client, Rust Files, JOSE rotation and Biscuit policy. Each profile has a fixed recipe and a separate list of observations.

### Check an independent comparison offline

Keep the local matrix intact. Use a separate [comparison](../tools/independent_peers.py) for one direction and one profile. A different language, a separate implementation or a fixture from another repository tells you nothing about who maintains the software.

The verifier rejects an independent peer that shares the project owner, the checkout revision or a known implementation name. It compares the final path component without regard to case. A renamed fork under another owner at a different revision can pass these checks. Review the source and its history to establish who maintains the implementation.

Try the [synthetic example](../tools/tests/test_independent_peers.py) locally. The tests use a fictional peer and a simulated matrix. They reject ambiguous roles, unpinned adapters, changes to the agreed direction and missing local comparisons. They run without starting an adapter or contacting a service.

```bash
python3 -B -m unittest tools.tests.test_independent_peers -v
```

For an actual comparison, agree on the following JSON records before running the adapter. Keep the files outside the checkout. The local `gnap-peer/1` record identifies this project as `davlgd/gnap`. A comparison plan uses just the owner segment, `davlgd` for `github.com/davlgd/gnap`.

1. Write a `gnap-peer-plan/1` with a `run` object and an `expected` map from case names to exact observations.
2. In `run`, list the two roles in `direction` from sender to receiver. Use distinct lowercase ASCII names as keys in `roles`. Start with a letter and use only letters, digits and hyphens.
3. Give each role its `implementation`, `owner`, lowercase `repository` (`host/owner/project`) and full Git `revision`. Set `owner` to the middle segment of `repository`. Use a [local role and implementation](../tools/peer_evidence.py) at the checkout revision for one end.
4. Specify the agreed `profile`, an `environment` map of platform and tool versions, and `commands` as ordered argument lists.
5. For the `fixture`, set `kind` to `synthetic`. Record the file's `origin`, full Git `revision`, `license` and lowercase `sha256`. Keep the notice and redistribution terms with it.

Include `os`, `adapter_repository` and `adapter_revision` in the environment. Use the same lowercase `host/owner/project` form for the adapter as for the peers. Check that the revision exists in that repository and that the commands use its code. The offline verifier checks the recorded values without fetching the sources.

Use full, nonzero Git object IDs with 40 or 64 lowercase hexadecimal digits for all revisions. Review the plan separately and retain its exact SHA-256 digest in a trusted review record. Use that digest for verification. A digest supplied by the adapter would allow the adapter to choose its own criteria.

Check out the reviewed sources. Run the agreed adapter locally over pipes with the synthetic file and ephemeral keys. For C.1, follow the [pipe contract below](#connect-a-separate-c1-authorization-server). Have the adapter write a `gnap-peer-comparison/1` with the lowercase `plan_sha256`, the actual `run` details and an `outcomes` map keyed by case. Record observations independently of the expected values.

Give each case a `status` of `observed` for an exact match or `mismatched` for a different result. Put the measured string in `actual`. Use `missing` for absent evidence, `unavailable` for a runner you couldn't use and `unsupported` for an excluded capability. Those three take a null `actual`. Set `difference` to null for matches and explain every other status. An omitted case counts as missing.

Run the local matrix above on the same checkout. To verify its report, use the same OS, architecture and versions of Python, Node.js, Rust, Cargo and OpenSSL. With the report in `$report` and the approved digest in `$pin`, check the comparison from the repository root. The `--sha256` option accepts uppercase or lowercase hexadecimal digits.

```bash
python3 -B tools/independent_peers.py --matrix "$report" --sha256 "$pin" \
  --plan "$plan" --fixture "$fixture" < "$comparison"
```

The verifier checks both records and the fixture bytes. It never runs recorded commands. Exit 0 requires a complete local matrix and agreement on every planned case. Exit 1 indicates an incomplete matrix or a case without agreement. Exit 2 indicates invalid inputs or a failed check of the checkout. The records cannot authenticate ownership or execution. They leave every local `unverified` entry intact.

Share only approved synthetic inputs, public revisions, sanitized commands, tool versions and redacted observations. Exclude credentials, keys, user data and raw exchanges. Obtain [authorization for the endpoint, operations and data](verification.md#record-a-peer-comparison) before any external exchange.

## Connect a separate C.1 authorization server

Use the [pipe contract](../crates/gnap-client/examples/c1_peer.mjs) with the [Rust driver](../crates/gnap-client/examples/c1_peer.rs). The driver starts the bundled Node.js script. Point a copy of the driver at your adapter. On the first line, have the adapter send a JSON array with two distinct RSA public keys in SPKI PEM format, one per issuer. Use 2048 to 4096 bits per key. Answer each subsequent JSON line with one line.

### Exchange messages

Keep the method, URL, headers and body bytes unchanged. Return each POST response as a JSON object with a numeric `status` and a JSON object in `body`.

Run the adapter and AS on the driver's virtual clock in Unix seconds. The driver repeats these steps for each of the seven cases.

1. At 1000 the driver sends a grant request to `https://as.example/tx`. Return a pending grant with a redirect, a finish nonce and a continuation URI and token. Omit the subject and resource tokens. Keep `continue.wait` at 10 seconds or less. The default is 5. If present, `interact.expires_in` must exceed 5 seconds.
2. The driver sends the redirect, owner, issuer index and decision. Return the callback URI as a JSON string. Use `https://client.example/finish` with `hash` and `interact_ref`. The client checks the SHA-256 interaction hash at 1005. At that point an interaction lifetime of 5 seconds has already expired.
3. At 1010 the driver sends the continuation. A longer wait than 10 seconds would prevent this step. On approval, return one opaque identifier and one ID Token. On denial, return HTTP 400 with `user_denied` and omit the subject.

For the interaction hash, join the client nonce, server nonce, interaction reference and grant request URL in that order. Use one LF between values and no trailing LF. Encode the SHA-256 digest as unpadded base64url.

### Issue the ID Token

The decision selects the issuer by index. Use `https://one.example` for `issuer` 0 and `https://two.example` for 1. Set `iss` to that URL and sign with the corresponding PS256 key. Use the [verification profile](subject-assertions.md#verification-profile) and omit `kid` from the ID Token header. The driver pins keys without an ID and rejects an assertion that names one.

Set both `sub` and the opaque subject identifier to the decision's `owner`. Follow the [project conventions](subject-assertions.md#verify-from-a-client-session) for `aud` and `nonce`. Use the SHA-256 JWK thumbprint of the client's proof key as the audience and the client's `interact.finish.nonce` as the nonce.

Set `auth_time` to 1005, `iat` to 1010 and `exp` to 1070. The driver accepts the assertion at 1069 and checks expiry at 1070 with no clock skew.

For `wrong-audience`, substitute the first client's thumbprint. For `wrong-nonce`, substitute a different nonce. Change only that claim before signing.

### Finish the run

After the seventh case, the driver closes the adapter's standard input and waits for it to exit. Have the adapter stop its services and exit with status zero on end of input. The driver prints the final summary only after a successful exit.

Preserve the seven cases and their expected outcomes. Record the external revision and owner separately. Follow the [fixture sharing rules](verification.md#record-a-peer-comparison) before sharing any inputs or results.
