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

Before starting each comparison, the runner prints its name to standard error. Each replay has 570 seconds for the build and the exchange. On Unix the runner stops the comparison's process group at the deadline, records a failure and continues with the remaining comparisons. The Files supervisor has its own nine-minute deadline.

A peer disagreement can make the driver exit with a nonzero status. The matrix records this as `failed`, just as it does for a build error or a missed deadline. Read standard error for the cause. The status `mismatch` means that the driver exited with zero but printed an unexpected transcript.

A missing tool or an operating system error during the run gives `unavailable`. The report format reserves `unsupported` for an explicitly excluded capability. A direction without a report is `missing`. Only `passed` contributes checks. Each status applies to every direction in that comparison.

Removing a direction invalidates the matrix even if its reverse passed. A successful local run leaves the comparisons in `unverified` open. See [optional mechanisms](optional-profiles.md) for the capabilities the examples omit.

## Third-party coverage

We considered [SUNET Auth Server](https://github.com/SUNET/sunet-auth-server/blob/f5ced9adde1de68af06b08f454bc61e2173c1875/README.md) as a separate AS. Its documented flow issues JWT access tokens. Our C.1 and C.2 peers request identity alone with pinned assertions. We have no agreed fixture for this combination or authorized endpoint for a live exchange. We reviewed the documentation only.

The Rust client needs a separate C.2 AS. Rust Files needs an independent AS for registration, introspection and derivation. No third-party verifier has checked our Biscuit file policy or JOSE rotation fixtures. These gaps limit any claim of interoperability beyond the project.

To try a separate C.1 AS, use the [pipe contract](../crates/gnap-client/examples/c1_peer.mjs) with the [Rust driver](../crates/gnap-client/examples/c1_peer.rs). The driver starts the bundled Node.js script. Point a copy of the driver at your adapter. Have the adapter send two PEM issuer public keys in SPKI format as a JSON array on the first line. Answer each subsequent JSON line with one line. The driver sends the initial request, simulated decision and continuation in order.

Run the adapter and AS on the driver's virtual clock in Unix seconds. The driver signs the grant at 1000, accepts the callback at 1005 and continues at 1010. Set `auth_time` to 1005, `iat` to 1010 and `exp` to 1070 on the ID Token. The driver accepts the assertion at 1069 and checks expiry at 1070 with no clock skew.

The decision selects the issuer by index. Use `https://one.example` for `issuer` 0 and `https://two.example` for 1. Set `iss` to that URL and sign with the corresponding PS256 key. Set both `sub` and the opaque subject identifier to the decision's `owner`.

Follow the [project conventions](subject-assertions.md#verify-from-a-client-session) for `aud` and `nonce`. Use the SHA-256 JWK thumbprint of the client's proof key as the audience and the client's `interact.finish.nonce` as the nonce.

For `wrong-audience`, substitute the first client's thumbprint. For `wrong-nonce`, substitute a different nonce. Change only that claim before signing. For `deny`, return HTTP 400 with `user_denied` on continuation and omit the subject.

After the seventh case, the driver closes the adapter's standard input and waits for it to exit. Have the adapter stop its services and exit with status zero on end of input. The driver prints the final summary only after a successful exit.

Keep the method, URL, headers and body bytes unchanged. Return the redirect URI for the decision and a status and JSON body for each POST. Preserve the seven cases and their expected outcomes. Record the external revision and owner separately. Follow the [fixture sharing rules](verification.md#record-a-peer-comparison) before sharing any inputs or results.
