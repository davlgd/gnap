# Read Rust file tokens with Eclipse Biscuit Go

Use `gnap-biscuit-bytes/1` to check a Rust parent token and its two restricted children with [Eclipse Biscuit Go v2.2.2](https://github.com/eclipse-biscuit/biscuit-go/tree/8c959b915620ec55e672fdf90bd769c874e70257). The receiver decodes and verifies all three values and evaluates seven reads. Three other operations need a resource server.

## Prepare the comparison

Use Unix pipes, Python 3.11 or later, Rust 1.98 and Go 1.23 or later. Follow the [preparation steps](upstream-comparisons.md#prepare-the-tools) for the Biscuit application and Go module. Skip the SUNET setup. Keep the Go module cache, including the release metadata that identifies the upstream commit.

Run the [adapter tests](../tools/tests/test_biscuit_bytes.py) and the [Go tests](../tools/interop/upstream/biscuit/cmd/bytes/main_test.go) from the repository root. You can run the Python tests without Go or Rust.

```bash
python3 -B -m unittest -v tools.tests.test_biscuit_bytes
GOWORK=off GOPROXY=off GOTOOLCHAIN=local \
  go -C tools/interop/upstream/biscuit test -mod=readonly -count=1 -v ./...
```

Expect six Python tests and nine Go tests to pass. Use `tools/compare_directions.py` with `gnap-biscuit-bytes/1` to review the plan, run the exchange and verify the report. Omit both `--source` and `--python`.

The [adapter](../tools/biscuit_bytes.py) checks the Rust lockfile, both Go dependency graphs, module checksums, upstream revision and [Apache-2.0 license](https://github.com/eclipse-biscuit/biscuit-go/blob/8c959b915620ec55e672fdf90bd769c874e70257/LICENSE). It first requires all seven decisions in the [file policy control](upstream-comparisons.md#file-policy) to match. In that control, each library issues its own tokens.

## Compare the original values

The [Rust example](../apps/biscuit-files/examples/bytes_peer.rs) uses `gnap-biscuit` with `biscuit-auth` 7.0.0 to issue the parent and restrict both children. The plan names this library in `token_source`. The `local_control` field identifies `gnap-client`, which signs seven local reads.

The adapter sends only the recipe, public verification key and three original tokens through a private pipe. The Go receiver never sees the signed HTTP requests.

Keep tokens and keys in memory. Save only the plan, public recipe and report. The adapter limits each decoded token to 16 KiB, the exchange to 72 KiB per frame and the Go report to 4 KiB.

The [Go receiver](../tools/interop/upstream/biscuit/cmd/bytes/main.go) decodes with `Unmarshal` and verifies with `AuthorizerFor` using root key ID 1. It checks the common parent and counts the restrictions. Go evaluates resource and time checks against the signed profile, issuer, audience, lifetime and rights.

| Token | Time in Unix seconds | Expected reads |
| --- | --- | --- |
| Parent | 1700000000 | Allow notes and photo |
| Notes with a shorter deadline | 1700000000 | Allow notes and refuse the photo |
| Same child | 1700000119 | Allow notes |
| Same child | 1700000120 | Refuse notes at the exclusive deadline |
| Notes without a shorter deadline | 1700000120 | Allow notes. The original expiry is 1700000300 |

Expect 13 observations. Go decodes three tokens, verifies each one and decides seven reads. If decoding fails, Go skips verification and reads for that token. If verification fails, Go skips its reads. Check each refusal reason as well as the decision.

## Read the limits

The report marks proof of possession, parent retirement and live status as `unsupported`. Expect exit status 1 even when all 13 observations match. The next step needs a file server that checks signed reads before and after parent retirement.

One [Go-only control](../tools/interop/upstream/biscuit/cmd/bytes/main_test.go) also checks what happens when Go appends a restriction itself. In v2.2.2, [`Append`](https://github.com/eclipse-biscuit/biscuit-go/blob/8c959b915620ec55e672fdf90bd769c874e70257/biscuit.go#L222-L227) leaves out the optional root key ID. The receiver decodes those children but cannot select their key by ID. Both Rust children retain the ID.

## Compare the two Go releases

The commands above use v2.2.2 only. We kept the adapter, plan and reports for the two releases outside this repository. You cannot replay the comparison below from this checkout.

We compared v2.2.2 and [v2.2.3](https://github.com/eclipse-biscuit/biscuit-go/tree/d7eaa59abbf5993d9824aacf0c5818ebf8eca905) locally with Go 1.27.5 and the [Rust SDK 0e71ecd2](https://github.com/davlgd/gnap/tree/0e71ecd20cabbb5fbbadaf7bcf346f97a6b09587) on Rust 1.98.0.

Each Go release issued its own parent and appended two restrictions to separate copies. We first asked the receiver to select a key by ID, with no default key. Then we supplied the known key directly as a control.

| On values issued by Go | v2.2.2 | v2.2.3 |
| --- | --- | --- |
| Root key ID after decoding | Parent only | Parent and both children |
| Values verified by ID | 1 of 3 | 3 of 3 |
| Reads evaluated after selection by ID | 2 of 7 | 7 of 7 |
| Reads evaluated with the known key | 7 of 7 | 7 of 7 |

In v2.2.2 the receiver could not select the key for either child. Five reads never reached the policy. In v2.2.3 [`Append`](https://github.com/eclipse-biscuit/biscuit-go/blob/d7eaa59abbf5993d9824aacf0c5818ebf8eca905/biscuit.go#L222-L228) preserves the ID and the receiver evaluates all seven reads.

One Rust issuer then supplied identical bytes to both Go readers. Each decoded and verified all three values. For the child with the shorter deadline, both readers refused the photo at the start and the notes at the deadline. Each allowed the other five reads.

The version difference affected Go issuance in this trial. We did not test Go issuance to a Rust reader or a complete GNAP exchange.
