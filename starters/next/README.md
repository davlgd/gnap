# Continue a grant and select a live token

After your first signed read, try a grant that needs the owner's consent. You also exercise two cases where the client must decide whether to send another request. All three exercises run in memory with a fresh signing key, synthetic data and simulated time.

## Run the example

With Rust 1.95 or later, start in a directory outside an existing workspace. The manifest selects the published `gnap` client and server at 0.18.0.

```bash
cargo new --bin gnap-starter-next
cd gnap-starter-next
```

Replace [Cargo.toml](Cargo.toml) and [src/main.rs](src/main.rs) with the linked files. Copy [consent.rs](src/consent.rs), [continuation.rs](src/continuation.rs) and [labels.rs](src/labels.rs) into `src/`. If you already have this directory in a checkout, run the following command here.

```bash
cargo run --quiet
```

You should see these seven lines.

```text
SDK client | two pending grants | crossed callback refused
SDK AS | first approved | second user_denied, no continuation
Script | pending, then too_fast | 2 requests after 4 s from receipt
Script | approved with replacement | 3 requests after 5 s
Script | lost reply | outcome unknown, 3 requests, no retry
Script | reversed labels | signed files GET, no GET after expiry
Script | files omitted | no GET despite a live reports token
```

## Bind the decision to one grant

[The consent exercise](src/consent.rs) sends two signed requests with the same client key to the SDK authorization server (AS). Both return `Step::Pending`. The simulated owner approves one request and refuses the other. The policy stores these choices by grant ID and reads the matching choice in `EvaluationContext::AfterInteraction`.

The client rejects a callback for the other grant. After `accept_redirect` validates the matching callback, each session waits before continuing. One receives `Step::Approved`. The other receives a terminal `ClientError::Server` with `user_denied`. In a browser application, authenticate the owner and bind the callback route to the right browser session.

## Wait from receipt

[The continuation exercise](src/continuation.rs) scripts the AS replies. The first offer allows immediate polling. The next reply arrives three seconds later with `too_fast` and a new continuation. Handle `Step::Recoverable` by keeping the same session. It adopts both the replacement URI and its credential.

Use `with_continuation_clock` with a monotonic clock. Four seconds after receipt, the client refuses a poll locally, even though seven seconds have passed since sending. At five seconds the client sends the third request. A separate run loses that reply. A `ClientError::Transport` leaves the outcome unknown. The AS may already have acted, so the example stops without retrying.

## Choose a token by label

[The token exercise](src/labels.rs) scripts replies in reverse order with different lifetimes. The SDK AS issues a batch in request order with a common lifetime. The client looks up `files` among `usable_tokens(now)` and passes the same label to `signer_for`. It signs and locally verifies the GET. The scripted receiver checks the destination and credential.

After expiry the session still holds two tokens, so `signer_for(None)` is ambiguous. With a partial approval, it could select the sole remaining `reports` token. Neither case permits a files request. Read [the client session rules](../../docs/multiple-access-tokens.md#client-session-rules) for the distinction between labels, rights and audiences.

One extra scripted reply binds `reports` to an explicit key reference. The client needs an application adapter to resolve that reference. Only `files` can use this session's signer. This check catches a client that selects the right token but asks for its sibling's signer. The SDK AS uses the requesting key for the whole batch.
