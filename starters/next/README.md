# Continue a grant and select a live token

After your first signed read, try a grant that needs the owner's consent. You also exercise two cases where the client must decide whether to send another request. All three exercises run in memory with a fresh signing key, synthetic data and simulated time.

## Run the example

Use Rust 1.95 or later. Cargo uses `gnap` 0.24.0 from crates.io with the `client` and `server` features.

If you have the repository locally and only want to run the example, open a terminal in `starters/next` and [skip the setup](#run-and-check-the-output).

### Make a copy to edit

If you plan to change the example or don't have a local checkout, start outside `first-read` and any other Cargo workspace.

```bash
cargo new --bin gnap-starter-next
cd gnap-starter-next
```

Replace [Cargo.toml](Cargo.toml) and [src/main.rs](src/main.rs) with the linked files. Copy [consent.rs](src/consent.rs), [continuation.rs](src/continuation.rs) and [labels.rs](src/labels.rs) into `src/`.

### Run and check the output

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

In [this exercise](src/continuation.rs), the first offer sets `wait` to zero. The client polls immediately. Three seconds later the scripted AS replies with `too_fast` and a new continuation.

On `Step::Recoverable`, keep the same session. It adopts the replacement URI and credential.

Install a monotonic clock with `with_continuation_clock`. The client sends the request at 0 seconds and receives the new five-second wait at 3 seconds. Keep Unix time for signing and checking token lifetimes.

At 7 seconds, `session.continuation_wait_remaining()?` reports one second left. The client refuses an early poll locally. At 8 seconds the wait reaches zero. The next reply approves the grant without a new offer, so the method returns `None`.

A separate run loses the last reply. After `ClientError::Transport`, the wait still reads zero because the last known delay has elapsed. Stop without retrying. The AS may already have processed the request.

To see the SDK server return `too_fast`, [run a grant](../../docs/getting-started.md#run-a-grant). That example advances the two clocks independently and shows which request reaches the server.

## Choose a token by label

[The token exercise](src/labels.rs) returns the two tokens in reverse order. The files token expires a second before the reports token. The SDK AS issues a batch in request order with a common lifetime.

Use `session.usable_token(Some("files"), now)` to select the files token. Check its rights and pass its label to `signer_for`. The client signs and locally verifies the GET. The scripted receiver checks the destination and credential.

After one token expires the session still holds two tokens. Neither `usable_token(None, now)` nor `signer_for(None)` can pick one. A partial approval can leave only the `reports` token.

In both cases the client skips the files request. With only `reports` in the session, implicit selection would return that token. See [the client session rules](../../docs/multiple-access-tokens.md#client-session-rules) for details.

One extra scripted reply binds `reports` to an explicit key reference. The client needs an application adapter to resolve that reference. Only `files` can use this session's signer. This check catches a client that selects the right token but asks for its sibling's signer. The SDK AS uses the requesting key for the whole batch.

To try partial approval with the SDK AS, [add a second right to your first read](../../docs/multiple-access-tokens.md#add-a-second-right-to-your-first-read). Use the first project's manifest for that exercise. This one enables only the client and the AS.
