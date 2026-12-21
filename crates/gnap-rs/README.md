# gnap-rs

Check opaque GNAP access tokens on a resource server. `gnap-rs` asks a trusted authorization server about the token through authenticated introspection ([RFC 9767](https://www.rfc-editor.org/rfc/rfc9767.html#section-3.3)), then verifies the client's proof on the actual resource request. It needs neither an authorization-server store nor a particular HTTP framework.

[Authorize a read and refuse a write](https://github.com/davlgd/gnap/blob/main/starters/read/README.md#run-your-first-read) in a new Cargo project with all three GNAP roles.

Add it with `cargo add gnap-rs`. Its [API documentation](https://docs.rs/gnap-rs) is on docs.rs.

## Integrate a resource endpoint

1. Configure `TrustedAs::new` with the exact HTTPS grant and introspection endpoints your deployment approves
2. Supply the resource server's identity and signer, an `HttpTransport`, and a replay `NonceMemory`
3. Choose an `AudiencePolicy`, and write an `AccessPolicy` for the rights your resource needs
4. Call `Authorizer::authorize` with the original request, and perform the operation only on the `Authorized` content it returns

The resource server's signer authenticates the introspection request, while the client's key comes from the authorization server's answer: a valid request signature alone doesn't establish the token's rights or audience. A successful request makes a discovery and an introspection exchange. The library caches no positive result. The [API helper](https://docs.rs/gnap-rs/#protecting-a-resource) returns authenticated request bytes. For a GET without a body, the application still has to load the document after authorization.

## Responsibilities and limits

Your transport authenticates HTTPS, keeps the signed bytes intact, refuses redirects and unapproved destinations, and bounds buffering and time. Your replay memory reserves nonces atomically, and must be shared or durable when you run replicas or need restart recovery.

The [policy checks](https://github.com/davlgd/gnap/blob/main/starters/read/README.md#check-the-policy-choices) compare a read right with a policy that also requires a subject. Use the latter only if your issuer agrees to provide `sub`. See the [profile limits](https://github.com/davlgd/gnap/blob/main/docs/resource-server-sdk.md#profile-limits) for required dates, supported keys and optional JOSE proofs.

## Verification

The tests script the authorization server's responses, without `gnap-as`, and cover trust substitution, the separation of proof and key, replay, clocks, audiences, policy refusals, and unusable responses. The delegation lab uses this crate over real HTTP, which is separate evidence, not a certification of independent implementations.

Run the tests from the repository root or the unpacked `gnap-rs` package.

```bash
cargo test -p gnap-rs --locked
```

Part of [gnap](https://github.com/davlgd/gnap). Rust 1.95 or newer; Apache-2.0.
