// Compiled in a copy of the starter's tests, alongside the guide's RS function.
// Only the second response has a synthetic subject supplied by the test.
#[test]
fn guide_helper_requires_an_agreed_subject() -> Result<(), Error> {
    let client = Ed25519Signer::generate("reader")?;
    let files = Files::new()?;
    let link = Local::new(Permit(READ), &files.signer)?;
    let value = grant(&link, &client, READ)?;
    let remember = |nonce: &str, now: u64| files.nonces.remember_nonce(nonce, now);
    for add_subject in [false, true] {
        let probe = Probe {
            link: &link,
            discovery: Cell::new(None),
            introspection: Cell::new(None),
            expiry: Cell::new(None),
            add_subject,
        };
        let request = sign_request(HttpRequest::new("GET", FILE), &client, Some(&value), NOW)?;
        let result = guide::authorize_read(&request, &probe, &files.signer, &remember, || NOW);
        assert_eq!(probe.discovery.get(), Some(200));
        assert_eq!(probe.introspection.get(), Some(200));
        assert_eq!(probe.expiry.get(), Some(NOW + LIFETIME));
        if add_subject {
            assert_eq!(result, Ok(Vec::new()));
        } else {
            assert_eq!(result, Err(AuthorizationError::Denied));
        }
    }
    Ok(())
}
