use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, Step};
use gnap_crypto::ps256::Ps256Signer;
use gnap_types::message::GrantRequest;
use std::num::NonZeroU64;

struct Canned;

impl HttpTransport for Canned {
    type Error = std::convert::Infallible;

    fn send(&self, _request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        Ok(HttpResponse {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: br#"{"access_token":{"value":"OS9M2PMHKUR64TB8","access":["read"]}}"#.to_vec(),
        })
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let signer = Ps256Signer::generate(2048, "my-key")?;
    let mut session = Session::new(&Canned, &signer, "https://as.example/gnap")
        .with_finish_timeout(NonZeroU64::new(300).unwrap());

    let request: GrantRequest =
        serde_json::from_str(r#"{"client":"my-client","access_token":{"access":["read"]}}"#)?;

    let step = session.start(&request, 1_700_000_000)?;
    assert!(matches!(step, Step::Approved(_)));
    Ok(())
}
