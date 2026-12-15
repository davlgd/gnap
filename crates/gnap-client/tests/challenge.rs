//! RS-first discovery (RFC 9635 §9.1) using the HTTP authentication grammar.

use gnap_client::{
    ClientError, HttpResponse,
    challenge::{MAX_CHALLENGE_BYTES, ResourceChallenge},
};

const RS: &str = "https://rs.example/files/@a;v=1?raw=%2F&part=1,2";
const AS: &str = "https://as.example/tx?tenant=@test";

fn challenge(value: &str) -> HttpResponse {
    HttpResponse {
        status: 401,
        headers: vec![("WWW-Authenticate".into(), value.into())],
        body: Vec::new(),
    }
}

fn parse(field: &str) -> Result<ResourceChallenge, ClientError> {
    ResourceChallenge::parse(&challenge(field), RS, AS)
}

#[test]
fn the_bare_challenge_and_every_subset_keep_the_trusted_destination() {
    for as_uri in [false, true] {
        for referrer in [false, true] {
            for access in [false, true] {
                let mut params = Vec::new();
                if as_uri {
                    params.push(format!("As_URI=\"{AS}\""));
                }
                if referrer {
                    params.push(format!("Referrer=\"{RS}\""));
                }
                if access {
                    params.push("ACCESS=opaque%2Fref".into());
                }
                let field = format!("gNaP {}", params.join(", "));
                let result = parse(field.trim_end()).unwrap();
                assert_eq!(result.grant_endpoint(), AS);
                assert_eq!(result.referrer(), referrer.then_some(RS));
                assert_eq!(result.access(), access.then_some("opaque%2Fref"));
            }
        }
    }
}

#[test]
fn quoted_values_keep_delimiters_and_decode_http_escapes_once() {
    let field = format!(
        " , GNAP  access \t=\t\" one,as_uri=two;\\\"three\\\\%2F \", ,referrer=\"{RS}\",\t"
    );
    let result = parse(&field).unwrap();
    assert_eq!(result.access(), Some(" one,as_uri=two;\"three\\%2F "));
    assert_eq!(result.referrer(), Some(RS));
    assert_eq!(result.grant_endpoint(), AS);
    let token = "!#$%&'*+-.^_`|~Az09";
    assert_eq!(
        parse(&format!("GNAP access={token}")).unwrap().access(),
        Some(token)
    );
}

#[test]
fn both_configured_uris_are_checked_even_without_parameters() {
    let bare = challenge("GNAP");
    for invalid in [
        "http://localhost/files",
        "https://user@rs.example/files",
        "https://rs.example/files#fragment",
        "https:///files",
        "https://rs.example/%zz",
    ] {
        for (resource, grant) in [(invalid, AS), (RS, invalid)] {
            let error = ResourceChallenge::parse(&bare, resource, grant).unwrap_err();
            assert!(matches!(error, ClientError::Usage(_)), "{error}");
        }
    }
}

#[test]
fn neither_another_endpoint_nor_an_equivalent_spelling_can_redirect_a_grant() {
    for alternative in [
        "https://other.example/tx?tenant=@test",
        "https://AS.example/tx?tenant=@test",
        "https://as.example:443/tx?tenant=@test",
        "https://as.example/tx",
    ] {
        let field = format!("GNAP access=a, as_uri=\"{alternative}\", referrer=\"{RS}\"");
        let error = parse(&field).unwrap_err();
        assert!(matches!(error, ClientError::Parse(msg) if msg.contains("grant endpoint")));
    }
}

#[test]
fn referrer_matches_the_exact_resource_including_path_and_query() {
    for alternative in [
        RS.replace("rs.example", "other.example"),
        RS.replace("rs.example", "RS.example"),
        RS.replace("%2F", "%2f"),
        RS.replace("%2F", "/"),
        RS.replace("/files/", "/"),
        "https://rs.example".into(),
    ] {
        let field = format!("GNAP access=a, as_uri=\"{AS}\", referrer=\"{alternative}\"");
        let error = parse(&field).unwrap_err();
        assert!(matches!(error, ClientError::Parse(msg) if msg.contains("referrer")));
    }
}

#[test]
fn only_one_field_on_a_401_can_supply_the_challenge() {
    for status in [200, 302, 403, 407, 500] {
        let mut response = challenge("GNAP");
        response.status = status;
        assert!(ResourceChallenge::parse(&response, RS, AS).is_err());
    }
    let mut response = challenge("GNAP");
    response.headers.clear();
    assert!(ResourceChallenge::parse(&response, RS, AS).is_err());
    response
        .headers
        .push(("wWw-aUthEnticate".into(), "GNAP".into()));
    assert!(ResourceChallenge::parse(&response, RS, AS).is_ok());
    response
        .headers
        .push(("WWW-Authenticate".into(), "GNAP access=b".into()));
    assert!(ResourceChallenge::parse(&response, RS, AS).is_err());
}

#[test]
fn duplicate_names_are_refused_even_when_the_values_agree() {
    for field in [
        "GNAP Access=a, access=a".into(),
        format!("GNAP As_URI=\"{AS}\", as_uri=\"{AS}\""),
        format!("GNAP referrer=\"{RS}\", REFERRER=\"{RS}\""),
    ] {
        assert!(parse(&field).is_err(), "{field}");
    }
}

#[test]
fn malformed_or_ambiguous_challenges_never_fall_back_to_a_bare_challenge() {
    for field in [
        "",
        "Basic",
        "GNAP2",
        "GNAP, GNAP",
        "GNAP access=a, GNAP access=b",
        "Basic realm=\"test\", GNAP",
        "GNAP, Bearer",
        "GNAP access=a, Basic realm=\"x\"",
        "GNAP as_uri=https://as.example/tx;access=r;referrer=https://rs.example",
        "GNAP access=a;as_uri=\"https://as.example/tx?tenant=@test\"",
        "GNAP access=a;referrer=\"https://rs.example\"",
        "GNAP\taccess=a",
        "GNAP access=a access=b",
        "GNAP access=a/b",
        "GNAP access=\"\"",
        "GNAP access=",
        "GNAP access",
        "GNAP access=\"open",
        "GNAP access=\"escape\\",
        "GNAP access=\"a\"b",
        "GNAP access=\"a\\\r\"",
        "GNAP access=\"a\n\"",
        "GNAP access=\"a\x7f\"",
        "GNAP access=\"a\0\"",
        "GNAP next=other",
        "GNAP abc==",
    ] {
        assert!(
            matches!(parse(field), Err(ClientError::Parse(_))),
            "{field:?}"
        );
    }
}

#[test]
fn the_byte_limit_includes_whitespace_before_parsing() {
    let prefix = "GNAP access=";
    let value = "x".repeat(MAX_CHALLENGE_BYTES - prefix.len());
    let field = format!("{prefix}{value}");
    assert_eq!(parse(&field).unwrap().access(), Some(value.as_str()));
    assert!(parse(&format!("{field} ")).is_err());
    let over = format!("GNAP access=\"é{}\"", "x".repeat(value.len() - 3));
    assert_eq!(over.len(), MAX_CHALLENGE_BYTES + 1);
    assert!(parse(&over).is_err());
}

#[test]
fn debug_and_errors_hide_uris_and_opaque_references() {
    use std::fmt::Write as _;
    let field = format!("GNAP access=secret,as_uri=\"{AS}\",referrer=\"{RS}\"");
    let accepted = parse(&field).unwrap();
    let mut diagnostics = format!("{accepted:?}");
    for bad in [
        field.replace("as.example", "secret.example"),
        field.replace("rs.example", "secret.example"),
        format!("{field},access=secret"),
    ] {
        let error = parse(&bad).unwrap_err();
        write!(diagnostics, "{error} {error:?}").unwrap();
    }
    for sensitive in ["secret", "rs.example", "as.example", "@test", "%2F"] {
        assert!(!diagnostics.contains(sensitive));
    }
}

#[test]
fn padded_challenges_respect_the_published_limit_and_exact_uri() {
    for octets in [8191, 8192, 8193] {
        let field = format!(r#"GNAP as_uri="{AS}", referrer="{RS}""#);
        let padded = format!("{field:<octets$}");
        assert_eq!(padded.len(), octets);
        let parsed = parse(&padded);
        if octets <= 8192 {
            let accepted = parsed.expect("challenge within 8192 bytes");
            assert_eq!(accepted.grant_endpoint(), AS);
            assert_eq!(accepted.referrer(), Some(RS));
        } else {
            assert!(
                matches!(parsed, Err(ClientError::Parse(reason)) if reason == "invalid GNAP challenge from the RS")
            );
        }
    }
    let field = format!(r#"GNAP as_uri="{AS}", referrer="{RS}""#);
    for (host, reason) in [
        ("as.example", "unexpected grant endpoint in GNAP challenge"),
        ("rs.example", "unexpected referrer in GNAP challenge"),
    ] {
        let changed = field.replace(host, &host.to_ascii_uppercase());
        assert_ne!(changed, field);
        let padded = format!("{changed:<8192}");
        assert_eq!(padded.len(), 8192);
        assert!(
            matches!(parse(&padded), Err(ClientError::Parse(error)) if error == reason),
            "{host}"
        );
    }
}
