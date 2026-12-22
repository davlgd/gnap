//! Match no-store in a list of HTTP cache directives.
use gnap_types::http::HttpResponse;

fn response(values: &[&str]) -> HttpResponse {
    HttpResponse {
        status: 400,
        headers: values
            .iter()
            .map(|value| ("cAcHe-CoNtRoL".into(), (*value).to_owned()))
            .collect(),
        body: vec![],
    }
}

#[test]
fn no_store_takes_no_argument() {
    for value in [
        "no-store=1",
        "no-store=\"\"",
        "no-store = true",
        "x-no-store",
        "\u{a0}no-store\u{a0}",
        "private, no-store\u{a0}, public",
    ] {
        assert!(!response(&[value]).has_no_store(), "{value:?}");
    }
    assert!(response(&["max-age=0", "\tNo-Store "]).has_no_store());
}

#[test]
fn quoted_arguments_are_read_across_the_combined_list() {
    for values in [
        &[r#"private="A,no-store,B""#][..],
        &[r#"x="a\",no-store,b""#],
        &[r#"private="A"#, "no-store", "B\""],
    ] {
        let mut reply = response(values);
        assert!(!reply.has_no_store(), "{values:?}");
        reply
            .headers
            .push(("Cache-Control".into(), "no-store".into()));
        assert!(reply.has_no_store(), "{values:?}");
    }
}
