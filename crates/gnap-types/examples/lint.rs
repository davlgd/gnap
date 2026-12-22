//! Check selected fields of one grant request or response offline.
//!
//! The example has neither the previous messages nor a trusted grant state.
//! Use the import analyzer for captured headers and a client session for a live grant.

use gnap_types::client::DisplayError;
use gnap_types::message::{GrantRequest, GrantResponse};
use gnap_types::token::AccessTokenError;
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::process::ExitCode;

type Checks = Result<Vec<String>, String>;

// Never print raw parser errors. They can include token labels, flag names
// or other input. Only these fixed hints are safe to show alongside a location.
fn parse_error(error: &serde_json::Error) -> String {
    let message = error.to_string();
    for hint in [MANAGE, USER_CODE_URI] {
        if message.starts_with(hint) {
            return hint.into();
        }
    }
    let hint = [
        "error.code is required",
        "error.code must be a string",
        "error.description must be a string when set",
        "missing field `key`",
        "missing field `client`",
    ]
    .into_iter()
    .find(|hint| message.starts_with(hint))
    .unwrap_or_else(|| {
        if message.starts_with("access_token[") {
            "each entry in an access_token array needs a distinct label"
        } else if error.is_data() {
            "check the field types and required members"
        } else {
            "check the JSON syntax"
        }
    });
    format!("{hint} (line {}, column {})", error.line(), error.column())
}

fn lint_request(src: &str) -> Checks {
    let req: GrantRequest = serde_json::from_str(src).map_err(|e| parse_error(&e))?;
    let mut notes = Vec::new();

    if let Some(client) = req.client.as_value() {
        if let Some(key) = client.key.as_value() {
            key.validate().map_err(|error| error.to_string())?;
            notes.push("Checked the client key format (§7.1).".into());
            if !key.proof.method().is_registered() {
                notes.push("Unknown proof method. Check support with the server.".into());
            }
        } else {
            notes.push("The key is a reference. Its value has not been checked.".into());
        }
        if let Some(display) = &client.display {
            display
                .validate()
                .map_err(|DisplayError::NotAbsolute { field, .. }| {
                    format!("client.display.{field} must be an absolute URI (§2.3.2).")
                })?;
            notes.push("Checked the client display URIs (§2.3.2).".into());
        }
    } else {
        notes.push("The client is a reference. Its key has not been checked.".into());
    }

    if let Some(tokens) = &req.access_token {
        notes.push(format!(
            "Requested tokens: {} ({:?}).",
            tokens.tokens.len(),
            tokens.cardinality
        ));
        if tokens
            .tokens
            .iter()
            .flat_map(|t| &t.flags)
            .any(|flag| !flag.is_registered())
        {
            notes.push("Unknown token flag. Check support with the server.".into());
        }
    }
    if let Some(interact) = &req.interact {
        if interact
            .start
            .iter()
            .any(|mode| !mode.method().is_registered())
        {
            notes.push("Unknown interaction start mode. Check support with the server.".into());
        }
        if let Some(finish) = &interact.finish {
            finish.validate().map_err(|error| error.to_string())?;
            notes.push("Checked the finish nonce and callback URI rules (§2.5.2).".into());
            if !finish.method.is_registered() {
                notes.push("Unknown finish method. Check support with the server.".into());
            }
        }
    }
    if !req.extra.is_empty() {
        notes.push("The request retains extra fields. Their meaning is unchecked.".into());
    }
    Ok(notes)
}

const MANAGE: &str = "access_token.manage must be an object when present (§3.2.1).";
const USER_CODE_URI: &str = "interact.user_code_uri must be an object when present (§3.3.4).";

// Check the opening object without converting numbers or constructing
// nested values for extensions the typed parser ignores.
struct Object;

impl<'de> serde::Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(IgnoredAny).map(|_| Self)
    }
}

// Serde can also read TokenManage and UserCodeUri from positional arrays.
#[derive(Clone, Copy)]
enum Shape {
    Response,
    Tokens,
    Token,
    Interact,
}

impl<'de> DeserializeSeed<'de> for Shape {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        match self {
            Self::Tokens => deserializer.deserialize_any(self),
            _ => deserializer.deserialize_map(self),
        }
    }
}

impl<'de> Visitor<'de> for Shape {
    type Value = ();

    fn expecting(&self, out: &mut fmt::Formatter) -> fmt::Result {
        out.write_str("a response object or token array")
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<(), S::Error> {
        while seq.next_element_seed(Self::Token)?.is_some() {}
        Ok(())
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut null_member = None;
        while let Some(key) = map.next_key::<String>()? {
            let hint = match (self, key.as_str()) {
                (Self::Response, "access_token") => {
                    map.next_value_seed(Self::Tokens)?;
                    continue;
                }
                (Self::Response, "interact") => {
                    map.next_value_seed(Self::Interact)?;
                    continue;
                }
                (Self::Tokens | Self::Token, "manage") => MANAGE,
                (Self::Interact, "user_code_uri") => USER_CODE_URI,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            let object = map
                .next_value::<Option<Object>>()
                .map_err(|_| M::Error::custom(hint))?;
            // A repeated member is still seen by GrantResponse below.
            null_member = object.is_none().then_some(hint);
        }
        null_member.map_or(Ok(()), |hint| Err(M::Error::custom(hint)))
    }
}

fn check_response_fields(src: &str) -> Result<(), String> {
    // Option treats null as absent. Conflicts depend on which top-level
    // names are present, including names with a null value.
    let fields: BTreeMap<String, Option<IgnoredAny>> =
        serde_json::from_str(src).map_err(|e| parse_error(&e))?;
    if matches!(fields.get("error"), Some(Some(_))) {
        for (field, value) in &fields {
            let name = match field.as_str() {
                "error" => continue,
                "continue" if value.is_some() => continue,
                "continue" => return Err("continue must be an object when present (§3.1).".into()),
                "access_token" | "subject" | "interact" | "instance_id" => field.as_str(),
                _ => "extension fields",
            };
            return Err(format!("error cannot appear with {name} (§3.6)."));
        }
    }
    if fields.contains_key("interact")
        && (fields.contains_key("access_token") || fields.contains_key("subject"))
    {
        return Err("interact cannot appear with access_token or subject (§§3.2–3.4).".into());
    }
    for (field, kind) in [
        ("error", "a string or object"),
        ("interact", "an object"),
        ("subject", "an object"),
        ("access_token", "an object or array"),
        ("continue", "an object"),
        ("instance_id", "a string"),
    ] {
        if matches!(fields.get(field), Some(None)) {
            return Err(format!("{field} must be {kind} when present (§3)."));
        }
    }

    if fields.contains_key("access_token") || fields.contains_key("interact") {
        Shape::Response
            .deserialize(&mut serde_json::Deserializer::from_str(src))
            .map_err(|e| parse_error(&e))?;
    }
    Ok(())
}

fn lint_response(src: &str) -> Checks {
    check_response_fields(src)?;
    // Decode the original input so repeated members still reach the typed parser.
    let res: GrantResponse = serde_json::from_str(src).map_err(|e| parse_error(&e))?;
    let mut notes = Vec::new();
    if res
        .error
        .as_ref()
        .is_some_and(|error| !error.code.is_registered())
    {
        notes.push("Unknown error code. Check the current registry.".into());
    }
    if res.interact.is_some() && res.r#continue.is_none() {
        return Err("interact requires continue (§§3.1, 3.3).".into());
    }
    if let Some(tokens) = &res.access_token {
        tokens.validate().map_err(|error| match error {
            AccessTokenError::DuplicateFlag(_) => {
                "access_token.flags contains a duplicate (§3.2.1).".into()
            }
            AccessTokenError::ManageUriNotAbsolute(_) => {
                "access_token.manage.uri must be an absolute URI (§3.2.1).".into()
            }
            AccessTokenError::BearerWithKey
            | AccessTokenError::MissingAccess
            | AccessTokenError::ManageUriLeaksToken(_)
            | AccessTokenError::ManageTokenIsTheManagedToken => error.to_string(),
        })?;
        if tokens.tokens.iter().any(|token| token.manage.is_some()) {
            notes.push("Checked issued token fields and management constraints (§3.2.1).".into());
        } else {
            notes.push("Checked issued token fields (§3.2.1).".into());
        }
    }
    if let Some(offer) = &res.r#continue {
        offer
            .validate()
            .map_err(|_| "continue.uri must be an absolute URI (§3.1).")?;
        notes.push("Checked the continuation URI syntax (§3.1).".into());
    }
    Ok(notes)
}

fn run(
    mut args: impl Iterator<Item = OsString>,
    stdin: impl Read,
) -> Result<(u8, String), &'static str> {
    let kind = args.next().unwrap_or_else(|| "request".into());
    let path = args.next();
    let usage = "usage: lint [request|response] [file]";
    let lint = match kind.to_str() {
        Some("request") => lint_request,
        Some("response") => lint_response,
        _ => return Err(usage),
    };
    if args.next().is_some() {
        return Err(usage);
    }

    let src = if let Some(path) = path {
        std::fs::read_to_string(path).map_err(|_| "could not read the file as UTF-8")?
    } else {
        io::read_to_string(stdin).map_err(|_| "could not read standard input as UTF-8")?
    };
    match lint(&src) {
        Ok(notes) => {
            let mut lines = vec![format!("Selected {} shape checks passed.", kind.display())];
            lines.extend(notes);
            lines.push("Grant state, signatures and authorization are unchecked.".into());
            Ok((0, lines.join("\n")))
        }
        Err(reason) => Ok((1, format!("Shape check failed.\n{reason}"))),
    }
}

fn command(
    args: impl Iterator<Item = OsString>,
    stdin: impl Read,
    mut stdout: impl Write,
    mut stderr: impl Write,
) -> ExitCode {
    let error = match run(args, stdin) {
        Ok((status, output)) => {
            if writeln!(stdout, "{output}").is_ok() {
                return ExitCode::from(status);
            }
            "could not write to standard output"
        }
        Err(error) => error,
    };
    let _ = writeln!(stderr, "lint: {error}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    command(
        std::env::args_os().skip(1),
        io::stdin().lock(),
        io::stdout().lock(),
        io::stderr().lock(),
    )
}

#[cfg(test)]
#[path = "lint/tests.rs"]
mod tests;
