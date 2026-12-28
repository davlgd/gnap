pub use crate::net::endpoint;
use crate::net::loopback;
use reqwest::Url;
use serde::{Deserialize, Serialize};

pub const RIGHT: &str = "synthetic-folder:read";

/// Operator-approved destinations, not values accepted from the browser.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub name: String,
    pub grant: String,
    pub continuation: String,
    pub interaction: String,
    pub management: String,
    pub resource: String,
}

pub fn origin(raw: &str) -> Result<bool, &'static str> {
    let url = Url::parse(raw).map_err(|_| "GNAP_WORKBENCH_ORIGIN needs an absolute URL.")?;
    let local = url.scheme() == "http" && loopback(&url);
    if url.origin().ascii_serialization() != raw
        || !url.username().is_empty()
        || url.password().is_some()
        || raw.contains('@')
        || (!local && (url.scheme() != "https" || url.port_or_known_default() != Some(443)))
    {
        return Err("GNAP_WORKBENCH_ORIGIN must use HTTPS or loopback HTTP. \
             For HTTPS, omit the port, even :443. For loopback HTTP, omit :80. Use a lowercase host. \
             Use Punycode (xn--) for non-ASCII domain labels. \
             Leave out credentials, query, fragment and path, including any trailing slash.");
    }
    Ok(local)
}

const MAX_LIST_BYTES: usize = 16 * 1024;
const MAX_TARGETS: usize = 4;

pub(super) struct Enabled {
    pub targets: Vec<Target>,
    pub local: bool,
}

pub(super) fn parse(raw: &str, workbench_origin: &str) -> Result<Option<Enabled>, String> {
    if raw.len() > MAX_LIST_BYTES {
        return Err("GNAP_LIFECYCLE_TARGETS exceeds 16 KiB.".into());
    }
    let targets: Vec<Target> = serde_json::from_str(raw).map_err(|_| {
        "GNAP_LIFECYCLE_TARGETS takes a JSON array. Use one object per target. \
         Set name, grant, continuation, interaction, management and resource to strings. \
         Omit other fields."
    })?;
    if targets.is_empty() {
        return Ok(None);
    }
    if targets.len() > MAX_TARGETS {
        return Err("GNAP_LIFECYCLE_TARGETS accepts at most four targets.".into());
    }
    let local = origin(workbench_origin)?;
    for (index, target) in targets.iter().enumerate() {
        if target.name.is_empty()
            || target.name.len() > 80
            || target.name.chars().any(char::is_control)
        {
            return Err(format!(
                "GNAP_LIFECYCLE_TARGETS[{index}].name is invalid. Use 1 to 80 bytes without control characters."
            ));
        }
        for (field, value) in [
            ("grant", &target.grant),
            ("continuation", &target.continuation),
            ("interaction", &target.interaction),
            ("management", &target.management),
            ("resource", &target.resource),
        ] {
            if let Err(reason) = endpoint(value, local) {
                // Only change the hint if the origin alone rules out local HTTP.
                let hint = if !local && endpoint(value, true).is_ok() {
                    "Loopback HTTP targets require an HTTP loopback origin in GNAP_WORKBENCH_ORIGIN."
                } else {
                    reason
                };
                return Err(format!(
                    "GNAP_LIFECYCLE_TARGETS[{index}].{field} is invalid. {hint}"
                ));
            }
        }
        for (field, prefix) in [
            ("interaction", &target.interaction),
            ("management", &target.management),
        ] {
            if !prefix.ends_with('/') {
                return Err(format!(
                    "GNAP_LIFECYCLE_TARGETS[{index}].{field} must end in a slash."
                ));
            }
        }
        if target.grant == target.continuation
            || target.resource == target.grant
            || target.resource == target.continuation
        {
            return Err(format!(
                "GNAP_LIFECYCLE_TARGETS[{index}] needs distinct grant, continuation and resource URLs."
            ));
        }
    }
    Ok(Some(Enabled { targets, local }))
}

pub fn member(url: &str, prefix: &str) -> bool {
    url.strip_prefix(prefix).is_some_and(|tail| {
        !tail.is_empty()
            && tail.len() <= 128
            && tail
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

impl crate::net::Destinations for Target {
    fn permits(&self, method: &str, url: &str) -> bool {
        match method {
            "GET" => url == self.resource,
            "POST" => {
                url == self.grant || url == self.continuation || member(url, &self.management)
            }
            "DELETE" => url == self.continuation || member(url, &self.management),
            _ => false,
        }
    }
}
