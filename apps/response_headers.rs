//! Response fields for the demo transports and the unsigned probe.
use reqwest::header::{CACHE_CONTROL, HeaderMap};

pub(super) fn capture(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            let text = match value.to_str() {
                Ok(text) => text.to_owned(),
                // Cache-Control may contain opaque bytes in a quoted argument.
                // Keep its ASCII syntax and byte count for the directive check
                // and trace limits. Never forward this representation.
                Err(_) if name == CACHE_CONTROL => value
                    .as_bytes()
                    .iter()
                    .map(|&byte| {
                        if byte.is_ascii() {
                            char::from(byte)
                        } else {
                            '?'
                        }
                    })
                    .collect(),
                Err(_) => String::new(),
            };
            (name.to_string(), text)
        })
        .collect()
}
