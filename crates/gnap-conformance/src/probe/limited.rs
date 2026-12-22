//! Check the visible refusal fields when a retained extension exceeds a
//! reader limit. This extra check can establish a failure, never a pass.

use serde::de::{DeserializeSeed, Error, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

#[derive(Deserialize)]
struct Refusal<const CHECK_WAIT: bool> {
    #[serde(rename = "error")]
    _error: gnap_types::GnapError,
    #[serde(rename = "continue")]
    _offer: Option<Offer<CHECK_WAIT>>,
}

pub(super) fn plausible(text: &str) -> bool {
    match serde_json::from_str::<Refusal<true>>(text) {
        Ok(_) => true,
        // A delay can itself exceed the JSON number reader. Ignore only
        // that field on the final pass so it cannot hide another error.
        Err(e) if crate::json_limit(&e) => serde_json::from_str::<Refusal<false>>(text).is_ok(),
        Err(_) => false,
    }
}

struct Offer<const CHECK_WAIT: bool>;

impl<'de, const CHECK_WAIT: bool> Deserialize<'de> for Offer<CHECK_WAIT> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let value = Fields::Offer {
            check_wait: CHECK_WAIT,
        }
        .deserialize(input)?;
        gnap_types::message::Continue::deserialize(value).map_err(D::Error::custom)?;
        Ok(Self)
    }
}

// Drop extensions without converting their values. Keep both objects
// intact for the SDK's own Continue and BoundToken readers, including
// the fields those readers forbid.
#[derive(Clone, Copy)]
enum Fields {
    Offer { check_wait: bool },
    Token,
}

impl<'de> DeserializeSeed<'de> for Fields {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Value, D::Error> {
        input.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Fields {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a continuation or token object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(name) = fields.next_key::<String>()? {
            let value = match (self, name.as_str()) {
                (Self::Offer { .. }, "access_token") => fields.next_value_seed(Self::Token)?,
                (Self::Offer { check_wait: true }, "wait") => {
                    Value::from(fields.next_value::<Option<u64>>()?)
                }
                (Self::Offer { check_wait: false }, "wait") => {
                    fields.next_value::<IgnoredAny>()?;
                    Value::Null
                }
                (Self::Offer { .. }, "uri")
                | (Self::Token, "value" | "flags" | "key" | "manage") => fields.next_value()?,
                _ => {
                    fields.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            if object.insert(name, value).is_some() {
                return Err(A::Error::custom("duplicate continuation or token field"));
            }
        }
        Ok(Value::Object(object))
    }
}
