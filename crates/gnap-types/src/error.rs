//! Error responses — RFC 9635 §3.6 and RFC 9767 §3.5.

use gnap_registry::ErrorCode;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// An error, as a bare code or as a code with a description.
///
/// §3.6 declares the two forms equivalent: `"error": "user_denied"` and
/// `"error": {"code": "user_denied", "description": "..."}`. The description
/// is for the developer, not for the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnapError {
    /// The error code.
    pub code: ErrorCode,

    /// A description intended for the client developer.
    pub description: Option<String>,
}

impl GnapError {
    /// An error reduced to its code.
    #[must_use]
    pub const fn new(code: ErrorCode) -> Self {
        Self {
            code,
            description: None,
        }
    }

    /// An error carrying a description.
    pub fn with_description(code: ErrorCode, description: impl Into<String>) -> Self {
        Self {
            code,
            description: Some(description.into()),
        }
    }
}

impl fmt::Display for GnapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.description {
            Some(d) => write!(f, "{}: {d}", self.code),
            None => write!(f, "{}", self.code),
        }
    }
}

impl std::error::Error for GnapError {}

impl Serialize for GnapError {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match &self.description {
            // With no description the string form is the most compact, and
            // §3.6 declares it functionally equivalent.
            None => s.serialize_str(self.code.as_str()),
            Some(d) => {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(2))?;
                m.serialize_entry("code", &self.code)?;
                m.serialize_entry("description", d)?;
                m.end()
            }
        }
    }
}

// Reject unexpected JSON types without quoting the value. Let syntax errors
// and incomplete strings reach the caller with their original location.
enum ErrorField {
    Code,
    Description,
}

impl ErrorField {
    fn wrong_type<E: de::Error>(&self) -> E {
        E::custom(match self {
            Self::Code => "error.code must be a string (RFC 9635 §3.6)",
            Self::Description => "error.description must be a string when set (RFC 9635 §3.6)",
        })
    }
}

impl<'de> de::DeserializeSeed<'de> for ErrorField {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ErrorField {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a GNAP error string")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Some(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(Some(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        match self {
            Self::Description => Ok(None),
            Self::Code => Err(self.wrong_type()),
        }
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Err(self.wrong_type())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Err(self.wrong_type())
    }

    fn visit_i128<E: de::Error>(self, _: i128) -> Result<Self::Value, E> {
        Err(self.wrong_type())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Err(self.wrong_type())
    }

    fn visit_u128<E: de::Error>(self, _: u128) -> Result<Self::Value, E> {
        Err(self.wrong_type())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(self.wrong_type())
    }

    fn visit_seq<S: de::SeqAccess<'de>>(self, _: S) -> Result<Self::Value, S::Error> {
        Err(self.wrong_type())
    }

    fn visit_map<M: MapAccess<'de>>(self, _: M) -> Result<Self::Value, M::Error> {
        Err(self.wrong_type())
    }
}

impl<'de> Deserialize<'de> for GnapError {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = GnapError;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "error: a code, or an object carrying `code`")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<GnapError, E> {
                Ok(GnapError::new(ErrorCode::from(v)))
            }

            fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<GnapError, M::Error> {
                let mut code = None;
                let mut description = None;
                while let Some(field) = m.next_key::<String>()? {
                    match field.as_str() {
                        "code" if code.is_some() => return Err(de::Error::duplicate_field("code")),
                        "code" => {
                            code = m.next_value_seed(ErrorField::Code)?.map(ErrorCode::from);
                        }
                        "description" if description.is_some() => {
                            return Err(de::Error::duplicate_field("description"));
                        }
                        "description" => {
                            // Keep an explicit null distinct from an absent field until
                            // we have checked for duplicates.
                            description = Some(m.next_value_seed(ErrorField::Description)?);
                        }
                        _ => {
                            m.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(GnapError {
                    code: code.ok_or_else(|| {
                        de::Error::custom("error.code is required (RFC 9635 §3.6)")
                    })?,
                    description: description.flatten(),
                })
            }
        }
        d.deserialize_any(V)
    }
}
