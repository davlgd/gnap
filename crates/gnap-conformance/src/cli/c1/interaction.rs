//! Interaction-specific observations for the two local SDK profiles.

use super::{
    CALLBACK, ClientError, ClientSession, Finish, INTERACTION, ISSUER, InteractCallback, Local,
};
use gnap_types::interact::InteractResponse;

pub(super) const ENTRY: &str = "https://as.example/code";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Redirect,
    UserCode,
    UserCodeUri,
}

impl Mode {
    pub(super) const fn start(self) -> &'static str {
        match self {
            Self::Redirect => "redirect",
            Self::UserCode => "user_code",
            Self::UserCodeUri => "user_code_uri",
        }
    }

    pub(super) const fn method(self) -> &'static str {
        match self {
            Self::Redirect => "redirect",
            Self::UserCode | Self::UserCodeUri => "push",
        }
    }

    pub(super) const fn issuer(self) -> &'static str {
        match self {
            Self::Redirect | Self::UserCode => ISSUER,
            Self::UserCodeUri => "https://second-issuer.example",
        }
    }

    pub(super) fn detail(self, id: &str, standard: &'static str) -> &'static str {
        match (self, id) {
            (Self::Redirect, _) => standard,
            (_, "client-start") => {
                "Send the intended JSON grant request once without extra fields, requesting only the selected code mode. Accept a valid offer."
            }
            (Self::UserCode, "as-start") => {
                "Return HTTP 200, no-store JSON with a nonempty finish nonce, no interaction extensions and the expected continuation URI and credential. Offer only a canonical code usable after the wait. Withhold access and identity."
            }
            (Self::UserCodeUri, "as-start") => {
                "Return HTTP 200, no-store JSON with a nonempty finish nonce, no interaction extensions and the expected continuation URI and credential. Offer only a canonical code and its expected entry URI. Keep the code usable after the wait. Withhold access and identity."
            }
            (_, "client-finish") => {
                "Request push finish and continue once with the returned reference."
            }
            (_, "as-finish") => {
                "Prepare a JSON push callback for the exact requested URI with only the hash and the interaction reference."
            }
            _ => standard,
        }
    }
}

impl Local<'_> {
    pub(super) fn resolve(&self, interact: &InteractResponse, at: u64) -> Option<String> {
        // Resolve the code from the actual offer, never a stored handle or a
        // fallback redirect. Only the URI mode advertises the entry point.
        let code = match (
            self.mode,
            &interact.redirect,
            &interact.user_code,
            &interact.user_code_uri,
        ) {
            (Mode::Redirect, Some(uri), None, None) => {
                return Some(uri.strip_prefix(INTERACTION)?.strip_prefix('/')?.to_owned());
            }
            (Mode::UserCode, None, Some(code), None) => code,
            (Mode::UserCodeUri, None, None, Some(pair)) if pair.uri == ENTRY => &pair.code,
            _ => return None,
        };
        if gnap_as::normalize_user_code(code).as_ref() != Some(code) {
            return None;
        }
        self.server.resolve_user_code(code, at).ok()
    }

    pub(super) fn finish(
        &self,
        handle: &str,
        at: u64,
    ) -> Option<(Delivery, InteractCallback, bool)> {
        let finish = self.server.complete_interaction(handle, at).ok()?;
        match (self.mode, finish) {
            (Mode::Redirect, Finish::Redirect { uri }) => {
                let uri = (self.observe.callback)(uri);
                let callback = InteractCallback::from_redirect(&uri).ok()?;
                let expected = uri.split_once('?')?.0 == CALLBACK;
                Some((Delivery::Redirect(uri), callback, expected))
            }
            (Mode::UserCode | Mode::UserCodeUri, Finish::Push { uri, body }) => {
                #[cfg(test)]
                let (uri, body) = {
                    let (mut uri, mut body) = (uri, body);
                    (self.observe.push)(&mut uri, &mut body);
                    (uri, body)
                };
                let callback = InteractCallback::from_push(&body).ok()?;
                if super::message_object(&body)? != serde_json::to_value(&callback).ok()? {
                    return None;
                }
                Some((Delivery::Push(body), callback, uri == CALLBACK))
            }
            _ => None,
        }
    }
}

pub(super) enum Delivery {
    Redirect(String),
    Push(Vec<u8>),
}

impl Delivery {
    pub(super) fn accept(
        &self,
        session: &mut ClientSession<'_>,
        at: u64,
    ) -> Result<(), ClientError> {
        match self {
            Self::Redirect(uri) => session.accept_redirect(uri, at),
            Self::Push(body) => session.accept_push(body, at),
        }
    }

    pub(super) fn altered(
        &self,
        session: &mut ClientSession<'_>,
        callback: &InteractCallback,
        at: u64,
    ) -> Result<(), ClientError> {
        match self {
            Self::Redirect(_) => session.accept_callback(callback, at),
            Self::Push(_) => {
                let body =
                    serde_json::to_vec(callback).map_err(|e| ClientError::Parse(e.to_string()))?;
                session.accept_push(&body, at)
            }
        }
    }
}
