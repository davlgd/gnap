// A downstream exhaustive match must keep compiling for a compatible release.
use gnap_registry::*;

macro_rules! exhaustive {
    ($name:ident, $($variant:ident),+) => {{
        use $name::*;
        let value = $name::from("example-future");
        match value {
            $($variant)|+ => panic!("unexpected registration for {}", stringify!($name)),
            Unregistered(text) => assert_eq!(text, "example-future"),
        }
        println!("{}", stringify!($name));
    }};
}

fn main() {
    exhaustive!(AccessTokenFlag, Bearer, Durable);
    exhaustive!(AssertionFormat, IdToken, Saml2);
    exhaustive!(
        ErrorCode,
        InvalidRequest,
        InvalidClient,
        InvalidInteraction,
        InvalidFlag,
        InvalidRotation,
        KeyRotationNotSupported,
        InvalidContinuation,
        UserDenied,
        RequestDenied,
        UnknownInteraction,
        UnknownUser,
        TooFast,
        TooManyAttempts
    );
    exhaustive!(InteractionFinishMethod, Redirect, Push);
    exhaustive!(InteractionStartMode, Redirect, App, UserCode, UserCodeUri);
    exhaustive!(KeyFormat, Jwk, Cert, CertS256);
    exhaustive!(KeyProofingMethod, Httpsig, Mtls, Jwsd, Jws);
    exhaustive!(
        RsErrorCode,
        InvalidRequest,
        InvalidResourceServer,
        InvalidAccess
    );
    exhaustive!(
        TokenFormat,
        JwtSigned,
        JwtEncrypted,
        Macaroon,
        Biscuit,
        Zcap
    );
}
