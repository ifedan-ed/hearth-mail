/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Who signs the admin console in: this server itself, or Hearth (README,
//! "The admin console's sign-in").
//!
//! One setting chooses, `HEARTH_MAIL_CONSOLE_SIGNIN`:
//!
//! - `own` (also when unset): the console signs in on this server's own
//!   login page, with a password or passkey. Nothing here knows of Hearth;
//!   a Hearth setting beside it is a mistake and stops the start.
//! - `hearth`: Hearth vouches for its signed-in admins. The console's
//!   authorization request is sent to Hearth, which answers with a short
//!   Ed25519-signed assertion naming the admin account to sign in as, and
//!   the authorization endpoint issues its ordinary code for that account
//!   with no password. The console's own password and passkey sign-in is
//!   refused, and its tokens are not renewed without Hearth, so the two
//!   ways are never open at once.
//!
//! `hearth` needs three more settings, each checked at the start:
//!
//! - `HEARTH_MAIL_ADMIN_URL`: the console's address, as for any console on a
//!   host of its own; here an origin with no path. It is the assertion's
//!   `aud`, and what tells the console's requests from other clients'.
//! - `HEARTH_MAIL_CONSOLE_HEARTH_URL`: Hearth's address (an origin), the
//!   assertion's `iss` and where the console's request is sent.
//! - `HEARTH_MAIL_CONSOLE_HEARTH_KEY_FILE`: a file with Hearth's Ed25519 public
//!   key (PEM, `openssl pkey -pubout`).
//!
//! A mistake stops the start (crates/common, manager/boot.rs). Should the
//! settings stop reading while the server runs (the key file gone at a
//! reload), the console's sign-in is closed, not handed back to the
//! password page: `ConsoleSignIn::Closed`.
//!
//! Mail clients, other OAuth clients and the device flow are untouched in
//! both modes.

use crate::manager::first_party::ADMIN_CLIENT_ID;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, errors::ErrorKind};
use serde::Deserialize;
use std::sync::Arc;

/// Clock skew allowed between Hearth and this server, either way.
pub const SKEW: u64 = 5;
/// The longest lifetime an assertion may claim (`exp - iat`): Hearth makes
/// them for 60 seconds, the browser's two redirects.
pub const MAX_LIFETIME: u64 = 60;
/// The query parameter that carries the assertion.
pub const ASSERTION_PARAM: &str = "hearth_assertion";
/// Where on Hearth an authorization request is sent for an assertion.
pub const HEARTH_SIGN_IN_PATH: &str = "/api/v1/admin/mail-console/sign-in";

/// Who signs the admin console in (`HEARTH_MAIL_CONSOLE_SIGNIN`).
#[derive(Debug, Clone)]
pub enum ConsoleSignIn {
    /// This server's own login page.
    Own,
    /// Hearth, and nothing else.
    Hearth(Arc<HearthConsole>),
    /// Hearth was chosen but its settings no longer read: nobody signs
    /// the console in until they do.
    Closed,
}

impl ConsoleSignIn {
    /// Whether this server's own sign-in (the login page's password or
    /// passkey, and a refresh token) is refused for a client: in `hearth`
    /// mode, for the console. `redirect_uri` is "" where the request has
    /// none (a refresh).
    pub fn refuses_own(&self, client_id: &str, redirect_uri: &str) -> bool {
        match self {
            ConsoleSignIn::Own => false,
            ConsoleSignIn::Hearth(console) => console.is_console(client_id, redirect_uri),
            ConsoleSignIn::Closed => client_id == ADMIN_CLIENT_ID,
        }
    }
}

/// Hearth as the console's sign-in: what an assertion is checked against.
pub struct HearthConsole {
    key: DecodingKey,
    /// Hearth's origin: the issuer.
    pub hearth: String,
    /// The console's origin: the audience.
    pub console: String,
}

impl std::fmt::Debug for HearthConsole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HearthConsole")
            .field("hearth", &self.hearth)
            .field("console", &self.console)
            .finish()
    }
}

/// What a checked assertion says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleAssertion {
    /// The Hearth admin's id (`sub`) and login (`name`), for the log.
    pub subject: String,
    pub name: String,
    /// The account to sign in as (`acct`).
    pub account: String,
    /// The one-use id (`jti`).
    pub id: String,
    /// When it stops being good (`exp`), in seconds since the epoch.
    pub expires_at: u64,
}

/// Why an assertion was refused, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    Signature,
    Issuer,
    Audience,
    Expired,
    IssuedInFuture,
    Lifetime,
    /// Made for another authorization request (its PKCE challenge).
    Request,
    Replayed,
    UnknownAccount,
    NotAdmin,
}

impl Refusal {
    pub fn as_str(&self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed assertion",
            Refusal::Signature => "bad signature",
            Refusal::Issuer => "wrong issuer",
            Refusal::Audience => "wrong audience",
            Refusal::Expired => "expired",
            Refusal::IssuedInFuture => "issued in the future",
            Refusal::Lifetime => "lifetime too long",
            Refusal::Request => "made for another request",
            Refusal::Replayed => "already used",
            Refusal::UnknownAccount => "no such account",
            Refusal::NotAdmin => "account is not an admin",
        }
    }
}

/// The claims as they arrive; every one required.
#[derive(Deserialize)]
struct Claims {
    sub: String,
    name: String,
    acct: String,
    jti: String,
    iat: u64,
    exp: u64,
    pkce: String,
}

impl ConsoleSignIn {
    /// Reads the settings from the environment.
    pub fn from_env() -> Result<Self, String> {
        let var = |name: &str| {
            types::branding::env_var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let key_file = var("CONSOLE_HEARTH_KEY_FILE");
        let pem = match &key_file {
            Some(path) => Some(std::fs::read(path).map_err(|err| {
                format!("HEARTH_MAIL_CONSOLE_HEARTH_KEY_FILE: cannot read {path}: {err}")
            })?),
            None => None,
        };
        Self::parse(
            var("CONSOLE_SIGNIN").as_deref(),
            var("ADMIN_URL").as_deref(),
            var("CONSOLE_HEARTH_URL").as_deref(),
            pem.as_deref(),
        )
    }

    /// Checks the settings: the mode, and with `hearth` everything it
    /// needs; with `own`, nothing of Hearth's beside it.
    pub fn parse(
        mode: Option<&str>,
        admin_url: Option<&str>,
        hearth_url: Option<&str>,
        key_pem: Option<&[u8]>,
    ) -> Result<Self, String> {
        match mode {
            None | Some("own") => {
                if hearth_url.is_some() || key_pem.is_some() {
                    return Err(
                        "HEARTH_MAIL_CONSOLE_HEARTH_URL and HEARTH_MAIL_CONSOLE_HEARTH_KEY_FILE are for \
                         HEARTH_MAIL_CONSOLE_SIGNIN=hearth; remove them or set it"
                            .into(),
                    );
                }
                Ok(ConsoleSignIn::Own)
            }
            Some("hearth") => {
                let (Some(admin_url), Some(hearth_url), Some(pem)) =
                    (admin_url, hearth_url, key_pem)
                else {
                    return Err(
                        "HEARTH_MAIL_CONSOLE_SIGNIN=hearth needs HEARTH_MAIL_ADMIN_URL, \
                         HEARTH_MAIL_CONSOLE_HEARTH_URL and HEARTH_MAIL_CONSOLE_HEARTH_KEY_FILE"
                            .into(),
                    );
                };
                let key = DecodingKey::from_ed_pem(pem).map_err(|err| {
                    format!("HEARTH_MAIL_CONSOLE_HEARTH_KEY_FILE: not an Ed25519 public key: {err}")
                })?;
                let console = HearthConsole {
                    key,
                    hearth: origin("HEARTH_MAIL_CONSOLE_HEARTH_URL", hearth_url)?,
                    console: origin("HEARTH_MAIL_ADMIN_URL", admin_url)?,
                };
                if console.hearth == console.console {
                    return Err(
                        "HEARTH_MAIL_ADMIN_URL and HEARTH_MAIL_CONSOLE_HEARTH_URL are the same address; \
                         the console has a host of its own"
                            .into(),
                    );
                }
                Ok(ConsoleSignIn::Hearth(Arc::new(console)))
            }
            Some(other) => Err(format!(
                "HEARTH_MAIL_CONSOLE_SIGNIN is {other:?}; it takes own or hearth"
            )),
        }
    }
}

impl HearthConsole {
    /// Whether a request is the console's: its registered client
    /// (`hearth-mail-admin`, made from `HEARTH_MAIL_ADMIN_URL`), or any client
    /// returning to the console's origin exactly (scheme, host and port),
    /// so a look-alike host is not.
    pub fn is_console(&self, client_id: &str, redirect_uri: &str) -> bool {
        client_id == ADMIN_CLIENT_ID
            || redirect_uri
                .strip_prefix(self.console.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }

    /// Checks an assertion for the authorization request whose PKCE
    /// challenge is `challenge`, at `now` (seconds since the epoch). It
    /// does not check the one-use id or the account: those need the
    /// store (crates/http, `hearth_console`).
    pub fn verify(
        &self,
        token: &str,
        challenge: &str,
        now: u64,
    ) -> Result<ConsoleAssertion, Refusal> {
        if token.len() > 4096 {
            return Err(Refusal::Malformed);
        }
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.hearth]);
        validation.set_audience(&[&self.console]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        // The times are checked below against `now`, with this module's skew.
        validation.validate_exp = false;
        validation.validate_nbf = false;
        let claims = decode::<Claims>(token, &self.key, &validation)
            .map_err(|err| match err.kind() {
                ErrorKind::InvalidSignature | ErrorKind::InvalidAlgorithm => Refusal::Signature,
                ErrorKind::InvalidIssuer => Refusal::Issuer,
                ErrorKind::InvalidAudience => Refusal::Audience,
                _ => Refusal::Malformed,
            })?
            .claims;
        if claims.exp.saturating_add(SKEW) < now {
            return Err(Refusal::Expired);
        }
        if claims.iat > now.saturating_add(SKEW) {
            return Err(Refusal::IssuedInFuture);
        }
        if claims.exp <= claims.iat || claims.exp - claims.iat > MAX_LIFETIME {
            return Err(Refusal::Lifetime);
        }
        if claims.pkce.is_empty() || claims.pkce != challenge {
            return Err(Refusal::Request);
        }
        if claims.jti.len() < 16 || claims.jti.len() > 128 || claims.acct.is_empty() {
            return Err(Refusal::Malformed);
        }
        Ok(ConsoleAssertion {
            subject: claims.sub,
            name: claims.name,
            account: claims.acct,
            id: claims.jti,
            expires_at: claims.exp,
        })
    }
}

/// An origin setting: `https://host[:port]` with no path (a trailing
/// slash is dropped). http only for this machine itself (localhost or
/// 127.0.0.1, any port), for tests.
fn origin(name: &str, value: &str) -> Result<String, String> {
    let value = value.trim_end_matches('/');
    let rest = value
        .strip_prefix("https://")
        .or_else(|| {
            value.strip_prefix("http://").filter(|rest| {
                let host = rest.split_once(':').map_or(*rest, |(host, _)| host);
                host == "localhost" || host == "127.0.0.1"
            })
        })
        .ok_or_else(|| format!("{name} must be an https:// address"))?;
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@', ' '])
        || rest.chars().any(|c| c.is_control())
    {
        return Err(format!(
            "{name} must be an address with no path, like https://host.example"
        ));
    }
    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;

    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const NOW: u64 = 1_800_000_000;

    /// A signing key as Hearth holds one, made for the test run: nothing
    /// key-shaped is written in this file.
    struct Signer {
        key: EncodingKey,
        /// The public key as `openssl pkey -pubout` writes it.
        public_pem: String,
    }

    fn signer() -> Signer {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        // SubjectPublicKeyInfo for Ed25519: a fixed 12-byte head, then the key
        let mut der = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        der.extend_from_slice(pair.public_key().as_ref());
        Signer {
            key: EncodingKey::from_ed_der(pkcs8.as_ref()),
            public_pem: format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                STANDARD.encode(der)
            ),
        }
    }

    fn console_of(signer: &Signer) -> Arc<HearthConsole> {
        match ConsoleSignIn::parse(
            Some("hearth"),
            Some("https://admin.example.org/"),
            Some("https://hearth.example.org"),
            Some(signer.public_pem.as_bytes()),
        )
        .unwrap()
        {
            ConsoleSignIn::Hearth(console) => console,
            other => panic!("{other:?}"),
        }
    }

    fn sign(signer: &Signer, claims: serde_json::Value) -> String {
        encode(&Header::new(Algorithm::EdDSA), &claims, &signer.key).unwrap()
    }

    fn claims() -> serde_json::Value {
        json!({
            "iss": "https://hearth.example.org", "aud": ["https://admin.example.org"],
            "sub": "42", "name": "ada", "acct": "admin@example.org",
            "jti": "0123456789abcdef0123", "iat": NOW, "exp": NOW + 60, "pkce": CHALLENGE
        })
    }

    fn with(change: &[(&str, serde_json::Value)]) -> serde_json::Value {
        let mut c = claims();
        for (k, v) in change {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(*k);
            } else {
                c[*k] = v.clone();
            }
        }
        c
    }

    #[test]
    fn accepts_a_good_assertion() {
        let hearth = signer();
        let c = console_of(&hearth);
        let token = sign(&hearth, claims());
        let got = c.verify(&token, CHALLENGE, NOW + 10).unwrap();
        assert_eq!(got.account, "admin@example.org");
        assert_eq!(got.subject, "42");
        assert_eq!(got.name, "ada");
        assert_eq!(got.expires_at, NOW + 60);
        // Within the skew either way
        assert!(c.verify(&token, CHALLENGE, NOW + 64).is_ok());
        assert!(c.verify(&token, CHALLENGE, NOW - 4).is_ok());
    }

    #[test]
    fn refuses_what_is_wrong() {
        let hearth = signer();
        let other = signer();
        let c = console_of(&hearth);
        let change = |name: &str, value: serde_json::Value| sign(&hearth, with(&[(name, value)]));
        let cases: Vec<(&str, String, u64, Refusal)> = vec![
            (
                "expired",
                sign(&hearth, claims()),
                NOW + 66,
                Refusal::Expired,
            ),
            (
                "from the future",
                sign(&hearth, claims()),
                NOW - 6,
                Refusal::IssuedInFuture,
            ),
            (
                "another key",
                sign(&other, claims()),
                NOW,
                Refusal::Signature,
            ),
            (
                "wrong issuer",
                change("iss", json!("https://evil.example")),
                NOW,
                Refusal::Issuer,
            ),
            (
                "wrong audience",
                change("aud", json!("https://mail.example.org")),
                NOW,
                Refusal::Audience,
            ),
            (
                "no audience",
                change("aud", json!(null)),
                NOW,
                Refusal::Malformed,
            ),
            (
                "long life",
                change("exp", json!(NOW + 3600)),
                NOW,
                Refusal::Lifetime,
            ),
            (
                "another request",
                change("pkce", json!("x".repeat(43))),
                NOW,
                Refusal::Request,
            ),
            (
                "no one-use id",
                change("jti", json!(null)),
                NOW,
                Refusal::Malformed,
            ),
            (
                "no account",
                change("acct", json!(null)),
                NOW,
                Refusal::Malformed,
            ),
            (
                "garbage",
                "not.a.token".to_string(),
                NOW,
                Refusal::Malformed,
            ),
        ];
        for (name, token, now, want) in cases {
            assert_eq!(c.verify(&token, CHALLENGE, now), Err(want), "{name}");
        }
        // Signed with HS256 using the public key as the secret: the
        // algorithm is fixed, so it fails
        let forged = encode(
            &Header::new(Algorithm::HS256),
            &claims(),
            &EncodingKey::from_secret(hearth.public_pem.as_bytes()),
        )
        .unwrap();
        assert_eq!(c.verify(&forged, CHALLENGE, NOW), Err(Refusal::Signature));
        // The PKCE challenge must be the request's
        assert_eq!(
            c.verify(&sign(&hearth, claims()), "other", NOW),
            Err(Refusal::Request)
        );
    }

    #[test]
    fn one_setting_chooses_the_mode() {
        let hearth = signer();
        let pem = hearth.public_pem.as_bytes();
        let (admin, url) = ("https://a.example", "https://h.example");
        // Own: unset or named, and nothing of Hearth's beside it
        for mode in [None, Some("own")] {
            assert!(matches!(
                ConsoleSignIn::parse(mode, None, None, None),
                Ok(ConsoleSignIn::Own)
            ));
            // The console's address alone is any console's
            assert!(matches!(
                ConsoleSignIn::parse(mode, Some(admin), None, None),
                Ok(ConsoleSignIn::Own)
            ));
            assert!(ConsoleSignIn::parse(mode, Some(admin), Some(url), None).is_err());
            assert!(ConsoleSignIn::parse(mode, Some(admin), None, Some(pem)).is_err());
            assert!(ConsoleSignIn::parse(mode, Some(admin), Some(url), Some(pem)).is_err());
        }
        // Hearth: all three, each right
        assert!(matches!(
            ConsoleSignIn::parse(Some("hearth"), Some(admin), Some(url), Some(pem)),
            Ok(ConsoleSignIn::Hearth(_))
        ));
        assert!(ConsoleSignIn::parse(Some("hearth"), None, Some(url), Some(pem)).is_err());
        assert!(ConsoleSignIn::parse(Some("hearth"), Some(admin), None, Some(pem)).is_err());
        assert!(ConsoleSignIn::parse(Some("hearth"), Some(admin), Some(url), None).is_err());
        assert!(
            ConsoleSignIn::parse(Some("hearth"), Some(admin), Some(url), Some(b"not a key"))
                .is_err()
        );
        assert!(ConsoleSignIn::parse(Some("hearth"), Some(url), Some(url), Some(pem)).is_err());
        for bad in [
            "http://h.example",
            "https://h.example/path",
            "h.example",
            "https://",
            "http://localhost.evil.example",
        ] {
            assert!(
                ConsoleSignIn::parse(Some("hearth"), Some(admin), Some(bad), Some(pem)).is_err(),
                "{bad}"
            );
            assert!(
                ConsoleSignIn::parse(Some("hearth"), Some(bad), Some(url), Some(pem)).is_err(),
                "{bad}"
            );
        }
        assert!(
            ConsoleSignIn::parse(
                Some("hearth"),
                Some(admin),
                Some("http://localhost:8080"),
                Some(pem)
            )
            .is_ok()
        );
        // Anything else is no mode
        for bad in ["both", "Hearth", "true", "password"] {
            assert!(ConsoleSignIn::parse(Some(bad), Some(admin), Some(url), Some(pem)).is_err());
        }
    }

    #[test]
    fn knows_the_console() {
        let c = console_of(&signer());
        let app = "an-app";
        assert!(c.is_console(app, "https://admin.example.org/oauth/callback"));
        assert!(c.is_console(app, "https://admin.example.org"));
        assert!(!c.is_console(app, "https://admin.example.org.evil.example/cb"));
        assert!(!c.is_console(app, "https://admin.example.org:8443/cb"));
        assert!(!c.is_console(app, "http://admin.example.org/cb"));
        assert!(!c.is_console(app, "com.example.app:/cb"));
        assert!(!c.is_console(app, ""));
        // Its registered client, wherever it returns
        assert!(c.is_console(ADMIN_CLIENT_ID, ""));
    }

    #[test]
    fn own_sign_in_refused_only_for_the_console_with_hearth() {
        let hearth = ConsoleSignIn::Hearth(console_of(&signer()));
        let callback = "https://admin.example.org/oauth/callback";
        assert!(!ConsoleSignIn::Own.refuses_own(ADMIN_CLIENT_ID, callback));
        assert!(hearth.refuses_own(ADMIN_CLIENT_ID, callback));
        assert!(hearth.refuses_own(ADMIN_CLIENT_ID, ""));
        assert!(!hearth.refuses_own("an-app", "com.example.app:/cb"));
        // Closed: the console's client is known by its id alone
        assert!(ConsoleSignIn::Closed.refuses_own(ADMIN_CLIENT_ID, ""));
        assert!(!ConsoleSignIn::Closed.refuses_own("an-app", "com.example.app:/cb"));
    }
}
