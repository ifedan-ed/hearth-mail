/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use common::auth::AccessToken;
use common::{
    HttpAuthCache, Server, auth::AuthRequest, hearth::auth::SignInProtocol,
    network::limiter::InFlight,
};
use directory::Credentials;
use hearth_mail_features::audit::Via;
use http_proto::{HttpRequest, HttpSessionData};
use hyper::header;
use mail_parser::decoders::base64::base64_decode;
use std::future::Future;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Hearth Mail: how long an HTTP sign-in is remembered at most.
const HTTP_SIGN_IN_LIFETIME: Duration = Duration::from_secs(60 * 60);

pub trait Authenticator: Sync + Send {
    fn authenticate_headers(
        &self,
        req: &HttpRequest,
        session: &HttpSessionData,
    ) -> impl Future<Output = trc::Result<(Option<InFlight>, AccessToken)>> + Send;
}

impl Authenticator for Server {
    async fn authenticate_headers(
        &self,
        req: &HttpRequest,
        session: &HttpSessionData,
    ) -> trc::Result<(Option<InFlight>, AccessToken)> {
        if let Some((mechanism, token)) = req.authorization() {
            // Check if the credentials are cached. Hearth Mail: a sign-in
            // made with a Hearth app password is only ever reused on the
            // paths mail programs use; elsewhere the credentials are
            // checked as if new, and Hearth isn't asked there
            let mail_route = mail_program_route(req.uri().path());
            if let Some(http_cache) = self.inner.cache.http_auth.get(token).filter(|cached| {
                mail_route.is_some()
                    || !matches!(cached.origin.as_deref(), Some(Via::HearthAppPassword))
            }) {
                // Make sure the revision is still valid. Hearth Mail: and
                // that a Hearth sign-in's yes was not outdated by an end of
                // the mailbox's sign-ins since (common::hearth::auth)
                if http_cache.expires > Instant::now()
                    && self.hearth_sign_in_current(&http_cache)
                    && self
                        .inner
                        .data
                        .session_ends
                        .is_current(http_cache.account_id, http_cache.session_epoch)
                {
                    let access_token = AccessToken::renew(
                        self.access_token(http_cache.account_id).await?,
                        http_cache.credential_id,
                        session.remote_ip,
                    )?
                    // Hearth Mail: AU-5
                    .with_origin_arc(http_cache.origin.clone())
                    .with_expires_at(http_cache.expires_at)
                    .with_session_epoch(Some(http_cache.session_epoch));

                    if access_token.revision() == http_cache.revision {
                        // Enforce authenticated rate limit
                        return self
                            .is_http_authenticated_request_allowed(&access_token, session.remote_ip)
                            .await
                            .map(|in_flight| (in_flight, access_token));
                    }
                }

                // If the revision is not valid, remove the cached credentials
                self.inner.cache.http_auth.remove(token);
            }

            let credentials = if mechanism.eq_ignore_ascii_case("basic") {
                // Decode the base64 encoded credentials
                decode_plain_auth(token).ok_or_else(|| basic_decode_error(token))?
            } else if mechanism.eq_ignore_ascii_case("bearer") {
                // Enforce anonymous rate limit
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;

                Credentials::Bearer {
                    username: None,
                    token: token.to_string(),
                }
            } else {
                // Enforce anonymous rate limit
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;

                return Err(unsupported_mechanism(mechanism));
            };

            // Authenticate. Hearth Mail: on the paths mail programs use
            // (ActiveSync and its Autodiscover, JMAP), a Basic password is a
            // Hearth app password (common::auth::hearth), and the session it
            // opens reaches mail only. Every other path (the management API)
            // takes an API key, and never asks Hearth.
            // A Hearth sign-in runs out with Hearth's answer (`expires_at`
            // below), so the cache here never keeps a revoked app password
            // alive
            let req_auth =
                AuthRequest::from_credentials(credentials, session.session_id, session.remote_ip);
            // Noted before Hearth may be asked (HttpAuthCache::hearth_sign_in)
            let hearth_epoch = self.core.hearth.as_ref().map(|hearth| hearth.epoch());
            let session_epoch = self.inner.data.session_ends.epoch();
            let access_token = match mail_route {
                Some(protocol) => self.authenticate_as(&req_auth, protocol).await?,
                None => self.authenticate(&req_auth).await?,
            };

            // Cache credentials
            // Hearth Mail: an hour at most (the revision check above drops it
            // sooner when the account changes), and never past the sign-in's
            // own end (a Hearth answer's five minutes)
            let lifetime = HTTP_SIGN_IN_LIFETIME;
            let lifetime = match access_token.expires_at() {
                Some(expires_at) => (UNIX_EPOCH + Duration::from_secs(expires_at))
                    .duration_since(SystemTime::now())
                    .unwrap_or_default()
                    .min(lifetime),
                None => lifetime,
            };
            // A Hearth sign-in keeps its mailbox and count, for the check on
            // every reuse; one whose mailbox can't be read is not kept (it
            // could not be checked). Without the channel (a test build's
            // stand-in) there is nothing that ends sign-ins early
            let via_hearth = matches!(
                access_token.origin_arc().as_deref(),
                Some(Via::HearthAppPassword)
            );
            let hearth_sign_in = match hearth_epoch {
                Some(epoch) if via_hearth => self
                    .try_account(access_token.account_id())
                    .await
                    .ok()
                    .flatten()
                    .map(|account| (account.name().to_lowercase().into_boxed_str(), epoch)),
                _ => None,
            };
            let keep = !(via_hearth && hearth_epoch.is_some() && hearth_sign_in.is_none());
            if !lifetime.is_zero() && keep {
                self.inner.cache.http_auth.insert(
                    token.into(),
                    HttpAuthCache {
                        account_id: access_token.account_id(),
                        revision: access_token.revision(),
                        credential_id: access_token.credential_id(),
                        expires: Instant::now() + lifetime,
                        origin: access_token.origin_arc(),
                        expires_at: access_token.expires_at(),
                        hearth_sign_in,
                        session_epoch,
                    },
                );
            }

            // Enforce authenticated rate limit
            self.is_http_authenticated_request_allowed(&access_token, session.remote_ip)
                .await
                .map(|in_flight| (in_flight, access_token))
        } else {
            // Enforce anonymous rate limit
            self.is_http_anonymous_request_allowed(session.remote_ip)
                .await?;

            Err(trc::AuthEvent::Failed
                .into_err()
                .details("Missing Authorization header.")
                .caused_by(trc::location!()))
        }
    }
}

/// Hearth Mail: the kind of mail program an HTTP request with credentials
/// comes from, when its path is one that mail programs use: a phone over
/// Exchange ActiveSync (and its Autodiscover), or a JMAP client (the API,
/// the session, uploads, downloads, push). `None` for every other path,
/// where a Hearth app password is never asked about.
fn mail_program_route(path: &str) -> Option<SignInProtocol> {
    let mut parts = path.trim_start_matches('/').split('/');
    let first = parts.next().unwrap_or_default();
    if first.eq_ignore_ascii_case("Microsoft-Server-ActiveSync")
        || first.eq_ignore_ascii_case("autodiscover")
    {
        return Some(SignInProtocol::ActiveSync);
    }
    let second = parts.next().unwrap_or_default();
    match (first, second) {
        ("jmap", "" | "session" | "upload" | "download" | "eventsource" | "ws")
        | (".well-known", "jmap") => Some(SignInProtocol::Jmap),
        _ => None,
    }
}

pub trait HttpHeaders {
    fn authorization(&self) -> Option<(&str, &str)>;
    fn authorization_basic(&self) -> Option<&str>;
}

impl HttpHeaders for HttpRequest {
    fn authorization(&self) -> Option<(&str, &str)> {
        self.headers()
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.split_once(' ').map(|(l, t)| (l, t.trim())))
    }

    fn authorization_basic(&self) -> Option<&str> {
        self.authorization().and_then(|(l, t)| {
            if l.eq_ignore_ascii_case("basic") {
                Some(t)
            } else {
                None
            }
        })
    }
}

fn decode_plain_auth(token: &str) -> Option<Credentials> {
    base64_decode(token.as_bytes())
        .and_then(|token| String::from_utf8(token).ok())
        .and_then(|token| {
            token
                .split_once(':')
                .map(|(login, secret)| Credentials::Basic {
                    username: login.trim().to_lowercase(),
                    secret: secret.to_string(),
                })
        })
}

#[cfg(test)]
mod tests {
    use super::mail_program_route;
    use common::hearth::auth::SignInProtocol;

    #[test]
    fn only_mail_program_paths_ask_hearth() {
        for path in [
            "/Microsoft-Server-ActiveSync",
            "/microsoft-server-activesync",
            "/autodiscover/autodiscover.xml",
            "/Autodiscover/Autodiscover.xml",
        ] {
            assert_eq!(
                mail_program_route(path),
                Some(SignInProtocol::ActiveSync),
                "{path}"
            );
        }
        for path in [
            "/jmap",
            "/jmap/",
            "/jmap/session",
            "/jmap/upload/a/",
            "/jmap/download/a/b/c",
            "/jmap/eventsource/",
            "/jmap/ws",
            "/.well-known/jmap",
        ] {
            assert_eq!(
                mail_program_route(path),
                Some(SignInProtocol::Jmap),
                "{path}"
            );
        }
        for path in [
            "/api/account",
            "/api",
            "/jmapx",
            "/jmap/other",
            "/metrics/prometheus",
            "/",
            "",
        ] {
            assert_eq!(mail_program_route(path), None, "{path}");
        }
    }
}

impl HearthSignInCheck for Server {
    fn hearth_sign_in_current(&self, cached: &HttpAuthCache) -> bool {
        match &cached.hearth_sign_in {
            // Without the channel no Hearth sign-in is good any more
            Some((mailbox, epoch)) => self
                .core
                .hearth
                .as_ref()
                .is_some_and(|hearth| hearth.is_current(mailbox, *epoch)),
            None => true,
        }
    }
}

/// Hearth Mail: whether a cached HTTP sign-in made with a Hearth app
/// password may still be reused (`HttpAuthCache::hearth_sign_in`).
trait HearthSignInCheck {
    fn hearth_sign_in_current(&self, cached: &HttpAuthCache) -> bool;
}

/// Hearth Mail: a Basic credential that doesn't decode is still a credential (a
/// password sent without base64, say): the error gives its length only.
fn basic_decode_error(token: &str) -> trc::Error {
    trc::AuthEvent::Error
        .into_err()
        .details("Failed to decode Basic auth request.")
        .ctx(trc::Key::Size, token.len())
        .caused_by(trc::location!())
}

/// Hearth Mail: an unknown scheme's credential (`Token <key>`, `ApiKey ...`)
/// stays out of the error; the scheme's name is enough.
fn unsupported_mechanism(mechanism: &str) -> trc::Error {
    trc::AuthEvent::Error
        .into_err()
        .reason("Unsupported authentication mechanism.")
        .details(mechanism.chars().take(32).collect::<String>())
        .caused_by(trc::location!())
}

#[cfg(test)]
mod credential_error_tests {
    use super::*;

    #[test]
    fn auth_errors_carry_no_credential() {
        for err in [
            basic_decode_error("john:hunter2-not-base64"),
            unsupported_mechanism("Token"),
        ] {
            let text = format!("{:?}", err.keys());
            assert!(!text.contains("hunter2"), "{text}");
        }
        assert_eq!(
            unsupported_mechanism("Token").value_as_str(trc::Key::Details),
            Some("Token")
        );
    }
}
