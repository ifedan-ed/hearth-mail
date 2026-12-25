/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

//! How every sign-in is decided (docs/integration.md, section 6).
//!
//! There is one way to a mailbox: a password Hearth checks (auth::hearth).
//! The server holds no password that opens mail. What is left here:
//!
//! - A user name and password from a mail program (IMAP, POP3, SMTP
//!   submission, ManageSieve, HTTP Basic on JMAP and ActiveSync) is asked
//!   of Hearth over the channel. A server without the channel signs no
//!   mailbox in.
//! - An API key (HTTP Bearer) signs its account in to the management API
//!   with the key's own permissions. This is how Hearth administers the
//!   server.
//! - The recovery administrator (`HEARTH_MAIL_RECOVERY_ADMIN`), honoured
//!   only while the server runs in recovery mode or has no store yet
//!   (store::build::registry), is the break-glass administrator. It opens
//!   no mailbox: it administers the server.
//!
//! A user name and password on any other HTTP path (the management API,
//! the API's own pages) is refused unless it is the recovery
//! administrator's.

use crate::{
    Server,
    auth::{AccessToken, AuthRequest, credential::ApiKey, lockout::SignInGuard},
    hearth::auth::SignInProtocol,
};
use directory::{Credentials, core::secret::verify_secret_hash};
use hearth_mail_features::audit::Via;
use registry::schema::{
    enums::Permission,
    structs::{self, Credential},
};
use std::net::IpAddr;
use store::write::now;
use trc::AddContext;

/// A login as typed, lowercased, with where its domain starts.
#[derive(PartialEq, Eq)]
pub struct Username {
    pub name: String,
    pub domain_start: usize,
}

impl Server {
    /// Signs in with the credentials of `req` on one of the server's own
    /// APIs: an API key, or the recovery administrator. A mail program
    /// signs in with [`Self::authenticate_as`].
    pub async fn authenticate(&self, req: &AuthRequest) -> trc::Result<AccessToken> {
        self.authenticate_with(req, None).await
    }

    /// A mail program's sign-in over `protocol` (IMAP, POP3, SMTP
    /// submission, ManageSieve, or HTTP Basic for JMAP and ActiveSync): a
    /// user name and password is checked with Hearth (auth::hearth).
    pub async fn authenticate_as(
        &self,
        req: &AuthRequest,
        protocol: SignInProtocol,
    ) -> trc::Result<AccessToken> {
        self.authenticate_with(req, Some(protocol)).await
    }

    async fn authenticate_with(
        &self,
        req: &AuthRequest,
        protocol: Option<SignInProtocol>,
    ) -> trc::Result<AccessToken> {
        // Hearth Mail: the recovery administrator's wait after wrong
        // passwords holds a stranger back before the password is looked
        // at (auth::lockout); Hearth counts mailbox sign-ins itself
        let guard = self.sign_in_guard(req).await?;
        if let Some(guard) = &guard {
            guard.check_wait(self).await?;
        }
        // Noted before anything is checked: an end of the account's sessions
        // from here on ends the one opened below (auth::session_ends)
        let session_epoch = self.inner.data.session_ends.epoch();
        match Box::pin(self.route_auth_request(req, protocol))
            .await
            .map(|token| token.with_session_epoch(Some(session_epoch)))
            // Hearth Mail: AL-2: a locked account fails as a wrong password does,
            // so the right password learns nothing
            .and_then(|token| {
                if token.is_locked() {
                    Err(trc::AuthEvent::Failed
                        .into_err()
                        .ctx(trc::Key::AccountId, token.account_id())
                        .reason("Account is locked"))
                } else {
                    Ok(token)
                }
            })
            // Hearth Mail: #792, answered as a wrong password, not a disconnect
            .and_then(|token| token.assert_may_sign_in(Permission::Authenticate))
        {
            Ok(token) => {
                // Hearth Mail: AU-1.4, AU-1.5
                self.audit_sign_in(req, &token).await;
                if let Some(guard) = &guard {
                    guard.succeeded(self).await?;
                }
                Ok(token)
            }
            Err(err) => {
                // Hearth Mail: AU-1.4
                if matches!(err.as_ref(), trc::EventType::Auth(trc::AuthEvent::Failed)) {
                    self.audit_sign_in_failed(req).await;
                }

                // Random delay to mitigate user enumeration attacks
                #[cfg(not(feature = "test_mode"))]
                {
                    use store::rand::{self, RngExt};

                    let delay = rand::rng().random_range(50..500);
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }

                if matches!(
                    err.as_ref(),
                    trc::EventType::Auth(trc::AuthEvent::Failed)
                        | trc::EventType::Security(trc::SecurityEvent::IpUnauthorized)
                ) && let Some(guard) = &guard
                    && guard.failed(self).await?
                {
                    Err(trc::SecurityEvent::AuthenticationBan
                        .into_err()
                        .ctx(trc::Key::RemoteIp, req.remote_ip)
                        .ctx_opt(trc::Key::AccountName, req.username().map(|s| s.to_string())))
                } else {
                    Err(err.ctx(trc::Key::RemoteIp, req.remote_ip))
                }
            }
        }
    }

    async fn route_auth_request(
        &self,
        req: &AuthRequest,
        protocol: Option<SignInProtocol>,
    ) -> trc::Result<AccessToken> {
        match &req.credentials {
            Credentials::Basic {
                username, secret, ..
            } => {
                if let Some(result) = self.recovery_admin_sign_in(req, username, secret).await {
                    return result;
                }
                let Some(protocol) = protocol else {
                    return Err(trc::AuthEvent::Failed
                        .into_err()
                        .ctx(trc::Key::AccountName, username.to_string())
                        .ctx(trc::Key::SpanId, req.session_id)
                        .reason(
                            "A password signs in only a mail program; this path takes an \
                             API key",
                        ));
                };
                let mut login = Username::new(username);
                self.add_missing_domain(&mut login);
                self.hearth_sign_in(req, &login, secret, protocol).await
            }
            Credentials::Bearer { token, .. } => {
                if let Some(key) = ApiKey::parse(token) {
                    return self
                        .validate_api_key(
                            key.account_id,
                            key.credential_id,
                            key.secret.as_ref(),
                            req.remote_ip,
                            req.session_id,
                        )
                        .await
                        // Hearth Mail: AU-5
                        .map(|token| {
                            token.with_origin(Via::ApiKey {
                                id: key.credential_id,
                            })
                        });
                }

                #[cfg(feature = "dev_mode")]
                if std::env::var("API_TOKEN_ADMIN").is_ok_and(|admin_token| &admin_token == token) {
                    return Ok(AccessToken::new_admin());
                }

                Err(trc::AuthEvent::Failed
                    .into_err()
                    .ctx(trc::Key::SpanId, req.session_id)
                    .reason("A bearer token must be an API key"))
            }
        }
    }

    /// The recovery administrator's sign-in, when the login is its name
    /// (`None` otherwise). It is set only while the server runs in
    /// recovery mode or has no store yet, and it administers the server:
    /// it opens no mailbox, and signing in as someone else is not offered.
    async fn recovery_admin_sign_in(
        &self,
        req: &AuthRequest,
        username: &str,
        secret: &str,
    ) -> Option<trc::Result<AccessToken>> {
        let (admin, hash) = self.registry().recovery_admin()?;
        if !username.trim().eq_ignore_ascii_case(admin) {
            return None;
        }
        Some(match verify_secret_hash(hash, secret.as_bytes()).await {
            Ok(true) => {
                trc::event!(
                    Auth(trc::AuthEvent::Success),
                    AccountName = admin.to_string(),
                    SpanId = req.session_id,
                );
                // Hearth Mail: AU-1.5, AU-5
                Ok(AccessToken::new_admin().with_origin(Via::Recovery))
            }
            Ok(false) => Err(trc::AuthEvent::Failed
                .into_err()
                .ctx(trc::Key::AccountName, admin.to_string())
                .ctx(trc::Key::SpanId, req.session_id)
                .reason("Recovery administrator authentication failed")),
            Err(err) => Err(err),
        })
    }

    /// An API key's sign-in: the key named by `credential_id` on the
    /// account, its secret, and its expiry. Only API keys: the account's
    /// password and any app password stored from before are no way in.
    async fn validate_api_key(
        &self,
        account_id: u32,
        credential_id: u32,
        secret: &[u8],
        remote_ip: IpAddr,
        span_id: u64,
    ) -> trc::Result<AccessToken> {
        if let Some(account) = self
            .registry()
            .object::<structs::Account>(account_id.into())
            .await?
            .and_then(|account| account.into_user())
        {
            // Find credential by credential_id
            let mut authenticated = false;
            for credential in account
                .credentials
                .iter()
                .filter_map(|credential| match credential {
                    Credential::ApiKey(key) => Some(key),
                    _ => None,
                })
            {
                if credential.credential_id.document_id() == credential_id {
                    if !verify_secret_hash(&credential.secret, secret).await? {
                        return Err(trc::AuthEvent::Failed
                            .into_err()
                            .ctx(trc::Key::AccountName, account.name)
                            .ctx(trc::Key::AccountId, account_id)
                            .ctx(trc::Key::Id, credential_id)
                            .ctx(trc::Key::SpanId, span_id)
                            .reason("Invalid credential secret"));
                    }

                    if credential
                        .expires_at
                        .as_ref()
                        .is_some_and(|exp| exp.timestamp() < now() as i64)
                    {
                        return Err(trc::AuthEvent::CredentialExpired
                            .into_err()
                            .ctx(trc::Key::AccountName, account.name)
                            .ctx(trc::Key::AccountId, account_id)
                            .ctx(trc::Key::Id, credential_id)
                            .ctx(trc::Key::SpanId, span_id)
                            .reason("Credential has expired"));
                    }

                    trc::event!(
                        Auth(trc::AuthEvent::Success),
                        AccountName = account.name.clone(),
                        AccountId = account_id,
                        Id = credential_id,
                        SpanId = span_id,
                        Details = "Authenticated with API key"
                    );

                    authenticated = true;
                    break;
                }
            }

            if authenticated {
                let token = self
                    .access_token_from_account(account_id, structs::Account::User(account))
                    .await?;

                AccessToken::new_scoped(token, credential_id, remote_ip)
                    .add_context(|ctx| ctx.span_id(span_id))
            } else {
                Err(trc::AuthEvent::Failed
                    .into_err()
                    .ctx(trc::Key::AccountId, account_id)
                    .ctx(trc::Key::Id, credential_id)
                    .ctx(trc::Key::SpanId, span_id)
                    .reason("API key not found for account"))
            }
        } else {
            Err(trc::AuthEvent::Failed
                .into_err()
                .ctx(trc::Key::AccountId, account_id)
                .ctx(trc::Key::SpanId, span_id)
                .reason("Account not found for API key"))
        }
    }

    /// Hearth Mail: the lockout's guard of a sign-in with a login and a
    /// password: the recovery administrator's only. Mailbox logins are
    /// Hearth's to count (its lockout answers 429, auth::hearth), and
    /// tokens can't be guessed (a refused one fails, is logged, and counts
    /// toward nothing).
    async fn sign_in_guard(&self, req: &AuthRequest) -> trc::Result<Option<SignInGuard>> {
        let Credentials::Basic { username, .. } = &req.credentials else {
            return Ok(None);
        };
        match self.registry().recovery_admin() {
            Some((admin, _)) if username.trim().eq_ignore_ascii_case(admin) => {
                SignInGuard::begin(self, admin, req.remote_ip)
                    .await
                    .map(Some)
            }
            _ => Ok(None),
        }
    }

    /// The default domain on a login typed without one, with a warning.
    fn add_missing_domain(&self, address: &mut Username) {
        if address.domain().is_none() {
            trc::event!(
                Auth(trc::AuthEvent::Warning),
                AccountName = address.address().to_string(),
                Reason = "No domain in username",
            );
            address.domain_start = address.name.len() + 1;
            address.name = format!("{}@{}", address.name, self.core.email.default_domain_name);
        }
    }
}

impl Username {
    /// The login as typed, lowercased.
    pub fn new(address: &str) -> Self {
        let mut username = Username {
            name: String::with_capacity(address.len()),
            domain_start: usize::MAX,
        };
        for ch in address.chars() {
            if ch != '@' {
                for lower in ch.to_lowercase() {
                    username.name.push(lower);
                }
            } else {
                username.name.push(ch);
                username.domain_start = username.name.len();
            }
        }
        username
    }

    pub fn address(&self) -> &str {
        self.name.as_str()
    }

    pub fn local(&self) -> &str {
        self.name
            .get(..self.domain_start.saturating_sub(1))
            .unwrap_or_default()
    }

    pub fn domain(&self) -> Option<&str> {
        self.name.get(self.domain_start..)
    }
}

impl AuthRequest {
    pub fn from_credentials(credentials: Credentials, session_id: u64, remote_ip: IpAddr) -> Self {
        Self {
            credentials,
            session_id,
            remote_ip,
        }
    }

    pub fn from_plain(
        user: impl Into<String>,
        pass: impl Into<String>,
        session_id: u64,
        remote_ip: IpAddr,
    ) -> Self {
        Self::from_credentials(
            Credentials::Basic {
                username: user.into(),
                secret: pass.into(),
            },
            session_id,
            remote_ip,
        )
    }

    pub fn username(&self) -> Option<&str> {
        match &self.credentials {
            Credentials::Basic { username, .. } => Some(username.as_str()),
            Credentials::Bearer { username, .. } => username.as_deref(),
        }
    }
}
