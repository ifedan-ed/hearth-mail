/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Mail programs signing in with a Hearth app password
//! (docs/integration.md, section 6).
//!
//! On a server that belongs to a Hearth installation, people make an app
//! password in Hearth ("Mail" scope) and give it to their mail program.
//! This server doesn't hold it, so it asks Hearth over the channel
//! (`common::hearth::auth`). What this file decides is the order, and what
//! each answer means for the sign-in:
//!
//! 0. A yes Hearth gave for the same login and password in the last five
//!    minutes is taken as it stands (`common::hearth::auth`).
//! 1. A password this server holds is checked here first, exactly as
//!    without Hearth: the account's stored password (with its second
//!    factor), the domain's directory, an app password made on this
//!    server. If it is right, Hearth is never asked.
//! 2. Only when that check refuses is Hearth asked. A yes names the
//!    mailbox; it must be an existing person's account here (a sign-in
//!    never makes one), and the session is what that account's own
//!    password would give: same permissions, same limits.
//! 3. With `hearthAuthOnly` on the domain (`x:Domain`), step 1 is left
//!    out for stored passwords and directories, so only Hearth's answer
//!    counts. That is the switch for the day everyone in a domain has an
//!    app password. App passwords made on this server are untouched by
//!    it: they are recognised by their form and were never the "old
//!    password".
//!
//! Hearth is never a way around this server's own protections, and never
//! a reason to accept anything:
//!
//! - Hearth's "no" is an ordinary failed sign-in
//!   (`AuthEvent::Failed`), so it counts toward the bans for repeated
//!   failures like a wrong password.
//! - Hearth's lockout (429) and a Hearth that can't be asked are a
//!   temporary failure (`AuthEvent::HearthUnavailable`): the mail program
//!   is told to try again and keeps its password. Neither counts as a
//!   failed sign-in, because Hearth already counted the first and the
//!   second isn't the person's doing. A wrong stored password that was
//!   refused in step 1 still counts, so guessing stored passwords isn't
//!   free while Hearth is away.
//! - Signing in as someone else with a master password, the recovery
//!   administrator, tokens, passkeys and the server's own sign-in pages
//!   (the OAuth page the admin console uses) never come here.

use crate::{
    Server,
    auth::{AccessToken, AuthRequest, authentication::UsernameParts, credential::AppPassword},
    hearth::{
        HearthChannel,
        auth::{SignInProtocol, Verdict},
    },
};
use inbuxa_features::audit::Via;

impl Server {
    /// A mail program's sign-in with a user name and password, on a
    /// server with the channel to Hearth: the order the module describes.
    pub(super) async fn hearth_or_stored_sign_in(
        &self,
        hearth: &HearthChannel,
        req: &AuthRequest,
        username: &UsernameParts,
        secret: &str,
        mfa_token: Option<&str>,
        protocol: SignInProtocol,
    ) -> trc::Result<AccessToken> {
        // What the client typed, unchanged, is what Hearth is asked with
        let login = req.username().unwrap_or_default();

        // A yes Hearth gave for exactly this login and password in the
        // last minutes settles it before anything slower: a mail program
        // signs in again and again, and checking a password that isn't
        // the stored one against the stored one's hash each time would
        // cost far more than the question to Hearth ever did
        if let Some((account, until)) = hearth.remembered(login, secret) {
            return self.hearth_session(req, account, until).await;
        }

        // Step 1, unless the domain takes Hearth's word only
        let hearth_only =
            self.is_hearth_auth_only(username).await? && AppPassword::parse(secret).is_none();
        let mut stored_refusal = None;
        if !hearth_only {
            match self
                .stored_password_sign_in(req, username, secret, mfa_token)
                .await
            {
                Ok(token) => return Ok(token),
                Err(err) if err.matches(trc::EventType::Auth(trc::AuthEvent::Failed)) => {
                    stored_refusal = Some(err);
                }
                // Anything else (a second factor is needed, the store
                // failed) is an answer about a password held here
                Err(err) => return Err(err),
            }
        }

        // Step 2
        match hearth
            .check_app_password(login, secret, protocol, req.remote_ip)
            .await
        {
            Verdict::Valid { account, until } => self.hearth_session(req, account, until).await,
            Verdict::Refused => Err(stored_refusal.unwrap_or_else(|| {
                trc::AuthEvent::Failed
                    .into_err()
                    .ctx(trc::Key::AccountName, login.to_string())
                    .ctx(trc::Key::SpanId, req.session_id)
                    .reason("Hearth refused the credentials")
            })),
            Verdict::Locked { retry_after } => {
                let err = self
                    .hearth_unavailable(req, stored_refusal.is_some(), "Hearth's lockout applies")
                    .await?;
                Err(match retry_after {
                    Some(seconds) => err.ctx(trc::Key::Expires, seconds),
                    None => err,
                })
            }
            Verdict::Unavailable(reason) => Err(self
                .hearth_unavailable(req, stored_refusal.is_some(), reason)
                .await?
                .ctx(trc::Key::Url, hearth.url().to_string())),
        }
    }

    /// The session for the mailbox Hearth named: the token a
    /// stored-password sign-in builds, and no more. It runs out with
    /// Hearth's answer (`until`), so nothing that remembers a sign-in (the
    /// HTTP sign-in cache) keeps a revoked app password alive past the
    /// cache time.
    async fn hearth_session(
        &self,
        req: &AuthRequest,
        account: String,
        until: u64,
    ) -> trc::Result<AccessToken> {
        let Some(account_id) = self.hearth_account_id(&account).await? else {
            // Hearth knows a mailbox this server doesn't have: a fault
            // between the two directories, said plainly in the log; to the
            // client, a failed sign-in
            return Err(trc::AuthEvent::Failed
                .into_err()
                .ctx(trc::Key::AccountName, account)
                .ctx(trc::Key::SpanId, req.session_id)
                .reason(
                    "Hearth accepted the app password for a mailbox that is not a person's \
                     account on this server",
                ));
        };
        trc::event!(
            Auth(trc::AuthEvent::Success),
            AccountName = account,
            AccountId = account_id,
            SpanId = req.session_id,
            Details = "Authenticated with a Hearth app password",
        );
        self.access_token(account_id)
            .await
            .and_then(|token| AccessToken::new(token, req.remote_ip))
            .map(|token| {
                token
                    .with_origin(Via::Password)
                    .with_expires_at(Some(until))
            })
    }

    /// Whether the sign-in is to a domain that takes Hearth app passwords
    /// only: the domain of the address signed in with, or the domain of
    /// the account's own address when the login is one of its aliases in
    /// another domain. An address this server doesn't know isn't one.
    async fn is_hearth_auth_only(&self, username: &UsernameParts) -> trc::Result<bool> {
        let login = username.auth_as();
        let Some(domain) = login.domain() else {
            return Ok(false);
        };
        let Some(domain) = self.domain(domain).await? else {
            return Ok(false);
        };
        if domain.is_hearth_auth_only() {
            return Ok(true);
        }
        let Some(account_id) = self.account_id_from_parts(login.local(), domain.id).await? else {
            return Ok(false);
        };
        let account = self.account(account_id).await?;
        match account.addresses.first() {
            Some(own) if own.domain_id != domain.id => Ok(self
                .domain_by_id(own.domain_id)
                .await?
                .is_some_and(|domain| domain.is_hearth_auth_only())),
            _ => Ok(false),
        }
    }

    /// The person's account `address` names, if this server has one.
    /// Never a group, and never made here.
    async fn hearth_account_id(&self, address: &str) -> trc::Result<Option<u32>> {
        let Some(account_id) = self.account_id_from_email(address, false).await? else {
            return Ok(None);
        };
        // Read from the account cache every sign-in already uses
        Ok(self
            .try_account(account_id)
            .await?
            .filter(|account| account.is_user_account())
            .map(|_| account_id))
    }

    /// The temporary failure a mail program gets when Hearth holds the
    /// sign-in back or can't be asked. `stored_refused` says a password
    /// held here was tried and was wrong: that attempt is counted toward
    /// the ban for repeated failures (and the ban returned when it is
    /// reached), as it would be without Hearth.
    async fn hearth_unavailable(
        &self,
        req: &AuthRequest,
        stored_refused: bool,
        reason: impl std::fmt::Display,
    ) -> trc::Result<trc::Error> {
        if stored_refused
            && self.has_auth_fail2ban()
            && self
                .is_auth_fail2banned(req.remote_ip, req.username())
                .await?
        {
            return Err(trc::SecurityEvent::AuthenticationBan
                .into_err()
                .ctx(trc::Key::RemoteIp, req.remote_ip)
                .ctx_opt(
                    trc::Key::AccountName,
                    req.username().map(|name| name.to_string()),
                ));
        }
        Ok(trc::AuthEvent::HearthUnavailable
            .into_err()
            .ctx_opt(
                trc::Key::AccountName,
                req.username().map(|name| name.to_string()),
            )
            .ctx(trc::Key::SpanId, req.session_id)
            .reason(reason))
    }
}
