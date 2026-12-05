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
//! 0. A yes Hearth gave for the same login, password and protocol in the
//!    last five minutes is taken as it stands (`common::hearth::auth`).
//! 1. A password this server holds is checked here first, exactly as
//!    without Hearth: the account's stored password (with its second
//!    factor), the domain's directory, an app password made on this
//!    server. If it is right, Hearth is never asked.
//! 2. Only when that check refuses is Hearth asked. A yes names the
//!    mailbox; it must be an existing person's account here (a sign-in
//!    never makes one), and the typed login must be an address of that
//!    very account here (its own address or an alias; a group's or a
//!    list's address, or one nobody has here, is refused). The session reaches mail only
//!    (HEARTH_MAIL_PERMISSIONS, cut down to what the account itself may
//!    do): an app password made for a phone never opens the management
//!    API, API keys, the account's password or its settings, whoever the
//!    account is. Its audit origin is `HearthAppPassword`.
//! 3. With `hearthAuthOnly` on the domain (`x:Domain`), step 1 is left
//!    out for stored passwords and directories, so only Hearth's answer
//!    counts. That is the switch for the day everyone in a domain has an
//!    app password. App passwords made on this server are untouched by
//!    it: they are recognised by their form and were never the "old
//!    password". Every other way in is closed to mail for the domain's
//!    accounts: OAuth and external-directory (OIDC) tokens, and signing in
//!    as someone else with the password of a master on such a domain; an
//!    administrator's admin console stays, without mail and without the
//!    ways around it (`hearth_console_scope`). Switching it either way
//!    drops the domain's cached HTTP sign-ins (`cache::invalidate`), and a
//!    server started without the channel while a domain has it on stops
//!    (`hearth::check_hearth_only_domains`).
//!
//! Hearth is never a way around this server's own protections, and never
//! a reason to accept anything:
//!
//! - Hearth's "no" is an ordinary failed sign-in
//!   (`AuthEvent::Failed`), so it counts toward the bans for repeated
//!   failures like a wrong password.
//! - Hearth's lockout (429) and a Hearth that can't be asked are a
//!   temporary failure (`AuthEvent::HearthUnavailable`): the mail program
//!   is told to try again and keeps its password. A lockout is kept here
//!   for the wait Hearth named and answered without asking Hearth again;
//!   the attempt that met it counts once as a failed sign-in, later ones
//!   don't. A Hearth that can't be asked isn't the person's doing and
//!   doesn't count. A wrong stored password that was refused in step 1
//!   still counts, and is audited as a failed sign-in, so guessing stored
//!   passwords isn't free while Hearth is away.
//! - At most MAX_IN_FLIGHT sign-ins wait for Hearth at once; more are a
//!   temporary failure at once (`common::hearth::auth`).
//! - Signing in as someone else with a master password, the recovery
//!   administrator, tokens, passkeys and the server's own sign-in pages
//!   (the OAuth page the admin console uses) never come here.

use crate::{
    Server,
    auth::{
        AccessScope, AccessToken, AuthRequest, Permissions, authentication::UsernameParts,
        credential::AppPassword, permissions::BuildPermissions,
    },
    hearth::{
        HearthChannel,
        auth::{SignInProtocol, Verdict},
    },
};
use inbuxa_features::audit::Via;
use registry::schema::enums::Permission;

/// The scope of a session a Hearth app password opens, among an account's
/// credential scopes (`AccessTokenInner::scopes`): a number no stored
/// credential has (they are document ids), so a cached session that names
/// it is renewed with the same reach and no more.
pub const HEARTH_APP_PASSWORD_SCOPE: u32 = u32::MAX - 1;

/// What a session opened by a Hearth app password may do: read, write and
/// send mail, over every protocol mail programs use, and the mail parts of
/// JMAP (mailboxes, messages, identities, submissions, the vacation reply,
/// Sieve, quotas, blobs, push). Nothing that manages accounts, credentials,
/// API keys, app passwords, settings or the registry, and no
/// impersonation: an administrator's phone password must not open the
/// management API. Listed one by one on purpose, so a permission added
/// later is not given to app passwords without a decision.
const HEARTH_MAIL_PERMISSIONS: &[Permission] = &[
    Permission::Authenticate,
    Permission::AuthenticateWithAlias,
    Permission::EmailSend,
    Permission::EmailReceive,
    // JMAP for mail
    Permission::JmapPushSubscriptionGet,
    Permission::JmapPushSubscriptionCreate,
    Permission::JmapPushSubscriptionUpdate,
    Permission::JmapPushSubscriptionDestroy,
    Permission::JmapMailboxGet,
    Permission::JmapMailboxChanges,
    Permission::JmapMailboxQuery,
    Permission::JmapMailboxQueryChanges,
    Permission::JmapMailboxCreate,
    Permission::JmapMailboxUpdate,
    Permission::JmapMailboxDestroy,
    Permission::JmapThreadGet,
    Permission::JmapThreadChanges,
    Permission::JmapEmailGet,
    Permission::JmapEmailChanges,
    Permission::JmapEmailQuery,
    Permission::JmapEmailQueryChanges,
    Permission::JmapEmailCreate,
    Permission::JmapEmailUpdate,
    Permission::JmapEmailDestroy,
    Permission::JmapEmailCopy,
    Permission::JmapEmailImport,
    Permission::JmapEmailParse,
    Permission::JmapSearchSnippetGet,
    Permission::JmapIdentityGet,
    Permission::JmapIdentityChanges,
    Permission::JmapIdentityCreate,
    Permission::JmapIdentityUpdate,
    Permission::JmapIdentityDestroy,
    Permission::JmapEmailSubmissionGet,
    Permission::JmapEmailSubmissionChanges,
    Permission::JmapEmailSubmissionQuery,
    Permission::JmapEmailSubmissionQueryChanges,
    Permission::JmapEmailSubmissionCreate,
    Permission::JmapEmailSubmissionUpdate,
    Permission::JmapEmailSubmissionDestroy,
    Permission::JmapVacationResponseGet,
    Permission::JmapVacationResponseCreate,
    Permission::JmapVacationResponseUpdate,
    Permission::JmapVacationResponseDestroy,
    Permission::JmapSieveScriptGet,
    Permission::JmapSieveScriptQuery,
    Permission::JmapSieveScriptValidate,
    Permission::JmapSieveScriptCreate,
    Permission::JmapSieveScriptUpdate,
    Permission::JmapSieveScriptDestroy,
    // Who else is here (shared folders), read only
    Permission::JmapPrincipalGet,
    Permission::JmapPrincipalQuery,
    Permission::JmapPrincipalChanges,
    Permission::JmapPrincipalQueryChanges,
    Permission::JmapQuotaGet,
    Permission::JmapQuotaChanges,
    Permission::JmapQuotaQuery,
    Permission::JmapQuotaQueryChanges,
    Permission::JmapBlobGet,
    Permission::JmapBlobCopy,
    Permission::JmapBlobLookup,
    Permission::JmapBlobUpload,
    Permission::JmapShareNotificationGet,
    Permission::JmapShareNotificationChanges,
    Permission::JmapShareNotificationQuery,
    Permission::JmapShareNotificationQueryChanges,
    Permission::JmapShareNotificationUpdate,
    Permission::JmapShareNotificationDestroy,
    Permission::JmapCoreEcho,
    // IMAP
    Permission::ImapAuthenticate,
    Permission::ImapAclGet,
    Permission::ImapAclSet,
    Permission::ImapMyRights,
    Permission::ImapListRights,
    Permission::ImapAppend,
    Permission::ImapCapability,
    Permission::ImapId,
    Permission::ImapCopy,
    Permission::ImapMove,
    Permission::ImapCreate,
    Permission::ImapDelete,
    Permission::ImapEnable,
    Permission::ImapExpunge,
    Permission::ImapFetch,
    Permission::ImapIdle,
    Permission::ImapList,
    Permission::ImapLsub,
    Permission::ImapNamespace,
    Permission::ImapRename,
    Permission::ImapSearch,
    Permission::ImapSort,
    Permission::ImapSelect,
    Permission::ImapExamine,
    Permission::ImapStatus,
    Permission::ImapStore,
    Permission::ImapSubscribe,
    Permission::ImapThread,
    // POP3
    Permission::Pop3Authenticate,
    Permission::Pop3List,
    Permission::Pop3Uidl,
    Permission::Pop3Stat,
    Permission::Pop3Retr,
    Permission::Pop3Dele,
    // ManageSieve
    Permission::SieveAuthenticate,
    Permission::SieveListScripts,
    Permission::SieveSetActive,
    Permission::SieveGetScript,
    Permission::SievePutScript,
    Permission::SieveDeleteScript,
    Permission::SieveRenameScript,
    Permission::SieveCheckScript,
    Permission::SieveHaveSpace,
];

/// The scope of an administrator's admin-console session on a domain that
/// takes Hearth app passwords only (`hearthAuthOnly`): another number no
/// stored credential has.
pub const HEARTH_CONSOLE_SCOPE: u32 = u32::MAX - 2;

/// The scope a Hearth app password's session gets in an account whose own
/// permissions are `account`: the mail permissions it has, nothing else.
/// Every account's token carries it (one more entry), so a session can be
/// opened or renewed from the account cache alone.
pub(crate) fn hearth_mail_scope(account: &Permissions) -> AccessScope {
    let mut permissions = Permissions::from_permission(HEARTH_MAIL_PERMISSIONS);
    permissions.intersection(account);
    AccessScope::new(permissions, HEARTH_APP_PASSWORD_SCOPE)
}

/// What an admin-console session on a `hearthAuthOnly` domain loses beyond
/// the mail permissions: each is a way to mail around the switch.
/// `Impersonate` makes every account the session's own (its messages, its
/// blobs, its settings), `FetchAnyBlob` reads any stored blob by its hash,
/// and an API key or an app password made for oneself is a credential of
/// this server's own, which the switch leaves untouched by design (so
/// such keys made before the switch keep working, and none can be made
/// from the console after it).
const HEARTH_CONSOLE_WITHHELD: &[Permission] = &[
    Permission::Impersonate,
    Permission::FetchAnyBlob,
    Permission::SysApiKeyCreate,
    Permission::SysAppPasswordCreate,
];

/// The scope of an admin-console session on a `hearthAuthOnly` domain: the
/// account's own permissions without the mail ones and without
/// HEARTH_CONSOLE_WITHHELD, so a console token (from a stored password or
/// a passkey) never reads or sends mail there, directly or by a way
/// around. Signing in itself stays, as the console needs it, and so does
/// every permission that manages accounts, domains and settings.
pub(crate) fn hearth_console_scope(account: &Permissions) -> AccessScope {
    let mut withheld = Permissions::from_permission(HEARTH_MAIL_PERMISSIONS);
    for kept in [
        Permission::Authenticate,
        Permission::AuthenticateWithAlias,
        // Mail arriving for the account isn't the session's doing
        Permission::EmailReceive,
    ] {
        withheld.clear(kept as usize);
    }
    for permission in HEARTH_CONSOLE_WITHHELD {
        withheld.set(*permission as usize);
    }
    let mut permissions = account.clone();
    permissions.clear_many(&withheld);
    AccessScope::new(permissions, HEARTH_CONSOLE_SCOPE)
}

/// Whether a session is an administrator's admin console on a
/// `hearthAuthOnly` domain (HEARTH_CONSOLE_SCOPE). Such a session
/// administers as the account may (what it may grant to others is judged
/// by the account's own permissions, `AccessToken::can_grant_permissions`),
/// but adds or changes no credential of its own account: a password, app
/// password, API key or passkey made from it would be a way back to mail
/// (or to a fuller console) around the switch. The registry's writes ask
/// this before such a change.
pub fn is_hearth_console_session(token: &AccessToken) -> bool {
    token.credential_id() == Some(HEARTH_CONSOLE_SCOPE)
}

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
        if let Some((account, until)) = hearth.remembered(login, secret, protocol) {
            return self.hearth_session(req, username, account, until).await;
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
            Verdict::Valid { account, until } => {
                self.hearth_session(req, username, account, until).await
            }
            Verdict::Refused => Err(stored_refusal.unwrap_or_else(|| {
                trc::AuthEvent::Failed
                    .into_err()
                    .ctx(trc::Key::AccountName, login.to_string())
                    .ctx(trc::Key::SpanId, req.session_id)
                    .reason("Hearth refused the credentials")
            })),
            // A lockout Hearth announced just now counts once toward the
            // ban here (on a hearthAuthOnly domain no stored password was
            // tried, so nothing else would); the same lockout answered
            // from memory afterwards doesn't count again
            Verdict::Locked { retry_after, fresh } => Err(self
                .hearth_unavailable(
                    req,
                    stored_refusal.is_some() || fresh,
                    "Hearth's lockout applies",
                )
                .await?
                .ctx(trc::Key::Expires, retry_after)),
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
        username: &UsernameParts,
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
        // The answer belongs to the login: what the client typed must be an
        // address of a person's account here (its own address or an alias:
        // the contract's logins are mailbox addresses), and Hearth must have
        // named that same account. Anything else is refused whatever Hearth
        // said: a login that is a group's or a list's address, or that is
        // nobody's here, or Hearth's directory and this one disagreeing. So
        // one person's app password never opens another person's mailbox,
        // and an address that isn't a mailbox never opens one
        match self.local_account_of(username).await? {
            Some(typed) if typed == account_id => {}
            Some(typed) => {
                return Err(trc::AuthEvent::Failed
                    .into_err()
                    .ctx(trc::Key::AccountName, account)
                    .ctx(trc::Key::AccountId, typed)
                    .ctx(trc::Key::SpanId, req.session_id)
                    .reason(
                        "Hearth accepted the app password for a mailbox other than the \
                         account signed in as",
                    ));
            }
            None => {
                return Err(trc::AuthEvent::Failed
                    .into_err()
                    .ctx(trc::Key::AccountName, account)
                    .ctx(trc::Key::SpanId, req.session_id)
                    .reason(
                        "Hearth accepted the app password, but the login is not the address \
                         of a person's account on this server (a group, a list, or nobody)",
                    ));
            }
        }
        trc::event!(
            Auth(trc::AuthEvent::Success),
            AccountName = account,
            AccountId = account_id,
            SpanId = req.session_id,
            Details = "Authenticated with a Hearth app password",
        );
        // Mail only, as the module says: the account's own permissions cut
        // down to HEARTH_MAIL_PERMISSIONS (`hearth_mail_scope`)
        self.access_token(account_id)
            .await
            .and_then(|token| {
                AccessToken::new_scoped(token, HEARTH_APP_PASSWORD_SCOPE, req.remote_ip)
            })
            .map(|token| {
                token
                    .with_origin(Via::HearthAppPassword)
                    .with_expires_at(Some(until))
            })
    }

    /// Whether the account belongs to a domain that takes Hearth app
    /// passwords only: the domain of its own (first) address.
    pub async fn is_account_hearth_auth_only(&self, account_id: u32) -> trc::Result<bool> {
        let Some(account) = self.try_account(account_id).await? else {
            return Ok(false);
        };
        match account.addresses.first() {
            Some(own) => Ok(self
                .domain_by_id(own.domain_id)
                .await?
                .is_some_and(|domain| domain.is_hearth_auth_only())),
            None => Ok(false),
        }
    }

    /// What a session from one of the server's own sign-ins (a stored
    /// password on a page or API that isn't a mail program's, an OAuth
    /// token, a passkey) becomes when its account is on a `hearthAuthOnly`
    /// domain. There Hearth app passwords are the only way to mail, so:
    /// an administrator signing in to the admin console keeps the console
    /// without mail (HEARTH_CONSOLE_SCOPE); anything else is refused.
    /// `console`: the session is for the admin console (its built-in
    /// OAuth client). Sessions of other accounts pass unchanged.
    pub async fn hearth_auth_only_session(
        &self,
        token: AccessToken,
        console: bool,
        remote_ip: std::net::IpAddr,
    ) -> trc::Result<AccessToken> {
        if !self.is_account_hearth_auth_only(token.account_id()).await? {
            return Ok(token);
        }
        if console && crate::audit::is_admin(&token) {
            let origin = token.origin_arc();
            let expires_at = token.expires_at();
            return AccessToken::new_scoped(token.inner.clone(), HEARTH_CONSOLE_SCOPE, remote_ip)
                .map(|scoped| scoped.with_origin_arc(origin).with_expires_at(expires_at));
        }
        Err(trc::AuthEvent::Failed
            .into_err()
            .ctx(trc::Key::AccountId, token.account_id())
            .reason(
                "The account's domain takes Hearth app passwords only (hearthAuthOnly); \
                 only an administrator's admin console signs in otherwise",
            ))
    }

    /// Whether the sign-in is to a domain that takes Hearth app passwords
    /// only: the domain of the address signed in with, or the domain of
    /// the account's own address when the login is one of its aliases in
    /// another domain. An address this server doesn't know isn't one. For
    /// a master-user login (`account%master`) it is the master's: the
    /// password is the master's.
    pub(super) async fn is_hearth_auth_only(&self, username: &UsernameParts) -> trc::Result<bool> {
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

    /// The person's account the typed login is an address of here (its own
    /// address or an alias), if any. A list's address is none
    /// (`account_id_from_parts` gives accounts only), and neither is a
    /// group's: groups are accounts here, but no one signs in to one.
    async fn local_account_of(&self, username: &UsernameParts) -> trc::Result<Option<u32>> {
        let login = username.auth_as();
        let Some(domain) = login.domain() else {
            return Ok(None);
        };
        let Some(domain) = self.domain(domain).await? else {
            return Ok(None);
        };
        let Some(account_id) = self.account_id_from_parts(login.local(), domain.id).await? else {
            return Ok(None);
        };
        Ok(self
            .try_account(account_id)
            .await?
            .filter(|account| account.is_user_account())
            .map(|_| account_id))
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
    /// sign-in back or can't be asked. `failed` says the attempt is a
    /// failed one all the same (a password held here was tried and was
    /// wrong, or Hearth's lockout was just announced): it is audited and
    /// counted toward the ban for repeated failures (and the ban returned
    /// when it is reached), as it would be without Hearth.
    async fn hearth_unavailable(
        &self,
        req: &AuthRequest,
        failed: bool,
        reason: impl std::fmt::Display,
    ) -> trc::Result<trc::Error> {
        if failed {
            // The caller returns HearthUnavailable, which the sign-in's
            // own audit of failures (authenticate_with) doesn't record
            self.audit_sign_in_failed(req).await;
        }
        if failed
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
