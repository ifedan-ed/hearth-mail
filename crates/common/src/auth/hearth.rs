/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Mail programs sign in with a Hearth app password, and only so
//! (docs/integration.md, section 6).
//!
//! People make an app password in Hearth ("Mail" scope) and give it to
//! their mail program. This server holds no password that opens mail, so
//! it asks Hearth over the channel (`common::hearth::auth`) every time,
//! unless a yes for the same login, password and protocol was given in
//! the last minutes. It asks with the mailbox's own address, whichever of
//! its addresses was typed: Hearth knows no aliases, and a renamed mailbox
//! keeps its old address as one, which the mail programs set up before go
//! on sending. What this file decides is what each answer means:
//!
//! - A yes names the mailbox. It must be an existing person's account here
//!   (a sign-in never makes one), and the typed login must be an address
//!   of that very account (its own address or an alias; a group's or a
//!   list's address, or one nobody has here, is refused). The session
//!   reaches mail only (HEARTH_MAIL_PERMISSIONS, cut down to what the
//!   account itself may do): an app password made for a phone never opens
//!   the management API, API keys or the account's settings, whoever the
//!   account is. Its audit origin is `HearthAppPassword`.
//! - Hearth's "no" is an ordinary failed sign-in (`AuthEvent::Failed`).
//!   Nothing counts it here: Hearth's own lockout counts per account.
//! - Hearth's lockout (429) and a Hearth that can't be asked are a
//!   temporary failure, logged as what they are (`AuthEvent::SignInWait`,
//!   `AuthEvent::HearthUnavailable`): the mail program is told to try
//!   again and keeps its password. A lockout is kept here for the wait
//!   Hearth named, for that login and password from that network, and
//!   answered without asking Hearth again. A Hearth that can't be asked
//!   (unreachable, too slow, a 5xx) is never a sign-in and never counts.
//! - A server without the channel signs no mailbox in: there is nothing
//!   else to check a password with.
//! - At most MAX_IN_FLIGHT sign-ins wait for Hearth at once; more are a
//!   temporary failure at once (`common::hearth::auth`).
//!
//! Impersonation and fetching any blob never reach a mailbox
//! (`AccessToken::is_member`): through them, only the recovery
//! administrator, who signs in only in recovery mode, reads another
//! account's mail.

use crate::{
    Server,
    auth::{
        AccessScope, AccessToken, AuthRequest, Permissions, authentication::Username,
        permissions::BuildPermissions,
    },
    hearth::auth::{SignInProtocol, Verdict},
};
use hearth_mail_features::audit::Via;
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
    // An account an administrator exempted from the request and upload
    // limits stays exempt when it signs in (limits, not access)
    Permission::UnlimitedRequests,
    Permission::UnlimitedUploads,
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

/// The scope a Hearth app password's session gets in an account whose own
/// permissions are `account`: the mail permissions it has, nothing else.
/// Every account's token carries it (one more entry), so a session can be
/// opened or renewed from the account cache alone.
pub(crate) fn hearth_mail_scope(account: &Permissions) -> AccessScope {
    let mut permissions = Permissions::from_permission(HEARTH_MAIL_PERMISSIONS);
    permissions.intersection(account);
    AccessScope::new(permissions, HEARTH_APP_PASSWORD_SCOPE)
}

/// The mail permissions among `account`'s own: what an API key's session
/// withholds from itself but may still give to others (`can_grant_permissions`).
pub(crate) fn mail_permissions_of(account: &Permissions) -> Permissions {
    let mut permissions = Permissions::from_permission(HEARTH_MAIL_PERMISSIONS);
    permissions.intersection(account);
    permissions
}

/// What an API key's session may do: its permissions without the mail
/// ones, so it administers the server and reads and sends no mail itself
/// (every way to mail goes through Hearth). Signing in, and mail arriving
/// for the account, stay.
pub(crate) fn without_mail(mut permissions: Permissions) -> Permissions {
    let mut withheld = Permissions::from_permission(HEARTH_MAIL_PERMISSIONS);
    for kept in [
        Permission::Authenticate,
        Permission::AuthenticateWithAlias,
        Permission::EmailReceive,
    ] {
        withheld.clear(kept as usize);
    }
    permissions.clear_many(&withheld);
    permissions
}

impl Server {
    /// A mail program's sign-in with a user name and password: Hearth's
    /// answer, as the module describes. `login` has its domain.
    pub(super) async fn hearth_sign_in(
        &self,
        req: &AuthRequest,
        login: &Username,
        secret: &str,
        protocol: SignInProtocol,
    ) -> trc::Result<AccessToken> {
        let typed = req.username().unwrap_or_default();

        let Some(hearth) = self.core.hearth.clone() else {
            // Hearth Mail: test builds only (the test_mode feature, never a
            // release): a test server's stand-in for Hearth (hearth::stand_in)
            #[cfg(feature = "test_mode")]
            if crate::hearth::stand_in::enabled() {
                return match crate::hearth::stand_in::verdict(self, login, secret).await? {
                    Verdict::Valid { account, until } => {
                        self.hearth_session(req, login, account, until).await
                    }
                    _ => Err(refused(req, typed)),
                };
            }
            return Err(trc::AuthEvent::Failed
                .into_err()
                .ctx(trc::Key::AccountName, typed.to_string())
                .ctx(trc::Key::SpanId, req.session_id)
                .reason(
                    "No channel to Hearth (HEARTH_MAIL_HEARTH_URL): this server signs no \
                     mailbox in without it",
                ));
        };

        // Hearth knows a mailbox by its own address, not by its aliases: a
        // mail program set up before the mailbox was renamed still sends
        // the old address, an alias here now. So Hearth is asked with the
        // mailbox's own address, and its lockout, and the one kept here,
        // count every address of a mailbox as one. A login that is no
        // person's here goes as typed: Hearth counts those tries too.
        let own = match self.local_account_of(login).await? {
            Some(account_id) => self.primary_address(account_id).await,
            None => None,
        };
        let asked = own.as_deref().unwrap_or(typed);
        match hearth
            .check_app_password(asked, secret, protocol, req.remote_ip)
            .await
        {
            Verdict::Valid { account, until } => {
                self.hearth_session(req, login, account, until).await
            }
            Verdict::Refused => Err(refused(req, typed)),
            // A lockout Hearth announced just now is audited once as a
            // failed sign-in; the same lockout answered from memory
            // afterwards isn't
            Verdict::Locked { retry_after, fresh } => Err(self
                .hearth_held_back(req, fresh)
                .await
                .ctx(trc::Key::Expires, retry_after)),
            // A Hearth that can't be asked (unreachable, too slow, a 5xx,
            // its key refused) never counts: the password may well be a
            // good app password, and an outage or a restart of Hearth must
            // not ban the addresses of every mail program that signs in
            // meanwhile, many behind one NAT
            Verdict::Unavailable(reason) => {
                let err = hearth_unavailable(req, reason);
                Err(err.ctx(trc::Key::Url, hearth.url().to_string()))
            }
        }
    }

    /// The session for the mailbox Hearth named: the account's token,
    /// scoped to mail. It runs out with
    /// Hearth's answer (`until`), so nothing that remembers a sign-in (the
    /// HTTP sign-in cache) keeps a revoked app password alive past the
    /// cache time.
    async fn hearth_session(
        &self,
        req: &AuthRequest,
        login: &Username,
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
        match self.local_account_of(login).await? {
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

    /// The person's account the typed login is an address of here (its own
    /// address or an alias), if any. A list's address is none
    /// (`account_id_from_parts` gives accounts only), and neither is a
    /// group's: groups are accounts here, but no one signs in to one.
    async fn local_account_of(&self, login: &Username) -> trc::Result<Option<u32>> {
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
    /// sign-in back after wrong passwords (its 429): `SignInWait`, as the
    /// account's own wait here, so the log says what happened. It was
    /// `HearthUnavailable` ("could not be checked") until 2026-12-10, which
    /// read as an outage in 116 lines of one address guessing names: Hearth
    /// had answered every one of them. `fresh`: Hearth said so just now, so
    /// the attempt is audited as a failed one (Hearth counted it; nothing
    /// counts it here).
    async fn hearth_held_back(&self, req: &AuthRequest, fresh: bool) -> trc::Error {
        if fresh {
            // The caller returns SignInWait, which the sign-in's own audit
            // of failures (authenticate_with) doesn't record
            self.audit_sign_in_failed(req).await;
        }
        trc::AuthEvent::SignInWait
            .into_err()
            .ctx_opt(
                trc::Key::AccountName,
                req.username().map(|name| name.to_string()),
            )
            .ctx(trc::Key::SpanId, req.session_id)
            .reason("Hearth holds this password back after wrong tries")
    }
}

/// The temporary failure a mail program gets when Hearth can't be asked
/// (unreachable, too slow, a fault, too many waiting): never a sign-in,
/// never counted.
fn hearth_unavailable(req: &AuthRequest, reason: impl std::fmt::Display) -> trc::Error {
    trc::AuthEvent::HearthUnavailable
        .into_err()
        .ctx_opt(
            trc::Key::AccountName,
            req.username().map(|name| name.to_string()),
        )
        .ctx(trc::Key::SpanId, req.session_id)
        .reason(reason)
}

/// Hearth's "no": an ordinary failed sign-in.
fn refused(req: &AuthRequest, typed: &str) -> trc::Error {
    trc::AuthEvent::Failed
        .into_err()
        .ctx(trc::Key::AccountName, typed.to_string())
        .ctx(trc::Key::SpanId, req.session_id)
        .reason("Hearth refused the credentials")
}
