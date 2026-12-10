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
//! 3. With `hearthAuthOnly` on a domain (`x:Domain`), its accounts are
//!    Hearth-checked: one rule (`is_account_hearth_auth_only`), an account
//!    with its own address or an alias on such a domain. For them step 1
//!    is left out for stored passwords and directories, so only Hearth's
//!    answer counts. That is the switch for the day everyone in a domain
//!    has an app password. App passwords and API keys made on this server
//!    before the switch are untouched by it (they are recognised by their
//!    form and were never the "old password"); none can be made for such
//!    an account after it. OAuth and external-directory (OIDC) tokens of
//!    such accounts are refused, and so is signing in as one of them, or
//!    with the password of one of them, as master (`target%master`); the
//!    recovery administrator stays the documented exception. An
//!    administrator's admin console stays: it reads and sends no mail
//!    itself, grants no permission that reads others' mail (counting
//!    included and default roles) and adds no credential to its own
//!    account (`hearth_console_scope`). Impersonation and fetch-any-blob,
//!    whoever holds them, don't open such an account's mailbox, its
//!    stored blobs or its queued messages (`AccessToken::is_hearth_barred`,
//!    `HearthChecked`). That is not every way to the mail: the console is
//!    a trusted administrator of the mail server, and its administrative
//!    actions reach it by design, each recorded in the audit log: turning
//!    the domain's switch off, moving an account's domain, removing its
//!    alias, adding members to a group there, exporting a legal hold, and
//!    locking an account with a delegate. Switching it either way drops the cached HTTP
//!    sign-ins of every account the rule covers (`cache::invalidate`), and
//!    a server started without the channel, or without the DAV bridge
//!    set for Hearth, while a domain has it on stops
//!    (`hearth::check_hearth_only_domains`); the switch can't be turned
//!    on without both either.
//!
//! Hearth is never a way around this server's own protections, and never
//! a reason to accept anything:
//!
//! - Hearth's "no" is an ordinary failed sign-in
//!   (`AuthEvent::Failed`). On a Hearth-checked domain nothing counts it
//!   here: Hearth's own lockout counts per account, and no wrong password
//!   there ever blocks an address (auth::lockout). Elsewhere it counts
//!   toward the account's wait like a wrong password.
//! - Hearth's lockout (429) and a Hearth that can't be asked are a
//!   temporary failure, logged as what they are (`AuthEvent::SignInWait`,
//!   `AuthEvent::HearthUnavailable`): the mail program is told to try
//!   again and keeps its password. A lockout is kept here
//!   for the wait Hearth named, for that login and password from that
//!   network, and answered without asking Hearth again,
//!   and is never counted here (Hearth counted it). A Hearth that can't be
//!   asked (unreachable, too slow, a 5xx) isn't the person's doing and
//!   never counts, not even after a stored password was refused in step 1:
//!   that password may be a good app password.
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
use ahash::AHashSet;
use arc_swap::ArcSwap;
use hearth_mail_features::audit::Via;
use registry::schema::enums::Permission;
use std::sync::Arc;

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
/// the mail permissions. `Impersonate` makes every account the session's
/// own (its messages, its blobs, its settings), `FetchAnyBlob` reads any
/// stored blob by its hash, and an API key or an app password made for
/// oneself is a credential of this server's own, which the switch leaves
/// untouched by design.
const HEARTH_CONSOLE_WITHHELD: &[Permission] = &[
    Permission::Impersonate,
    Permission::FetchAnyBlob,
    Permission::SysApiKeyCreate,
    Permission::SysAppPasswordCreate,
];

/// What such a console session may never grant to an account (or require
/// of an account it changes, by the rule that whoever changes an account
/// holds all its permissions): the permissions that read other accounts'
/// mail. Granted to a second account, they were a way back to mail around
/// the switch (that account signing in as master, or reading journals).
/// Mail permissions themselves may be granted: they reach only the
/// grantee's own mailbox.
pub(crate) const HEARTH_CONSOLE_UNGRANTABLE: &[Permission] = &[
    Permission::Impersonate,
    Permission::FetchAnyBlob,
    Permission::SysJournalSearch,
    Permission::SysJournalExport,
    Permission::SysLegalHoldExport,
];

/// What a console session on a `hearthAuthOnly` domain may grant: the
/// account's own (unscoped) permissions without HEARTH_CONSOLE_UNGRANTABLE
/// (`AccessToken::can_grant_permissions`). sysApiKeyCreate and
/// sysAppPasswordCreate stay grantable: every user holds them by default,
/// so without them the console could change no ordinary account; such
/// credentials for an account on a switched domain are refused anyway,
/// whoever asks (registry, account and app-password writes).
pub(crate) fn hearth_console_grant_ceiling(account: &Permissions) -> Permissions {
    let mut ceiling = account.clone();
    ceiling.clear_many(&Permissions::from_permission(HEARTH_CONSOLE_UNGRANTABLE));
    ceiling
}

/// The scope of an admin-console session on a `hearthAuthOnly` domain: the
/// account's own permissions without the mail ones and without
/// HEARTH_CONSOLE_WITHHELD. It reads and sends no mail itself and grants
/// no way to read others' mail (HEARTH_CONSOLE_UNGRANTABLE), and it adds
/// no credential to its own account. It is still a trusted administrator
/// of the mail server: it keeps every permission that manages accounts,
/// domains and settings, including turning the domain's switch off, and
/// the server-wide objects (journals, legal holds, system Sieve scripts,
/// the queue) that an administrator may set up. Signing in itself stays,
/// as the console needs it.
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

/// The Hearth-checked accounts and the hearthAuthOnly domains, as last
/// read (`Server::refresh_hearth_checked`). One live copy per server, held
/// by every access token it builds (`AccessTokenInner::hearth_checked`),
/// so the synchronous membership check (`AccessToken::is_member`) refuses
/// impersonation of such an account at once, without rebuilding tokens.
#[derive(Debug, Default)]
pub struct HearthChecked {
    /// The domains with hearthAuthOnly on.
    pub domains: AHashSet<u32>,
    /// The accounts with their own address or an alias (enabled or not:
    /// counting a disabled one only refuses more) on one of them.
    pub accounts: AHashSet<u32>,
}

/// The live copy every token of a server shares.
pub type HearthCheckedSet = Arc<ArcSwap<HearthChecked>>;

impl Server {
    /// Reads the hearthAuthOnly domains (`domains`: when a domain changed;
    /// otherwise the known ones are kept) and the accounts linked to them,
    /// and publishes the result to every token. Called at start, when a
    /// domain's switch flips, and when an account changes while any domain
    /// has it on (a new address there). Cheap when no domain has it on.
    pub async fn refresh_hearth_checked(&self, domains: bool) -> trc::Result<()> {
        let current = self.inner.cache.hearth_checked.load_full();
        let domain_ids = if domains {
            // Domains are numbered registry objects: queried, then read
            // through the domain cache (a changed one was just dropped
            // from it, so this reads it anew)
            let mut switched = AHashSet::new();
            for id in self
                .registry()
                .query::<Vec<types::id::Id>>(store::registry::RegistryQuery::new(
                    registry::schema::prelude::ObjectType::Domain,
                ))
                .await?
            {
                let domain_id = id.document_id();
                if self
                    .domain_by_id(domain_id)
                    .await?
                    .is_some_and(|domain| domain.is_hearth_auth_only())
                {
                    switched.insert(domain_id);
                }
            }
            switched
        } else {
            current.domains.clone()
        };
        if domain_ids.is_empty() && current.domains.is_empty() && current.accounts.is_empty() {
            return Ok(());
        }
        let mut accounts = AHashSet::new();
        for domain_id in &domain_ids {
            for linked in self
                .registry()
                .linked_objects(registry::types::id::ObjectId::new(
                    registry::schema::prelude::ObjectType::Domain,
                    (*domain_id).into(),
                ))
                .await?
            {
                if linked.object() == registry::schema::prelude::ObjectType::Account {
                    accounts.insert(linked.id().document_id());
                }
            }
        }
        self.inner
            .cache
            .hearth_checked
            .store(Arc::new(HearthChecked {
                domains: domain_ids,
                accounts,
            }));
        Ok(())
    }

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
            // A lockout Hearth announced just now is audited once as a
            // failed sign-in; the same lockout answered from memory
            // afterwards isn't
            Verdict::Locked { retry_after, fresh } => Err(self
                .hearth_held_back(req, fresh)
                .await
                .ctx(trc::Key::Expires, retry_after)),
            // A Hearth that can't be asked (unreachable, too slow, a 5xx,
            // its key refused) never counts, whatever was tried before: the
            // password may well be a good app password, and an outage or a
            // restart of Hearth must not ban the addresses of every mail
            // program that signs in meanwhile, many behind one NAT. The
            // cost, said plainly in docs/integration.md: wrong stored
            // passwords tried during an outage aren't counted either
            Verdict::Unavailable(reason) => {
                let err = hearth_unavailable(req, reason);
                Err(err.ctx(trc::Key::Url, hearth.url().to_string()))
            }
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

    /// Whether the account is Hearth-checked: THE rule, used for every
    /// sign-in, every session check and the cache drop when the switch
    /// flips. An account is Hearth-checked when any address it signs in
    /// with is on a `hearthAuthOnly` domain: its own address or one of its
    /// (enabled) aliases. A session carries no login (an OAuth token, a
    /// cached HTTP sign-in), so the rule is the account's, and it covers
    /// every login the account has: an alias on a switched domain is not
    /// a way to sign in with a stored password under another address.
    pub async fn is_account_hearth_auth_only(&self, account_id: u32) -> trc::Result<bool> {
        match self.try_account(account_id).await? {
            Some(account) => {
                // Collected first: a closure in the future's type makes it
                // not Send for every lifetime (the sessions spawn it)
                let domain_ids = account
                    .addresses
                    .iter()
                    .map(|address| address.domain_id)
                    .collect::<Vec<_>>();
                self.is_hearth_checked_domains(domain_ids).await
            }
            None => Ok(false),
        }
    }

    /// Whether any of the domains (by id) takes Hearth app passwords only.
    /// Also for registry accounts that aren't in the account cache yet (an
    /// account being created): their own domain and their aliases'.
    pub async fn is_hearth_checked_domains(&self, domain_ids: Vec<u32>) -> trc::Result<bool> {
        for domain_id in domain_ids {
            if self
                .domain_by_id(domain_id)
                .await?
                .is_some_and(|domain| domain.is_hearth_auth_only())
            {
                return Ok(true);
            }
        }
        Ok(false)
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

    /// Whether a sign-in with the password of the login `username.auth_as()`
    /// (for `account%master`, the master) is Hearth-checked.
    pub(super) async fn is_hearth_auth_only(&self, username: &UsernameParts) -> trc::Result<bool> {
        self.is_login_hearth_checked(username.auth_as()).await
    }

    /// Whether a login is Hearth-checked: its domain takes Hearth app
    /// passwords only (so an address nobody has there is too), or it is an
    /// address of an account that is (`is_account_hearth_auth_only`, the
    /// one rule). A login this server knows nothing of isn't.
    pub(super) async fn is_login_hearth_checked(
        &self,
        login: &super::authentication::Username,
    ) -> trc::Result<bool> {
        let Some(domain) = login.domain() else {
            return Ok(false);
        };
        let Some(domain) = self.domain(domain).await? else {
            return Ok(false);
        };
        if domain.is_hearth_auth_only() {
            return Ok(true);
        }
        match self.account_id_from_parts(login.local(), domain.id).await? {
            Some(account_id) => self.is_account_hearth_auth_only(account_id).await,
            None => Ok(false),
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
