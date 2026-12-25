/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::AccessToken;
use crate::{
    Server,
    auth::{
        AccessScope, AccessTo, AccessTokenInner, AccountTenantIds, Permissions, RECOVERY_ADMIN_ID,
        permissions::{BuildPermissions, PermissionsListBuilder},
    },
    network::limiter::{ConcurrencyLimiter, LimiterResult},
};
use ahash::AHasher;
use registry::{
    schema::{
        enums::Permission,
        structs::{self, Account, Roles, UserRoles},
    },
    types::EnumImpl,
};
use std::{
    hash::{Hash, Hasher},
    net::IpAddr,
    sync::Arc,
};
use store::{query::acl::AclQuery, rand, write::now};
use tinyvec::TinyVec;
use trc::{AddContext, StoreEvent};
use types::{acl::Acl, collection::Collection};
use utils::map::bitmap::{Bitmap, BitmapItem};
use xxhash_rust::xxh3;

impl Server {
    /// Hearth Mail: MA-C: whether people in `owner`'s tenant may share their mail
    /// (the server's switch, narrowed by the tenant's).
    pub async fn mail_sharing_allowed(&self, owner: u32) -> trc::Result<bool> {
        let tenant_id = self
            .account(owner)
            .await
            .ok()
            .and_then(|account| account.id_tenant);
        Ok(
            hearth_mail_features::security::sharing_policy::effective_for(self.store(), tenant_id)
                .await
                .caused_by(trc::location!())?
                .mail_sharing,
        )
    }

    /// Hearth Mail: MA-C: whether `owner`'s mail shares give access now. A locked
    /// account's or shared mailbox's grants are an administrator's and always
    /// do; anyone else's only while their tenant allows mail sharing.
    pub async fn mail_shares_honored(&self, owner: u32) -> trc::Result<bool> {
        if hearth_mail_features::lock::get(self.store(), owner)
            .await
            .caused_by(trc::location!())?
            .is_some()
        {
            return Ok(true);
        }
        self.mail_sharing_allowed(owner).await
    }

    async fn build_access_token(
        &self,
        account: Account,
        account_id: u32,
        revision: u64,
        revision_account: u64,
    ) -> trc::Result<AccessTokenInner> {
        let token = self
            .build_access_token_inner(account, account_id, revision, revision_account)
            .await?;
        Ok(token.update_size())
    }

    async fn build_access_token_inner(
        &self,
        account: Account,
        account_id: u32,
        revision: u64,
        revision_account: u64,
    ) -> trc::Result<AccessTokenInner> {
        // Hearth Mail: AL-2, AL-5: whether this account is locked, and which
        // locked accounts are handed to it. The token is their cache: every
        // change to a lock invalidates the tokens it touches.
        let lock_kind = hearth_mail_features::lock::get(self.store(), account_id)
            .await
            .caused_by(trc::location!())?
            .map(|lock| lock.kind);
        let locked = lock_kind.is_some();
        let shared_mailbox = lock_kind == Some(hearth_mail_features::lock::Kind::SharedMailbox);
        let now_secs = now();
        let delegations: Box<[super::Delegation]> =
            hearth_mail_features::lock::delegated_to(self.store(), account_id)
                .await
                .caused_by(trc::location!())?
                .into_iter()
                .filter(|(_, delegate, _)| delegate.is_current(now_secs))
                .map(|(locked_id, delegate, kind)| super::Delegation {
                    account_id: locked_id,
                    kind,
                    access: delegate.access,
                    send_as: delegate.send_as,
                    until: delegate.until,
                })
                .collect();
        match account {
            Account::User(account) => {
                let tenant_id = account.member_tenant_id.map(|t| t.id() as u32);
                let permissions = self
                    .effective_permissions(
                        &account.permissions,
                        match &account.roles {
                            UserRoles::User => {
                                self.core.network.security.default_role_ids_user.as_slice()
                            }
                            UserRoles::Admin => {
                                if tenant_id.is_none() {
                                    self.core.network.security.default_role_ids_admin.as_slice()
                                } else {
                                    self.core
                                        .network
                                        .security
                                        .default_role_ids_tenant
                                        .as_slice()
                                }
                            }
                            UserRoles::Custom(custom_roles) => custom_roles.role_ids.as_slice(),
                        },
                        tenant_id,
                    )
                    .await?;

                let member_of = account
                    .member_group_ids
                    .iter()
                    .map(|m| m.id() as u32)
                    .collect::<TinyVec<[u32; 3]>>();
                let mut access_to: Vec<AccessTo> = Vec::new();
                // Hearth Mail: MA-C: whether an owner's mail shares are honored,
                // looked up once per owner
                let mut mail_shares_honored: Vec<(u32, bool)> = Vec::new();
                for grant_account_id in [account_id].into_iter().chain(member_of.iter().copied()) {
                    for acl_item in self
                        .store()
                        .acl_query(AclQuery::HasAccess { grant_account_id })
                        .await
                        .caused_by(trc::location!())?
                    {
                        if acl_item.to_account_id != account_id
                            && !member_of.contains(&acl_item.to_account_id)
                        {
                            let acl = Bitmap::<Acl>::from(acl_item.permissions);
                            let collection = acl_item.to_collection;
                            if !collection.is_valid() {
                                return Err(trc::StoreEvent::DataCorruption
                                    .ctx(trc::Key::Reason, "Corrupted collection found in ACL key.")
                                    .details(format!("{acl_item:?}"))
                                    .account_id(grant_account_id)
                                    .caused_by(trc::location!()));
                            }

                            // Hearth Mail: MA-C: a mail share from an account whose
                            // tenant (or server) has mail sharing off gives
                            // nothing while it is off. It stays stored, so it
                            // comes back when sharing does. A lock's and a
                            // shared mailbox's grants are an administrator's,
                            // and always count.
                            if collection == Collection::Mailbox {
                                let owner = acl_item.to_account_id;
                                let honored =
                                    match mail_shares_honored.iter().find(|(id, _)| *id == owner) {
                                        Some((_, honored)) => *honored,
                                        None => {
                                            let honored = self.mail_shares_honored(owner).await?;
                                            mail_shares_honored.push((owner, honored));
                                            honored
                                        }
                                    };
                                if !honored {
                                    continue;
                                }
                            }

                            let mut collections: Bitmap<Collection> = Bitmap::new();
                            if acl.contains(Acl::Read) {
                                collections.insert(collection);
                            }
                            if acl.contains(Acl::ReadItems)
                                && let Some(child_col) = collection.child_collection()
                            {
                                collections.insert(child_col);
                            }

                            if !collections.is_empty() {
                                if let Some(idx) = access_to
                                    .iter()
                                    .position(|a| a.account_id == acl_item.to_account_id)
                                {
                                    access_to[idx].collections.union(&collections);
                                } else {
                                    access_to.push(AccessTo {
                                        account_id: acl_item.to_account_id,
                                        collections,
                                    });
                                }
                            }
                        }
                    }
                }
                // Hearth Mail: AL-7: a delegate reaches the whole locked account,
                // mail, calendars, contacts and files, even a kind it holds
                // none of yet, so an empty one reads as empty rather than
                // refused. What it may see or change there is still each
                // container's grant.
                for delegation in delegations.iter() {
                    let whole: Bitmap<Collection> =
                        Bitmap::from_iter([Collection::Mailbox, Collection::Email]);
                    match access_to
                        .iter_mut()
                        .find(|a| a.account_id == delegation.account_id)
                    {
                        Some(entry) => entry.collections.union(&whole),
                        None => access_to.push(AccessTo {
                            account_id: delegation.account_id,
                            collections: whole,
                        }),
                    }
                }

                let now = now();
                let mut credential_version = 0;
                let mut credential_scopes = Vec::with_capacity(account.credentials.len());

                credential_scopes.push(AccessScope::new(permissions.finalize(), u32::MAX));

                for credential in account.credentials {
                    match credential {
                        structs::Credential::Password(credential) => {
                            credential_version = xxh3::xxh3_64(credential.secret.as_bytes()).max(1);

                            if credential.expires_at.is_some() || !credential.allowed_ips.is_empty()
                            {
                                let credential_scope = &mut credential_scopes[0];
                                credential_scope.expires_at = credential
                                    .expires_at
                                    .map(|v| v.timestamp() as u64)
                                    .unwrap_or(u64::MAX);
                                credential_scope.allowed_ips =
                                    credential.allowed_ips.into_inner().into_boxed_slice();
                            }
                        }
                        // Hearth Mail: app passwords made on this server
                        // before every sign-in went through Hearth sign
                        // nothing in (auth::authentication); they open no scope
                        structs::Credential::AppPassword(_) => {}
                        structs::Credential::ApiKey(credential) => {
                            let credential_id = credential.credential_id.document_id();
                            let expires_at = credential
                                .expires_at
                                .map(|v| v.timestamp() as u64)
                                .unwrap_or(u64::MAX);
                            if expires_at > now {
                                let permissions = &credential_scopes[0].permissions;
                                let permissions = match credential.permissions {
                                    structs::CredentialPermissions::Inherit => permissions.clone(),
                                    structs::CredentialPermissions::Disable(list) => {
                                        let mut permissions = permissions.clone();
                                        permissions.clear_many(&Permissions::from_permission(
                                            list.permissions.as_slice(),
                                        ));
                                        permissions
                                    }
                                    structs::CredentialPermissions::Replace(list) => {
                                        let mut replace_permissions = Permissions::from_permission(
                                            list.permissions.as_slice(),
                                        );
                                        replace_permissions.intersection(permissions);
                                        replace_permissions
                                    }
                                };
                                // Hearth Mail: an API key administers; it
                                // opens no mail (auth::hearth)
                                credential_scopes.push(AccessScope {
                                    credential_id,
                                    permissions: super::hearth::without_mail(permissions),
                                    expires_at,
                                    allowed_ips: credential
                                        .allowed_ips
                                        .into_inner()
                                        .into_boxed_slice(),
                                })
                            }
                        }
                    }
                }

                // Hearth Mail: the mail-only scope a Hearth app password's
                // session gets (auth::hearth)
                credential_scopes.push(super::hearth::hearth_mail_scope(
                    &credential_scopes[0].permissions,
                ));

                Ok(AccessTokenInner {
                    concurrent_imap_requests: self
                        .core
                        .imap
                        .rate_concurrent
                        .map(ConcurrencyLimiter::new),
                    concurrent_http_requests: self
                        .core
                        .jmap
                        .request_max_concurrent
                        .map(ConcurrencyLimiter::new),
                    concurrent_uploads: self
                        .core
                        .jmap
                        .upload_max_concurrent
                        .map(ConcurrencyLimiter::new),
                    obj_size: 0,
                    locked,
                    shared_mailbox,
                    delegations: delegations.clone(),
                    recovery: false,
                    revision,
                    revision_account,
                    credential_version,
                    account_id,
                    tenant_id,
                    member_of,
                    access_to: access_to.into_boxed_slice(),
                    scopes: []
                        .into_iter()
                        .chain(credential_scopes.into_iter().map(|mut scope| {
                            // Hearth Mail: AL-2: no credential of a locked
                            // account authenticates; receiving mail isn't
                            // signing in, so EmailReceive stays
                            if locked {
                                scope.permissions.clear(Permission::Authenticate as usize);
                            }
                            scope
                        }))
                        .collect::<Box<[AccessScope]>>(),
                }
                .update_size())
            }
            Account::Group(account) => {
                let tenant_id = account.member_tenant_id.map(|t| t.id() as u32);
                let permissions = self
                    .effective_permissions(
                        &account.permissions,
                        account.roles.role_ids().unwrap_or(
                            self.core.network.security.default_role_ids_group.as_slice(),
                        ),
                        tenant_id,
                    )
                    .await?;

                Ok(AccessTokenInner {
                    concurrent_imap_requests: self
                        .core
                        .imap
                        .rate_concurrent
                        .map(ConcurrencyLimiter::new),
                    concurrent_http_requests: self
                        .core
                        .jmap
                        .request_max_concurrent
                        .map(ConcurrencyLimiter::new),
                    concurrent_uploads: self
                        .core
                        .jmap
                        .upload_max_concurrent
                        .map(ConcurrencyLimiter::new),
                    obj_size: 0,
                    locked,
                    shared_mailbox,
                    delegations: delegations.clone(),
                    recovery: false,
                    revision,
                    revision_account,
                    credential_version: 0,
                    account_id,
                    tenant_id,
                    member_of: Default::default(),
                    access_to: Default::default(),
                    scopes: Box::new([AccessScope::new(permissions.finalize(), u32::MAX)]),
                }
                .update_size())
            }
        }
    }

    pub async fn access_token(&self, account_id: u32) -> trc::Result<Arc<AccessTokenInner>> {
        match self
            .inner
            .cache
            .access_tokens
            .get_value_or_guard_async(&account_id)
            .await
        {
            Ok(token) => {
                trc::event!(
                    Store(StoreEvent::CacheHit),
                    Key = account_id,
                    Collection = "accessToken",
                );

                Ok(token)
            }
            Err(guard) => {
                trc::event!(
                    Store(StoreEvent::CacheMiss),
                    Key = account_id,
                    Collection = "accessToken",
                );

                let token: AccessTokenInner = if let Some(account) =
                    self.registry().object::<Account>(account_id.into()).await?
                {
                    let revision = rand::random::<u64>();
                    let revision_account = hash_account(&account);
                    self.build_access_token(account, account_id, revision, revision_account)
                        .await?
                } else if account_id == RECOVERY_ADMIN_ID {
                    AccessTokenInner::new_admin()
                } else {
                    return Err(trc::SecurityEvent::Unauthorized
                        .into_err()
                        .details("Account not found")
                        .account_id(account_id)
                        .caused_by(trc::location!()));
                };

                let token: Arc<AccessTokenInner> = token.into();

                let _ = guard.insert(token.clone());
                Ok(token)
            }
        }
    }

    pub(crate) async fn access_token_from_account(
        &self,
        account_id: u32,
        account: Account,
    ) -> trc::Result<Arc<AccessTokenInner>> {
        let revision_account = hash_account(&account);
        match self
            .inner
            .cache
            .access_tokens
            .get_value_or_guard_async(&account_id)
            .await
        {
            Ok(token) => {
                if token.revision_account == revision_account {
                    trc::event!(
                        Store(StoreEvent::CacheHit),
                        Key = account_id,
                        Collection = "accessToken",
                    );

                    Ok(token)
                } else {
                    // Token is stale, rebuild it
                    trc::event!(
                        Store(StoreEvent::CacheStale),
                        Key = account_id,
                        Collection = "accessToken",
                    );

                    debug_assert!(
                        false,
                        "Token is stale, invalidation should have been triggered"
                    );
                    let revision = rand::random::<u64>();
                    let token: Arc<AccessTokenInner> = self
                        .build_access_token(account, account_id, revision, revision_account)
                        .await?
                        .into();
                    self.inner
                        .cache
                        .access_tokens
                        .update(account_id, token.clone());
                    Ok(token)
                }
            }
            Err(guard) => {
                trc::event!(
                    Store(StoreEvent::CacheMiss),
                    Key = account_id,
                    Collection = "accessToken",
                );

                let revision = rand::random::<u64>();
                let token: Arc<AccessTokenInner> = self
                    .build_access_token(account, account_id, revision, revision_account)
                    .await?
                    .into();
                let _ = guard.insert(token.clone());
                Ok(token)
            }
        }
    }
}

impl Server {
    /// Hearth Mail: an open session's access token as it stands now. A
    /// session outlives the sign-in that opened it, so this fails once the
    /// account is locked or removed, its sign-ins were ended (an app password
    /// was revoked in Hearth, the person was disabled or deleted, the
    /// account's password was changed: `auth::session_ends`), or the API key
    /// it used goes. The token returned carries the account's current
    /// permissions and shares.
    ///
    /// The sign-in's `expires_at` is not looked at: for a Hearth app
    /// password it is only when Hearth is asked again at the next sign-in,
    /// five minutes on, not the end of the session.
    pub async fn renew_session_token(
        &self,
        signed_in: &AccessToken,
        remote_ip: IpAddr,
    ) -> trc::Result<AccessToken> {
        let account_id = signed_in.account_id();
        if signed_in
            .session_epoch
            .is_some_and(|epoch| !self.inner.data.session_ends.is_current(account_id, epoch))
        {
            return Err(trc::AuthEvent::TokenExpired
                .into_err()
                .account_id(account_id)
                .details("The account's sign-ins were ended"));
        }
        let inner = self.access_token(account_id).await?;
        if inner.is_locked() {
            return Err(trc::AuthEvent::Failed
                .into_err()
                .account_id(account_id)
                .details("Account is locked"));
        }
        AccessToken::renew(inner, signed_in.credential_id(), remote_ip).map(|renewed| {
            renewed
                .with_origin_arc(signed_in.origin_arc())
                .with_expires_at(signed_in.expires_at)
                .with_session_epoch(signed_in.session_epoch)
        })
    }

    /// Hearth Mail: as `renew_session_token`, for a session that keeps acting
    /// with the token it signed in with (IMAP, POP3, ManageSieve, a JMAP
    /// event stream). It also fails when the account may no longer sign in or
    /// has lost anything the session holds, so the session ends instead of
    /// acting on permissions or shares that are gone.
    pub async fn assert_session_current(
        &self,
        signed_in: &AccessToken,
        remote_ip: IpAddr,
    ) -> trc::Result<()> {
        let current = self.renew_session_token(signed_in, remote_ip).await?;
        if !current.has_permission(Permission::Authenticate) {
            Err(trc::AuthEvent::Failed
                .into_err()
                .account_id(current.account_id())
                .details("Account may no longer sign in"))
        } else if current.has_lost_access_since(signed_in) {
            Err(trc::SecurityEvent::Unauthorized
                .into_err()
                .account_id(current.account_id())
                .details("Permissions or shares changed"))
        } else {
            Ok(())
        }
    }
}

impl AccessToken {
    pub fn new(inner: Arc<AccessTokenInner>, remote_ip: IpAddr) -> trc::Result<Self> {
        AccessToken {
            scope_idx: 0,
            origin: None,
            expires_at: None,
            session_epoch: None,
            inner,
        }
        .assert_is_valid(remote_ip)
    }

    pub fn new_maybe_invalid(inner: Arc<AccessTokenInner>) -> Self {
        AccessToken {
            scope_idx: 0,
            origin: None,
            expires_at: None,
            session_epoch: None,
            inner,
        }
    }

    pub fn new_scoped(
        inner: Arc<AccessTokenInner>,
        credential_id: u32,
        remote_ip: IpAddr,
    ) -> trc::Result<Self> {
        inner
            .scopes
            .iter()
            .position(|scope| scope.credential_id == credential_id)
            .ok_or_else(|| {
                trc::SecurityEvent::Unauthorized
                    .into_err()
                    .ctx(trc::Key::AccountId, inner.account_id)
                    .ctx(trc::Key::Id, credential_id)
                    .reason("Credential expired or removed.")
            })
            .map(|scope_idx| AccessToken {
                scope_idx,
                inner,
                origin: None,
                expires_at: None,
                session_epoch: None,
            })
            .and_then(|token| token.assert_is_valid(remote_ip))
    }

    pub fn renew(
        inner: Arc<AccessTokenInner>,
        credential_id: Option<u32>,
        remote_ip: IpAddr,
    ) -> trc::Result<Self> {
        if let Some(credential_id) = credential_id {
            Self::new_scoped(inner, credential_id, remote_ip)
        } else {
            AccessToken {
                scope_idx: 0,
                origin: None,
                expires_at: None,
                session_epoch: None,
                inner,
            }
            .assert_is_valid(remote_ip)
        }
    }

    pub fn state(&self) -> u32 {
        // Hash state
        let mut s = AHasher::default();
        self.inner.member_of.hash(&mut s);
        self.inner.access_to.hash(&mut s);
        s.finish() as u32
    }

    #[inline(always)]
    pub fn account_id(&self) -> u32 {
        self.inner.account_id
    }

    #[inline(always)]
    pub fn tenant_id(&self) -> Option<u32> {
        self.inner.tenant_id
    }

    pub fn secondary_ids(&self) -> impl Iterator<Item = &u32> {
        self.inner
            .member_of
            .iter()
            .chain(self.inner.access_to.iter().map(|a| &a.account_id))
    }

    pub fn member_ids(&self) -> impl Iterator<Item = u32> {
        [self.inner.account_id]
            .into_iter()
            .chain(self.inner.member_of.iter().copied())
    }

    pub fn all_ids(&self) -> impl Iterator<Item = u32> {
        [self.inner.account_id]
            .into_iter()
            .chain(self.inner.member_of.iter().copied())
            .chain(self.inner.access_to.iter().map(|a| a.account_id))
    }

    pub fn all_ids_by_collection(&self, collection: Collection) -> impl Iterator<Item = u32> {
        [self.inner.account_id]
            .into_iter()
            .chain(self.inner.member_of.iter().copied())
            .chain(self.inner.access_to.iter().filter_map(move |a| {
                if a.collections.contains(collection) {
                    Some(a.account_id)
                } else {
                    None
                }
            }))
    }

    pub fn is_member(&self, account_id: u32) -> bool {
        self.inner.account_id == account_id
            || self.inner.member_of.contains(&account_id)
            || (self.has_permission(Permission::Impersonate) && !self.is_mail_barred())
    }

    /// Hearth Mail: whether impersonation and fetch-any-blob are kept from
    /// other accounts' mail for this token: every mailbox is reached
    /// through Hearth only (auth::hearth), so through those only the
    /// account itself (with a Hearth app password) or a real member of it
    /// opens its mailbox and blobs. The recovery administrator, whose
    /// token isn't built from an account and who signs in only in
    /// recovery mode, is the exception.
    pub fn is_mail_barred(&self) -> bool {
        !self.inner.recovery
    }

    /// Hearth Mail: whether this token may put an uploaded blob into
    /// `account_id` (`POST /jmap/upload/{accountId}/`, and the same rule as
    /// the `Blob/upload` and `Blob/copy` methods ask for): the account is the
    /// token's own or a group it belongs to now (impersonation counts only
    /// for the recovery administrator, `is_mail_barred`).
    ///
    /// A share or a lock delegation is not enough, at any level of rights:
    /// an upload is a temporary blob that only the account's members can read
    /// back (`has_access_blob`), so in another account it would serve nobody
    /// but that account, while it spends that account's upload quota. A
    /// sharee or a delegate uploads into its own account and imports or
    /// attaches from there, which the target's own checks then judge.
    pub fn may_upload_to(&self, account_id: u32) -> bool {
        self.is_member(account_id)
    }

    /// Hearth Mail: AU-1.6: whether the whole account is the token's without
    /// impersonation: its own, or a group's it belongs to. A share doesn't
    /// count. It grants some folders or calendars, not the account, and an
    /// `Impersonate` holder reaches everything else in it unchecked, so
    /// their access to a sharing account is audited too (GHSA-m992-gp7g-wc2j).
    pub fn is_member_directly(&self, account_id: u32) -> bool {
        self.inner.account_id == account_id || self.inner.member_of.contains(&account_id)
    }

    /// Hearth Mail: #186: an account that shared something with this token and
    /// isn't its own or a group's it belongs to. Reads there go through the
    /// share even for an `Impersonate` holder, so an administrator sees what
    /// was shared with them, with the share's rights, like anyone else.
    /// Writes still follow `is_member`.
    pub fn reads_through_share(&self, account_id: u32) -> bool {
        !self.is_member_directly(account_id)
            && self
                .inner
                .access_to
                .iter()
                .any(|a| a.account_id == account_id)
    }

    /// Hearth Mail: #186: reads see the whole account (see `reads_through_share`).
    pub fn reads_as_owner(&self, account_id: u32) -> bool {
        self.is_member(account_id) && !self.reads_through_share(account_id)
    }

    /// Hearth Mail: MA-D0: in the account only because it is a group this token
    /// belongs to. Such a member has the group's mailbox but may not share it
    /// on: who is in a group is an administrator's decision, and a share
    /// would let anyone in.
    pub fn is_group_member_only(&self, account_id: u32) -> bool {
        self.inner.account_id != account_id
            && self.inner.member_of.contains(&account_id)
            && !self.has_permission(Permission::Impersonate)
    }

    pub fn is_account_id(&self, account_id: u32) -> bool {
        self.inner.account_id == account_id
    }

    pub fn personal_id(&self, account_id: u32, collection: Collection) -> u32 {
        let child_collection = collection.child_collection();
        if self.is_account_id(account_id)
            || self.inner.member_of.contains(&account_id)
            || self.inner.access_to.iter().any(|a| {
                a.account_id == account_id
                    && (a.collections.contains(collection)
                        || child_collection.is_some_and(|child| a.collections.contains(child)))
            })
        {
            self.inner.account_id
        } else {
            account_id
        }
    }

    #[inline(always)]
    pub fn has_permission(&self, permission: Permission) -> bool {
        self.inner
            .scopes
            .get(self.scope_idx)
            .is_some_and(|scope| scope.permissions.get(permission as usize))
    }

    pub fn assert_is_valid(self, remote_ip: IpAddr) -> trc::Result<Self> {
        if let Some(scope) = self.inner.scopes.get(self.scope_idx) {
            let has_expired = scope.expires_at <= now();
            let is_valid_ip = scope.allowed_ips.is_empty()
                || scope
                    .allowed_ips
                    .iter()
                    .any(|ip_mask| ip_mask.matches(&remote_ip));

            let mut access_token = self;
            if has_expired {
                if access_token.scope_idx > 0 {
                    return Err(trc::AuthEvent::CredentialExpired
                        .into_err()
                        .ctx(trc::Key::AccountId, access_token.inner.account_id)
                        .reason("Credential expired."));
                } else {
                    trc::event!(
                        Auth(trc::AuthEvent::CredentialExpired),
                        AccountId = access_token.inner.account_id,
                        Reason = "Main credential expired, downgrading permissions.",
                    );
                }

                // Downgrade permissions to allow password change
                let mut scopes = Vec::with_capacity(access_token.inner.scopes.len());
                for (idx, scope) in access_token.inner.scopes.iter().enumerate() {
                    if idx == 0 {
                        let mut permissions = Permissions::new();

                        for permission in [
                            Permission::Authenticate,
                            Permission::AuthenticateWithAlias,
                            Permission::EmailReceive,
                        ] {
                            if scope.permissions.get(permission as usize) {
                                permissions.set(permission as usize);
                            }
                        }

                        scopes.push(AccessScope {
                            permissions,
                            credential_id: scope.credential_id,
                            expires_at: u64::MAX,
                            allowed_ips: scope.allowed_ips.clone(),
                        });
                    } else {
                        scopes.push(scope.clone());
                    }
                }
                let old_inner = &access_token.inner;
                let inner = AccessTokenInner {
                    scopes: scopes.into_boxed_slice(),
                    account_id: old_inner.account_id,
                    tenant_id: old_inner.tenant_id,
                    member_of: old_inner.member_of.clone(),
                    access_to: old_inner.access_to.clone(),
                    concurrent_http_requests: old_inner.concurrent_http_requests.clone(),
                    concurrent_imap_requests: old_inner.concurrent_imap_requests.clone(),
                    concurrent_uploads: old_inner.concurrent_uploads.clone(),
                    revision_account: old_inner.revision_account,
                    revision: old_inner.revision,
                    credential_version: old_inner.credential_version,
                    obj_size: old_inner.obj_size,
                    locked: old_inner.locked,
                    shared_mailbox: old_inner.shared_mailbox,
                    delegations: old_inner.delegations.clone(),
                    recovery: old_inner.recovery,
                };

                access_token = AccessToken {
                    scope_idx: access_token.scope_idx,
                    origin: access_token.origin.clone(),
                    expires_at: access_token.expires_at,
                    session_epoch: access_token.session_epoch,
                    inner: Arc::new(inner),
                };
            }

            if is_valid_ip {
                Ok(access_token)
            } else {
                Err(trc::SecurityEvent::IpUnauthorized
                    .into_err()
                    .ctx(trc::Key::AccountId, access_token.inner.account_id)
                    .reason("IP address not allowed."))
            }
        } else {
            Err(trc::SecurityEvent::Unauthorized
                .into_err()
                .ctx(trc::Key::AccountId, self.inner.account_id)
                .reason("Credential not valid."))
        }
    }

    #[inline(always)]
    pub fn credential_id(&self) -> Option<u32> {
        self.inner
            .scopes
            .get(self.scope_idx)
            .map(|scope| scope.credential_id)
    }

    #[inline(always)]
    pub fn revision(&self) -> u64 {
        self.inner.revision
    }

    pub fn assert_has_permissions(self, permissions: &[Permission]) -> trc::Result<Self> {
        for permission in permissions {
            if !self.has_permission(*permission) {
                return Err(trc::SecurityEvent::Unauthorized
                    .into_err()
                    .details(permission.as_str())
                    .account_id(self.account_id()));
            }
        }

        Ok(self)
    }

    pub fn assert_has_permission(self, permission: Permission) -> trc::Result<Self> {
        if self.has_permission(permission) {
            Ok(self)
        } else {
            Err(trc::SecurityEvent::Unauthorized
                .into_err()
                .details(permission.as_str())
                .account_id(self.account_id()))
        }
    }

    /// Hearth Mail: as `assert_has_permission`, for a permission that decides
    /// whether the account may sign in at all (`authenticate`, or a
    /// protocol's own). It fails as a wrong password does, as a locked
    /// account does (AL-2): the client gets a plain "no" instead of a
    /// dropped connection, and a right password learns nothing (#792).
    /// The missing permission is kept in the reason, for the log.
    pub fn assert_may_sign_in(self, permission: Permission) -> trc::Result<Self> {
        if self.has_permission(permission) {
            Ok(self)
        } else {
            Err(trc::AuthEvent::Failed
                .into_err()
                .account_id(self.account_id())
                .reason(format_args!("Missing permission {}", permission.as_str())))
        }
    }

    pub fn enforce_permission(&self, permission: Permission) -> trc::Result<()> {
        if self.has_permission(permission) {
            Ok(())
        } else {
            Err(trc::SecurityEvent::Unauthorized
                .into_err()
                .details(permission.as_str())
                .account_id(self.account_id()))
        }
    }

    pub fn permissions(&self) -> Vec<Permission> {
        if let Some(scope) = self.inner.scopes.get(self.scope_idx) {
            scope.permissions.build_permissions_list()
        } else {
            vec![]
        }
    }

    #[inline(always)]
    pub fn access_scope(&self) -> Option<&AccessScope> {
        self.inner.scopes.get(self.scope_idx)
    }

    pub(crate) fn permissions_bits(&self) -> &Permissions {
        &self
            .inner
            .scopes
            .get(self.scope_idx)
            .unwrap_or(&self.inner.scopes[0])
            .permissions
    }

    pub fn account_permissions(&self) -> &Permissions {
        &self.inner.scopes[0].permissions
    }

    pub fn is_shared(&self, account_id: u32) -> bool {
        !self.is_member(account_id)
            && self
                .inner
                .access_to
                .iter()
                .any(|a| a.account_id == account_id)
    }

    pub fn shared_accounts(&self, collection: Collection) -> impl Iterator<Item = &u32> {
        self.inner
            .member_of
            .iter()
            .chain(self.inner.access_to.iter().filter_map(move |a| {
                if a.collections.contains(collection) {
                    Some(&a.account_id)
                } else {
                    None
                }
            }))
    }

    pub fn has_access(&self, to_account_id: u32, to_collection: impl Into<Collection>) -> bool {
        let to_collection = to_collection.into();
        self.is_member(to_account_id)
            || self
                .inner
                .access_to
                .iter()
                .any(|a| a.account_id == to_account_id && a.collections.contains(to_collection))
    }

    pub fn has_account_access(&self, to_account_id: u32) -> bool {
        self.is_member(to_account_id)
            || self
                .inner
                .access_to
                .iter()
                .any(|a| a.account_id == to_account_id)
    }

    pub fn is_http_request_allowed(&self) -> LimiterResult {
        self.inner
            .concurrent_http_requests
            .as_ref()
            .map_or(LimiterResult::Disabled, |limiter| limiter.is_allowed())
    }

    pub fn concurrent_http_requests(&self) -> u64 {
        self.inner
            .concurrent_http_requests
            .as_ref()
            .map(|limiter| limiter.max_concurrent())
            .unwrap_or(0)
    }

    pub fn is_imap_request_allowed(&self) -> LimiterResult {
        self.inner
            .concurrent_imap_requests
            .as_ref()
            .map_or(LimiterResult::Disabled, |limiter| limiter.is_allowed())
    }

    pub fn is_upload_allowed(&self) -> LimiterResult {
        self.inner
            .concurrent_uploads
            .as_ref()
            .map_or(LimiterResult::Disabled, |limiter| limiter.is_allowed())
    }

    pub fn concurrent_uploads(&self) -> u64 {
        self.inner
            .concurrent_uploads
            .as_ref()
            .map(|limiter| limiter.max_concurrent())
            .unwrap_or(0)
    }

    pub fn account_tenant_ids(&self) -> AccountTenantIds {
        AccountTenantIds {
            account_id: self.account_id(),
            tenant_id: self.tenant_id(),
        }
    }

    /// Hearth Mail: AL-2: the account is locked.
    pub fn is_locked(&self) -> bool {
        self.inner.locked
    }

    /// Hearth Mail: MA-S: the account is a shared mailbox (a lock of that kind).
    pub fn is_shared_mailbox(&self) -> bool {
        self.inner.shared_mailbox
    }

    /// Hearth Mail: MA-S: this account's delegation into `account_id` is to a
    /// shared mailbox, not a locked account.
    pub fn delegated_shared_mailbox(&self, account_id: u32) -> bool {
        self.delegation(account_id)
            .is_some_and(|d| d.kind == hearth_mail_features::lock::Kind::SharedMailbox)
    }

    /// Hearth Mail: AL-5: this account's delegation into a locked account, if it
    /// has one that hasn't ended.
    /// Hearth Mail: AL-6, AL-7: a delegate at organize or full, who may add to
    /// the locked account as its owner could, top-level folders included.
    pub fn delegate_may_write(&self, account_id: u32) -> bool {
        self.delegation(account_id)
            .is_some_and(|d| d.access != hearth_mail_features::lock::Access::Read)
    }

    pub fn delegation(&self, account_id: u32) -> Option<&super::Delegation> {
        let now = now();
        self.inner
            .delegations
            .iter()
            .find(|d| d.account_id == account_id && d.until.is_none_or(|until| until > now))
    }

    /// Hearth Mail: AL-5: every current delegation this account holds.
    pub fn delegations(&self) -> impl Iterator<Item = &super::Delegation> {
        let now = now();
        self.inner
            .delegations
            .iter()
            .filter(move |d| d.until.is_none_or(|until| until > now))
    }

    /// Hearth Mail: how this session signed in (AU-5).
    pub fn origin(&self) -> Option<&hearth_mail_features::audit::Via> {
        self.origin.as_deref()
    }

    /// Hearth Mail: records how this session signed in (AU-5).
    pub fn with_origin(mut self, origin: hearth_mail_features::audit::Via) -> Self {
        self.origin = Some(Arc::new(origin));
        self
    }

    pub fn origin_arc(&self) -> Option<Arc<hearth_mail_features::audit::Via>> {
        self.origin.clone()
    }

    /// Hearth Mail: restores how a cached session signed in (AU-5).
    pub fn with_origin_arc(
        mut self,
        origin: Option<Arc<hearth_mail_features::audit::Via>>,
    ) -> Self {
        self.origin = origin;
        self
    }

    /// Hearth Mail: when the bearer token this session signed in with expires,
    /// in seconds since the Unix epoch. None when it signed in otherwise.
    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    /// Hearth Mail: records when the bearer token this session signed in with
    /// expires.
    pub fn with_expires_at(mut self, expires_at: Option<u64>) -> Self {
        self.expires_at = expires_at;
        self
    }

    /// Hearth Mail: the count of ends of sessions noted before this sign-in
    /// was checked (`auth::session_ends`).
    pub fn session_epoch(&self) -> Option<u64> {
        self.session_epoch
    }

    /// Hearth Mail: records that count.
    pub fn with_session_epoch(mut self, session_epoch: Option<u64>) -> Self {
        self.session_epoch = session_epoch;
        self
    }

    /// Hearth Mail: whether this token, the account as it stands now, lacks
    /// anything `before` had: a permission, a group, a share or a
    /// delegation, or the account or tenant it was for. Gaining something
    /// isn't a loss.
    fn has_lost_access_since(&self, before: &AccessToken) -> bool {
        if Arc::ptr_eq(&self.inner, &before.inner) && self.scope_idx == before.scope_idx {
            return false;
        }
        let (now, then) = (&self.inner, &before.inner);
        let lost_permission = match (
            now.scopes.get(self.scope_idx),
            then.scopes.get(before.scope_idx),
        ) {
            (Some(now_scope), Some(then_scope)) => {
                let mut lost = then_scope.permissions.clone();
                lost.clear_many(&now_scope.permissions);
                !lost.is_empty()
            }
            (None, Some(_)) => true,
            _ => false,
        };
        lost_permission
            || now.account_id != then.account_id
            || now.tenant_id != then.tenant_id
            || then.member_of.iter().any(|id| !now.member_of.contains(id))
            || then.access_to.iter().any(|had| {
                !now.access_to.iter().any(|has| {
                    let mut kept = had.collections;
                    kept.intersection(&has.collections);
                    has.account_id == had.account_id && kept == had.collections
                })
            })
            || then
                .delegations
                .iter()
                .any(|delegation| !now.delegations.contains(delegation))
    }

    pub fn new_admin() -> AccessToken {
        AccessToken {
            scope_idx: 0,
            origin: None,
            expires_at: None,
            session_epoch: None,
            inner: Arc::new(AccessTokenInner::new_admin()),
        }
    }

    pub fn from_permissions(
        account_id: u32,
        set_permissions: impl IntoIterator<Item = Permission>,
    ) -> AccessToken {
        let mut permissions = Permissions::new();
        for permission in set_permissions {
            permissions.set(permission as usize);
        }
        AccessToken {
            scope_idx: 0,
            origin: None,
            expires_at: None,
            session_epoch: None,
            inner: Arc::new(AccessTokenInner {
                account_id,
                tenant_id: Default::default(),
                member_of: Default::default(),
                access_to: Default::default(),
                scopes: Box::new([AccessScope::new(permissions, u32::MAX)]),
                concurrent_http_requests: Default::default(),
                concurrent_imap_requests: Default::default(),
                concurrent_uploads: Default::default(),
                revision: Default::default(),
                revision_account: Default::default(),
                credential_version: Default::default(),
                obj_size: Default::default(),
                locked: false,
                shared_mailbox: false,
                delegations: Default::default(),
                recovery: false,
            }),
        }
    }

    pub fn from_id_maybe_invalid(account_id: u32) -> Self {
        AccessToken::new_maybe_invalid(Arc::new(AccessTokenInner::from_id(account_id)))
    }
}

impl AccessTokenInner {
    /// Hearth Mail: AL-2: the account is locked.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Hearth Mail: SCIM-27: the account's own effective permission, from its
    /// roles, its own settings and its tenant, before a credential narrows it
    pub fn account_has_permission(&self, permission: Permission) -> bool {
        self.scopes
            .first()
            .is_some_and(|scope| scope.permissions.get(permission as usize))
    }

    pub fn from_id(account_id: u32) -> Self {
        Self {
            account_id,
            ..Default::default()
        }
    }

    pub fn with_tenant_id(mut self, tenant_id: Option<u32>) -> Self {
        self.tenant_id = tenant_id;
        self
    }

    pub fn update_size(mut self) -> Self {
        self.obj_size = (std::mem::size_of::<AccessToken>()
            + (self.member_of.len() * std::mem::size_of::<u32>())
            + (self.access_to.len() * (std::mem::size_of::<u32>() + std::mem::size_of::<u64>()))
            + (self.scopes.len() * std::mem::size_of::<AccessScope>()))
            as u64;
        self
    }

    pub fn new_admin() -> Self {
        AccessTokenInner {
            account_id: RECOVERY_ADMIN_ID,
            tenant_id: Default::default(),
            member_of: Default::default(),
            access_to: Default::default(),
            scopes: Box::new([AccessScope::new(Permissions::all(), u32::MAX)]),
            concurrent_http_requests: Default::default(),
            concurrent_imap_requests: Default::default(),
            concurrent_uploads: Default::default(),
            revision: Default::default(),
            revision_account: Default::default(),
            credential_version: Default::default(),
            obj_size: Default::default(),
            locked: false,
            shared_mailbox: false,
            delegations: Default::default(),
            recovery: true,
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn revision_account(&self) -> u64 {
        self.revision_account
    }

    pub fn credential_version(&self) -> u64 {
        self.credential_version
    }
}

impl AccessScope {
    pub fn new(permissions: Permissions, credential_id: u32) -> Self {
        Self {
            permissions,
            credential_id,
            expires_at: u64::MAX,
            allowed_ips: Default::default(),
        }
    }
}

fn hash_account(account: &Account) -> u64 {
    let mut s = AHasher::default();

    match account {
        Account::User(account) => {
            account.member_tenant_id.hash(&mut s);
            match &account.roles {
                UserRoles::User => {
                    0u8.hash(&mut s);
                }
                UserRoles::Admin => {
                    1u8.hash(&mut s);
                }
                UserRoles::Custom(custom_roles) => {
                    2u8.hash(&mut s);
                    custom_roles.role_ids.as_slice().hash(&mut s);
                }
            }
            hash_permissions(&mut s, &account.permissions);
            for credential in account
                .credentials
                .iter()
                .filter_map(|credential| credential.as_secondary_credential())
            {
                credential.credential_id.hash(&mut s);
                credential.expires_at.hash(&mut s);
                hash_credential_permissions(&mut s, &credential.permissions);
            }
            for group_id in account.member_group_ids.iter() {
                group_id.hash(&mut s);
            }
        }
        Account::Group(account) => {
            account.member_tenant_id.hash(&mut s);
            match &account.roles {
                Roles::Default => {}
                Roles::Custom(custom_roles) => {
                    custom_roles.role_ids.as_slice().hash(&mut s);
                }
            }
            hash_permissions(&mut s, &account.permissions);
        }
    }

    s.finish()
}

fn hash_permissions(hasher: &mut AHasher, permissions: &structs::Permissions) {
    match permissions {
        structs::Permissions::Inherit => {
            0u8.hash(hasher);
        }
        structs::Permissions::Merge(permissions) => {
            2u8.hash(hasher);
            permissions.enabled_permissions.as_slice().hash(hasher);
            permissions.disabled_permissions.as_slice().hash(hasher);
        }
        structs::Permissions::Replace(permissions) => {
            3u8.hash(hasher);
            permissions.enabled_permissions.as_slice().hash(hasher);
            permissions.disabled_permissions.as_slice().hash(hasher);
        }
    }
}

fn hash_credential_permissions(hasher: &mut AHasher, permissions: &structs::CredentialPermissions) {
    match permissions {
        structs::CredentialPermissions::Inherit => {
            0u8.hash(hasher);
        }
        structs::CredentialPermissions::Disable(permissions) => {
            2u8.hash(hasher);
            permissions.permissions.as_slice().hash(hasher);
        }
        structs::CredentialPermissions::Replace(permissions) => {
            3u8.hash(hasher);
            permissions.permissions.as_slice().hash(hasher);
        }
    }
}

/// Hearth Mail: the rule for uploads into an account (`may_upload_to`),
/// against every way a token can reach another account.
#[cfg(test)]
mod upload_rule_tests {
    use super::*;
    use crate::auth::Delegation;
    use hearth_mail_features::lock::{Access, Kind};

    const OWN: u32 = 10;
    const GROUP: u32 = 20;
    const OTHER: u32 = 30;

    /// A token of account `OWN` with the given groups, shares and
    /// delegations, and no permissions unless `impersonate`.
    fn token(
        member_of: &[u32],
        access_to: &[(u32, Collection)],
        delegations: &[(u32, Access)],
        impersonate: bool,
    ) -> AccessToken {
        let mut permissions = Permissions::new();
        if impersonate {
            permissions.set(Permission::Impersonate as usize);
        }
        AccessToken::new_maybe_invalid(Arc::new(AccessTokenInner {
            account_id: OWN,
            member_of: member_of.iter().copied().collect(),
            access_to: access_to
                .iter()
                .map(|(account_id, collection)| AccessTo {
                    account_id: *account_id,
                    collections: Bitmap::from_iter([*collection]),
                })
                .collect(),
            delegations: delegations
                .iter()
                .map(|(account_id, access)| Delegation {
                    account_id: *account_id,
                    access: *access,
                    send_as: true,
                    until: None,
                    kind: Kind::Lock,
                })
                .collect(),
            scopes: Box::new([AccessScope::new(permissions, u32::MAX)]),
            ..Default::default()
        }))
    }

    #[test]
    fn own_account_and_current_groups_may_upload() {
        let token = token(&[GROUP], &[], &[], false);
        assert!(token.may_upload_to(OWN));
        assert!(token.may_upload_to(GROUP));
        assert!(!token.may_upload_to(OTHER));
    }

    #[test]
    fn a_former_group_member_may_not_upload() {
        // The token rebuilt after the person left the group
        assert!(!token(&[], &[], &[], false).may_upload_to(GROUP));
    }

    #[test]
    fn a_share_is_never_enough() {
        // Mail shares of the other account, the most a share can give
        let token = token(
            &[],
            &[(OTHER, Collection::Mailbox), (OTHER, Collection::Email)],
            &[],
            false,
        );
        assert!(token.has_access(OTHER, Collection::Email));
        assert!(!token.may_upload_to(OTHER));
    }

    #[test]
    fn a_delegation_is_never_enough() {
        for access in [Access::Read, Access::Organize, Access::Full] {
            let token = token(
                &[],
                &[(OTHER, Collection::Mailbox), (OTHER, Collection::Email)],
                &[(OTHER, access)],
                false,
            );
            assert!(!token.may_upload_to(OTHER), "{access:?}");
        }
    }

    #[test]
    fn impersonation_uploads_nowhere_else() {
        // Every mailbox is reached through Hearth: an administrator's
        // Impersonate doesn't open another account's mail (is_mail_barred);
        // only the recovery administrator's token is not barred
        assert!(!token(&[], &[], &[], true).may_upload_to(OTHER));
    }
}
