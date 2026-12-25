/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{
    Server,
    auth::{EmailAddressRef, EmailCache},
    ipc::{BroadcastEvent, CacheInvalidation},
};
use ahash::AHashSet;
use registry::{
    schema::{
        prelude::{Object, ObjectInner, ObjectType},
        structs::{Account, EmailAlias},
    },
    types::id::ObjectId,
};
use types::id::Id;

#[derive(Debug, Default)]
pub struct CacheInvalidationBuilder {
    changes: AHashSet<CacheInvalidation>,
    /// Hearth Mail: accounts whose groups or password changed. Their push subscriptions
    /// (JMAP event streams and WebSockets, IMAP IDLE, ActiveSync Ping) were
    /// opened for the groups they had then and are ended, so a person who
    /// left a group stops hearing of its changes (docs/decisions.md,
    /// 2026-12-05), and one whose mailbox was given a new password is out of
    /// it. Nothing else alters the accounts a subscription covers (its own
    /// and its groups, never shares or delegations), so other token changes
    /// leave the streams open; a session that lost a permission or a share by
    /// one ends at its next command (`Server::assert_session_current`).
    push_ends: AHashSet<u32>,
}

impl CacheInvalidationBuilder {
    pub fn process_update(&mut self, id: Id, current_object: &Object, new_object: &Object) {
        let id = id.document_id();
        match (&current_object.inner, &new_object.inner) {
            (
                ObjectInner::Account(Account::User(current)),
                ObjectInner::Account(Account::User(new)),
            ) => {
                let was_renamed =
                    (current.name != new.name) || (current.domain_id != new.domain_id);
                let quota_changed = current.quotas != new.quotas;
                let permissions_changed = current.permissions != new.permissions;
                let roles_changed = current.roles != new.roles;
                let tenant_changed = current.member_tenant_id != new.member_tenant_id;
                let details_changed =
                    current.locale != new.locale || current.description != new.description;
                let groups_changed = current.member_group_ids != new.member_group_ids;
                let aliases_changed = current.aliases != new.aliases;
                let credentials_changed = current.credentials != new.credentials;
                let encryption_changed = current.encryption_at_rest != new.encryption_at_rest;

                if was_renamed
                    || aliases_changed
                    || tenant_changed
                    || groups_changed
                    || quota_changed
                    || details_changed
                    || encryption_changed
                {
                    self.invalidate(CacheInvalidation::Account(id));
                }

                if was_renamed || aliases_changed {
                    self.invalidate_negative_email(&new_object.inner);
                }

                if tenant_changed
                    || groups_changed
                    || credentials_changed
                    || roles_changed
                    || permissions_changed
                {
                    self.invalidate(CacheInvalidation::AccessToken(id));
                }

                // Sessions opened before the account's password was changed
                // end too: that is how a mailbox is taken from the person
                // who had it
                if groups_changed
                    || current.password_credential().map(|c| &c.secret)
                        != new.password_credential().map(|c| &c.secret)
                {
                    self.end_sessions(id);
                }

                if was_renamed {}
            }

            (
                ObjectInner::Account(Account::Group(current)),
                ObjectInner::Account(Account::Group(new)),
            ) => {
                let was_renamed =
                    (current.name != new.name) || (current.domain_id != new.domain_id);
                let quota_changed = current.quotas != new.quotas;
                let permissions_changed = current.permissions != new.permissions;
                let roles_changed = current.roles != new.roles;
                let tenant_changed = current.member_tenant_id != new.member_tenant_id;
                let details_changed =
                    current.locale != new.locale || current.description != new.description;
                let aliases_changed = current.aliases != new.aliases;

                if was_renamed
                    || aliases_changed
                    || tenant_changed
                    || quota_changed
                    || details_changed
                {
                    self.invalidate(CacheInvalidation::Account(id));
                }

                if was_renamed || aliases_changed {
                    self.invalidate_negative_email(&new_object.inner);
                }

                if tenant_changed || roles_changed || permissions_changed {
                    self.invalidate(CacheInvalidation::AccessToken(id));
                }

                if was_renamed {}
            }

            (ObjectInner::Domain(current), ObjectInner::Domain(new)) => {
                if (current.name != new.name)
                    || (current.aliases != new.aliases)
                    || (current.directory_id != new.directory_id)
                    || (current.member_tenant_id != new.member_tenant_id)
                    || (current.catch_all_address != new.catch_all_address)
                    || (current.sub_addressing != new.sub_addressing)
                    || (current.allow_relaying != new.allow_relaying)
                    || (current.is_enabled != new.is_enabled)
                    // Hearth Mail: MT-24, a name proven or put back to unproven
                    || (current.unverified_names != new.unverified_names)
                {
                    self.invalidate(CacheInvalidation::Domain(id));
                }

                if (current.name != new.name)
                    || (current.aliases != new.aliases)
                    || (current.unverified_names != new.unverified_names)
                {
                    self.invalidate(CacheInvalidation::DomainNegative);
                }

                if current.logo != new.logo {
                    self.invalidate(CacheInvalidation::DomainLogo(id));
                }
            }

            (ObjectInner::DkimSignature(current), ObjectInner::DkimSignature(new)) => {
                let current_domain_id = current.domain_id().document_id();
                let new_domain_id = new.domain_id().document_id();
                self.invalidate(CacheInvalidation::DkimSignature(current_domain_id));
                if current_domain_id != new_domain_id {
                    self.invalidate(CacheInvalidation::DkimSignature(new_domain_id));
                }
            }

            (ObjectInner::Tenant(current), ObjectInner::Tenant(new)) => {
                if (current.permissions != new.permissions)
                    || (current.roles != new.roles)
                    || (current.quotas != new.quotas)
                {
                    self.invalidate(CacheInvalidation::Tenant(id));
                }

                if current.logo != new.logo {
                    self.invalidate(CacheInvalidation::TenantLogo(id));
                }
            }

            (ObjectInner::Role(current), ObjectInner::Role(new))
                if (current.enabled_permissions != new.enabled_permissions)
                    || (current.disabled_permissions != new.disabled_permissions)
                    || (current.member_tenant_id != new.member_tenant_id)
                    || (current.role_ids != new.role_ids) =>
            {
                self.invalidate(CacheInvalidation::Role(id));
            }

            (ObjectInner::MailingList(current), ObjectInner::MailingList(new))
                if (current.aliases != new.aliases)
                    || (current.name != new.name)
                    || (current.recipients != new.recipients)
                    || (current.domain_id != new.domain_id) =>
            {
                self.invalidate(CacheInvalidation::List(id));
                if (current.aliases != new.aliases)
                    || (current.name != new.name)
                    || (current.domain_id != new.domain_id)
                {
                    self.invalidate_negative_email(&new_object.inner);
                }
            }

            // Hearth Mail: the account keeps the key it encrypts mail with
            (ObjectInner::PublicKey(current), ObjectInner::PublicKey(new)) => {
                for key in [current, new] {
                    self.invalidate(CacheInvalidation::Account(key.account_id.document_id()));
                }
            }
            _ => {}
        }
    }

    pub fn process_delete(&mut self, id: Id, object: &Object) {
        let id = id.document_id();
        match &object.inner {
            ObjectInner::Account(account) => {
                self.invalidate(CacheInvalidation::AccessToken(id));
                self.invalidate(CacheInvalidation::Account(id));
                // Hearth Mail: a removed person's streams end with it
                if matches!(account, Account::User(_)) {
                    self.push_ends.insert(id);
                }
            }
            ObjectInner::Domain(_) => {
                self.invalidate(CacheInvalidation::Domain(id));
                self.invalidate(CacheInvalidation::DomainLogo(id));
            }
            ObjectInner::DkimSignature(object) => {
                self.invalidate(CacheInvalidation::DkimSignature(
                    object.domain_id().document_id(),
                ));
            }
            ObjectInner::Tenant(_) => {
                self.invalidate(CacheInvalidation::Tenant(id));
                self.invalidate(CacheInvalidation::TenantLogo(id));
            }
            ObjectInner::Role(_) => {
                self.invalidate(CacheInvalidation::Role(id));
            }
            ObjectInner::MailingList(_) => {
                self.invalidate(CacheInvalidation::List(id));
            }
            _ => {}
        }
    }

    pub fn process_create(&mut self, object: &Object) {
        if matches!(&object.inner, ObjectInner::Domain(_)) {
            self.invalidate(CacheInvalidation::DomainNegative);
        }
        self.invalidate_negative_email(&object.inner);
    }

    fn invalidate_negative_email(&mut self, object: &ObjectInner) {
        let (name, domain_id, aliases) = match object {
            ObjectInner::Account(Account::User(account)) => {
                (&account.name, account.domain_id, &account.aliases)
            }
            ObjectInner::Account(Account::Group(account)) => {
                (&account.name, account.domain_id, &account.aliases)
            }
            ObjectInner::MailingList(list) => (&list.name, list.domain_id, &list.aliases),
            _ => return,
        };

        self.invalidate(CacheInvalidation::EmailNegative {
            domain_id: domain_id.document_id(),
            local_part_hash: hash_local_part(name),
        });
        for alias in aliases.iter().filter(|alias: &&EmailAlias| alias.enabled) {
            self.invalidate(CacheInvalidation::EmailNegative {
                domain_id: alias.domain_id.document_id(),
                local_part_hash: hash_local_part(&alias.name),
            });
        }
    }

    pub fn invalidate(&mut self, change: CacheInvalidation) {
        self.changes.insert(change);
    }

    /// Hearth Mail: the account's open sessions end once the caches are
    /// invalidated (`Server::end_push_sessions`).
    pub fn end_sessions(&mut self, account_id: u32) {
        self.push_ends.insert(account_id);
    }

    pub fn with_invalidation(mut self, change: CacheInvalidation) -> Self {
        self.invalidate(change);
        self
    }
}

impl Server {
    pub async fn invalidate_caches(&self, changes: CacheInvalidationBuilder) -> trc::Result<()> {
        let CacheInvalidationBuilder { changes, push_ends } = changes;
        let result = self.invalidate_cached(changes).await;

        // Hearth Mail: a failure above may leave an old token cached for
        // some of these accounts, so a client that reconnects below could
        // subscribe again with the groups it lost (until the token is
        // dropped). Said once per call, not once per account.
        if let Err(err) = &result
            && !push_ends.is_empty()
        {
            trc::error!(
                err.clone()
                    .details("Push ended while cached tokens may be stale")
                    .ctx(trc::Key::Total, push_ends.len())
                    .caused_by(trc::location!())
            );
        }

        // Hearth Mail: after the tokens are gone everywhere, so a client
        // that reconnects signs in with its current groups; and even when
        // the invalidation above failed part way, so an error there never
        // leaves a stream open on groups it lost
        for account_id in push_ends {
            self.end_push_sessions(account_id).await;
        }
        result
    }

    /// Drops the changed objects from the caches here and on every node,
    /// with what depends on them (a role's holders, a tenant's people).
    async fn invalidate_cached(&self, mut changes: AHashSet<CacheInvalidation>) -> trc::Result<()> {
        if changes.is_empty() {
            return Ok(());
        }

        // Invalidate objects linking roles
        let mut role_ids = changes
            .iter()
            .filter_map(|change| {
                if let CacheInvalidation::Role(role_id) = change {
                    Some(*role_id)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        if !role_ids.is_empty() {
            let mut fetched_role_ids = AHashSet::new();

            while let Some(role_id) = role_ids.pop() {
                if fetched_role_ids.insert(role_id) {
                    let linked_objects = self
                        .registry()
                        .linked_objects(ObjectId::new(ObjectType::Role, role_id.into()))
                        .await?;
                    // Hearth Mail: MT-16: a role a tenant holds sets its ceiling
                    for tenant_id in hearth_mail_features::tenancy::members::tenants_using_role(
                        self.registry(),
                        &linked_objects,
                    )
                    .await?
                    {
                        changes.insert(CacheInvalidation::Tenant(tenant_id));
                    }
                    for linked_object in linked_objects {
                        match linked_object.object() {
                            ObjectType::Account => {
                                changes.insert(CacheInvalidation::AccessToken(
                                    linked_object.id().document_id(),
                                ));
                            }
                            ObjectType::Role => {
                                role_ids.push(linked_object.id().document_id());
                            }
                            _ => {}
                        }
                    }
                }
            }

            // Hearth Mail: an account on the default roles isn't linked to them,
            // so a change to a default role, or to a role one of them holds,
            // reaches every cached access token
            let security = &self.core.network.security;
            if [
                &security.default_role_ids_user,
                &security.default_role_ids_group,
                &security.default_role_ids_tenant,
                &security.default_role_ids_admin,
            ]
            .into_iter()
            .flatten()
            .any(|role_id| fetched_role_ids.contains(&role_id.document_id()))
            {
                changes.insert(CacheInvalidation::AllAccessTokens);
            }
        }

        // Hearth Mail: MT-16: a tenant's change reaches its people on their next request
        let tenant_ids = changes
            .iter()
            .filter_map(|change| match change {
                CacheInvalidation::Tenant(tenant_id) => Some(*tenant_id),
                _ => None,
            })
            .collect::<Vec<_>>();
        for tenant_id in tenant_ids {
            for account_id in
                hearth_mail_features::tenancy::members::accounts(self.registry(), tenant_id).await?
            {
                changes.insert(CacheInvalidation::AccessToken(account_id));
            }
        }

        // Hearth Mail: tokens last: dropped before the role or tenant they are
        // built from, one could be built again from the old one and kept
        let mut changes = changes.into_iter().collect::<Vec<_>>();
        changes.sort_by_key(is_token);
        self.invalidate_local_caches(&changes).await;
        self.cluster_broadcast(BroadcastEvent::CacheInvalidate(changes))
            .await;
        Ok(())
    }

    pub fn invalidate_all_local_caches(&self) {
        self.invalidate_all_local_negative_caches();
        self.inner.cache.access_tokens.clear();
        self.inner.cache.domains.clear();
        self.inner.cache.domain_names.clear();
        self.inner.cache.emails.clear();
        self.inner.cache.tenants.clear();
        self.inner.cache.dkim_signers.clear();
        self.inner.cache.accounts.clear();
        self.inner.cache.roles.clear();
        self.inner.cache.lists.clear();
        self.inner.data.logos.lock().clear();
    }

    pub fn invalidate_all_local_negative_caches(&self) {
        self.inner.cache.domain_names_negative.clear();
        self.inner.cache.emails_negative.clear();
    }

    pub fn invalidate_local_negative_account_cache(
        &self,
        local_part: &str,
        domain_id: u32,
    ) -> bool {
        self.inner
            .cache
            .emails_negative
            .remove(&EmailAddressRef::new(local_part, domain_id))
            .is_some()
    }

    pub async fn invalidate_local_caches(&self, changes: &[CacheInvalidation]) {
        let cache = &self.inner.cache;
        let mut negative_emails: AHashSet<(u32, u32)> = AHashSet::new();
        // The HTTP sign-ins to drop, collected so the cache is walked once
        // however many accounts change (a whole tenant's, or a role's
        // holders)
        let mut http_auth_accounts: AHashSet<u32> = AHashSet::new();

        for change in changes {
            match change {
                CacheInvalidation::AccessToken(id) => {
                    cache.access_tokens.remove(id);
                    http_auth_accounts.insert(*id);
                }
                CacheInvalidation::Domain(id) => {
                    cache.domains.remove(id);
                    cache.dkim_signers.remove(id);
                    cache.domain_names.inner().retain(|_, v| v != id);
                    // Hearth Mail: an account's cached name ends in its domain's
                    // name, and Hearth's yeses are told apart by it
                    cache
                        .accounts
                        .inner()
                        .retain(|_, v| v.addresses.iter().all(|a| a.domain_id != *id));
                }
                CacheInvalidation::Account(id) => {
                    cache.accounts.remove(id);
                    cache.emails.inner().retain(|_, v| {
                        !matches!(
                            v,
                            EmailCache::Account(account_id)
                                | EmailCache::DisabledAccountAddress(account_id)
                            if account_id == id
                        )
                    });
                }
                CacheInvalidation::DkimSignature(id) => {
                    cache.dkim_signers.remove(id);
                }
                CacheInvalidation::Tenant(id) => {
                    cache.tenants.remove(id);
                }
                CacheInvalidation::Role(id) => {
                    cache.roles.remove(id);
                }
                CacheInvalidation::List(id) => {
                    cache.lists.remove(id);
                    cache.emails.inner().retain(|_, v| {
                        !matches!(
                            v,
                            EmailCache::MailingList(list_id)
                                | EmailCache::DisabledListAddress(list_id)
                            if list_id == id
                        )
                    });
                }
                CacheInvalidation::DomainLogo(id) => {
                    self.inner
                        .data
                        .logos
                        .lock()
                        .retain(|_, v| v.domain_id != *id);
                }
                CacheInvalidation::TenantLogo(id) => {
                    self.inner
                        .data
                        .logos
                        .lock()
                        .retain(|_, v| v.tenant_id != Some(*id));
                }
                CacheInvalidation::EmailNegative {
                    domain_id,
                    local_part_hash,
                } => {
                    negative_emails.insert((*domain_id, *local_part_hash));
                }
                CacheInvalidation::DomainNegative => {
                    cache.domain_names_negative.clear();
                }
                CacheInvalidation::AllAccessTokens => {
                    cache.access_tokens.clear();
                    cache.http_auth.clear();
                }
            }
        }

        if !http_auth_accounts.is_empty() {
            cache
                .http_auth
                .inner()
                .retain(|_, v| !http_auth_accounts.contains(&v.account_id));
            self.forget_hearth_sign_ins(&http_auth_accounts).await;
        }

        if !negative_emails.is_empty() {
            cache.emails_negative.retain(|key| {
                !negative_emails.contains(&(key.domain_id, hash_local_part(&key.local_part)))
            });
        }
    }
}

impl Server {
    /// Hearth Mail: the yeses Hearth gave for these accounts' app passwords
    /// are forgotten with their tokens (`common::hearth::auth`), so a
    /// revoked app password, or a person disabled or deleted in Hearth,
    /// stops opening the mailbox at once rather than when the entry runs
    /// out. Hearth names a mailbox by its own address, the account's name.
    /// An account that can't be read leaves no way to tell its entries, so
    /// then every entry goes (each mail program asks Hearth once more).
    async fn forget_hearth_sign_ins(&self, accounts: &AHashSet<u32>) {
        let Some(hearth) = &self.core.hearth else {
            return;
        };
        let mut mailboxes = AHashSet::with_capacity(accounts.len());
        for account_id in accounts {
            match self.try_account(*account_id).await {
                Ok(Some(account)) => {
                    mailboxes.insert(account.name().to_lowercase());
                }
                // Gone: no session can be opened for it any more
                // (auth::hearth, `hearth_account_id`)
                Ok(None) => {}
                Err(err) => {
                    trc::error!(
                        err.details("Hearth's yeses forgotten for every account")
                            .ctx(trc::Key::AccountId, *account_id)
                            .caused_by(trc::location!())
                    );
                    hearth.forget_all();
                    return;
                }
            }
        }
        hearth.forget_accounts(&mailboxes);
    }
}

fn is_token(change: &CacheInvalidation) -> bool {
    matches!(
        change,
        CacheInvalidation::AccessToken(_) | CacheInvalidation::AllAccessTokens
    )
}

#[inline(always)]
fn hash_local_part(local_part: &str) -> u32 {
    xxhash_rust::xxh3::xxh3_64(local_part.as_bytes()) as u32
}

impl From<CacheInvalidation> for CacheInvalidationBuilder {
    fn from(invalidation: CacheInvalidation) -> Self {
        let mut builder = CacheInvalidationBuilder::default();
        builder.invalidate(invalidation);
        builder
    }
}

/// Hearth Mail: which account changes end the account's push subscriptions.
#[cfg(test)]
mod push_end_tests {
    use super::*;
    use registry::{
        schema::structs::{Credential, PasswordCredential, UserAccount},
        types::{list::List, map::Map},
    };

    fn user(groups: &[u64], secret: &str) -> Object {
        Account::User(UserAccount {
            member_group_ids: Map::new(groups.iter().map(|id| Id::new(*id)).collect()),
            credentials: List::from_iter([Credential::Password(PasswordCredential {
                secret: secret.to_string(),
                ..Default::default()
            })]),
            ..Default::default()
        })
        .into()
    }

    fn push_ends(current: &Object, new: &Object) -> Vec<u32> {
        let mut builder = CacheInvalidationBuilder::default();
        builder.process_update(Id::new(7), current, new);
        builder.push_ends.into_iter().collect()
    }

    #[test]
    fn leaving_or_joining_a_group_ends_push() {
        assert_eq!(push_ends(&user(&[20], "a"), &user(&[], "a")), vec![7]);
        assert_eq!(push_ends(&user(&[], "a"), &user(&[20], "a")), vec![7]);
    }

    #[test]
    fn removing_a_person_ends_push() {
        let mut builder = CacheInvalidationBuilder::default();
        builder.process_delete(Id::new(7), &user(&[20], "a"));
        assert_eq!(builder.push_ends.into_iter().collect::<Vec<_>>(), vec![7]);

        // A group has no streams of its own to end
        let mut builder = CacheInvalidationBuilder::default();
        builder.process_delete(Id::new(20), &Account::Group(Default::default()).into());
        assert!(builder.push_ends.is_empty());
    }

    #[test]
    fn a_changed_encryption_key_is_read_again() {
        use registry::schema::structs::PublicKey;
        let key = |key: &str| {
            Object::from(PublicKey {
                account_id: Id::new(7),
                key: key.to_string(),
                ..Default::default()
            })
        };
        let mut builder = CacheInvalidationBuilder::default();
        builder.process_update(Id::new(1), &key("old"), &key("new"));
        assert!(builder.changes.contains(&CacheInvalidation::Account(7)));
    }

    #[test]
    fn a_new_password_ends_push() {
        assert_eq!(push_ends(&user(&[20], "a"), &user(&[20], "b")), vec![7]);
    }

    #[test]
    fn other_token_changes_keep_push_open() {
        // A new API key changes the token but not the accounts a
        // subscription covers
        let mut with_key = user(&[20], "a");
        if let ObjectInner::Account(Account::User(account)) = &mut with_key.inner {
            account.credentials = List::from_iter([
                Credential::Password(PasswordCredential {
                    secret: "a".to_string(),
                    ..Default::default()
                }),
                Credential::ApiKey(Default::default()),
            ]);
        }
        assert!(push_ends(&user(&[20], "a"), &with_key).is_empty());
    }
}
