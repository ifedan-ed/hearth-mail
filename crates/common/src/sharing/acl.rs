/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified for Hearth Mail.
 */

use crate::{Server, cache::invalidate::CacheInvalidationBuilder, ipc::CacheInvalidation};
use registry::{schema::prelude::ObjectType, types::id::ObjectId};
use trc::AddContext;
use types::acl::AclGrant;

/// Hearth Mail: the accounts whose rights differ between two lists of grants.
pub fn changed_sharees(new: &[AclGrant], current: &[AclGrant]) -> Vec<u32> {
    let grants = |list: &[AclGrant], account_id: u32| {
        list.iter()
            .find(|grant| grant.account_id == account_id)
            .map(|grant| grant.grants.clone().into_inner())
    };
    let mut changed = new
        .iter()
        .chain(current)
        .map(|grant| grant.account_id)
        .filter(|account_id| grants(new, *account_id) != grants(current, *account_id))
        .collect::<Vec<_>>();
    changed.sort_unstable();
    changed.dedup();
    changed
}

impl Server {
    /// Hearth Mail: what these accounts may open has changed: their tokens are
    /// built again. Called once the change is saved, so none is built from
    /// the old grants. A share with a group is its members', whose tokens
    /// hold the group's grants.
    pub async fn refresh_sharees(
        &self,
        account_ids: impl IntoIterator<Item = u32>,
    ) -> trc::Result<()> {
        let mut changed = CacheInvalidationBuilder::default();
        for account_id in account_ids {
            changed.invalidate(CacheInvalidation::AccessToken(account_id));
            for linked in self
                .registry()
                .linked_objects(ObjectId::new(ObjectType::Account, account_id.into()))
                .await
                .caused_by(trc::location!())?
            {
                if linked.object() == ObjectType::Account {
                    changed.invalidate(CacheInvalidation::AccessToken(linked.id().document_id()));
                }
            }
        }
        self.invalidate_caches(changed).await
    }
}

#[cfg(test)]
mod tests {
    use super::changed_sharees;
    use types::acl::{Acl, AclGrant};

    #[test]
    fn who_gained_or_lost_rights() {
        let grant = |account_id, rights: &[Acl]| AclGrant {
            account_id,
            grants: rights.iter().copied().collect(),
        };
        let current = [
            grant(1, &[Acl::Read]),
            grant(2, &[Acl::Read]),
            grant(3, &[Acl::Read]),
        ];
        let new = [
            grant(4, &[Acl::Read]),
            grant(3, &[Acl::Read, Acl::ReadItems]),
            grant(1, &[Acl::Read]),
        ];
        assert_eq!(changed_sharees(&new, &current), [2, 3, 4]);
        assert_eq!(changed_sharees(&new, &[]), [1, 3, 4]);
        assert!(changed_sharees(&current, &current).is_empty());
    }
}
