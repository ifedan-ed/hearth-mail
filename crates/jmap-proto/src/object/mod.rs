/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::request::deserialize::DeserializeArguments;
use jmap_tools::{Element, JsonPointer, Null, Property};
use serde::Serialize;
use std::{cell::Cell, fmt::Debug, str::FromStr};
use types::{acl::Acl, blob::BlobId, id::Id};

pub mod blob;
pub mod email;
pub mod email_submission;
pub mod fastmail_masked_email; // Hearth Mail: masked email
pub mod hearth_mail_account_lock; // Hearth Mail: account lock with delegation
pub mod hearth_mail_ai_limits; // Hearth Mail: AI spam classification
pub mod hearth_mail_audit; // Hearth Mail: the audit log
pub mod hearth_mail_blob_store_change; // Hearth Mail: a change of blob store
pub mod hearth_mail_data_inventory; // Hearth Mail: personal-data catalog
pub mod hearth_mail_deleted_account; // Hearth Mail: undelete
pub mod hearth_mail_deliverability_report; // Hearth Mail: the deliverability check
pub mod hearth_mail_deliverability_settings; // Hearth Mail: the deliverability check
pub mod hearth_mail_dlp_settings; // Hearth Mail: DLP settings
pub mod hearth_mail_explanation; // Hearth Mail: "Explain this" with the local model
pub mod hearth_mail_front_ends; // Hearth Mail: C-4, where the front ends are
pub mod hearth_mail_held_message; // Hearth Mail: mail held for review
pub mod hearth_mail_hold_export; // Hearth Mail: legal hold exports
pub mod hearth_mail_inventory_snapshot; // Hearth Mail: personal-data catalog
pub mod hearth_mail_journal; // Hearth Mail: journaling
pub mod hearth_mail_journal_entry; // Hearth Mail: journaling, search and export
pub mod hearth_mail_legal_hold; // Hearth Mail: legal hold
pub mod hearth_mail_log_settings; // Hearth Mail: personal-data catalog, D1
pub mod hearth_mail_mail_rule; // Hearth Mail: DLP and mail flow rules
pub mod hearth_mail_migration; // Hearth Mail: migrations into this server
pub mod hearth_mail_passkey; // Hearth Mail: passkeys
pub mod hearth_mail_protocol_policy; // Hearth Mail: legacy protocols off
pub mod hearth_mail_relay; // Hearth Mail: Hearth Mail Relay
pub mod hearth_mail_relay_message; // Hearth Mail: a relay's queues
pub mod hearth_mail_report_export; // Hearth Mail: scheduled reports, RP-19
pub mod hearth_mail_scheduled_report; // Hearth Mail: scheduled reports
pub mod hearth_mail_scheduled_report_settings; // Hearth Mail: scheduled reports
pub mod hearth_mail_security_acceptance; // Hearth Mail: accepted security to-do items
pub mod hearth_mail_sharing_policy; // Hearth Mail: MA-C, who may share mail
pub mod hearth_mail_store_check; // Hearth Mail: checking the store's blobs
pub mod hearth_mail_store_snapshot; // Hearth Mail: a snapshot of the store
pub mod hearth_mail_tenant_protocol_policy; // Hearth Mail: legacy protocols off, per tenant
pub mod identity;
pub mod mailbox;
pub mod principal;
pub mod push_subscription;
pub mod quota;
pub mod registry;
pub mod search_snippet;
pub mod share_notification;
pub mod sieve;
pub mod thread;
pub mod vacation_response;

pub trait JmapObject: std::fmt::Debug {
    type Property: Property + JmapObjectId + FromStr + Debug + Sync + Send;
    type Element: Element<Property = Self::Property> + JmapObjectId + Debug + Sync + Send;
    type Id: FromStr + TryFrom<AnyId> + Into<Self::Element> + Serialize + Debug + Sync + Send;

    type Filter: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type Comparator: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;

    type GetArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type SetArguments<'de>: Default + DeserializeArguments<'de> + Debug + Sync + Send;
    type QueryArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type CopyArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type ParseArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;

    const ID_PROPERTY: Self::Property;
}

pub trait JmapSharedObject: JmapObject {
    type Right: JmapRight + Into<Self::Property> + Debug + Clone + Copy + Sync + Send;

    const SHARE_WITH_PROPERTY: Self::Property;
}

pub trait JmapRight: Clone + Copy + Sized + 'static {
    fn all_rights() -> &'static [Self];
    fn to_acl(&self) -> &'static [Acl];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum AnyId {
    Id(Id),
    BlobId(BlobId),
}

pub trait JmapObjectId {
    fn as_id(&self) -> Option<Id>;
    fn as_any_id(&self) -> Option<AnyId>;
    fn as_id_ref(&self) -> Option<&str>;
    fn try_set_id(&mut self, new_id: AnyId) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MaybeReference<T: FromStr> {
    Value(T),
    Reference(String),
    ParseError,
}

fn parse_ref<T: FromStr>(value: &str) -> MaybeReference<T> {
    if let Some(reference) = value.strip_prefix('#') {
        MaybeReference::Reference(reference.to_string())
    } else {
        T::from_str(value)
            .map(MaybeReference::Value)
            .unwrap_or(MaybeReference::ParseError)
    }
}

impl From<Id> for AnyId {
    fn from(value: Id) -> Self {
        AnyId::Id(value)
    }
}

impl From<BlobId> for AnyId {
    fn from(value: BlobId) -> Self {
        AnyId::BlobId(value)
    }
}

impl TryFrom<AnyId> for Id {
    type Error = ();

    fn try_from(value: AnyId) -> Result<Self, Self::Error> {
        if let AnyId::Id(id) = value {
            Ok(id)
        } else {
            Err(())
        }
    }
}

impl TryFrom<AnyId> for BlobId {
    type Error = ();

    fn try_from(value: AnyId) -> Result<Self, Self::Error> {
        if let AnyId::BlobId(id) = value {
            Ok(id)
        } else {
            Err(())
        }
    }
}

impl<'de> serde::Deserialize<'de> for AnyId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = <&str>::deserialize(deserializer)?;
        if let Some(blob_id) = BlobId::from_base32(value) {
            Ok(AnyId::BlobId(blob_id))
        } else if let Ok(id) = Id::from_str(value) {
            Ok(AnyId::Id(id))
        } else {
            Err(serde::de::Error::custom(format!(
                "Invalid AnyId: {}",
                value
            )))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct NullObject;

impl JmapObject for NullObject {
    type Property = Null;
    type Element = Null;
    type Id = Null;

    type Filter = ();
    type Comparator = ();

    type GetArguments = ();
    type SetArguments<'de> = ();
    type QueryArguments = ();
    type CopyArguments = ();
    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = Null;
}

impl JmapRight for Null {
    fn all_rights() -> &'static [Self] {
        unreachable!()
    }

    fn to_acl(&self) -> &'static [Acl] {
        unreachable!()
    }
}

impl FromStr for NullObject {
    type Err = ();

    fn from_str(_: &str) -> Result<Self, Self::Err> {
        unreachable!()
    }
}

impl JmapObjectId for Null {
    fn as_id(&self) -> Option<Id> {
        unreachable!()
    }

    fn as_any_id(&self) -> Option<AnyId> {
        unreachable!()
    }

    fn as_id_ref(&self) -> Option<&str> {
        unreachable!()
    }

    fn try_set_id(&mut self, _: AnyId) -> bool {
        unreachable!()
    }
}

impl TryFrom<AnyId> for Null {
    type Error = ();

    fn try_from(_: AnyId) -> Result<Self, Self::Error> {
        unreachable!()
    }
}

// Hearth Mail: how deep a key's escaped "/" is parsed as a pointer inside a pointer.
// Each level can escape the one inside it, so without a limit a request could
// nest them thousands deep. Past this, the text is kept as a plain key.
const MAX_POINTER_NESTING: u32 = 8;

thread_local! {
    static POINTER_NESTING: Cell<u32> = const { Cell::new(0) };
}

struct PointerNesting;

impl Drop for PointerNesting {
    fn drop(&mut self) {
        POINTER_NESTING.with(|depth| depth.set(depth.get() - 1));
    }
}

pub(crate) fn parse_nested_pointer<P: Property>(value: &str) -> Option<JsonPointer<P>> {
    let level = POINTER_NESTING.with(Cell::get);
    if level >= MAX_POINTER_NESTING {
        return None;
    }
    POINTER_NESTING.with(|depth| depth.set(level + 1));
    let _nesting = PointerNesting;
    Some(JsonPointer::parse(value))
}

// Hearth Mail: a key holding an escaped "/" is parsed again as a pointer, and each
// level can escape the one inside it. On a 2 MiB stack, like a tokio worker's,
// a key nested a few thousand deep used to overflow it and abort the process.
#[cfg(test)]
mod pointer_nesting_tests {
    use super::email::EmailProperty;
    use jmap_tools::{JsonPointer, JsonPointerItem, Key};

    fn nesting(ptr: &JsonPointer<EmailProperty>) -> usize {
        match ptr.first() {
            Some(JsonPointerItem::Key(Key::Property(EmailProperty::Pointer(inner)))) => {
                1 + nesting(inner)
            }
            _ => 0,
        }
    }

    #[test]
    fn nested_pointers_are_bounded() {
        let mut key = "a/z".to_string();
        for _ in 0..2_000 {
            key = key.replace('~', "~0").replace('/', "~1") + "/z";
        }
        let depth = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || nesting(&JsonPointer::<EmailProperty>::parse(&key)))
            .unwrap()
            .join()
            .unwrap();
        assert!(depth <= 16, "{depth}");

        // One escaped level still parses as before
        let ptr = JsonPointer::<EmailProperty>::parse("a~1b/c");
        assert_eq!(nesting(&ptr), 1);
    }
}
