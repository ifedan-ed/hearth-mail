/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Forwarding of an account's mail, set by an administrator: mail that
//! arrives for it goes on to one address, here or elsewhere, with a copy
//! kept in the mailbox or not. What the person sorts with Sieve is theirs
//! and stays apart from it.
//!
//! Kept in the fork's subspace (`store::SUBSPACE_HEARTH_MAIL`) under `F` +
//! account id (u32, big-endian), as JSON.

use serde::{Deserialize as SerdeDeserialize, Serialize as SerdeSerialize};
use store::{
    Deserialize, IterateParams, SUBSPACE_HEARTH_MAIL, Serialize, Store, ValueKey,
    write::{AnyClass, BatchBuilder, ValueClass, key::DeserializeBigEndian},
};
use trc::AddContext;

const FEATURE: u8 = b'F';

#[derive(Debug, Clone, PartialEq, Eq, SerdeSerialize, SerdeDeserialize)]
#[serde(rename_all = "camelCase")]
pub struct Forward {
    /// Where the mail goes on to.
    pub to: String,
    /// Whether the mailbox keeps a copy.
    pub keep_copy: bool,
}

impl Default for Forward {
    fn default() -> Self {
        Forward {
            to: String::new(),
            keep_copy: true,
        }
    }
}

impl Serialize for Forward {
    fn serialize(&self) -> trc::Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|err| {
            trc::StoreEvent::UnexpectedError
                .into_err()
                .details("Failed to serialize a forwarding")
                .reason(err)
        })
    }
}

impl Deserialize for Forward {
    fn deserialize(bytes: &[u8]) -> trc::Result<Self> {
        serde_json::from_slice(bytes).map_err(|err| {
            trc::StoreEvent::DataCorruption
                .into_err()
                .details("Invalid forwarding")
                .reason(err)
        })
    }
}

fn class(account_id: u32) -> ValueClass {
    let mut key = Vec::with_capacity(5);
    key.push(FEATURE);
    key.extend_from_slice(&account_id.to_be_bytes());
    ValueClass::Any(AnyClass {
        subspace: SUBSPACE_HEARTH_MAIL,
        key,
    })
}

/// Whether `to` is one plain address, safe to write into an SMTP command.
pub fn is_address(to: &str) -> bool {
    to.len() <= 320
        && to.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !domain.contains('@')
        })
        && !to
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>,;\"()[]\\".contains(c))
}

/// Where the account's mail goes on to, if it does.
pub async fn get(data: &Store, account_id: u32) -> trc::Result<Option<Forward>> {
    data.get_value::<Forward>(ValueKey::from(class(account_id)))
        .await
        .caused_by(trc::location!())
}

/// Every account that forwards, by account id.
pub async fn all(data: &Store) -> trc::Result<Vec<(u32, Forward)>> {
    let mut out = Vec::new();
    data.iterate(
        IterateParams::new(
            ValueKey::from(class(0)),
            ValueKey::from(class(u32::MAX)),
        )
        .ascending(),
        |key, value| {
            out.push((
                key.deserialize_be_u32(key.len() - 4)?,
                <Forward as Deserialize>::deserialize(value)?,
            ));
            Ok(true)
        },
    )
    .await
    .caused_by(trc::location!())?;
    Ok(out)
}

pub async fn put(data: &Store, account_id: u32, forward: &Forward) -> trc::Result<()> {
    let mut batch = BatchBuilder::new();
    batch.set(class(account_id), Serialize::serialize(forward)?);
    data.write(batch.build_all())
        .await
        .caused_by(trc::location!())?;
    Ok(())
}

/// Ends it; also when the account is destroyed.
pub async fn clear(data: &Store, account_id: u32) -> trc::Result<()> {
    let mut batch = BatchBuilder::new();
    batch.clear(class(account_id));
    data.write(batch.build_all())
        .await
        .caused_by(trc::location!())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_address;

    #[test]
    fn one_plain_address() {
        for good in ["ann@example.org", "a.b+c@mail.example.org"] {
            assert!(is_address(good), "{good}");
        }
        for bad in [
            "",
            "ann",
            "@example.org",
            "ann@example",
            "ann@.org",
            "ann@example.org.",
            "a@b@example.org",
            "ann@example.org, bob@example.org",
            "ann@example.org>\r\nDATA",
            "\"a b\"@example.org",
        ] {
            assert!(!is_address(bad), "{bad}");
        }
    }
}
