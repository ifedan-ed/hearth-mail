/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A message's `email2:ConversationId` ([MS-ASEMAIL] 2.2.2.21,
//! [MS-ASCON] 2.2.2.3): which conversation it belongs to.
//!
//! JMAP numbers threads per account, so a thread id alone ("a", "goe")
//! repeats across accounts. A phone with several accounts groups by this
//! value across all of them (iPhone Mail does), so mail of unrelated
//! accounts with equal thread ids showed as one conversation. The id sent
//! is 16 bytes, the size of Exchange's: the first half of SHA-256 over
//! `<account id>/<thread id>`. The same message gets the same id every time
//! and in every command (Sync, Search, ItemOperations all render through
//! `Ctx::render_emails`), and two accounts' threads never share one.
//!
//! `email2:ConversationIndex` is not sent. In ActiveSync it is a 5-byte
//! header from the time the conversation's first message was sent plus
//! a 5-byte response level for each reply or forward in the message's
//! ancestry ([MS-ASCON] 2.2.2.4). A JMAP thread is a flat list: the
//! reply depth of a message is not known, so a value built from it would
//! put every reply at the wrong place in a tree view. Clients that group
//! conversations (iPhone Mail, Outlook) do it by `ConversationId`.

use sha2::{Digest, Sha256};

/// The length of a `ConversationId`, as Exchange sends it.
pub const ID_LEN: usize = 16;

/// Makes the `ConversationId`s of one account's messages. The hash of the
/// account's prefix is taken once and copied for each message, so an id
/// costs one short hash and no allocation.
#[derive(Clone)]
pub struct Conversations {
    account: Sha256,
}

impl Conversations {
    /// For the account with this (numeric) id.
    pub fn of_account(account_id: u32) -> Self {
        let mut account = Sha256::new();
        account.update(account_id.to_string().as_bytes());
        account.update(b"/");
        Conversations { account }
    }

    /// The `ConversationId` of the JMAP thread `thread_id`.
    pub fn id(&self, thread_id: &str) -> [u8; ID_LEN] {
        let digest = self.account.clone().chain_update(thread_id).finalize();
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(&digest[..ID_LEN]);
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sixteen_bytes_stable_and_apart_across_accounts() {
        let ann = Conversations::of_account(7);
        let bob = Conversations::of_account(8);
        // The same thread id in two accounts: two conversations.
        assert_ne!(ann.id("goe"), bob.id("goe"));
        // Stable across calls and across new makers for the account.
        assert_eq!(ann.id("goe"), ann.id("goe"));
        assert_eq!(ann.id("goe"), Conversations::of_account(7).id("goe"));
        assert_ne!(ann.id("goe"), ann.id("gof"));
        assert_eq!(ann.id("goe").len(), 16);
        // The definition: the first 16 bytes of SHA-256("7/goe"), so the
        // separator keeps account 7's "1a" apart from account 71's "a".
        let full = Sha256::digest(b"7/goe");
        assert_eq!(ann.id("goe")[..], full[..16]);
        assert_ne!(
            ann.id("1a"),
            Conversations::of_account(71).id("a"),
            "the separator"
        );
    }
}
