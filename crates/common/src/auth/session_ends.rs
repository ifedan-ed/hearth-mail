/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! When each account's open sessions were last ended here, so that a
//! session that stays open (IMAP, POP3, ManageSieve, a JMAP event stream or
//! WebSocket) can tell that its sign-in no longer holds.
//!
//! A mail program's session is opened with a Hearth app password, which
//! this server doesn't hold: that it was revoked can't be seen from the
//! account. What is seen is the word that the account's sign-ins ended
//! (`Server::end_push_sessions`, on every node). Each end is counted and
//! marks the account with the new count; a session notes the count before
//! its sign-in is checked, and is over once its account's mark is higher.
//!
//! Unlike the marks of the channel (`hearth::auth::Revocations`), these
//! are kept for as long as the server runs, because a session may be open
//! for days: one small entry per account whose sign-ins ever ended.

use ahash::AHashMap;
use parking_lot::Mutex;

/// The ends of sessions, counted.
#[derive(Debug, Default)]
pub struct SessionEnds(Mutex<Ends>);

#[derive(Debug, Default)]
struct Ends {
    count: u64,
    accounts: AHashMap<u32, u64>,
}

impl SessionEnds {
    /// The count of ends so far: what a sign-in notes before it is checked.
    pub fn epoch(&self) -> u64 {
        self.0.lock().count
    }

    /// Ends every session `account_id` has open now.
    pub fn end(&self, account_id: u32) {
        let mut ends = self.0.lock();
        ends.count += 1;
        let mark = ends.count;
        ends.accounts.insert(account_id, mark);
    }

    /// Whether a session of `account_id` whose sign-in noted `epoch` may go
    /// on: the account's sessions were not ended since.
    pub fn is_current(&self, account_id: u32, epoch: u64) -> bool {
        self.0
            .lock()
            .accounts
            .get(&account_id)
            .is_none_or(|mark| epoch >= *mark)
    }
}

#[cfg(test)]
mod tests {
    use super::SessionEnds;

    #[test]
    fn an_end_stops_the_sessions_before_it_and_no_others() {
        let ends = SessionEnds::default();
        let before = ends.epoch();
        assert!(ends.is_current(7, before));
        ends.end(7);
        assert!(!ends.is_current(7, before));
        assert!(ends.is_current(8, before), "another account goes on");
        let after = ends.epoch();
        assert!(ends.is_current(7, after), "a new sign-in goes on");
        ends.end(8);
        assert!(ends.is_current(7, after));
        ends.end(7);
        assert!(!ends.is_current(7, after));
    }
}
