/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail: the daily sending limit, counted in recipients as Gmail
//! counts it (docs/decisions.md, 2026-12-05, "A daily sending limit").
//!
//! Every recipient of every message an account submits counts, by SMTP
//! submission or by JMAP EmailSubmission, local recipients included. The
//! limit is the account's own (`quotas.maxDailyRecipients` on the account)
//! when it has one, otherwise the server's (`x:Email` `maxDailyRecipients`,
//! 500 out of the box). One rule, no other source.
//!
//! The count lives in the in-memory store's counters, as the other rate
//! limits do, so every node of a cluster sees the same count and it works
//! on each store the server runs on (PostgreSQL, RocksDB, Redis and the
//! rest). It is kept in one-hour buckets: a submission adds its recipients
//! to the current hour's bucket and reads the 24 before it. Counting 25
//! buckets means no stretch of 24 hours ever holds more than the limit; a
//! recipient stops counting between 24 and 25 hours after it was sent,
//! never sooner.
//!
//! The add comes first and the check after it, so two submissions at the
//! same moment, on one node or two, can never both pass the limit: each
//! sees the other's recipients. One that finds itself over takes its
//! recipients back out. At worst two racing submissions are both refused
//! when one alone would have fitted; the limit itself always holds.

use crate::{KV_SEND_LIMIT, Server, auth::AccountCache};
use futures::future::try_join_all;
use store::{dispatch::lookup::KeyValue, write::now};
use trc::AddContext;

/// The length of one bucket.
pub const BUCKET_SECS: u64 = 60 * 60;

/// The window the limit covers, in buckets before the current one.
pub const WINDOW_BUCKETS: u64 = 24;

/// What a submission was told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendAllowance {
    /// The recipients were counted. Give them back with
    /// [`Server::release_daily_recipients`] if the message is then not
    /// accepted after all.
    Counted(SendReservation),
    /// The message would take the account past its limit; nothing was
    /// counted.
    Refused { limit: u32 },
}

/// Recipients counted for one message, and the bucket they went into, so
/// they can be taken back out of the same bucket even when the hour turns
/// in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendReservation {
    account_id: u32,
    bucket: u64,
    recipients: u32,
}

impl Server {
    /// The daily limit of an account: its own when it has one, otherwise
    /// the server's.
    pub fn daily_recipient_limit(&self, account: &AccountCache) -> u32 {
        account
            .send_limit
            .unwrap_or(self.core.email.max_daily_recipients)
    }

    /// Counts the `recipients` of one message against the account's daily
    /// limit, all of them or none: a message that would cross the limit is
    /// refused whole.
    pub async fn reserve_daily_recipients(
        &self,
        account: &AccountCache,
        recipients: u32,
    ) -> trc::Result<SendAllowance> {
        self.reserve_daily_recipients_at(account, recipients, now())
            .await
    }

    /// As [`Self::reserve_daily_recipients`], at the given time (seconds
    /// since the epoch). The tests use it to move through the window
    /// without waiting a day.
    pub async fn reserve_daily_recipients_at(
        &self,
        account: &AccountCache,
        recipients: u32,
        now: u64,
    ) -> trc::Result<SendAllowance> {
        let limit = self.daily_recipient_limit(account);
        // A message with more recipients than the whole limit never fits;
        // it is refused without touching the store
        if recipients > limit {
            return Ok(SendAllowance::Refused { limit });
        }
        let memory = &self.core.storage.memory;
        let current = now / BUCKET_SECS;
        let expires = bucket_expiry(current, now);
        let in_current = memory
            .counter_incr(
                KeyValue::new(bucket_key(account.id, current), recipients as i64)
                    .expires(expires),
                true,
            )
            .await
            .caused_by(trc::location!())?;
        let earlier = try_join_all(
            earlier_buckets(current)
                .map(|bucket| memory.counter_get(bucket_key(account.id, bucket))),
        )
        .await
        .caused_by(trc::location!())?;
        let total = in_current + earlier.iter().map(|count| (*count).max(0)).sum::<i64>();

        let reservation = SendReservation {
            account_id: account.id,
            bucket: current,
            recipients,
        };
        if total <= limit as i64 {
            Ok(SendAllowance::Counted(reservation))
        } else {
            self.release_reservation(reservation, now).await?;
            Ok(SendAllowance::Refused { limit })
        }
    }

    /// Takes counted recipients back out, for a message that was counted
    /// but then not accepted (refused later in the session, queue full).
    pub async fn release_daily_recipients(
        &self,
        reservation: SendReservation,
    ) -> trc::Result<()> {
        self.release_reservation(reservation, now()).await
    }

    async fn release_reservation(&self, reservation: SendReservation, now: u64) -> trc::Result<()> {
        self.core
            .storage
            .memory
            .counter_incr(
                KeyValue::new(
                    bucket_key(reservation.account_id, reservation.bucket),
                    -(reservation.recipients as i64),
                )
                .expires(bucket_expiry(reservation.bucket, now)),
                false,
            )
            .await
            .caused_by(trc::location!())
            .map(|_| ())
    }
}

/// The counter of one account's bucket: the prefix, the account and the
/// bucket's number, so one account's buckets sit side by side.
fn bucket_key(account_id: u32, bucket: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + 4 + 8);
    key.push(KV_SEND_LIMIT);
    key.extend_from_slice(&account_id.to_be_bytes());
    key.extend_from_slice(&bucket.to_be_bytes());
    key
}

/// The buckets before `current` that are still inside the window.
fn earlier_buckets(current: u64) -> impl Iterator<Item = u64> {
    current.saturating_sub(WINDOW_BUCKETS)..current
}

/// Seconds from `now` until the bucket is read for the last time: the end
/// of the last window that includes it. At least one second, so a counter
/// is never written already expired.
fn bucket_expiry(bucket: u64, now: u64) -> u64 {
    let last_read_ends = (bucket + WINDOW_BUCKETS + 1) * BUCKET_SECS;
    last_read_ends.saturating_sub(now).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_is_the_current_bucket_and_the_24_before_it() {
        let current = 500_000;
        let earlier: Vec<u64> = earlier_buckets(current).collect();
        assert_eq!(earlier.len(), 24);
        assert_eq!(earlier.first(), Some(&(current - 24)));
        assert_eq!(earlier.last(), Some(&(current - 1)));
    }

    // A recipient sent at the very end of an hour is still counted a full
    // 24 hours later: the window never forgets early
    #[test]
    fn a_recipient_counts_for_at_least_24_hours() {
        let sent = 1_800_000_000u64 / BUCKET_SECS * BUCKET_SECS + BUCKET_SECS - 1;
        let sent_bucket = sent / BUCKET_SECS;
        let later = sent + 24 * BUCKET_SECS;
        let later_bucket = later / BUCKET_SECS;
        assert!(earlier_buckets(later_bucket).any(|b| b == sent_bucket));
        // and it has gone once a further hour has passed
        let gone = later + BUCKET_SECS;
        assert!(!earlier_buckets(gone / BUCKET_SECS).any(|b| b == sent_bucket));
    }

    #[test]
    fn a_bucket_lives_until_its_last_window_ends() {
        let now = 1_800_000_123u64;
        let bucket = now / BUCKET_SECS;
        let expires_at = now + bucket_expiry(bucket, now);
        assert_eq!(expires_at, (bucket + 25) * BUCKET_SECS);
        // a release long after still writes a live counter
        assert_eq!(bucket_expiry(bucket, expires_at + 10), 1);
    }

    #[test]
    fn keys_keep_one_accounts_buckets_together() {
        let key = bucket_key(7, 3);
        assert_eq!(key[0], KV_SEND_LIMIT);
        assert_eq!(&key[1..5], &7u32.to_be_bytes());
        assert_eq!(&key[5..], &3u64.to_be_bytes());
        assert!(bucket_key(7, 3) < bucket_key(7, 4));
        assert!(bucket_key(7, u64::MAX) < bucket_key(8, 0));
    }
}
