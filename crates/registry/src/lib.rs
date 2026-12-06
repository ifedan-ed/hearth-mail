/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

#![warn(clippy::large_futures)]

pub mod jmap;
pub mod pickle;
pub mod schema;
pub mod types;
pub mod utils;

/// Hearth Mail: the range of the daily sending limit, in recipients, for
/// the server's default (x:Email `maxDailyRecipients`) and an account's own
/// (`quotas.maxDailyRecipients`). Gmail's free accounts have 500 and its
/// paid ones 2,000; the top leaves room for a deployment that sends far
/// more without letting a typo mean "no limit"
pub const DAILY_RECIPIENTS: std::ops::RangeInclusive<u64> = 1..=1_000_000;

#[cfg(test)]
mod hearth_tests;
#[cfg(test)]
mod hearth_mail_tests;
