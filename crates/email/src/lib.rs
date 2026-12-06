/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

// Hearth Mail: composite stores (sharded members, read replicas) nest store
// futures deeply enough to pass rustc's default query depth
#![recursion_limit = "512"]
#![warn(clippy::large_futures)]

pub mod cache;
pub mod identity;
pub mod hearth_mail_lock; // Hearth Mail: account lock grants
pub mod known_accounts; // Hearth Mail: directory queries off
pub mod mailbox;
pub mod message;
pub mod push;
pub mod sieve;
pub mod submission;
