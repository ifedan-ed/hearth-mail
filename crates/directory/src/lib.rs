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

//! Credentials as a mail program sends them, and the password hashes the
//! server keeps (core::secret). Hearth Mail: the external directories
//! (LDAP, SQL, OpenID Connect) went on 2026-12-10, when every mailbox
//! sign-in went to Hearth.

pub mod core;

#[derive(Debug, PartialEq, Eq, Clone, Hash)]
pub enum Credentials {
    Basic {
        username: String,
        secret: String,
    },
    Bearer {
        username: Option<String>,
        token: String,
    },
}
