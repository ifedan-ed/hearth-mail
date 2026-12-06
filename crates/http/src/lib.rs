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

pub mod api;
pub mod auth;
pub mod branding; // Hearth Mail: branding
pub mod client_ip; // Hearth Mail: trusted proxies
pub mod form;
pub mod live; // Hearth Mail: monitoring (MON-20 to MON-24)
pub mod request;
pub mod scim; // Hearth Mail: SCIM 2.0 provisioning
pub mod security_headers; // Hearth Mail: L-2, default security headers
pub mod source; // Hearth Mail: /.well-known/source
pub mod timeouts; // Hearth Mail: HTTP-JMAP-PREAUTH-1, stalled clients

use common::Inner;
use std::sync::Arc;

#[derive(Clone)]
pub struct HttpSessionManager {
    pub inner: Arc<Inner>,
}

impl HttpSessionManager {
    pub fn new(inner: Arc<Inner>) -> Self {
        Self { inner }
    }
}
