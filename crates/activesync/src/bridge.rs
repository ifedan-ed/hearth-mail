/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The DAV bridge's sign-in to Hearth: the shared connection pool and the
//! client each device's requests use, signed in with the device's own
//! credentials (docs/activesync.md, "Calendars, contacts, tasks: the DAV
//! bridge"). Its settings are read and checked in [`common::dav_bridge`].

use common::dav_bridge::DavSettings;
use dav_client::{Connections, Credentials, DavClient, Limits};
use std::sync::OnceLock;
use std::time::Duration;

/// The one connection pool every device's requests to the cloud share.
static CONNECTIONS: OnceLock<Option<Connections>> = OnceLock::new();

fn limits(settings: &DavSettings) -> Limits {
    Limits {
        timeout: Duration::from_secs(20),
        user_agent: "Hearth Mail ActiveSync".into(),
        private_only: settings.private_network,
        ..Limits::default()
    }
}

/// The shared connection pool, made on first use. Every ActiveSync request
/// used to build an HTTP client of its own, so each Sync and each Ping
/// check opened a new connection (and, over https, a new TLS session) to
/// the cloud; now they reuse the open ones.
fn connections(settings: &DavSettings) -> Option<&'static Connections> {
    CONNECTIONS
        .get_or_init(|| Connections::new(&limits(settings)).ok())
        .as_ref()
}

/// A client signed in to Hearth for this device, or `None` when the bridge
/// is off or the device signed in without a password. `basic` is the
/// device's own Basic credentials (a Hearth app password), which Hearth
/// takes for its DAV too.
pub fn client(basic: Option<(&str, &str)>) -> Option<DavClient> {
    let settings = DavSettings::get()?;
    let credentials = basic.map(|(user, password)| Credentials {
        user: user.to_string(),
        password: password.to_string(),
    });
    let connections = connections(settings)?;
    credentials.and_then(|credentials| {
        DavClient::with_connections(&settings.url, credentials, limits(settings), connections).ok()
    })
}
