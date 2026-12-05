/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The DAV bridge's sign-in to the cloud: the shared connection pool,
//! the client each device's requests use, and the app passwords people
//! link through Nextcloud's Login Flow v2 (docs/activesync.md,
//! "Calendars, contacts, tasks, notes: the DAV bridge"). Its settings
//! are read and checked in [`common::dav_bridge`].

use common::dav_bridge::{DavAuth, DavSettings};
use common::{KV_ACTIVESYNC, Server};
use dav_client::{Connections, Credentials, DavClient, Limits, LoginFlow, LoginPoll, Url};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::Duration;
use store::dispatch::lookup::KeyValue;

/// The one connection pool every device's requests to the cloud share.
static CONNECTIONS: OnceLock<Option<Connections>> = OnceLock::new();

// The kinds of key the bridge keeps (the second byte, after the prefix;
// the device state in crate::state uses 0 and 1).
const KIND_LINK: u8 = 2;
const KIND_PENDING: u8 = 3;
/// A Login Flow waits this long for the person to approve it.
const PENDING_TTL: u64 = 20 * 60;

/// A linked cloud login.
#[derive(Serialize, Deserialize, Clone)]
pub struct Link {
    pub login_name: String,
    pub app_password: String,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the password.
        f.debug_struct("Link")
            .field("login_name", &self.login_name)
            .finish()
    }
}

/// A Login Flow waiting for approval.
#[derive(Serialize, Deserialize)]
struct Pending {
    endpoint: String,
    token: String,
}

fn key(kind: u8, account_id: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(6);
    key.push(kind);
    key.extend_from_slice(&account_id.to_be_bytes());
    KeyValue::<()>::build_key(KV_ACTIVESYNC, key)
}

async fn load<T: for<'de> Deserialize<'de>>(
    server: &Server,
    key: Vec<u8>,
) -> trc::Result<Option<T>> {
    Ok(server
        .in_memory_store()
        .key_get::<String>(key)
        .await?
        .and_then(|json| serde_json::from_str(&json).ok()))
}

async fn store_json<T: Serialize>(
    server: &Server,
    key: Vec<u8>,
    value: &T,
    expires: Option<u64>,
) -> trc::Result<()> {
    let json = serde_json::to_string(value).unwrap_or_default();
    server
        .in_memory_store()
        .key_set(KeyValue {
            key,
            value: json.into_bytes(),
            expires,
        })
        .await
}

/// The account's linked cloud login, if any.
pub async fn link(server: &Server, account_id: u32) -> trc::Result<Option<Link>> {
    load(server, key(KIND_LINK, account_id)).await
}

/// The linked login name, for the profile.
pub async fn linked_login(server: &Server, account_id: u32) -> trc::Result<Option<String>> {
    Ok(link(server, account_id).await?.map(|link| link.login_name))
}

/// Forgets the account's link (the person unlinked, or the cloud refused
/// the app password).
pub async fn unlink(server: &Server, account_id: u32) -> trc::Result<()> {
    server
        .in_memory_store()
        .key_delete(key(KIND_LINK, account_id))
        .await
}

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

/// Starts linking: Nextcloud's login page for the person to approve.
pub async fn start_link(server: &Server, account_id: u32) -> Result<Url, String> {
    let settings = DavSettings::get().ok_or("the DAV bridge is off")?;
    let root = settings
        .login_root()
        .ok_or("the cloud isn't laid out as Nextcloud")?;
    let flow = LoginFlow::new(&limits(settings)).map_err(|err| err.to_string())?;
    let started = flow.start(&root).await.map_err(|err| err.to_string())?;
    store_json(
        server,
        key(KIND_PENDING, account_id),
        &Pending {
            endpoint: started.poll_endpoint.to_string(),
            token: started.poll_token,
        },
        Some(PENDING_TTL),
    )
    .await
    .map_err(|err| err.to_string())?;
    Ok(started.login)
}

/// Whether the person approved: `Ok(true)` once linked (the app password
/// stored), `Ok(false)` while waiting.
pub async fn poll_link(server: &Server, account_id: u32) -> Result<bool, String> {
    let pending: Pending = load(server, key(KIND_PENDING, account_id))
        .await
        .map_err(|err| err.to_string())?
        .ok_or("no link was started, or it expired")?;
    let settings = DavSettings::get().ok_or("the DAV bridge is off")?;
    let endpoint = Url::parse(&pending.endpoint).map_err(|err| err.to_string())?;
    let flow = LoginFlow::new(&limits(settings)).map_err(|err| err.to_string())?;
    match flow
        .poll(&endpoint, &pending.token)
        .await
        .map_err(|err| err.to_string())?
    {
        LoginPoll::Pending => Ok(false),
        LoginPoll::Approved(login) => {
            store_json(
                server,
                key(KIND_LINK, account_id),
                &Link {
                    login_name: login.login_name,
                    app_password: login.app_password,
                },
                None,
            )
            .await
            .map_err(|err| err.to_string())?;
            let _ = server
                .in_memory_store()
                .key_delete(key(KIND_PENDING, account_id))
                .await;
            Ok(true)
        }
    }
}

/// A client signed in to the cloud for this account, or `None` when the
/// bridge is off or the account has no way in (no link; a token sign-in
/// with passthrough). `basic` is the device's own Basic credentials.
pub async fn client(
    server: &Server,
    account_id: u32,
    basic: Option<(&str, &str)>,
) -> trc::Result<Option<DavClient>> {
    let Some(settings) = DavSettings::get() else {
        return Ok(None);
    };
    let credentials = match settings.auth {
        DavAuth::Passthrough => basic.map(|(user, password)| Credentials {
            user: user.to_string(),
            password: password.to_string(),
        }),
        DavAuth::AppPassword => link(server, account_id).await?.map(|link| Credentials {
            user: link.login_name,
            password: link.app_password,
        }),
    };
    let Some(connections) = connections(settings) else {
        return Ok(None);
    };
    Ok(credentials.and_then(|credentials| {
        DavClient::with_connections(&settings.url, credentials, limits(settings), connections).ok()
    }))
}
