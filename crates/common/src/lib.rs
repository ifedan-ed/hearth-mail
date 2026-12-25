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

use crate::auth::{AccessTokenInner, EmailAddress};
use crate::network::asn::AsnGeoLookupData;
use crate::{
    auth::{AccountCache, DomainCache, EmailCache, MailingListCache, RoleCache, TenantCache},
    config::{
        mailstore::{
            email::EmailConfig,
            imap::ImapConfig,
            scripts::Scripting,
            spamfilter::{IpResolver, SpamClassifier, SpamFilterConfig},
        },
        smtp::auth::DkimSigners,
    },
    ipc::TrainTaskController,
    network::security::BlockedIps,
};
use ahash::{AHashMap, AHashSet};
use arc_swap::ArcSwap;
use config::{
    mailstore::jmap::JmapConfig,
    network::Network,
    sharing::SharingConfig,
    smtp::{
        SmtpConfig,
        resolver::{Policy, Tlsa},
    },
    storage::Storage,
    telemetry::Metrics,
};
use ipc::{BroadcastEvent, PushEvent, QueueEvent, ReportingEvent};
use mail_auth::{MX, RecordSet, Txt};
use manager::resource::Resource;
use parking_lot::{Mutex, RwLock};
use rustls::sign::CertifiedKey;
use std::sync::atomic::AtomicU64;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use store::InMemoryStore;
use tinyvec::TinyVec;
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio_rustls::TlsConnector;
use types::{acl::AclGrant, special_use::SpecialUse};
use utils::{
    cache::{Cache, CacheWithTtl},
    snowflake::SnowflakeIdGenerator,
};

pub mod audit; // Hearth Mail: the audit log (audit-hold-lock spec, AU)
pub mod auth;
pub mod cache;
pub mod config;
pub mod dav_bridge; // Hearth Mail: the ActiveSync DAV bridge's settings
pub mod enterprise; // Hearth Mail: rebuilt features (AI spam classification)
pub mod expr;
pub mod hearth; // Hearth Mail: the channel to Hearth (contacts lookup)
pub mod hold; // Hearth Mail: legal holds (audit-hold-lock spec, LH)
pub mod i18n;
pub mod ipc;
pub mod mailbox_lock; // Hearth Mail: one mailbox create or rename at a time per account
pub mod manager;
pub mod network;
pub mod outgoing; // Hearth Mail: deliveries and a server that stops
pub mod privacy; // Hearth Mail: the personal-data catalog, evaluated
pub mod reachability; // Hearth Mail: whether the outside world reaches each node's ports
pub mod scripts;
pub mod sharing;
pub mod storage;
pub mod telemetry;
pub mod tenant_lock; // Hearth Mail: MT-17, hearth-mail-admin#257

pub use psl;

pub static VERSION_PRIVATE: &str = env!("CARGO_PKG_VERSION");
pub static VERSION_PUBLIC: &str = "1.0.0";

/// A product token (RFC 9110): no space, so not `brand!()`.
pub static USER_AGENT: &str = "hearth-mail/1.0.0";
pub static DAEMON_NAME: &str = concat!(types::brand!(), " v", types::brand_version!(),);
pub static PROD_ID: &str = types::brand_prodid!();

/*

Schema history:

1 - v0.12.0
2 - v0.12.4
3 - v0.13.0
4 - v0.14.0
5 - v0.15.0
6 - v0.16.0

*/

pub const DATABASE_SCHEMA_VERSION: u32 = 6;

// Hearth Mail: the layout of the store as our own line keeps it, beside the
// schema version above (which stays at 0.16's, so a Stalwart 0.16 store
// still opens). Kept in the fork's subspace under `Vs`; a store without it
// was last opened by a release from before the mark, or by Stalwart, and
// gets it on start. A release refuses a store marked newer than its own.
//
// 1 - the 0.16 layout plus the fork's own subspace (2026.10.x, 27.1-rc.16)
// 2 - in-memory counters on SQL keep their own expiry (store-layout spec
//     SL-10); the steps are in crates/migration/src/layout.rs
// 3 - the audit log, journal, holds and undelete notes have subspaces of
//     their own (SL-16), and RocksDB's legacy `v` and `c` are gone (SL-20)
pub const HEARTH_MAIL_STORE_VERSION: u32 = 3;
pub const HEARTH_MAIL_STORE_VERSION_KEY: &[u8] = b"Vs";

pub const LONG_1D_SLUMBER: Duration = Duration::from_secs(60 * 60 * 24);
pub const LONG_1Y_SLUMBER: Duration = Duration::from_secs(60 * 60 * 24 * 365);

pub const IPC_CHANNEL_BUFFER: usize = 1024;

pub const KV_ACME: u8 = 0;
// 1: OAuth codes, removed with the OAuth sign-in (2026-12-10); not reused
pub const KV_RATE_LIMIT_RCPT: u8 = 2;
pub const KV_RATE_LIMIT_SCAN: u8 = 3;
pub const KV_RATE_LIMIT_LOITER: u8 = 4;
pub const KV_RATE_LIMIT_AUTH: u8 = 5;
pub const KV_RATE_LIMIT_SMTP: u8 = 6;
pub const KV_RATE_LIMIT_CONTACT: u8 = 7;
pub const KV_RATE_LIMIT_HTTP_AUTHENTICATED: u8 = 8;
pub const KV_RATE_LIMIT_HTTP_ANONYMOUS: u8 = 9;
pub const KV_RATE_LIMIT_IMAP: u8 = 10;
pub const KV_QUOTA_BLOB: u8 = 11;
pub const KV_GREYLIST: u8 = 16;
pub const KV_LOCK_QUEUE_MESSAGE: u8 = 21;
pub const KV_LOCK_TASK: u8 = 23;
pub const KV_SIEVE_ID: u8 = 26;
// Hearth Mail: far above upstream's prefixes, so a new one of theirs never collides
pub const KV_PORT_REACHABILITY: u8 = 200;
// 201 to 204: OAuth device codes and revoked tokens, passkey ceremonies and
// the console's sign-in assertions, removed with those sign-ins (2026-12-10);
// not reused
// Hearth Mail: the daily sending limit's hourly recipient counts
// (auth/send_limit.rs)
pub const KV_SEND_LIMIT: u8 = 205;
// Hearth Mail: ActiveSync device and folder state (crates/activesync)
pub const KV_ACTIVESYNC: u8 = 210;
// Hearth Mail: sign-in counts, waits and known devices (auth::lockout)
pub const KV_SIGN_IN: u8 = 211;

#[derive(Clone)]
pub struct Server {
    pub inner: Arc<Inner>,
    pub core: Arc<Core>,
}

pub struct Inner {
    pub shared_core: ArcSwap<Core>,
    pub data: Data,
    pub cache: Caches,
    pub ipc: Ipc,
}

#[allow(clippy::type_complexity)]
pub struct Data {
    pub spam_classifier: ArcSwap<SpamClassifier>,

    pub tls_certificates: ArcSwap<AHashMap<Box<str>, Arc<CertifiedKey>>>,
    pub tls_self_signed_cert: Option<Arc<CertifiedKey>>,

    pub blocked_ips: RwLock<BlockedIps>,
    pub lookup_stores: ArcSwap<AHashMap<Box<str>, InMemoryStore>>,

    // Hearth Mail: the running listeners and their shutdown switches, so one
    // protocol's ports can close while the rest keep accepting (LP-2)
    pub listener_control: crate::network::control::ListenerControl,

    pub asn_geo_data: AsnGeoLookupData,

    pub jmap_id_gen: SnowflakeIdGenerator,
    pub queue_id_gen: SnowflakeIdGenerator,
    pub span_id_gen: SnowflakeIdGenerator,
    pub registry_id_gen: SnowflakeIdGenerator,
    pub queue_status: AtomicBool,
    // Hearth Mail: coalesces the settings reloads registry writes trigger
    pub settings_reload: cache::reload::SettingsReloadGate,
    // Hearth Mail: the readiness probe's cached answer
    pub store_health: storage::ready::StoreHealth,
    // Hearth Mail: when each account's open sessions were last ended
    pub session_ends: auth::session_ends::SessionEnds,

    pub logos: Mutex<AHashMap<Box<str>, LogoCache>>,

    pub smtp_connectors: TlsConnectors,

    // Hearth Mail: the objects that failed to build when the running settings
    // were built, at boot or by the last applied reload (see reload_registry)
    pub build_errors: Mutex<AHashSet<registry::types::id::ObjectId>>,

    // Hearth Mail: the audit log's chain heads and recent-access marks (AU)
    pub audit: hearth_mail_features::audit::AuditLog,

    // Hearth Mail: the relays outbound mail goes through, and this node's links
    // to them (relay spec, RL-20, RL-24)
    pub relay_senders: hearth_mail_features::relay::outbound::Senders,

    // Hearth Mail: the messages being handed over, which a stop waits for
    pub outgoing: outgoing::Outgoing,
}

#[derive(Clone)]
pub struct LogoCache {
    domain_id: u32,
    tenant_id: Option<u32>,
    // Hearth Mail: read again when the /logo endpoint (per-tenant and per-domain
    // branding) is rebuilt; docs/spec/features/multi-tenancy.md MT-22.
    #[allow(dead_code)]
    data: Option<Resource<Vec<u8>>>,
}

pub struct Caches {
    pub access_tokens: Cache<u32, Arc<AccessTokenInner>>,
    pub http_auth: Cache<Box<str>, HttpAuthCache>,

    pub messages: Cache<u32, Arc<MessageStoreCache>>,

    pub emails: Cache<EmailAddress, EmailCache>,
    pub emails_negative: CacheWithTtl<EmailAddress, ()>,
    pub domain_names: Cache<Box<str>, u32>,
    pub domain_names_negative: CacheWithTtl<Box<str>, ()>,

    pub domains: Cache<u32, Arc<DomainCache>>,
    pub accounts: Cache<u32, Arc<AccountCache>>,
    pub roles: Cache<u32, Arc<RoleCache>>,
    pub tenants: Cache<u32, Arc<TenantCache>>,
    pub lists: Cache<u32, Arc<MailingListCache>>,

    pub dkim_signers: Cache<u32, Arc<DkimSigners>>,

    /// Hearth Mail: message blobs this node wrote or read recently
    pub blobs: Option<storage::blob_cache::BlobCache>,

    pub dns_txt: CacheWithTtl<Box<str>, Txt>,
    pub dns_mx: CacheWithTtl<Box<str>, RecordSet<MX>>,
    pub dns_ptr: CacheWithTtl<IpAddr, RecordSet<Box<str>>>,
    pub dns_ipv4: CacheWithTtl<Box<str>, RecordSet<Ipv4Addr>>,
    pub dns_ipv6: CacheWithTtl<Box<str>, RecordSet<Ipv6Addr>>,
    pub dns_tlsa: CacheWithTtl<Box<str>, Arc<Tlsa>>,
    pub dns_mta_sts: CacheWithTtl<Box<str>, Arc<Policy>>,
    pub dns_rbl: CacheWithTtl<Box<str>, Option<Arc<[IpResolver]>>>,

    pub negative_cache_ttl: Duration,
}

#[derive(Debug, Clone)]
pub struct MessageStoreCache {
    pub emails: Arc<MessagesCache>,
    pub mailboxes: Arc<MailboxesCache>,
    pub update_lock: Arc<UpdateLock>,
    pub last_change_id: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct MailboxesCache {
    pub change_id: u64,
    pub index: AHashMap<u32, u32>,
    pub items: Box<[MailboxCache]>,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct MessagesCache {
    pub change_id: u64,
    pub items: Box<[MessageCache]>,
    pub index: AHashMap<u32, u32>,
    pub keywords: Box<[Box<str>]>,
    pub size: u64,
    /// Hearth Mail: every item's `received_at` is filled in, so receivedAt
    /// sorts and date filters run on the cache instead of the search store
    pub has_received_at: bool,
}

#[derive(Debug, Clone)]
pub struct MessageCache {
    pub document_id: u32,
    pub mailboxes: TinyVec<[MessageUidCache; 2]>,
    pub keywords: u128,
    pub thread_id: u32,
    pub change_id: u64,
    pub size: u32,
    /// Hearth Mail: the message's received date (IMAP INTERNALDATE) in seconds,
    /// valid when the owning `MessagesCache::has_received_at` is set
    pub received_at: u64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MessageUidCache {
    pub mailbox_id: u32,
    pub uid: u32,
}

#[derive(Debug, Clone)]
pub struct MailboxCache {
    pub document_id: u32,
    pub name: String,
    pub path: String,
    pub role: SpecialUse,
    pub parent_id: u32,
    pub sort_order: u32,
    pub subscribers: TinyVec<[u32; 4]>,
    pub uid_validity: u32,
    pub acls: TinyVec<[AclGrant; 2]>,
}

#[derive(Debug, Clone)]
pub struct HttpAuthCache {
    pub account_id: u32,
    pub revision: u64,
    pub credential_id: Option<u32>,
    pub expires: Instant,
    // Hearth Mail: how the cached credentials signed in (AU-5)
    pub origin: Option<Arc<hearth_mail_features::audit::Via>>,
    // Hearth Mail: when the cached bearer token expires
    pub expires_at: Option<u64>,
    // Hearth Mail: for a sign-in with a Hearth app password, its mailbox
    // (own address, lower case) and the end-of-sign-ins count noted before
    // Hearth was asked: on every reuse the channel must still call it
    // current (`HearthChannel::is_current`), so a yes that arrived after
    // the mailbox's sign-ins ended is never reused
    pub hearth_sign_in: Option<(Box<str>, u64)>,
    // Hearth Mail: the count of ends of sessions noted before the sign-in
    // was checked (auth::session_ends)
    pub session_epoch: u64,
}

pub struct Ipc {
    pub push_tx: mpsc::Sender<PushEvent>,
    pub task_tx: Arc<Notify>,
    // Hearth Mail: task locks held by this node, released on a graceful stop
    pub task_locks: Arc<crate::ipc::TaskLocks>,
    pub queue_tx: mpsc::Sender<QueueEvent>,
    pub report_tx: mpsc::Sender<ReportingEvent>,
    pub broadcast_tx: Option<mpsc::Sender<BroadcastEvent>>,
    pub train_task_controller: Arc<TrainTaskController>,
}

pub struct TlsConnectors {
    pub pki_verify: TlsConnector,
    pub dummy_verify: TlsConnector,
}

pub struct NameWrapper(pub String);

/// Serialises writers of one account's cached state (the mail cache) and
/// carries the revision the cache was built at.
#[derive(Debug)]
pub struct UpdateLock {
    pub semaphore: Semaphore,
    pub revision: AtomicU64,
}

#[derive(Clone)]
pub struct Core {
    pub storage: Storage,
    pub sieve: Scripting,
    pub network: Network,
    pub email: EmailConfig,
    pub jmap: JmapConfig,
    pub imap: ImapConfig,
    pub smtp: SmtpConfig,
    pub spam: SpamFilterConfig,
    pub sharing: SharingConfig,
    pub metrics: Metrics,
    /// Hearth Mail: the channel to Hearth, when `HEARTH_MAIL_HEARTH_URL` and
    /// `HEARTH_MAIL_HEARTH_KEY_FILE` are set (common::hearth). The same channel
    /// for the server's whole life, so a settings reload keeps its caches.
    pub hearth: Option<Arc<hearth::HearthChannel>>,
    /// Hearth Mail: the ActiveSync DAV bridge's settings as the start
    /// settled them (common::dav_bridge), `None` when the bridge is off.
    /// Kept here beside the channel because the registry's rule for
    /// turning `hearthAuthOnly` on reads both.
    pub dav_bridge: Option<dav_bridge::DavSettings>,
}

pub trait BuildServer {
    fn build_server(&self) -> Server;
}

impl BuildServer for Arc<Inner> {
    fn build_server(&self) -> Server {
        Server {
            inner: self.clone(),
            core: self.shared_core.load_full(),
        }
    }
}

pub trait IntoString: Sized {
    fn into_string(self) -> String;
}

impl IntoString for Vec<u8> {
    fn into_string(self) -> String {
        String::from_utf8(self)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
    }
}

#[derive(Debug, Clone, Eq)]
pub struct ThrottleKey {
    pub hash: [u8; 32],
}

#[derive(Default)]
pub struct ThrottleKeyHasher {
    hash: u64,
}

#[derive(Clone, Default)]
pub struct ThrottleKeyHasherBuilder {}
