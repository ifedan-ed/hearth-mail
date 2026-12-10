//! A CalDAV and CardDAV client for the ActiveSync bridge (docs/activesync.md,
//! "the DAV bridge").
//!
//! It speaks plain WebDAV with the CalDAV (RFC 4791), CardDAV (RFC 6352),
//! principal (RFC 5397) and collection-sync (RFC 6578) extensions: plain
//! DAV, so nothing here depends on which cloud answers (Hearth).
//!
//! The pieces:
//! - [`DavClient`]: one signed-in connection to a DAV root. Discovery
//!   ([`DavClient::discover`], [`DavClient::list_collections`]), changes
//!   ([`DavClient::sync_collection`]), reads ([`DavClient::multiget`],
//!   [`DavClient::get`]) and writes ([`DavClient::put`],
//!   [`DavClient::delete`], [`DavClient::mkcalendar`]).
//! - [`Connections`]: the connection pool clients share, and with
//!   [`Limits::private_only`] the guarantee that a cloud reached over
//!   plain `http` is only ever reached on a private network.
//! - [`DavError`]: every failure, typed so the caller can act on it (resync
//!   on [`DavError::InvalidSyncToken`], refetch on
//!   [`DavError::PreconditionFailed`], ask for a new password on
//!   [`DavError::AuthRefused`]).
//!
//! Resources and collections are named by absolute [`Url`]s whose paths are
//! in one canonical percent-encoding (see [`href`]), so an href read from
//! one response compares equal to the same href read from another.

mod client;
mod discovery;
mod error;
mod fetch;
pub mod href;
mod private;
#[cfg(test)]
mod rfc_examples;
mod sync;
mod write;
mod xml;

pub use client::{Connections, Credentials, DavClient, Limits, check_private_host, requests_sent};
pub use discovery::{ChangeMarkers, Collection, CollectionKind, Components, Homes};
pub use error::DavError;
pub use fetch::{Multiget, Resource};
pub use private::is_private;
pub use reqwest::Url;
pub use sync::{Member, SyncChanges};
pub use write::Condition;
