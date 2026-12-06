/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Which stores this build supports, decided once at start
//! (docs/decisions.md, 2026-12-04, has the table).
//!
//! Hearth Mail is built, tested and run on PostgreSQL: data, search, blobs
//! and the in-memory store all in it. Supported: PostgreSQL, and the other
//! SQL stores (MySQL or MariaDB, SQLite), which share most of its code but
//! are not run by our tests. Not supported: every other backend (the maintainer,
//! 2026-12-04: "Postgres and SQL support solid is ok. Less common harder
//! to manage can be skipped."). Their code is still here, so the server
//! says so when it starts with one, once, by name. One combination is
//! refused: a search store other than PostgreSQL or MySQL while ActiveSync
//! is on, because there a message delivered just before a device's first
//! sync of a folder can be missing from that sync (docs/activesync.md).
//!
//! The rule is a pure function of the stores' kinds and the ActiveSync
//! switch, so it is tested without opening a store. Bootstrap and
//! recovery mode and the one-shot commands (`--upgrade-store`, exports,
//! `--store-check`) are not judged: they must run on whatever store there
//! is, to set it up, repair it or move away from it.

use crate::config::storage::Storage;
use std::sync::OnceLock;
use store::kind::{BlobKind, MemoryKind, SearchKind, StoreKind};

/// The environment setting that turns ActiveSync off: `HEARTH_MAIL_ACTIVESYNC`
/// takes `on` or `off`. Unset is `on`: ActiveSync is part of the server.
pub const ACTIVESYNC_ENV: &str = "ACTIVESYNC";

static ACTIVESYNC: OnceLock<bool> = OnceLock::new();

/// Reads `HEARTH_MAIL_ACTIVESYNC` once, at start. Any value but `on` or `off`
/// is an error, so a typing mistake does not leave ActiveSync on.
pub fn init_activesync() -> Result<bool, String> {
    let on = parse_activesync(types::branding::env_var(ACTIVESYNC_ENV).ok().as_deref())?;
    Ok(*ACTIVESYNC.get_or_init(|| on))
}

/// Whether ActiveSync is served. On when the setting was never read (the
/// test harness starts servers without the boot manager).
pub fn activesync_enabled() -> bool {
    ACTIVESYNC.get().copied().unwrap_or(true)
}

fn parse_activesync(value: Option<&str>) -> Result<bool, String> {
    match value.map(str::trim) {
        None | Some("on") => Ok(true),
        Some("off") => Ok(false),
        Some(other) => Err(format!(
            "HEARTH_MAIL_ACTIVESYNC is {other:?}; it takes on or off"
        )),
    }
}

/// The kinds of the stores a server runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoresInUse {
    pub data: StoreKind,
    /// The data store has read replicas.
    pub read_replicas: bool,
    pub search: SearchKind,
    pub blob: BlobKind,
    pub memory: MemoryKind,
    /// The cluster coordinator's name, when there is one.
    pub coordinator: Option<&'static str>,
}

impl StoresInUse {
    pub fn of(storage: &Storage) -> Self {
        StoresInUse {
            data: storage.data.kind(),
            read_replicas: storage.data.has_read_replicas(),
            search: storage.search.kind(),
            blob: storage.blob.kind(),
            memory: storage.memory.kind(),
            coordinator: storage.coordinator.name(),
        }
    }
}

/// What the rule says about a set of stores.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// Why the server must not start, when it must not.
    pub refusal: Option<String>,
    /// One line for each store this build's tests do not cover.
    pub warnings: Vec<String>,
}

/// How far a data-store backend is covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cover {
    /// What the tests, the examples and the live server run on.
    Tested,
    /// A SQL store sharing most of PostgreSQL's code paths: kept working,
    /// but not run by our tests.
    Supported,
    /// Not run by our tests at all.
    Untested,
    /// Nothing to judge (no store yet).
    Nothing,
}

fn cover(kind: StoreKind) -> Cover {
    match kind {
        StoreKind::PostgreSql => Cover::Tested,
        StoreKind::MySql | StoreKind::Sqlite => Cover::Supported,
        StoreKind::RocksDb | StoreKind::FoundationDb => Cover::Untested,
        StoreKind::Ephemeral | StoreKind::None => Cover::Nothing,
    }
}

/// The warning for a backend used as `part` ("data store", "search
/// store", ...), or None when it is the tested one.
fn store_warning(part: &str, kind: StoreKind) -> Option<String> {
    match cover(kind) {
        Cover::Tested | Cover::Nothing => None,
        Cover::Supported => Some(format!(
            "The {part} is {}: supported, but this build's tests run on PostgreSQL only.",
            kind.name()
        )),
        Cover::Untested => Some(format!(
            "The {part} is {}, which is not supported: this build is not tested on it.",
            kind.name()
        )),
    }
}

fn untested(part: &str, name: &str) -> String {
    format!("The {part} is {name}, which is not supported: this build is not tested on it.")
}

/// Whether a search store answers a folder listing from what is stored
/// the moment a message is delivered: PostgreSQL and MySQL do; every other
/// one goes through an index a background task fills afterwards.
fn search_is_current(search: SearchKind) -> bool {
    matches!(
        search,
        SearchKind::Store(StoreKind::PostgreSql | StoreKind::MySql)
    )
}

fn search_name(search: SearchKind) -> &'static str {
    match search {
        SearchKind::Store(kind) => kind.name(),
        SearchKind::Elasticsearch => "Elasticsearch",
        SearchKind::Meilisearch => "Meilisearch",
    }
}

/// The rule. `activesync` is whether ActiveSync is served.
pub fn judge(stores: &StoresInUse, activesync: bool) -> Verdict {
    let mut verdict = Verdict::default();
    if matches!(cover(stores.data), Cover::Nothing) {
        return verdict;
    }

    if activesync && !search_is_current(stores.search) {
        verdict.refusal = Some(format!(
            "The search store is {}, and ActiveSync is on. With a search store other than \
             PostgreSQL or MySQL, a message delivered just before a device's first sync of a \
             folder can be missing from that sync. Use PostgreSQL (or MySQL) as the search \
             store, or turn ActiveSync off with HEARTH_MAIL_ACTIVESYNC=off.",
            search_name(stores.search)
        ));
    }

    verdict
        .warnings
        .extend(store_warning("data store", stores.data));
    if stores.read_replicas {
        verdict
            .warnings
            .push(untested("data store", "one with read replicas"));
    }
    match stores.search {
        // In the data store itself: said once, above
        SearchKind::Store(kind) if kind == stores.data => {}
        SearchKind::Store(kind) => verdict.warnings.extend(store_warning("search store", kind)),
        other => verdict
            .warnings
            .push(untested("search store", search_name(other))),
    }
    match stores.blob {
        BlobKind::Store(kind) if kind == stores.data => {}
        BlobKind::Store(kind) => verdict.warnings.extend(store_warning("blob store", kind)),
        BlobKind::FileSystem => verdict
            .warnings
            .push(untested("blob store", "the file system")),
        BlobKind::S3 => verdict.warnings.push(untested("blob store", "S3")),
        BlobKind::Azure => verdict.warnings.push(untested("blob store", "Azure")),
        BlobKind::Sharded => verdict
            .warnings
            .push(untested("blob store", "a sharded one")),
    }
    match stores.memory {
        MemoryKind::Store(kind) if kind == stores.data => {}
        MemoryKind::Store(kind) => verdict
            .warnings
            .extend(store_warning("in-memory store", kind)),
        MemoryKind::Redis => verdict.warnings.push(untested("in-memory store", "Redis")),
        MemoryKind::Sharded => verdict
            .warnings
            .push(untested("in-memory store", "a sharded one")),
        MemoryKind::Lookup => {}
    }
    if let Some(name) = stores.coordinator {
        verdict.warnings.push(untested("cluster coordinator", name));
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The warning for a store this build does not support, after `what`.
    fn unsupported(what: &str) -> String {
        format!("{what}, which is not supported: this build is not tested on it.")
    }

    /// Everything in one backend, as a new installation has it.
    fn all_in(kind: StoreKind) -> StoresInUse {
        StoresInUse {
            data: kind,
            read_replicas: false,
            search: SearchKind::Store(kind),
            blob: BlobKind::Store(kind),
            memory: MemoryKind::Store(kind),
            coordinator: None,
        }
    }

    #[test]
    fn postgresql_throughout_starts_without_a_word() {
        // The live server, the Compose and Helm examples, the tests
        for activesync in [true, false] {
            assert_eq!(
                judge(&all_in(StoreKind::PostgreSql), activesync),
                Verdict::default()
            );
        }
    }

    #[test]
    fn mysql_starts_and_is_named_as_supported() {
        let verdict = judge(&all_in(StoreKind::MySql), true);
        assert_eq!(verdict.refusal, None);
        assert_eq!(
            verdict.warnings,
            ["The data store is MySQL: supported, but this build's tests run on PostgreSQL only."]
        );
    }

    #[test]
    fn a_search_store_with_the_gap_is_refused_while_activesync_is_on() {
        for kind in [
            StoreKind::RocksDb,
            StoreKind::Sqlite,
            StoreKind::FoundationDb,
        ] {
            // No refusal reads as an empty one, which names no store
            let refusal = judge(&all_in(kind), true).refusal.unwrap_or_default();
            assert!(refusal.contains(kind.name()), "{refusal}");
            assert!(refusal.contains("HEARTH_MAIL_ACTIVESYNC=off"), "{refusal}");
        }
        // An external search engine beside PostgreSQL has the same gap
        for search in [SearchKind::Elasticsearch, SearchKind::Meilisearch] {
            let stores = StoresInUse {
                search,
                ..all_in(StoreKind::PostgreSql)
            };
            assert!(judge(&stores, true).refusal.is_some(), "{search:?}");
        }
        // RocksDB for data with PostgreSQL for search has not
        let stores = StoresInUse {
            search: SearchKind::Store(StoreKind::PostgreSql),
            ..all_in(StoreKind::RocksDb)
        };
        assert_eq!(judge(&stores, true).refusal, None);
    }

    #[test]
    fn with_activesync_off_the_other_stores_start_with_a_warning() {
        assert_eq!(
            judge(&all_in(StoreKind::RocksDb), false),
            Verdict {
                refusal: None,
                warnings: vec![unsupported("The data store is RocksDB")],
            }
        );
        assert_eq!(
            judge(&all_in(StoreKind::Sqlite), false).warnings,
            ["The data store is SQLite: supported, but this build's tests run on PostgreSQL only."]
        );
    }

    #[test]
    fn each_part_that_is_not_postgresql_is_named_once() {
        let stores = StoresInUse {
            data: StoreKind::PostgreSql,
            read_replicas: true,
            search: SearchKind::Store(StoreKind::MySql),
            blob: BlobKind::S3,
            memory: MemoryKind::Redis,
            coordinator: Some("NATS"),
        };
        assert_eq!(
            judge(&stores, true),
            Verdict {
                refusal: None,
                warnings: vec![
                    unsupported("The data store is one with read replicas"),
                    "The search store is MySQL: supported, but this build's tests run on \
                     PostgreSQL only."
                        .into(),
                    unsupported("The blob store is S3"),
                    unsupported("The in-memory store is Redis"),
                    unsupported("The cluster coordinator is NATS"),
                ],
            }
        );
        // Blobs on the file system beside PostgreSQL
        let stores = StoresInUse {
            blob: BlobKind::FileSystem,
            ..all_in(StoreKind::PostgreSql)
        };
        assert_eq!(
            judge(&stores, true).warnings,
            [unsupported("The blob store is the file system")]
        );
    }

    #[test]
    fn no_store_yet_is_not_judged() {
        // Bootstrap mode: the setup page must open
        assert_eq!(judge(&all_in(StoreKind::None), true), Verdict::default());
        assert_eq!(
            judge(&all_in(StoreKind::Ephemeral), true),
            Verdict::default()
        );
    }

    #[test]
    fn the_activesync_switch_takes_on_or_off_only() {
        assert_eq!(parse_activesync(None), Ok(true));
        assert_eq!(parse_activesync(Some("on")), Ok(true));
        assert_eq!(parse_activesync(Some(" off ")), Ok(false));
        assert!(parse_activesync(Some("no")).is_err());
        assert!(parse_activesync(Some("")).is_err());
    }
}
