/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Which backend each store is, as plain values.
//!
//! The store enums' variants exist only when their backend is compiled in,
//! so code outside this crate cannot match on them. These kinds have every
//! variant in every build; the start-up check of which stores a build
//! supports (`common::manager::store_support`) is written against them and
//! can be tested without opening a store.

use crate::{BlobStore, InMemoryStore, SearchStore, Store};

/// The backend of a data store, or of a search, blob or in-memory store
/// that is kept in one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreKind {
    PostgreSql,
    MySql,
    Sqlite,
    RocksDb,
    FoundationDb,
    /// The in-process store of bootstrap mode and tests: nothing to judge.
    Ephemeral,
    /// No store configured (bootstrap mode).
    None,
}

impl StoreKind {
    /// The name the settings use for it.
    pub fn name(self) -> &'static str {
        match self {
            StoreKind::PostgreSql => "PostgreSQL",
            StoreKind::MySql => "MySQL",
            StoreKind::Sqlite => "SQLite",
            StoreKind::RocksDb => "RocksDB",
            StoreKind::FoundationDb => "FoundationDB",
            StoreKind::Ephemeral => "the in-process store",
            StoreKind::None => "no store",
        }
    }
}

/// Where full-text and sorted queries are answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchKind {
    /// In a data-store backend: PostgreSQL and MySQL answer with SQL;
    /// the others through the server's own index, filled by a background
    /// task after each delivery.
    Store(StoreKind),
    Elasticsearch,
    Meilisearch,
}

/// Where message bodies are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobKind {
    Store(StoreKind),
    FileSystem,
    S3,
    Azure,
    /// Several blob stores as one (scale-out storage).
    Sharded,
}

/// Where short-lived keys (locks, rate limits, tokens) are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryKind {
    Store(StoreKind),
    Redis,
    /// Several in-memory stores as one (scale-out storage).
    Sharded,
    /// A lookup list (HTTP or static), never the server's main store.
    Lookup,
}

impl Store {
    /// The backend; a store with read replicas is its primary's.
    #[allow(unreachable_patterns)]
    pub fn kind(&self) -> StoreKind {
        match self {
            #[cfg(feature = "sqlite")]
            Store::SQLite(_) => StoreKind::Sqlite,
            #[cfg(feature = "foundation")]
            Store::FoundationDb(_) => StoreKind::FoundationDb,
            #[cfg(feature = "postgres")]
            Store::PostgreSQL(_) => StoreKind::PostgreSql,
            #[cfg(feature = "mysql")]
            Store::MySQL(_) => StoreKind::MySql,
            #[cfg(feature = "rocks")]
            Store::RocksDb(_) => StoreKind::RocksDb,
            Store::Ephemeral(_) => StoreKind::Ephemeral,
            Store::Replicated(store) => store.primary.kind(),
            Store::None => StoreKind::None,
        }
    }

    /// Whether reads are spread over read replicas (scale-out storage).
    pub fn has_read_replicas(&self) -> bool {
        matches!(self, Store::Replicated(_))
    }
}

impl SearchStore {
    pub fn kind(&self) -> SearchKind {
        match self {
            SearchStore::Store(store) => SearchKind::Store(store.kind()),
            SearchStore::ElasticSearch(_) => SearchKind::Elasticsearch,
            SearchStore::MeiliSearch(_) => SearchKind::Meilisearch,
        }
    }
}

impl BlobStore {
    /// The backend; while a blob store change is under way, the store
    /// blobs are written to now.
    pub fn kind(&self) -> BlobKind {
        match self {
            BlobStore::Store(store) => BlobKind::Store(store.kind()),
            BlobStore::Fs(_) => BlobKind::FileSystem,
            #[cfg(feature = "s3")]
            BlobStore::S3(_) => BlobKind::S3,
            #[cfg(feature = "azure")]
            BlobStore::Azure(_) => BlobKind::Azure,
            BlobStore::Sharded(_) => BlobKind::Sharded,
            BlobStore::Moving(moving) => moving.current.kind(),
        }
    }
}

impl InMemoryStore {
    pub fn kind(&self) -> MemoryKind {
        match self {
            InMemoryStore::Store(store) => MemoryKind::Store(store.kind()),
            #[cfg(feature = "redis")]
            InMemoryStore::Redis(_) => MemoryKind::Redis,
            InMemoryStore::Http(_) | InMemoryStore::Static(_) => MemoryKind::Lookup,
            InMemoryStore::Sharded(_) => MemoryKind::Sharded,
        }
    }
}
