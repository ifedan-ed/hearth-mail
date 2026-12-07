/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail's rebuilt features.
//!
//! Upstream ships these only in its Enterprise Edition. Hearth Mail rebuilds each
//! one clean-room from a written spec under `docs/spec/features/`, one module
//! per feature, and ships it to everybody (docs/spec/SPEC.md §2.3, §3).
//!
//! Upstream files change only by small hooks that call in here, each marked
//! with an `Hearth Mail:` comment naming the requirement it serves. That keeps
//! every upstream merge's conflicts few and predictable.
//!
//! This crate sits below `common`, so hooks anywhere in the server can call
//! it. It works on registry objects and the store directly, never on
//! `common::Server`.

pub mod ai;
pub mod audit;
pub mod blob_move; // Hearth Mail: changing the blob store (not a rebuild)
pub mod branding;
pub mod deliverability; // Hearth Mail: the deliverability check (not a rebuild)
pub mod hold;
pub mod journal;
pub mod lock;
pub mod mailflow;
pub mod masked_email;
pub mod migration; // Hearth Mail: migrations into this server (not a rebuild)
pub mod passkey; // Hearth Mail: passkeys (not a rebuild)
pub mod privacy;
pub mod relay; // Hearth Mail: the downstream side of Hearth Mail Relay (not a rebuild)
pub mod scheduled_reports; // Hearth Mail: scheduled reports and the weekly digest (not a rebuild)
pub mod security;
pub mod store_check; // Hearth Mail: checking the store's blobs (not a rebuild)
pub mod tenancy;
pub mod undelete;
