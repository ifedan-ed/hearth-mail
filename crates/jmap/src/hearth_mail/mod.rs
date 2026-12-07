/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! JMAP glue for Hearth Mail's rebuilt features. The features' rules live in
//! `crates/features`; this module only speaks JMAP for them.

pub mod access;
pub mod account_lock;
pub mod ai_limits;
pub mod audit;
pub mod audit_log;
pub mod blob_store_change; // Hearth Mail: a change of blob store
pub mod data_inventory;
pub mod deleted_account;
pub mod deliverability; // Hearth Mail: the deliverability check
pub mod directory_test;
pub mod dlp_settings;
pub mod domain_verification; // Hearth Mail: MT-24
pub mod explanation;
pub mod fastmail;
pub mod front_ends;
pub mod held_message;
pub mod hold_export;
pub mod hold_export_api;
pub mod journal;
pub mod journal_entry;
pub mod legal_hold;
pub mod log_settings;
pub mod mail_rule;
pub mod masked_email;
pub mod masked_secrets; // Hearth Mail: "****" is never saved as a secret
pub mod migration; // Hearth Mail: migrations into this server
pub mod oidc_directory; // Hearth Mail: http-directory-services-13
pub mod passkey; // Hearth Mail: passkeys
pub mod protocol_policy;
pub mod relay; // Hearth Mail: Hearth Mail Relay
pub mod relay_message; // Hearth Mail: a relay's queues
pub mod scheduled_reports; // Hearth Mail: scheduled reports and the weekly digest
pub mod security_acceptance;
pub mod seed; // Hearth Mail: K-S8: a new store's setup from a file (--seed)
pub mod sharing_policy;
pub mod store_check; // Hearth Mail: checking the store's blobs
pub mod store_snapshot; // Hearth Mail: a snapshot of the store
pub mod telemetry;
pub mod tenant_protocol_policy;
pub mod undelete;
pub mod webhook_test;
