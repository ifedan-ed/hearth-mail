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

use broadcast::publisher::spawn_broadcast_publisher;
use common::{
    BuildServer, Inner,
    manager::boot::{BootManager, IpcReceivers},
};
use state_manager::manager::spawn_push_router;
use std::sync::Arc;

use crate::task_manager::{manager::spawn_task_manager, scheduler::spawn_task_scheduler};

pub mod broadcast;
// Hearth Mail: AL-5, delegations end at their date
pub mod hearth_mail_blob_cleanup; // Hearth Mail: cleaning up after a blob store change
pub mod hearth_mail_blob_move; // Hearth Mail: changing the blob store
pub mod hearth_mail_certificate_files; // Hearth Mail: certificates renewed in their files
pub mod hearth_mail_deliverability; // Hearth Mail: the deliverability check
pub mod hearth_mail_lock_expiry;
pub mod hearth_mail_log_retention; // Hearth Mail: personal-data catalog, D1
pub mod hearth_mail_migrations; // Hearth Mail: migrations into this server
pub mod hearth_mail_relay_certificates; // Hearth Mail: Hearth Mail Relays' certificates
pub mod hearth_mail_relay_link; // Hearth Mail: links to Hearth Mail Relays
pub mod hearth_mail_scheduled_reports; // Hearth Mail: scheduled reports and the weekly digest
pub mod hearth_mail_store_check; // Hearth Mail: checking the store's blobs
pub mod hearth_mail_store_snapshot; // Hearth Mail: a snapshot of the store
pub mod state_manager;
pub mod task_manager;

pub trait StartServices: Sync + Send {
    fn start_services(&mut self) -> impl Future<Output = ()> + Send;
}

pub trait SpawnServices {
    fn spawn_services(&mut self, inner: Arc<Inner>);
}

impl StartServices for BootManager {
    async fn start_services(&mut self) {
        let server = self.inner.build_server();
        // Unpack webadmin
        self.inner
            .data
            .applications
            .unpack_all(&server, false)
            .await;

        if !server.registry().is_recovery_mode() {
            self.ipc_rxs.spawn_services(self.inner.clone());
        }
    }
}

impl SpawnServices for IpcReceivers {
    fn spawn_services(&mut self, inner: Arc<Inner>) {
        if !inner.shared_core.load().storage.registry.is_recovery_mode() {
            // Spawn push manager
            spawn_push_router(inner.clone(), self.push_rx.take().unwrap());

            // Spawn broadcast publisher
            if let Some(event_rx) = self.broadcast_rx.take() {
                // Spawn broadcast publisher
                spawn_broadcast_publisher(inner.clone(), event_rx);
            }

            // Spawn task manager
            spawn_task_manager(inner.clone());

            // Hearth Mail: AL-5, end delegations at their `until`
            hearth_mail_lock_expiry::spawn_lock_expiry(inner.clone());

            // Hearth Mail: K-C8, certificates renewed in their files (cert-manager)
            hearth_mail_certificate_files::spawn_certificate_files(inner.clone());

            // Hearth Mail: personal-data catalog, D1: old log files go, per node
            hearth_mail_log_retention::spawn_log_retention(inner.clone());

            // Hearth Mail: deliverability spec, DL-14: each node checks itself daily
            hearth_mail_deliverability::spawn_deliverability(inner.clone());

            // Hearth Mail: migrations spec, MG-11: a run this node had stopped with it
            hearth_mail_migrations::spawn_migrations(inner.clone());

            // Hearth Mail: store-check spec, SV-8: a check this node ran stopped with it
            hearth_mail_store_check::spawn_store_checks(inner.clone());

            // Hearth Mail: blob-store-change spec, BM-6, BM-10: a copy this node
            // ran stopped with it; resolved changes stop being read through
            hearth_mail_blob_move::spawn_blob_moves(inner.clone());

            // Hearth Mail: store-snapshot spec, SN-7: a snapshot cut short by a
            // stop leaves a partial directory
            hearth_mail_store_snapshot::spawn_store_snapshots(inner.clone());

            // Hearth Mail: relay spec, "The link service": every node links to every relay
            hearth_mail_relay_link::spawn_relay_links(inner.clone());

            // Hearth Mail: scheduled-reports spec, RP-16: every node looks for due reports
            hearth_mail_scheduled_reports::spawn_scheduled_reports(inner.clone());

            // Spawn task scheduler
            spawn_task_scheduler(inner);
        }
    }
}
