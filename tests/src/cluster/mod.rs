/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

pub mod broadcast;
#[cfg(feature = "nats")]
pub mod coordinator; // Hearth Mail: coordinator reconnects
pub mod front_reports; // Hearth Mail: every node records DMARC and TLS results
pub mod live_roles; // Hearth Mail: role edits apply without a restart
pub mod stress;
pub mod task_roles; // Hearth Mail: task types follow cluster roles
