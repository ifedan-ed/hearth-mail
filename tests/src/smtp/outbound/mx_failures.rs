/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Mail goes back to its sender only when no mail host of the domain may
//! take it later. A main host that can't be reached for a moment and a
//! backup that says no (here: a name without an address) used to return the
//! mail at once, with the backup's answer.

use crate::{
    smtp::session::TestSession,
    utils::{dns::DnsCache, server::TestServerBuilder},
};
use mail_auth::{DnssecStatus, MX};
use smtp::queue::Status;
use std::time::{Duration, Instant};

#[tokio::test]
#[serial_test::serial]
async fn a_backup_host_that_refuses_does_not_return_the_mail() {
    let mut local = TestServerBuilder::new("smtp_mx_failures_local")
        .await
        .with_http_listener(19040)
        .await
        .disable_services()
        .capture_queue()
        .build()
        .await;
    let admin = local.account("admin");
    admin.mta_allow_relaying().await;
    admin.mta_no_auth().await;
    admin.reload_settings().await;
    local.reload_core();
    local.expect_reload_settings().await;

    let mut session = local.new_mta_session();
    session.data.remote_ip_str = "10.0.0.1".into();
    session.eval_session_params().await;
    session.ehlo("mx.test.org").await;

    for (hosts, is_kept) in [
        // The main host's address can't be looked up just now, the backup's
        // name has none
        (["_dns_error.foobar.org", "gone.foobar.org"], true),
        (["gone.foobar.org", "_dns_error.foobar.org"], true),
        // No host will ever take it
        (["gone.foobar.org", "gone2.foobar.org"], false),
    ] {
        local.server.mx_add(
            "foobar.org",
            hosts
                .iter()
                .enumerate()
                .map(|(n, host)| MX {
                    exchanges: vec![(*host).into()].into_boxed_slice(),
                    preference: 10 * (n as u16 + 1),
                })
                .collect(),
            DnssecStatus::Secure,
            Instant::now() + Duration::from_secs(10),
        );
        session
            .send_message("john@test.org", &["bill@foobar.org"], "test:no_dkim", "250")
            .await;
        local
            .expect_message_then_deliver()
            .await
            .try_deliver(local.server.clone());
        let left = local.consume_message().await;
        let rcpt = &left.message.recipients[0];
        if is_kept {
            assert_eq!(rcpt.address(), "bill@foobar.org", "{hosts:?}: returned");
            assert!(
                matches!(rcpt.status, Status::TemporaryFailure(_)),
                "{hosts:?}: {:?}",
                rcpt.status
            );
        } else {
            assert_eq!(rcpt.address(), "john@test.org", "{hosts:?}: not returned");
        }
    }
}
