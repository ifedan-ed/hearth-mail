/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A full mailbox at RCPT (docs/decisions.md, 2026-12-04): a sender that
//! has not signed in is told `452 4.2.2` when the recipient's mailbox can
//! take nothing more, instead of the message being taken and held in our
//! queue. Covered here: a mailbox with no quota, one with room, a full
//! one, its alias, a list with a full member, a signed-in sender, and what
//! the check costs per recipient. The tenant's quota and LMTP over a real
//! connection are in the system suites (`tenant`, `quota`).

use crate::{
    smtp::session::{TestSession, VerifyResponse},
    utils::server::TestServerBuilder,
};
use common::auth::AccountInfo;
use registry::{
    schema::{
        enums::StorageQuota,
        prelude::{ObjectType, Property},
        structs::MailingList,
    },
    types::map::Map,
};
use serde_json::json;
use std::time::Instant;
use store::write::{BatchBuilder, ValueClass};
use utils::map::vec_map::VecMap;

/// The quota of the two accounts that have one, in bytes.
const QUOTA: u64 = 4096;

#[tokio::test]
async fn rcpt_quota() {
    let mut test = TestServerBuilder::new("smtp_rcpt_quota_test")
        .await
        .with_http_listener(18999)
        .await
        .disable_services()
        .build()
        .await;

    let admin = test.account("admin");
    let full = admin
        .create_user_account(
            "full@foobar.org",
            "12345 + extra safety",
            "Full Mailbox",
            &["full.alias@foobar.org"],
            vec![],
        )
        .await;
    let room = admin
        .create_user_account(
            "room@foobar.org",
            "abcde + extra safety",
            "Room Left",
            &[],
            vec![],
        )
        .await;
    admin
        .create_user_account(
            "jane@foobar.org",
            "p4ssw0rd + extra safety",
            "No Quota",
            &[],
            vec![],
        )
        .await;
    let domain_id = admin.find_or_create_domain("foobar.org").await;
    admin
        .registry_create_object(MailingList {
            domain_id,
            name: "team".into(),
            recipients: Map::new(vec!["full@foobar.org".into(), "jane@foobar.org".into()]),
            ..Default::default()
        })
        .await;

    // Both get the same quota; full@ has used all of it and more, room@
    // all but one byte. The use is the counter deliveries keep.
    for (account, used) in [(&full, QUOTA + 500), (&room, QUOTA - 1)] {
        admin
            .registry_update_object(
                ObjectType::Account,
                account.id(),
                json!({ Property::Quotas: VecMap::from_iter([(StorageQuota::MaxDiskQuota, QUOTA)]) }),
            )
            .await;
        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(account.id().document_id())
            .add(ValueClass::Quota, used as i64);
        test.server.store().write(batch.build_all()).await.unwrap();
    }

    admin.mta_no_auth().await;
    admin.reload_settings().await;
    test.reload_core();

    // --- Another mail server (not signed in) --------------------------------
    let mut session = test.new_mta_session();
    session.data.remote_ip_str = "10.0.0.2".into();
    session.eval_session_params().await;
    session.ehlo("mx1.example.net").await;
    session.mail_from("sender@example.net", "250").await;
    // No quota, and room left (by one byte: the message's size isn't known
    // yet, delivery decides)
    session.rcpt_to("jane@foobar.org", "250").await;
    session.rcpt_to("room@foobar.org", "250").await;
    // Full: refused for now, by its address and by its alias, and the
    // recipient is not kept
    session.rcpt_to("full@foobar.org", "452 4.2.2").await;
    session.rcpt_to("full.alias@foobar.org", "452 4.2.2").await;
    assert_eq!(
        session
            .data
            .rcpt_to
            .iter()
            .map(|r| r.address_lcase.as_str())
            .collect::<Vec<_>>(),
        ["jane@foobar.org", "room@foobar.org"]
    );
    // It is not a wrong address: it doesn't count towards the limit of
    // invalid recipients
    assert_eq!(session.data.rcpt_errors, 0);

    // A list is taken though one member is full; that member's copy is
    // handled at delivery, as before
    session.rset().await;
    session.mail_from("sender@example.net", "250").await;
    session.rcpt_to("team@foobar.org", "250").await;
    assert_eq!(
        session
            .data
            .rcpt_to
            .iter()
            .map(|r| r.address_lcase.as_str())
            .collect::<Vec<_>>(),
        ["full@foobar.org", "jane@foobar.org"]
    );

    // Once the mailbox has room again the recipient is taken
    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(full.id().document_id())
        .add(ValueClass::Quota, -1000);
    test.server.store().write(batch.build_all()).await.unwrap();
    session.rset().await;
    session.mail_from("sender@example.net", "250").await;
    session.rcpt_to("full@foobar.org", "250").await;
    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(full.id().document_id())
        .add(ValueClass::Quota, 1000);
    test.server.store().write(batch.build_all()).await.unwrap();

    // --- One of our own people, signed in ------------------------------------
    // A mail program can't retry: the message is taken and held, as before.
    let mut session = test.new_mta_session();
    session.data.remote_ip_str = "10.0.0.2".into();
    session.eval_session_params().await;
    session.ehlo("laptop.example.net").await;
    session.mail_from("jane@foobar.org", "250").await;
    session.data.authenticated_as = Some(AccountInfo {
        account_id: u32::MAX,
        addresses: vec!["jane@foobar.org".to_string()],
        account: Default::default(),
    });
    session.rcpt_to("full@foobar.org", "250").await;

    // --- SPEED: what the check adds to a RCPT --------------------------------
    // The check itself, for a mailbox with a quota (one counter read) and
    // for one without (no read), and whole RCPT commands for both.
    const ROUNDS: u32 = 500;
    let server = test.server.clone();
    for address in ["room@foobar.org", "jane@foobar.org"] {
        let start = Instant::now();
        for _ in 0..ROUNDS {
            let account_id = server
                .account_id_from_email(address, true)
                .await
                .unwrap()
                .unwrap();
            let account = server.account(account_id).await.unwrap();
            assert_eq!(server.mailbox_full(&account).await.unwrap(), None);
        }
        println!(
            "rcpt_quota: the quota check for {address}: {:?} each",
            start.elapsed() / ROUNDS
        );
    }
    let mut session = test.new_mta_session();
    session.data.remote_ip_str = "10.0.0.2".into();
    session.eval_session_params().await;
    session.ehlo("mx1.example.net").await;
    for address in ["room@foobar.org", "jane@foobar.org"] {
        let mut spent = std::time::Duration::ZERO;
        for _ in 0..ROUNDS {
            session.rset().await;
            session.mail_from("sender@example.net", "250").await;
            let start = Instant::now();
            session
                .ingest(format!("RCPT TO:<{address}>\r\n").as_bytes())
                .await
                .unwrap();
            spent += start.elapsed();
            session.response().assert_code("250");
        }
        println!(
            "rcpt_quota: a whole RCPT for {address}: {:?} each",
            spent / ROUNDS
        );
    }
}
