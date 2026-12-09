/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! ActiveSync end to end: replays of iPhone Mail, Outlook mobile and an
//! Android Exchange client against a test server, over HTTPS, as the
//! devices talk (docs/activesync.md, "Tests").
//!
//! The sessions are in tests/resources/activesync/*.txt, written as XML and
//! sent as WBXML. They are built from the specifications' examples and each
//! client's documented behaviour (every file names its sources), not
//! captured from devices: none were available. Real devices are unproven
//! until someone runs them (docs/progress.md).
//!
//! With a cloud given (`HEARTH_MAIL_DAV_URL` and the bridge's other settings)
//! the DAV bridge is replayed too. `ACTIVESYNC_CLOUD` says which cloud it
//! is, `nextcloud` or `hearth`, and so which session is replayed
//! (nextcloud.txt or hearth.txt: the two list different folders and name
//! people differently). The suite's people must exist there with the mail
//! account's password: a cloud that hands out the passwords itself (Hearth
//! and its app passwords) gives them in `ACTIVESYNC_ANN_SECRET` and
//! `ACTIVESYNC_BOB_SECRET`. tools/activesync/test-bridge-nextcloud.sh and
//! test-bridge-hearth.sh set all of it up.

pub mod bodies;
pub mod conversations;
pub mod replay;
pub mod slots;
pub mod speed;

use crate::utils::server::TestServerBuilder;
use registry::schema::{enums::Permission, prelude::Property, structs::Jmap};

#[tokio::test(flavor = "multi_thread")]
pub async fn activesync_tests() {
    let mut test = TestServerBuilder::new("activesync_tests")
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    let admin = test.create_admin_account("admin@example.com").await;
    for (name, secret, description) in [
        (
            "ann@example.com",
            secret_of("ANN", "ann secret + extra safety"),
            "Ann Archer",
        ),
        (
            "bob@example.com",
            secret_of("BOB", "bob secret + extra safety"),
            "Bob Baker",
        ),
    ] {
        let account = admin
            .create_user_account(
                name,
                secret,
                description,
                &[],
                vec![Permission::UnlimitedRequests, Permission::UnlimitedUploads],
            )
            .await;
        test.insert_account(account);
    }

    for (file, user) in [
        // In this order: each session finds what the one before left.
        ("iphone.txt", "ann@example.com"),
        ("android.txt", "ann@example.com"),
        ("outlook.txt", "bob@example.com"),
    ] {
        let account = test.account(user);
        let script = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("resources/activesync")
                .join(file),
        )
        .unwrap_or_else(|err| panic!("{file}: {err}"));
        println!("Replaying {file} as {user}...");
        replay::run(file, &script, &test, account).await;
    }
    // The DAV bridge against a throwaway cloud, when one is given.
    if std::env::var("HEARTH_MAIL_DAV_URL").is_ok() {
        let cloud = std::env::var("ACTIVESYNC_CLOUD").unwrap_or_default();
        let file = match cloud.as_str() {
            "nextcloud" => "nextcloud.txt",
            "hearth" => "hearth.txt",
            other => panic!(
                "HEARTH_MAIL_DAV_URL is set, so ACTIVESYNC_CLOUD must say which cloud it is \
                 (nextcloud or hearth); it is {other:?}"
            ),
        };
        let script = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("resources/activesync")
                .join(file),
        )
        .unwrap_or_else(|err| panic!("{file}: {err}"));
        println!("Replaying {file} as ann@example.com...");
        replay::run(file, &script, &test, test.account("ann@example.com")).await;

        // The first-sync measure, when asked for: "<events>,<contacts>".
        if let Ok(sizes) = std::env::var("ACTIVESYNC_SPEED") {
            assert_eq!(cloud, "hearth", "ACTIVESYNC_SPEED is for Hearth's layout");
            let (events, contacts) = sizes.split_once(',').expect("<events>,<contacts>");
            speed::first_sync(
                test.account("bob@example.com"),
                "bob",
                events.trim().parse().expect("events"),
                contacts.trim().parse().expect("contacts"),
            )
            .await;
        }
    } else {
        println!("HEARTH_MAIL_DAV_URL not set: the DAV bridge replay is skipped");
    }

    println!("An Outlook reply chain's bodies as an iPhone fetches them...");
    bodies::outlook_reply_chain(&test, test.account("bob@example.com")).await;
    println!("An Outlook reply with pictures and a quoted newsletter as an iPhone lists them...");
    bodies::outlook_clinic_reply(&test, test.account("bob@example.com")).await;

    // Two new accounts on one phone: their first threads have equal ids.
    for (name, description) in [
        ("dee@example.com", "Dee Dalton"),
        ("eve@example.com", "Eve Easton"),
    ] {
        let account = admin
            .create_user_account(
                name,
                "conversation secret + extra safety",
                description,
                &[],
                vec![],
            )
            .await;
        test.insert_account(account);
    }
    println!("ConversationIds apart across accounts, and the one re-download...");
    conversations::ids_apart_and_one_redownload(
        &test,
        test.account("dee@example.com"),
        test.account("eve@example.com"),
    )
    .await;

    // An account with a request limit (the replays' have none): waits must
    // not use up its concurrent-request slots. Four slots, the old default,
    // so six waits are more than it has (there is no cap by default now).
    admin
        .registry_update_setting(
            Jmap {
                max_concurrent_requests: Some(4),
                ..Default::default()
            },
            &[Property::MaxConcurrentRequests],
        )
        .await;
    admin.reload_settings().await;
    let cat = admin
        .create_user_account(
            "cat@example.com",
            "cat secret + extra safety",
            "Cat Carter",
            &[],
            vec![],
        )
        .await;
    test.insert_account(cat);
    println!("Six waits on an account with four request slots...");
    slots::waits_hold_no_request_slot(test.account("cat@example.com")).await;

    // The devices' state goes with its prefix; mail with the mailboxes.
    test.server
        .in_memory_store()
        .key_delete_prefix(&[common::KV_ACTIVESYNC])
        .await
        .expect("state removed");
    for user in [
        "ann@example.com",
        "bob@example.com",
        "cat@example.com",
        "dee@example.com",
        "eve@example.com",
    ] {
        test.destroy_all_mailboxes(test.account(user)).await;
    }
    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// The password of one of the suite's people: the fixed one, or the one a
/// cloud that makes passwords itself gave for the run
/// (`ACTIVESYNC_<WHO>_SECRET`).
fn secret_of(who: &str, fixed: &'static str) -> &'static str {
    match std::env::var(format!("ACTIVESYNC_{who}_SECRET")) {
        // Leaked on purpose: accounts keep their secret for the process.
        Ok(given) if !given.is_empty() => Box::leak(given.into_boxed_str()),
        _ => fixed,
    }
}
