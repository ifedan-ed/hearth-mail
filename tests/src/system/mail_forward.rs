/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Forwarding set by an administrator (`hearth-mail:MailForward`), and a
//! destruction left waiting for an account that is alive.

use crate::utils::{
    account::Account,
    jmap::{JmapResponse, JmapUtils},
    server::{TestServer, TestServerBuilder},
    smtp::SmtpConnection,
};
use email::{
    cache::{MessageCacheFetch, email::MessageCacheAccess},
    mailbox::{INBOX_ID, JUNK_ID},
};
use registry::{
    schema::{
        enums::AccountType,
        prelude::Property,
        structs::{
            Expression, MtaStageAuth, SieveUserInterpreter, SpamTag, SpamTagScore, Task,
            TaskDestroyAccount, TaskStatus,
        },
    },
    types::float::Float,
};
use serde_json::{Value, json};
use std::time::Duration;
use store::write::BatchBuilder;
use types::id::Id;

const SECRET: &str = "forwarding test user passphrase";

impl Account {
    async fn forward(&self, method: &str, mut args: Value) -> JmapResponse {
        args["accountId"] = json!(self.id_string());
        self.jmap_request(
            &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"],
            json!([[format!("hearth-mail:MailForward/{method}"), args, "0"]]),
        )
        .await
    }

    async fn set_forward(&self, account: Id, to: &str, keep_copy: bool) -> JmapResponse {
        self.forward(
            "set",
            json!({"update": {account.to_string(): {"to": to, "keepCopy": keep_copy}}}),
        )
        .await
    }
}

/// How many messages the account has in the Inbox and in Junk.
async fn filed(test: &TestServer, account: &Account) -> (usize, usize) {
    let cache = test
        .server
        .get_cached_messages(account.id().document_id())
        .await
        .unwrap();
    (
        cache.in_mailbox(INBOX_ID).count(),
        cache.in_mailbox(JUNK_ID).count(),
    )
}

/// Waits for the queue to have delivered what it was given.
async fn assert_filed(test: &TestServer, account: &Account, expected: (usize, usize), what: &str) {
    let mut last = (0, 0);
    for _ in 0..50 {
        last = filed(test, account).await;
        if last == expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Nothing more comes after it
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        filed(test, account).await,
        expected,
        "{what} (was {last:?})"
    );
}

async fn send(to: &str, subject: &str) {
    SmtpConnection::connect()
        .await
        .ingest(
            "sender@remote.org",
            &[to],
            &format!(
                "From: sender@remote.org\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{subject}@remote.org>\r\n\r\nHello\r\n"
            ),
        )
        .await;
}

#[tokio::test(flavor = "multi_thread")]
pub async fn mail_forward_tests() {
    let mut test = TestServerBuilder::new("mail_forward_tests")
        .await
        .with_default_listeners()
        .await
        .with_object(MtaStageAuth {
            require: Expression {
                else_: "false".to_string(),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .build()
        .await;
    let admin = test.create_admin_account("admin@example.org").await;
    test.insert_account(admin);
    let admin = test.account("admin@example.org");
    admin
        .registry_create_object(SpamTag::Score(SpamTagScore {
            score: Float::new(1000.0),
            tag: "GTUBE_TEST".to_string(),
        }))
        .await;
    admin
        .registry_update_setting(
            SieveUserInterpreter {
                max_received_headers: 6,
                ..Default::default()
            },
            &[Property::MaxReceivedHeaders],
        )
        .await;
    admin.reload_settings().await;
    let ann = admin
        .create_user_account(
            "ann@example.org",
            SECRET,
            "Ann",
            &["a.nn@example.org"],
            vec![],
        )
        .await;
    let bob = admin
        .create_user_account("bob@example.org", SECRET, "Bob", &[], vec![])
        .await;
    let (ann_id, bob_id) = (ann.id(), bob.id());

    // What is refused: no address, the mailbox itself, nobody's account
    for bad in ["", "bob", "ann@example.org", "a.nn@example.org"] {
        let refused = admin.set_forward(ann_id, bad, true).await;
        assert!(
            refused.pointer("/methodResponses/0/1/notUpdated").is_some(),
            "{bad} was taken: {refused:?}"
        );
    }
    let nobody = admin
        .set_forward(Id::from(4_000_000u32), "bob@example.org", true)
        .await;
    assert!(
        nobody.pointer("/methodResponses/0/1/notUpdated").is_some(),
        "{nobody:?}"
    );
    // The person it concerns does not set it: the administrator does
    let own = ann.set_forward(ann_id, "bob@example.org", false).await;
    assert!(
        own.pointer("/methodResponses/0/1/updated").is_none(),
        "{own:?}"
    );

    // Without one, mail stays; with a copy kept, both have it
    send("ann@example.org", "plain").await;
    assert_filed(&test, &ann, (1, 0), "not forwarded").await;
    admin
        .set_forward(ann_id, "Bob@Example.org", true)
        .await
        .updated_id(ann_id);
    let listed = admin.forward("get", json!({"ids": null})).await;
    assert_eq!(
        listed.list(),
        &[json!({"id": ann_id.to_string(), "to": "bob@example.org", "keepCopy": true})]
    );
    send("ann@example.org", "both").await;
    assert_filed(&test, &ann, (2, 0), "a copy kept").await;
    assert_filed(&test, &bob, (1, 0), "sent on").await;

    // No copy: only the other has it. An alias is the same mailbox
    admin
        .set_forward(ann_id, "bob@example.org", false)
        .await
        .updated_id(ann_id);
    send("a.nn@example.org", "moved").await;
    assert_filed(&test, &bob, (2, 0), "sent on without a copy").await;
    assert_filed(&test, &ann, (2, 0), "no copy kept").await;

    // Spam goes no further, and is not lost
    send(
        "ann@example.org",
        "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X",
    )
    .await;
    assert_filed(&test, &ann, (2, 1), "spam stays in Junk").await;
    assert_filed(&test, &bob, (2, 0), "spam was sent on").await;

    // Two mailboxes that forward to each other: it stops, in one of them
    admin
        .set_forward(bob_id, "ann@example.org", false)
        .await
        .updated_id(bob_id);
    send("ann@example.org", "round").await;
    let mut total = 0;
    for _ in 0..50 {
        total = filed(&test, &ann).await.0 + filed(&test, &bob).await.0;
        if total == 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(total, 5, "a message going round is kept once");

    // Ended
    admin
        .forward(
            "set",
            json!({"destroy": [ann_id.to_string(), bob_id.to_string()]}),
        )
        .await
        .assert_destroyed(&[ann_id, bob_id]);
    assert!(
        admin
            .forward("get", json!({"ids": null}))
            .await
            .list()
            .is_empty()
    );
    let (before, _) = filed(&test, &ann).await;
    send("ann@example.org", "after").await;
    assert_filed(&test, &ann, (before + 1, 1), "after its end").await;

    // A destruction left waiting for an account that is alive (a restore
    // whose answer was lost) touches nothing
    let mut batch = BatchBuilder::new();
    batch.schedule_task(Task::DestroyAccount(TaskDestroyAccount {
        account_domain_id: admin.find_or_create_domain("example.org").await,
        account_id: ann_id,
        account_name: "ann".to_string(),
        account_type: AccountType::User,
        status: TaskStatus::now(),
    }));
    test.server.store().write(batch.build_all()).await.unwrap();
    test.server.notify_task_queue();
    test.wait_for_tasks().await;
    assert_filed(&test, &ann, (before + 1, 1), "a live account's mail").await;

    // In the ordinary order the mail goes with the account, and so does its
    // forwarding
    admin
        .set_forward(bob_id, "ann@example.org", true)
        .await
        .updated_id(bob_id);
    admin.destroy_account(bob).await;
    test.wait_for_tasks().await;
    assert!(
        hearth_mail_features::forward::all(test.server.store())
            .await
            .unwrap()
            .is_empty(),
        "a deleted account's forwarding is left"
    );
    // Read from the store, not from what was in memory
    test.server
        .inner
        .cache
        .messages
        .remove(&bob_id.document_id());
    assert_eq!(
        test.server
            .get_cached_messages(bob_id.document_id())
            .await
            .unwrap()
            .emails
            .items
            .len(),
        0
    );
    admin.destroy_account(ann).await;
    test.wait_for_tasks().await;
    if test.is_reset() {
        test.temp_dir.delete();
    }
}
