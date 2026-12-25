/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What a phone must not lose or double: a message filed in two folders and
//! deleted from one stays in the other; a message sent twice at the same
//! moment (the phone gave up on the first try) goes out once; an out of
//! office message written on the phone replaces the one before it.

use super::slots::{Login, inbox_id, post};
use crate::utils::{account::Account, server::TestServer};
use activesync_proto::wbxml::{self, Element};
use jmap_client::{
    client::Client,
    email::{self, Property},
    mailbox::{self, Role},
};
use std::time::Duration;

const DEVICE: &str = "ApplKEEPING1";

fn message(subject: &str) -> Vec<u8> {
    format!(
        "From: Carol Clark <carol@example.org>\r\nTo: eve@example.com\r\nSubject: {subject}\r\n\
         Date: Wed, 2 Dec 2026 10:00:00 +0000\r\n\r\n{subject}\r\n"
    )
    .into_bytes()
}

async fn mailbox(client: &Client, role: Role) -> String {
    client
        .mailbox_query(mailbox::query::Filter::role(role).into(), None::<Vec<_>>)
        .await
        .expect("mailboxes")
        .take_ids()
        .pop()
        .expect("a mailbox of that role")
}

/// The mailboxes a message is in; none when it is gone.
async fn places(client: &Client, id: &str) -> Vec<String> {
    client
        .email_get(id, [Property::MailboxIds].into())
        .await
        .expect("the message")
        .map(|email| {
            email
                .mailbox_ids()
                .iter()
                .map(|id| id.to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The text of the first element called `name` in an answer.
fn text(element: &Element, name: &str) -> Option<String> {
    if element.tag.name() == name {
        return element.as_str().map(str::to_string);
    }
    element
        .children()
        .iter()
        .find_map(|child| text(child, name))
}

pub async fn nothing_lost_or_doubled(test: &TestServer, account: &Account) {
    let http = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(120))
        .build()
        .expect("client");
    let login = Login {
        port: account.http_listener_port,
        name: account.name(),
        secret: account.secret(),
    };
    let ask = async |command: &str, xml: &str| -> Option<Element> {
        let res = post(&http, login, DEVICE, command, xml).await;
        assert_eq!(res.status(), 200, "{command}");
        let bytes = res.bytes().await.expect("body");
        (!bytes.is_empty()).then(|| wbxml::decode(&bytes).expect("WBXML"))
    };
    let client = account.jmap_client().await;
    let inbox = mailbox(&client, Role::Inbox).await;
    let trash = mailbox(&client, Role::Trash).await;
    let sent = mailbox(&client, Role::Sent).await;
    let kept = client
        .mailbox_create("Kept", None::<&str>, Role::None)
        .await
        .expect("a mailbox")
        .take_id();
    let mut filed = Vec::new();
    for (subject, first) in [("In the Inbox", &inbox), ("In the bin", &trash)] {
        filed.push(
            client
                .email_import(message(subject), [first, &kept], None::<Vec<&str>>, None)
                .await
                .expect("import")
                .take_id(),
        );
    }
    test.wait_for_tasks_skip_not_due().await;

    // Deleted for good from the Inbox, and with the emptied Deleted Items:
    // both are still in the folder they were also filed in.
    let folders = ask(
        "FolderSync",
        r#"<FolderSync xmlns="FolderHierarchy:"><SyncKey>0</SyncKey></FolderSync>"#,
    )
    .await
    .expect("the folders");
    let inbox_folder = inbox_id(&folders).expect("the Inbox");
    let sync = |key: &str, rest: &str| {
        format!(
            r#"<Sync xmlns="AirSync:"><Collections><Collection><SyncKey>{key}</SyncKey><CollectionId>{inbox_folder}</CollectionId>{rest}</Collection></Collections></Sync>"#
        )
    };
    ask("Sync", &sync("0", "")).await;
    let listed = ask("Sync", &sync("1", "")).await.expect("the Inbox's mail");
    let key = text(&listed, "SyncKey").expect("a key");
    let deleted = ask(
        "Sync",
        &sync(
            &key,
            &format!(
                "<DeletesAsMoves>0</DeletesAsMoves><Commands><Delete><ServerId>{}</ServerId></Delete></Commands>",
                filed[0]
            ),
        ),
    )
    .await
    .expect("an answer");
    assert_eq!(text(&deleted, "Status").as_deref(), Some("1"));
    assert_eq!(
        places(&client, &filed[0]).await,
        [kept.as_str()],
        "deleting a message from the Inbox took it out of its other folder"
    );
    ask(
        "ItemOperations",
        &format!(
            r#"<ItemOperations xmlns="ItemOperations:" xmlns:airsync="AirSync:"><EmptyFolderContents><airsync:CollectionId>m{trash}</airsync:CollectionId></EmptyFolderContents></ItemOperations>"#
        ),
    )
    .await;
    assert_eq!(
        places(&client, &filed[1]).await,
        [kept.as_str()],
        "emptying Deleted Items took a message out of its other folder"
    );

    // The same message twice at once.
    let count = async || {
        client
            .email_query(
                email::query::Filter::in_mailbox(&sent).into(),
                None::<Vec<_>>,
            )
            .await
            .expect("Sent")
            .take_ids()
            .len()
    };
    let before = count().await;
    let once = concat!(
        r#"<SendMail xmlns="ComposeMail:"><ClientId>keeping-1</ClientId><SaveInSentItems/>"#,
        "<Mime>From: eve@example.com\nTo: dee@example.com\nSubject: Once\n\nOnly once.\n",
        "</Mime></SendMail>"
    );
    let (first, second, third) = tokio::join!(
        ask("SendMail", once),
        ask("SendMail", once),
        ask("SendMail", once)
    );
    assert!(first.is_none() && second.is_none() && third.is_none());
    assert_eq!(
        count().await,
        before + 1,
        "one message went out more than once"
    );

    // Out of office: HTML first, plain text later, then only turned off.
    let set = |rest: &str| {
        format!(r#"<Settings xmlns="Settings:"><Oof><Set>{rest}</Set></Oof></Settings>"#)
    };
    let written = |kind: &str, words: &str| {
        set(&format!(
            "<OofState>1</OofState><OofMessage><AppliesToInternal/><Enabled>1</Enabled><ReplyMessage>{words}</ReplyMessage><BodyType>{kind}</BodyType></OofMessage>"
        ))
    };
    ask("Settings", &written("HTML", "Back in May")).await;
    ask("Settings", &written("Text", "Back in June")).await;
    ask("Settings", &set("<OofState>0</OofState>")).await;
    for kind in ["HTML", "Text"] {
        let answer = ask(
            "Settings",
            &format!(
                r#"<Settings xmlns="Settings:"><Oof><Get><BodyType>{kind}</BodyType></Get></Oof></Settings>"#
            ),
        )
        .await
        .expect("an answer");
        assert_eq!(text(&answer, "OofState").as_deref(), Some("0"));
        assert_eq!(
            text(&answer, "ReplyMessage").as_deref(),
            Some("Back in June"),
            "{kind}: not the message written last"
        );
    }
}
