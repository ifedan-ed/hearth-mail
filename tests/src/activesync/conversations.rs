/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Conversations on a phone with several accounts, and the one-time
//! re-download that replaces what a phone already holds.
//!
//! JMAP numbers threads per account, so two new accounts' first threads
//! have the same id. iPhone Mail groups by `ConversationId` across all its
//! accounts: the id must differ between accounts (16 bytes, as Exchange's)
//! and stay the same for a message in every command. A device whose mail
//! folder was synced before the item format changed is answered Status 3
//! once (Ping points it there first), lists the folder again from key 0,
//! and then syncs normally.

use super::slots::{Login, inbox_id, post};
use crate::utils::{account::Account, server::TestServer};
use activesync_proto::wbxml::{self, Content, Element};
use jmap_client::mailbox::{self, Role};
use std::time::Duration;
use store::dispatch::lookup::KeyValue;

/// A made-up message; nothing from real mail.
fn message(to: &str) -> Vec<u8> {
    format!(
        "From: Carol Clark <carol@example.org>\r\nTo: {to}\r\nSubject: Lunch on Friday\r\n\
         Message-ID: <lunch-{to}>\r\nDate: Wed, 2 Dec 2026 10:00:00 +0000\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\nShall we meet at noon?\r\n"
    )
    .into_bytes()
}

/// One account's side: its message, the device and what Sync sent.
struct Listed {
    email_id: String,
    thread_id: String,
    inbox: String,
    key: String,
    conversation: Vec<u8>,
}

pub async fn ids_apart_and_one_redownload(test: &TestServer, dee: &Account, eve: &Account) {
    let http = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(120))
        .build()
        .expect("client");
    let device = "ApplCONVERSE1";
    let dee_side = list(test, &http, dee, device).await;
    let eve_side = list(test, &http, eve, device).await;

    // The case the phone got wrong: equal JMAP thread ids in two accounts.
    assert_eq!(
        dee_side.thread_id, eve_side.thread_id,
        "two new accounts' first threads share an id (the case being tested)"
    );
    assert_eq!(dee_side.conversation.len(), 16);
    assert_eq!(eve_side.conversation.len(), 16);
    assert_ne!(
        dee_side.conversation, eve_side.conversation,
        "one ConversationId for two accounts' threads"
    );
    assert_ne!(dee_side.conversation, dee_side.thread_id.as_bytes());

    // The same id when the message is fetched (ItemOperations).
    let dee_login = login(dee);
    let res = post(
        &http,
        dee_login,
        device,
        "ItemOperations",
        &format!(
            r#"<ItemOperations xmlns="ItemOperations:" xmlns:airsync="AirSync:"><Fetch><Store>Mailbox</Store><airsync:CollectionId>{}</airsync:CollectionId><airsync:ServerId>{}</airsync:ServerId></Fetch></ItemOperations>"#,
            dee_side.inbox, dee_side.email_id
        ),
    )
    .await;
    assert_eq!(res.status(), 200, "ItemOperations");
    let answer = wbxml::decode(&res.bytes().await.expect("body")).expect("WBXML");
    assert_eq!(
        conversation_of(Some(&answer)).as_deref(),
        Some(dee_side.conversation.as_slice()),
        "ItemOperations sends the id Sync sent"
    );

    // The folder's state as it was saved before the item format existed.
    outdate(test, dee, device, &dee_side.inbox).await;

    // Ping sends the device to the folder at once.
    let res = post(
        &http,
        dee_login,
        device,
        "Ping",
        &format!(
            r#"<Ping xmlns="Ping:"><HeartbeatInterval>60</HeartbeatInterval><Folders><Folder><Id>{}</Id><Class>Email</Class></Folder></Folders></Ping>"#,
            dee_side.inbox
        ),
    )
    .await;
    assert_eq!(res.status(), 200, "Ping");
    let answer = wbxml::decode(&res.bytes().await.expect("body")).expect("WBXML");
    assert_eq!(field(&answer, "Status"), Some("2"), "Ping: changes");
    assert_eq!(
        find(&answer, "Folder").and_then(Element::as_str),
        Some(dee_side.inbox.as_str())
    );

    // Its Sync with the key it holds: Status 3, once.
    let sync = |key: &str, options: &str| {
        format!(
            r#"<Sync xmlns="AirSync:" xmlns:airsyncbase="AirSyncBase:"><Collections><Collection><SyncKey>{key}</SyncKey><CollectionId>{}</CollectionId>{options}</Collection></Collections></Sync>"#,
            dee_side.inbox
        )
    };
    let answer = send(&http, dee_login, device, &sync(&dee_side.key, "")).await;
    assert_eq!(
        collection_field(answer.as_ref(), "Status"),
        Some("3"),
        "outdated: Status 3"
    );

    // The device starts again from 0 and gets the message again, with the
    // same id.
    let answer = send(&http, dee_login, device, &sync("0", "")).await;
    assert_eq!(collection_field(answer.as_ref(), "Status"), Some("1"));
    assert_eq!(collection_field(answer.as_ref(), "SyncKey"), Some("1"));
    let answer = send(&http, dee_login, device, &sync("1", OPTIONS)).await;
    assert_eq!(collection_field(answer.as_ref(), "Status"), Some("1"));
    assert_eq!(
        conversation_of(answer.as_ref()).as_deref(),
        Some(dee_side.conversation.as_slice()),
        "downloaded again with the same id"
    );
    let key = collection_field(answer.as_ref(), "SyncKey")
        .expect("a new key")
        .to_string();

    // And from then on normal syncs: no second Status 3.
    for _ in 0..2 {
        let answer = send(&http, dee_login, device, &sync(&key, OPTIONS)).await;
        // Nothing new: an empty answer, or one with Status 1.
        if answer.is_some() {
            assert_eq!(collection_field(answer.as_ref(), "Status"), Some("1"));
        }
    }
}

const OPTIONS: &str = "<DeletesAsMoves>1</DeletesAsMoves><GetChanges>1</GetChanges><WindowSize>25</WindowSize><Options><FilterType>3</FilterType><airsyncbase:BodyPreference><airsyncbase:Type>1</airsyncbase:Type><airsyncbase:TruncationSize>500</airsyncbase:TruncationSize></airsyncbase:BodyPreference></Options>";

fn login(account: &Account) -> Login {
    Login {
        port: account.http_listener_port,
        name: account.name(),
        secret: account.secret(),
    }
}

/// Imports the made-up message and lists the Inbox as a new device does.
async fn list(
    test: &TestServer,
    http: &reqwest::Client,
    account: &Account,
    device: &str,
) -> Listed {
    let client = account.jmap_client().await;
    let inbox = client
        .mailbox_query(
            mailbox::query::Filter::role(Role::Inbox).into(),
            None::<Vec<_>>,
        )
        .await
        .expect("inbox")
        .take_ids()
        .pop()
        .expect("an inbox");
    let email = client
        .email_import(message(account.name()), [inbox], None::<Vec<&str>>, None)
        .await
        .expect("import");
    let email_id = email.id().expect("an id").to_string();
    let thread_id = email.thread_id().expect("a thread").to_string();
    // A new device's first listing reads the search index on RocksDB.
    test.wait_for_tasks_skip_not_due().await;

    let login = login(account);
    let res = post(
        http,
        login,
        device,
        "FolderSync",
        r#"<FolderSync xmlns="FolderHierarchy:"><SyncKey>0</SyncKey></FolderSync>"#,
    )
    .await;
    assert_eq!(res.status(), 200, "FolderSync");
    let folders = wbxml::decode(&res.bytes().await.expect("body")).expect("WBXML");
    let inbox = inbox_id(&folders).expect("the Inbox");
    let first = format!(
        r#"<Sync xmlns="AirSync:"><Collections><Collection><SyncKey>0</SyncKey><CollectionId>{inbox}</CollectionId></Collection></Collections></Sync>"#
    );
    send(http, login, device, &first).await;
    let answer = send(
        http,
        login,
        device,
        &format!(
            r#"<Sync xmlns="AirSync:" xmlns:airsyncbase="AirSyncBase:"><Collections><Collection><SyncKey>1</SyncKey><CollectionId>{inbox}</CollectionId>{OPTIONS}</Collection></Collections></Sync>"#
        ),
    )
    .await;
    let key = collection_field(answer.as_ref(), "SyncKey")
        .expect("a key")
        .to_string();
    let conversation = conversation_of(answer.as_ref()).expect("a ConversationId");
    Listed {
        email_id,
        thread_id,
        inbox,
        key,
        conversation,
    }
}

/// A Sync; `None` for an empty answer (nothing new).
async fn send(http: &reqwest::Client, login: Login, device: &str, xml: &str) -> Option<Element> {
    let res = post(http, login, device, "Sync", xml).await;
    assert_eq!(res.status(), 200, "Sync");
    let bytes = res.bytes().await.expect("body");
    (!bytes.is_empty()).then(|| wbxml::decode(&bytes).expect("WBXML"))
}

/// Rewrites a mail folder's saved state for the device as a server before
/// the item format number saved it: without `format`. The key is laid out
/// as crates/activesync/src/state.rs does (`collection_key`).
async fn outdate(test: &TestServer, account: &Account, device: &str, folder: &str) {
    let mut key = vec![1u8];
    key.extend_from_slice(&account.id().document_id().to_be_bytes());
    key.push(device.len() as u8);
    key.extend_from_slice(device.as_bytes());
    key.extend_from_slice(folder.as_bytes());
    let store = test.server.in_memory_store();
    let saved: String = store
        .key_get::<String>(KeyValue::<()>::build_key(common::KV_ACTIVESYNC, &key))
        .await
        .expect("read")
        .expect("the folder's state");
    let mut state: serde_json::Value = serde_json::from_str(&saved).expect("JSON");
    assert!(
        state["data"]["format"].is_u64(),
        "today's state carries the format"
    );
    state["data"]
        .as_object_mut()
        .expect("data")
        .remove("format");
    if let Some(previous) = state["previous"][1].as_object_mut() {
        previous.remove("format");
    }
    store
        .key_set(
            KeyValue::with_prefix(common::KV_ACTIVESYNC, &key, state.to_string().into_bytes())
                .expires(3600),
        )
        .await
        .expect("written");
}

/// The `ConversationId` bytes in an answer.
fn conversation_of(answer: Option<&Element>) -> Option<Vec<u8>> {
    match &find(answer?, "ConversationId")?.content {
        Content::Opaque(bytes) => Some(bytes.clone()),
        Content::Text(text) => Some(text.as_bytes().to_vec()),
        _ => None,
    }
}

/// A field of the answer's (first) Collection.
fn collection_field<'a>(answer: Option<&'a Element>, name: &str) -> Option<&'a str> {
    field(find(answer?, "Collection")?, name)
}

fn find<'a>(element: &'a Element, name: &str) -> Option<&'a Element> {
    if element.tag.name() == name {
        return Some(element);
    }
    element
        .children()
        .iter()
        .find_map(|child| find(child, name))
}

fn field<'a>(element: &'a Element, name: &str) -> Option<&'a str> {
    element
        .children()
        .iter()
        .find(|child| child.tag.name() == name)
        .and_then(|child| child.as_str())
}
