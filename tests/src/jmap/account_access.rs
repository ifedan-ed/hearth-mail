/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail contributors
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail: access to an account outside the JMAP method dispatcher
//! (docs/decisions.md, 2026-12-05).
//!
//! - The upload address `POST /jmap/upload/{accountId}/` takes an upload
//!   only from the account itself, a current member of the group it is, or
//!   an administrator who may impersonate; everyone else, a former member, a
//!   sharee and a delegate included, gets the same 403 as for an account
//!   that doesn't exist.
//! - A person who leaves a group stops hearing of the group's changes on
//!   push streams opened while they were in it (EventSource and WebSocket):
//!   the streams end, and a new one covers only what they may reach now.

use crate::utils::{
    account::Account,
    server::{TestServer, TestServerBuilder},
};
use email::mailbox::INBOX_ID;
use futures::StreamExt;
use jmap_client::{
    PushObject, client::Client, client_ws::WebSocketMessage, event_source::PushNotification,
};
use registry::schema::{
    enums::Permission,
    prelude::ObjectType,
    properties::Property,
    structs::{Jmap, Sharing},
};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::sync::mpsc;
use types::id::Id;

const USING: &[&str] = &[
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:inbuxa:jmap",
];

/// How long a stream is watched for an event that must not come. The
/// server batches push events for 500 ms here (see the settings below).
const QUIET: Duration = Duration::from_millis(2500);

/// What one stream saw: the accounts named in each state change, in order,
/// and `None` once the server ended the stream.
type Seen = mpsc::Receiver<Option<Vec<String>>>;

#[tokio::test(flavor = "multi_thread")]
pub async fn jmap_upload_access_tests() {
    let (mut test, admin) = server("jmap_upload_access_tests").await;
    let owner = user(&admin, "owner@example.com").await;
    let member = user(&admin, "member@example.com").await;
    let former = user(&admin, "former@example.com").await;
    let stranger = user(&admin, "stranger@example.com").await;
    let sharee = user(&admin, "sharee@example.com").await;
    let delegate = user(&admin, "delegate@example.com").await;
    let locked = user(&admin, "locked@example.com").await;
    let team = admin
        .create_group_account("team@example.com", "Team", &[])
        .await;
    for person in [&member, &former] {
        set_member(&admin, person, &team, true).await;
    }

    uploads(&admin, &owner, &member, &former, &stranger, &team).await;
    uploads_by_sharee(&owner, &sharee).await;
    uploads_by_delegate(&admin, &delegate, &locked).await;

    test.insert_account(admin);
    if test.is_reset() {
        test.temp_dir.delete();
    }
}

#[tokio::test(flavor = "multi_thread")]
pub async fn jmap_push_access_tests() {
    let (mut test, admin) = server("jmap_push_access_tests").await;
    let listener = user(&admin, "listener@example.com").await;
    let team = admin
        .create_group_account("team@example.com", "Team", &[])
        .await;
    set_member(&admin, &listener, &team, true).await;

    push_after_leaving(&admin, &listener, &team).await;

    test.insert_account(admin);
    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// A server of its own with an administrator, push batched for half a
/// second as in the JMAP suite, so a stream either shows an event or not
/// well within `QUIET`.
async fn server(name: &'static str) -> (TestServer, Account) {
    let test = TestServerBuilder::new(name)
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    let admin = test.create_admin_account("admin@example.com").await;
    admin
        .registry_update_setting(
            Jmap {
                event_source_throttle: 500u64.into(),
                websocket_throttle: 500u64.into(),
                ..Default::default()
            },
            &[Property::EventSourceThrottle, Property::WebsocketThrottle],
        )
        .await;
    // Owners may share with anyone on the server, as in the JMAP suite
    admin
        .registry_create_object(Sharing {
            allow_directory_queries: true,
            ..Default::default()
        })
        .await;
    admin.reload_settings().await;
    (test, admin)
}

async fn user(admin: &Account, name: &'static str) -> Account {
    admin
        .create_user_account(
            name,
            "access-secret-4821 + extra safety",
            name,
            &[],
            vec![Permission::UnlimitedRequests],
        )
        .await
}

/// The owner, a member, a member who left, a stranger, and an id nobody has.
async fn uploads(
    admin: &Account,
    owner: &Account,
    member: &Account,
    former: &Account,
    stranger: &Account,
    team: &Account,
) {
    println!("Running upload access tests...");
    assert_eq!(upload(owner, owner.id_string()).await.0, 200, "owner");
    assert_eq!(upload(member, team.id_string()).await.0, 200, "member");
    assert_eq!(
        upload(former, team.id_string()).await.0,
        200,
        "a member before leaving"
    );

    set_member(admin, former, team, false).await;
    let (status, body) = upload(former, team.id_string()).await;
    assert_eq!(status, 403, "a former member: {body}");
    assert!(!body.contains("blobId"), "{body}");

    let (status, refused) = upload(stranger, team.id_string()).await;
    assert_eq!(status, 403, "a stranger into the group: {refused}");
    let (status, body) = upload(stranger, owner.id_string()).await;
    assert_eq!(status, 403, "a stranger into a person's account: {body}");

    // The same answer for an account that doesn't exist: the address
    // can't be used to find out which ids exist
    let nobody = Id::new(4_000_000).to_string();
    let (status, body) = upload(stranger, &nobody).await;
    assert_eq!(status, 403, "an id nobody has: {body}");
    assert_eq!(body, refused, "the refusal differs for an unused id");

    // The member who stayed still uploads
    assert_eq!(
        upload(member, team.id_string()).await.0,
        200,
        "member after"
    );
}

/// Every right on the owner's Inbox is still no right to upload into the
/// owner's account; the sharee's own upload still files mail there.
async fn uploads_by_sharee(owner: &Account, sharee: &Account) {
    println!("Running upload access tests for a sharee...");
    let inbox = Id::from(INBOX_ID).to_string();
    let rights = json!({"mayReadItems": true, "mayAddItems": true,
        "mayRemoveItems": true, "maySetSeen": true, "maySetKeywords": true,
        "mayCreateChild": true, "mayRename": true, "mayDelete": true,
        "maySubmit": true});
    let response = call(
        owner,
        "Mailbox/set",
        json!({"accountId": owner.id_string(), "update": {inbox.as_str(): {
            format!("shareWith/{}", sharee.id_string()): rights}}}),
    )
    .await;
    assert!(
        response["updated"].get(inbox.as_str()).is_some(),
        "sharing the Inbox: {response}"
    );

    let (status, body) = upload(sharee, owner.id_string()).await;
    assert_eq!(status, 403, "a sharee with every right: {body}");

    let (status, body) = upload(sharee, sharee.id_string()).await;
    assert_eq!(status, 200, "the sharee into its own account: {body}");
    assert_imported(sharee, owner.id_string(), &blob_id(&body), &inbox).await;
}

/// A delegate at full access is refused too, and still files mail into the
/// locked account from its own upload.
async fn uploads_by_delegate(admin: &Account, delegate: &Account, locked: &Account) {
    println!("Running upload access tests for a delegate...");
    let response = call(
        admin,
        "inbuxa:AccountLock/set",
        json!({"accountId": admin.id_string(), "reason": "Upload access test",
            "create": {"l": {"accountId": locked.id_string(),
                "delegates": [{"accountId": delegate.id_string(), "access": "full"}]}}}),
    )
    .await;
    assert_eq!(
        response["created"]["l"]["id"],
        locked.id_string(),
        "{response}"
    );

    let (status, body) = upload(delegate, locked.id_string()).await;
    assert_eq!(status, 403, "a delegate at full access: {body}");

    let (status, body) = upload(delegate, delegate.id_string()).await;
    assert_eq!(status, 200, "the delegate into its own account: {body}");
    let inbox = Id::from(INBOX_ID).to_string();
    assert_imported(delegate, locked.id_string(), &blob_id(&body), &inbox).await;

    // The lock ends, so the account is as it was
    let response = call(
        admin,
        "inbuxa:AccountLock/set",
        json!({"accountId": admin.id_string(), "reason": "Test done",
            "destroy": [locked.id_string()]}),
    )
    .await;
    assert_eq!(response["destroyed"][0], locked.id_string(), "{response}");
}

/// Push streams opened while the listener was in the group: they carry the
/// group's changes until the listener leaves, and nothing of the group after.
async fn push_after_leaving(admin: &Account, listener: &Account, team: &Account) {
    println!("Running push access tests...");
    let client = listener.jmap_client().await;
    let mut event_source = watch_event_source(&client).await;
    let mut websocket = watch_websocket(&client).await;

    // Control: both streams hear of a change in the group's mailbox
    import_into(admin, team, "Before leaving").await;
    assert!(
        hears_of(&mut event_source, team.id_string()).await,
        "EventSource: no event for the group while a member"
    );
    assert!(
        hears_of(&mut websocket, team.id_string()).await,
        "WebSocket: no event for the group while a member"
    );

    set_member(admin, listener, team, false).await;
    import_into(admin, team, "After leaving").await;
    // Both streams are watched before either is judged, so a failure
    // names every stream that still carries the group
    let event_source_heard = hears_of(&mut event_source, team.id_string()).await;
    let websocket_heard = hears_of(&mut websocket, team.id_string()).await;
    assert!(
        !event_source_heard && !websocket_heard,
        "events for the group after leaving it: EventSource {event_source_heard}, \
         WebSocket {websocket_heard}"
    );

    // A stream opened now works, for the listener's own account only
    let mut event_source = watch_event_source(&client).await;
    import_into(admin, team, "A new stream").await;
    import_into(admin, listener, "Own mail").await;
    let mut accounts = Vec::new();
    while let Ok(Some(Some(changed))) = tokio::time::timeout(QUIET, event_source.recv()).await {
        accounts.extend(changed);
    }
    assert!(
        accounts.iter().any(|id| id == listener.id_string()),
        "a new stream doesn't carry the listener's own changes: {accounts:?}"
    );
    assert!(
        !accounts.iter().any(|id| id == team.id_string()),
        "a new stream carries the group's changes: {accounts:?}"
    );
}

/// `POST /jmap/upload/{account}/` as `account`: the status and the body.
async fn upload(account: &Account, to: &str) -> (u16, String) {
    let response = account
        .http_post_raw(
            &format!("{}/jmap/upload/{to}/", account.base_url()),
            "message/rfc822",
            b"From: a@example.com\r\nSubject: Upload\r\n\r\nUpload.\r\n".to_vec(),
        )
        .await;
    (
        response.status,
        String::from_utf8_lossy(&response.body).into_owned(),
    )
}

fn blob_id(upload_body: &str) -> String {
    serde_json::from_str::<Value>(upload_body).unwrap()["blobId"]
        .as_str()
        .unwrap_or_else(|| panic!("no blobId: {upload_body}"))
        .to_string()
}

/// `account` files the blob into `mailbox` of `into` with Email/import.
async fn assert_imported(account: &Account, into: &str, blob_id: &str, mailbox: &str) {
    let response = call(
        account,
        "Email/import",
        json!({"accountId": into, "emails": {"m": {
            "blobId": blob_id, "mailboxIds": {mailbox: true}}}}),
    )
    .await;
    assert!(
        response["created"]["m"]["id"].is_string(),
        "{} couldn't import its own upload into {into}: {response}",
        account.name()
    );
}

async fn call(account: &Account, method: &str, arguments: Value) -> Value {
    let response = account
        .jmap_request(USING, json!([[method, arguments, "0"]]))
        .await;
    response
        .0
        .pointer("/methodResponses/0/1")
        .cloned()
        .unwrap_or_else(|| panic!("{method}: {}", response.0))
}

async fn set_member(admin: &Account, person: &Account, group: &Account, member: bool) {
    admin
        .registry_update_object(
            ObjectType::Account,
            person.id(),
            json!({"memberGroupIds": {group.id_string(): member}}),
        )
        .await;
}

/// The administrator files a message into the account's Inbox.
async fn import_into(admin: &Account, account: &Account, subject: &str) {
    admin
        .jmap_client()
        .await
        .set_default_account_id(account.id_string())
        .email_import(
            format!("From: a@example.com\r\nSubject: {subject}\r\n\r\nHello.\r\n").into_bytes(),
            [Id::from(INBOX_ID).to_string()],
            None::<Vec<&str>>,
            None,
        )
        .await
        .unwrap();
}

/// Whether a state change naming `account_id` arrives within `QUIET`. A
/// stream the server ended hears nothing more.
async fn hears_of(seen: &mut Seen, account_id: &str) -> bool {
    let deadline = tokio::time::Instant::now() + QUIET;
    loop {
        match tokio::time::timeout_at(deadline, seen.recv()).await {
            Ok(Some(Some(changed))) if changed.iter().any(|id| id == account_id) => return true,
            Ok(Some(Some(_))) => {}
            Ok(Some(None)) | Ok(None) | Err(_) => return false,
        }
    }
}

/// Opens an EventSource and reports what it carries.
async fn watch_event_source(client: &Client) -> Seen {
    let mut stream = client
        .event_source(None::<Vec<_>>, false, None, None)
        .await
        .unwrap();
    let (tx, rx) = mpsc::channel(100);
    tokio::spawn(async move {
        while let Some(Ok(notification)) = stream.next().await {
            if let PushNotification::StateChange(changes) = notification {
                let accounts = changes
                    .changed_accounts()
                    .filter(|id| *id != "ping")
                    .cloned()
                    .collect();
                if tx.send(Some(accounts)).await.is_err() {
                    return;
                }
            }
        }
        let _ = tx.send(None).await;
    });
    rx
}

/// Opens a WebSocket with push on and reports what it carries.
async fn watch_websocket(client: &Client) -> Seen {
    let mut stream = client.connect_ws().await.unwrap();
    client
        .enable_push_ws(None::<Vec<_>>, None::<&str>)
        .await
        .unwrap();
    let (tx, rx) = mpsc::channel(100);
    tokio::spawn(async move {
        while let Some(Ok(message)) = stream.next().await {
            if let WebSocketMessage::PushNotification(PushObject::StateChange { changed }) = message
            {
                let accounts = changed.keys().cloned().collect();
                if tx.send(Some(accounts)).await.is_err() {
                    return;
                }
            }
        }
        let _ = tx.send(None).await;
    });
    rx
}
