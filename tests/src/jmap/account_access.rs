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
//! - A person who leaves a group, or whose account is removed, stops
//!   hearing of the group's changes on push streams opened before: an
//!   EventSource, a WebSocket, an IMAP IDLE, an ActiveSync Ping and a
//!   waiting ActiveSync Sync end at once, an IMAP connection opened before
//!   idles without the group, and a new stream covers only what they may
//!   reach now. Web Push is in the JMAP suite (core::push_subscription),
//!   where its stand-in endpoint is.
//!
//! Nothing outside the server shows when a Ping or a Sync has begun
//! waiting. One that had not when the trigger came waits with a fresh
//! subscription, which is right; so the tests make another group change
//! (a spare group joined or left: every change of groups ends the person's
//! push) until it answers, rather than sleeping and hoping.

use crate::{
    activesync::slots::{Login, inbox_id, post},
    utils::{
        account::Account,
        imap::{ImapConnection, Type},
        server::{TestServer, TestServerBuilder},
    },
};
use activesync_proto::wbxml;
use email::mailbox::INBOX_ID;
use futures::StreamExt;
use imap_proto::ResponseType;
use jmap_client::{
    PushObject, client::Client, client_ws::WebSocketMessage, event_source::PushNotification,
};
use registry::schema::{
    enums::Permission,
    prelude::ObjectType,
    properties::Property,
    structs::{Imap, Jmap, Sharing},
};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::{sync::mpsc, task::JoinHandle};
use types::id::Id;

const USING: &[&str] = &[
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:blob",
    "urn:hearth-mail:jmap",
];

/// How long a stream is watched for an event that must not come. The
/// server batches push events for 500 ms here (see the settings below).
const QUIET: Duration = Duration::from_millis(2500);

/// The largest upload taken here, small so an oversized one is cheap.
const MAX_UPLOAD: usize = 10_000;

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
    let spare = admin
        .create_group_account("spare@example.com", "Spare", &[])
        .await;
    // Writes into the group come from a member who stays: an
    // administrator reaches no other account's mail (every mailbox is
    // reached through Hearth)
    let writer = user(&admin, "writer@example.com").await;
    set_member(&admin, &listener, &team, true).await;
    set_member(&admin, &writer, &team, true).await;

    push_after_leaving(&admin, &listener, &team, &spare, &writer).await;
    sync_wait_ends(&admin, &listener, &spare).await;

    test.insert_account(admin);
    if test.is_reset() {
        test.temp_dir.delete();
    }
}

#[tokio::test(flavor = "multi_thread")]
pub async fn jmap_push_removal_access_tests() {
    let (mut test, admin) = server("jmap_push_removal_access_tests").await;
    push_after_removal(&admin, user(&admin, "gone@example.com").await).await;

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
                max_upload_size: MAX_UPLOAD as u64,
                ..Default::default()
            },
            &[
                Property::EventSourceThrottle,
                Property::WebsocketThrottle,
                Property::MaxUploadSize,
            ],
        )
        .await;
    // IMAP on the plain port, for the IDLE checks
    admin
        .registry_create_object(Imap {
            allow_plain_text_auth: true,
            ..Default::default()
        })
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
    // An administrator reaches no other account's mail: every mailbox is
    // reached through Hearth, so impersonation doesn't open uploads
    let (status, body) = upload(admin, owner.id_string()).await;
    assert_eq!(status, 403, "admin: {body}");
    // The checks added after review are gathered, so a run on the code
    // before shows every one that fails, not only the first
    let mut failures = Vec::new();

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

    // Refused before the body is read: too large is not what a stranger
    // learns, a member is told
    let big = vec![b'x'; MAX_UPLOAD * 2];
    let (status, body) = upload_bytes(stranger, team.id_string(), big.clone()).await;
    if status != 403 {
        failures.push(format!("a stranger's oversized upload: {status} {body}"));
    }
    let (status, body) = upload_bytes(member, team.id_string(), big).await;
    assert_eq!(status, 400, "a member's oversized upload: {body}");
    assert!(
        body.contains("larger"),
        "a member's oversized upload: {body}"
    );

    // The JMAP methods that write blobs refuse a foreign account too
    let (status, body) = upload(stranger, stranger.id_string()).await;
    assert_eq!(status, 200, "the stranger into its own account: {body}");
    let own_blob = blob_id(&body);
    let response = call(
        stranger,
        "Blob/upload",
        json!({"accountId": team.id_string(), "create": {"c": {"data": [{"data:asText": "x"}]}}}),
    )
    .await;
    assert_eq!(response["type"], "forbidden", "Blob/upload: {response}");
    let response = call(
        stranger,
        "Blob/copy",
        json!({"fromAccountId": stranger.id_string(), "accountId": team.id_string(),
            "blobIds": [own_blob]}),
    )
    .await;
    assert_eq!(response["type"], "forbidden", "Blob/copy: {response}");

    // The member who stayed still uploads
    assert_eq!(
        upload(member, team.id_string()).await.0,
        200,
        "member after"
    );
    assert!(failures.is_empty(), "{failures:#?}");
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
        "hearth-mail:AccountLock/set",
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
        "hearth-mail:AccountLock/set",
        json!({"accountId": admin.id_string(), "reason": "Test done",
            "destroy": [locked.id_string()]}),
    )
    .await;
    assert_eq!(response["destroyed"][0], locked.id_string(), "{response}");
}

/// Push streams opened while the listener was in the group: they carry the
/// group's changes until the listener leaves; then each one ends at once,
/// a connection opened before idles without the group, and a new stream
/// covers the listener's own account only.
async fn push_after_leaving(
    admin: &Account,
    listener: &Account,
    team: &Account,
    spare: &Account,
    writer: &Account,
) {
    println!("Running push access tests...");
    let client = listener.jmap_client().await;
    let mut event_source = watch_event_source(&client).await;
    let mut websocket = watch_websocket(&client).await;

    // Control: both streams hear of a change in the group's mailbox
    import_into(writer, team, "Before leaving").await;
    assert!(
        hears_of(&mut event_source, team.id_string()).await,
        "EventSource: no event for the group while a member"
    );
    assert!(
        hears_of(&mut websocket, team.id_string()).await,
        "WebSocket: no event for the group while a member"
    );

    // An IMAP connection idling, another one signed in and doing nothing,
    // and an ActiveSync Ping waiting, all from before the change
    let mut idling = ImapConnection::connect(b"A1 ").await;
    idling
        .authenticate(listener.name(), listener.secret())
        .await;
    idling.send("IDLE").await;
    idling
        .assert_read(Type::Continuation, ResponseType::Ok)
        .await;
    let mut signed_in = ImapConnection::connect(b"B1 ").await;
    signed_in
        .authenticate(listener.name(), listener.secret())
        .await;
    let mut ping = start_ping(listener).await;

    set_member(admin, listener, team, false).await;

    // Every stream that was open ends, rather than going quiet. The checks
    // are gathered, so a run on the code before shows each one that fails
    let mut failures = Vec::new();
    if !closes(&mut event_source).await {
        failures.push("EventSource still open after leaving the group".to_string());
    }
    if !closes(&mut websocket).await {
        failures.push("WebSocket still open after leaving the group".to_string());
    }
    let (lines, closed) = idling.read_for(QUIET).await;
    if !closed || !lines.iter().any(|line| line.starts_with("* BYE")) {
        failures.push(format!("IMAP IDLE did not end: {lines:?}"));
    }
    if lines.iter().any(|line| line.contains("shutting down")) {
        failures.push(format!("IMAP IDLE ended as for a shutdown: {lines:?}"));
    }
    // The Ping answers at once ("no changes", status 1) instead of looking
    // at its folders in a loop until its heartbeat runs out
    match answers_after_trigger(&mut ping, admin, listener, spare, false).await {
        Some((200, Some(status))) if status == "1" => {}
        Some(answer) => failures.push(format!("the Ping answered {answer:?}")),
        None => failures.push("the ActiveSync Ping did not answer after leaving".to_string()),
    }

    // Hearth Mail: the connection signed in before ends at its next command
    signed_in.send("NOOP").await;
    let (lines, closed) = signed_in.read_for(QUIET).await;
    if !closed || !lines.iter().any(|line| line.starts_with("* BYE")) {
        failures.push(format!("the IMAP connection did not end: {lines:?}"));
    }
    let mut signed_in = ImapConnection::connect(b"C1 ").await;
    signed_in
        .authenticate(listener.name(), listener.secret())
        .await;

    // One signed in now idles without the group: changes
    // in the group first, then one in the listener's own account. The own
    // change must be reported (so the IDLE is live and has had its chance to
    // report the group's), and nothing of the group's before it.
    signed_in.send("IDLE").await;
    signed_in
        .assert_read(Type::Continuation, ResponseType::Ok)
        .await;
    let response = call(
        writer,
        "Mailbox/set",
        json!({"accountId": team.id_string(), "create": {"m": {"name": "After leaving"}}}),
    )
    .await;
    assert!(response["created"]["m"].is_object(), "{response}");
    import_into(writer, team, "After leaving").await;
    let response = call(
        listener,
        "Mailbox/set",
        json!({"accountId": listener.id_string(), "create": {"m": {"name": "Mine now"}}}),
    )
    .await;
    assert!(response["created"]["m"].is_object(), "{response}");
    let (lines, own_reported) = signed_in
        .read_until(QUIET * 4, |line| line.contains("Mine now"))
        .await;
    if !own_reported {
        failures.push(format!(
            "IMAP IDLE opened after leaving did not report the listener's own change: {lines:?}"
        ));
    }
    // The group's new folder, or a STATUS of one of its folders, means the
    // IDLE still covers the group. Its old folders may be listed as gone
    // (\NonExistent): that is the connection learning it lost them.
    let group_lines = lines
        .iter()
        .filter(|line| {
            line.contains("After leaving")
                || (line.starts_with("* STATUS") && line.contains(team.name()))
        })
        .collect::<Vec<_>>();
    if !group_lines.is_empty() {
        failures.push(format!(
            "IMAP IDLE opened after leaving reports the group: {group_lines:?}"
        ));
    }
    signed_in.send_raw("DONE\r\n").await;
    assert!(failures.is_empty(), "{failures:#?}");

    // A stream opened now works, for the listener's own account only
    let mut event_source = watch_event_source(&client).await;
    import_into(writer, team, "A new stream").await;
    import_into(listener, listener, "Own mail").await;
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

/// A removed person's open streams end with the account: an EventSource,
/// an IMAP IDLE and an ActiveSync Ping.
async fn push_after_removal(admin: &Account, gone: Account) {
    println!("Running push tests for a removed account...");
    // The Ping first, so it has the most time to begin waiting
    let mut ping = start_ping(&gone).await;
    let mut idling = ImapConnection::connect(b"A1 ").await;
    idling.authenticate(gone.name(), gone.secret()).await;
    idling.send("IDLE").await;
    // The continuation is written after the IDLE subscribed
    idling
        .assert_read(Type::Continuation, ResponseType::Ok)
        .await;
    let client = gone.jmap_client().await;
    let mut event_source = watch_event_source(&client).await;

    admin.destroy_account(gone).await;

    let mut failures = Vec::new();
    if !closes(&mut event_source).await {
        failures.push("EventSource still open after its account was removed".to_string());
    }
    let (lines, closed) = idling.read_for(QUIET).await;
    if !closed || !lines.iter().any(|line| line.starts_with("* BYE")) {
        failures.push(format!("IMAP IDLE did not end with its account: {lines:?}"));
    }
    // A Ping that was waiting answers "no changes" (status 1). One that had
    // not begun waiting is refused when it subscribes for an account that
    // no longer exists, which ends it as promptly. The account is gone, so
    // the trigger can't be made again: both are taken, nothing else is.
    match tokio::time::timeout(QUIET, &mut ping).await {
        Ok(Ok((200, Some(status)))) if status == "1" => {}
        Ok(Ok((http, _))) if http != 200 => {
            println!("the Ping had not begun waiting; it was refused ({http})")
        }
        Ok(answer) => failures.push(format!(
            "the Ping answered {answer:?} after its account was removed"
        )),
        Err(_) => failures.push("the ActiveSync Ping did not answer after removal".to_string()),
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A Sync that waits for changes (`Wait`) answers at once, with nothing,
/// when the person's push ends (a change of groups), instead of waiting
/// out its time.
async fn sync_wait_ends(admin: &Account, person: &Account, spare: &Account) {
    println!("Running ActiveSync Sync wait tests...");
    let (http, login) = activesync_login(person);
    let inbox = folder_sync(&http, login, "ApplACCESS2").await;
    // Sync the Inbox up to date, so the waiting Sync has nothing to send
    let mut key = "0".to_string();
    for round in 0.. {
        assert!(round < 20, "the Inbox never synced up to date");
        let (status, body) = sync_inbox(&http, login, &key, &inbox, None).await;
        assert_eq!(status, 200, "Sync");
        if body.is_empty() {
            break;
        }
        let answer = wbxml::decode(&body).expect("Sync answer");
        key = sync_key_of(&answer)
            .unwrap_or_else(|| panic!("no SyncKey in {}", wbxml::to_xml(&answer)));
    }

    let mut task = tokio::spawn(async move {
        let (status, body) = sync_inbox(&http, login, &key, &inbox, Some(1)).await;
        (
            status,
            (!body.is_empty()).then(|| "an answer with content".to_string()),
        )
    });
    // It waits: an empty answer now would be one that ignored Wait, and
    // would pass the check below without showing anything
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !task.is_finished(),
        "the Sync answered before anything changed: {:?}",
        task.await
    );
    // The trigger: the person joins a group
    set_member(admin, person, spare, true).await;
    match answers_after_trigger(&mut task, admin, person, spare, true).await {
        // Nothing new: an empty answer, as at the end of the wait
        Some((200, None)) => {}
        Some(answer) => panic!("the waiting Sync answered {answer:?}"),
        None => panic!("the waiting Sync did not answer when its subscription ended"),
    }
    set_member(admin, person, spare, false).await;
}

/// Waits for a Ping or a waiting Sync to answer after its trigger (a change
/// of the person's groups, made by the caller). Neither shows outside the
/// server when it has begun waiting, and one that had not when the trigger
/// came waits on with a fresh subscription; so up to three more changes of
/// groups are made, the spare group (of which the person is a member when
/// `in_spare`) left or joined in turn, each ending the person's push again.
/// The spare membership is as before at the end. `None`: no answer after
/// all of them.
async fn answers_after_trigger<T>(
    task: &mut JoinHandle<T>,
    admin: &Account,
    person: &Account,
    spare: &Account,
    in_spare: bool,
) -> Option<T> {
    let mut member = in_spare;
    let mut answer = None;
    for attempt in 0..4 {
        if attempt > 0 {
            println!("not answered yet: changing the groups again ({attempt})");
            member = !member;
            set_member(admin, person, spare, member).await;
        }
        if let Ok(result) = tokio::time::timeout(QUIET, &mut *task).await {
            answer = Some(result.expect("the request's task"));
            break;
        }
    }
    if member != in_spare {
        set_member(admin, person, spare, in_spare).await;
    }
    answer
}

/// The account's ActiveSync sign-in, and an HTTP client that waits long
/// enough for a Ping or Sync.
fn activesync_login(account: &Account) -> (reqwest::Client, Login) {
    let login = Login {
        port: account.http_listener_port,
        name: account.name(),
        secret: account.secret(),
    };
    let http = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(180))
        .build()
        .expect("client");
    (http, login)
}

/// A first FolderSync from `device`: the Inbox's id.
async fn folder_sync(http: &reqwest::Client, login: Login, device: &str) -> String {
    let res = post(
        http,
        login,
        device,
        "FolderSync",
        r#"<FolderSync xmlns="FolderHierarchy:"><SyncKey>0</SyncKey></FolderSync>"#,
    )
    .await;
    assert_eq!(res.status(), 200, "FolderSync");
    let answer = wbxml::decode(&res.bytes().await.expect("body")).expect("FolderSync answer");
    inbox_id(&answer).expect("the Inbox in FolderSync")
}

/// A Sync of the Inbox from device ApplACCESS2, waiting `wait` minutes for
/// changes when given: the HTTP status and the body (empty: nothing new).
async fn sync_inbox(
    http: &reqwest::Client,
    login: Login,
    key: &str,
    inbox: &str,
    wait: Option<u32>,
) -> (u16, Vec<u8>) {
    let wait = wait.map_or(String::new(), |minutes| format!("<Wait>{minutes}</Wait>"));
    let res = post(
        http,
        login,
        "ApplACCESS2",
        "Sync",
        &format!(
            r#"<Sync xmlns="AirSync:"><Collections><Collection><SyncKey>{key}</SyncKey><CollectionId>{inbox}</CollectionId><WindowSize>100</WindowSize></Collection></Collections>{wait}</Sync>"#
        ),
    )
    .await;
    let status = res.status().as_u16();
    (status, res.bytes().await.expect("body").to_vec())
}

/// Starts an ActiveSync Ping on the Inbox with a two-minute heartbeat. The
/// task gives the HTTP status and the answer's Status. Whether it has begun
/// waiting is not known here (see `answers_after_trigger`).
async fn start_ping(account: &Account) -> JoinHandle<(u16, Option<String>)> {
    let (http, login) = activesync_login(account);
    let inbox = folder_sync(&http, login, "ApplACCESS1").await;
    let ping = format!(
        r#"<Ping xmlns="Ping:"><HeartbeatInterval>120</HeartbeatInterval><Folders><Folder><Id>{inbox}</Id><Class>Email</Class></Folder></Folders></Ping>"#
    );
    tokio::spawn(async move {
        let res = post(&http, login, "ApplACCESS1", "Ping", &ping).await;
        let status = res.status().as_u16();
        let body = res.bytes().await.unwrap_or_default();
        let answer = wbxml::decode(&body).ok();
        (status, answer.as_ref().and_then(status_of))
    })
}

/// The first SyncKey in a Sync answer.
fn sync_key_of(element: &wbxml::Element) -> Option<String> {
    if element.tag.name() == "SyncKey" {
        return element.as_str().map(str::to_string);
    }
    element.children().iter().find_map(sync_key_of)
}

/// The first Status in an ActiveSync answer.
fn status_of(element: &wbxml::Element) -> Option<String> {
    if element.tag.name() == "Status" {
        return element.as_str().map(str::to_string);
    }
    element.children().iter().find_map(status_of)
}

/// `POST /jmap/upload/{account}/` as `account`: the status and the body.
async fn upload(account: &Account, to: &str) -> (u16, String) {
    upload_bytes(
        account,
        to,
        b"From: a@example.com\r\nSubject: Upload\r\n\r\nUpload.\r\n".to_vec(),
    )
    .await
}

/// `POST /jmap/upload/{account}/` with `body`.
async fn upload_bytes(account: &Account, to: &str, body: Vec<u8>) -> (u16, String) {
    let response = account
        .http_post_raw(
            &format!("{}/jmap/upload/{to}/", account.base_url()),
            "message/rfc822",
            body,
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

/// `by`, the account itself or a member of it, files a message into the
/// account's Inbox.
async fn import_into(by: &Account, account: &Account, subject: &str) {
    by.jmap_client()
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

/// Whether the server ends the stream within `QUIET` (events before the
/// end are passed over).
async fn closes(seen: &mut Seen) -> bool {
    let deadline = tokio::time::Instant::now() + QUIET;
    loop {
        match tokio::time::timeout_at(deadline, seen.recv()).await {
            Ok(Some(Some(_))) => {}
            Ok(Some(None)) | Ok(None) => return true,
            Err(_) => return false,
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
