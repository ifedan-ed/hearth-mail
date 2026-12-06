/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! How long a device's first sync through the DAV bridge takes, and how
//! many requests the bridge sends the cloud for it (the measure of plan
//! step 5; tools/activesync/test-bridge-hearth.sh runs it against a
//! throwaway Hearth with `ACTIVESYNC_SPEED=<events>,<contacts>`).
//!
//! The account's default calendar and address book are filled over DAV, as
//! another client would; then a new device asks for its folders and syncs
//! both to the end, a window at a time, as a phone does. The numbers are
//! printed (lines starting `SPEED`), and one thing is asserted: the
//! requests to the cloud grow with the windows, never with the items (one
//! multiget a window, and a change report at the start and the end).

use super::replay::{Device, send};
use crate::utils::account::Account;
use activesync_proto::wbxml::{
    self, Element,
    codepages::{airsync as sync, folderhierarchy as fh},
};
use futures::{StreamExt, stream};
use std::time::{Duration, Instant};

/// The window a phone asks for (iOS: 25 to 100; Outlook: up to 512).
const WINDOW: usize = 100;

/// Fills the account's cloud with `events` and `contacts`, then times a
/// new device's first sync of both folders.
pub async fn first_sync(account: &Account, cloud_user: &str, events: usize, contacts: usize) {
    let http = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(300))
        .build()
        .expect("client");
    let base = std::env::var("HEARTH_MAIL_DAV_URL").expect("HEARTH_MAIL_DAV_URL");
    let base = base.trim_end_matches('/').to_string();

    let started = Instant::now();
    let puts = (0..events)
        .map(|n| {
            (
                format!("{base}/calendars/{cloud_user}/personal/speed-{n}.ics"),
                "text/calendar; charset=utf-8",
                format!(
                    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//Speed//EN\r\n\
                     BEGIN:VEVENT\r\nUID:speed-{n}@example.org\r\nDTSTAMP:20261123T100000Z\r\n\
                     DTSTART:2027{:02}{:02}T090000Z\r\nDTEND:2027{:02}{:02}T100000Z\r\n\
                     SUMMARY:Speed event {n}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
                    n % 12 + 1,
                    n % 28 + 1,
                    n % 12 + 1,
                    n % 28 + 1
                ),
            )
        })
        .chain((0..contacts).map(|n| {
            (
                format!("{base}/addressbooks/users/{cloud_user}/contacts/speed-{n}.vcf"),
                "text/vcard; charset=utf-8",
                format!(
                    "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:speed-card-{n}\r\nFN:Person {n}\r\n\
                     N:{n};Person;;;\r\nEMAIL:person{n}@example.org\r\nEND:VCARD\r\n"
                ),
            )
        }));
    stream::iter(puts)
        .for_each_concurrent(8, |(url, content_type, body)| {
            let http = &http;
            async move {
                let response = http
                    .put(&url)
                    .basic_auth(account.name(), Some(account.secret()))
                    .header("Content-Type", content_type)
                    .body(body)
                    .send()
                    .await
                    .expect("PUT");
                assert!(
                    response.status().is_success(),
                    "PUT {url}: {}",
                    response.status()
                );
            }
        })
        .await;
    println!(
        "SPEED filled the cloud with {events} events and {contacts} contacts in {:.1} s",
        started.elapsed().as_secs_f64()
    );

    let device = Device {
        id: "ApplSPEEDTEST001".into(),
        kind: "iPhone".into(),
        agent: "Apple-iPhone16C2/2201.170".into(),
        version: "16.1".into(),
        base64: false,
    };
    let command = |name: &'static str, body: String| {
        let (http, device) = (&http, &device);
        async move {
            let base = format!("https://127.0.0.1:{}", account.http_listener_port);
            let response = send(http, &base, account, device, name, &[], &[], Some(body)).await;
            assert_eq!(response.status().as_u16(), 200, "{name}");
            let bytes = response.bytes().await.expect("body");
            wbxml::decode(&bytes).unwrap_or_else(|err| panic!("{name} answer: {err}"))
        }
    };

    // The folder list: discovery and both homes.
    let (mark, clock) = (dav_client::requests_sent(), Instant::now());
    let folders = command(
        "FolderSync",
        r#"<FolderSync xmlns="FolderHierarchy:"><SyncKey>0</SyncKey></FolderSync>"#.into(),
    )
    .await;
    println!(
        "SPEED FolderSync: {} ms, {} requests to the cloud",
        clock.elapsed().as_millis(),
        dav_client::requests_sent() - mark
    );
    let folder_of = |kind: &str| {
        folders
            .child(fh::CHANGES)
            .into_iter()
            .flat_map(|changes| changes.children_of(fh::ADD))
            .find(|add| add.child_str(fh::TYPE) == Some(kind))
            .and_then(|add| add.child_str(fh::SERVER_ID))
            .unwrap_or_else(|| panic!("no folder of type {kind}"))
            .to_string()
    };

    let mut total = Duration::ZERO;
    let mut total_requests = 0;
    for (what, kind, at_least) in [("calendar", "8", events), ("contacts", "9", contacts)] {
        let id = folder_of(kind);
        let (mark, clock) = (dav_client::requests_sent(), Instant::now());
        let mut key = "0".to_string();
        let (mut items, mut windows) = (0usize, 0usize);
        loop {
            let answer = command(
                "Sync",
                format!(
                    r#"<Sync xmlns="AirSync:"><Collections><Collection><SyncKey>{key}</SyncKey><CollectionId>{id}</CollectionId><WindowSize>{WINDOW}</WindowSize></Collection></Collections></Sync>"#
                ),
            )
            .await;
            let collection = collection_of(&answer);
            assert_eq!(collection.child_str(sync::STATUS), Some("1"), "{what}");
            let first = key == "0";
            key = collection
                .child_str(sync::SYNC_KEY)
                .expect("a sync key")
                .to_string();
            if first {
                continue;
            }
            windows += 1;
            items += collection
                .child(sync::COMMANDS)
                .map_or(0, |commands| commands.children_of(sync::ADD).count());
            if collection.child(sync::MORE_AVAILABLE).is_none() {
                break;
            }
        }
        let (elapsed, requests) = (clock.elapsed(), dav_client::requests_sent() - mark);
        println!(
            "SPEED first sync of the {what}: {items} items in {windows} windows of {WINDOW}, \
             {} ms, {requests} requests to the cloud",
            elapsed.as_millis()
        );
        assert!(
            items >= at_least,
            "{what}: {items} of {at_least} items came"
        );
        // One multiget a window and one change report at each end; a
        // request an item would be thousands here.
        assert!(
            requests <= windows as u64 + 3,
            "{what}: {requests} requests for {windows} windows"
        );
        total += elapsed;
        total_requests += requests;
    }
    println!(
        "SPEED first sync, both folders: {} ms, {total_requests} requests to the cloud",
        total.as_millis()
    );
}

/// The one `Collection` of a Sync answer.
fn collection_of(answer: &Element) -> &Element {
    answer
        .child(sync::COLLECTIONS)
        .and_then(|collections| collections.child(sync::COLLECTION))
        .unwrap_or_else(|| panic!("no collection in {}", wbxml::to_xml(answer)))
}
