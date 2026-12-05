/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A waiting Ping or Sync gives back the account's concurrent-request
//! slot (maxConcurrentRequests; the suite sets 4). A real iPhone keeps waits
//! open and drops and reissues them; while each held a slot, the account's
//! requests were refused with 400 maxConcurrentRequests within a minute
//! (2026-12-02). The replays' accounts have unlimited requests, so they
//! could not see it: this test's account has a limit of four.

use crate::utils::account::Account;
use activesync_proto::wbxml::{self, Element};

/// Who signs in, and where (the test account's port, name and secret).
#[derive(Clone, Copy)]
pub(crate) struct Login {
    pub port: u16,
    pub name: &'static str,
    pub secret: &'static str,
}
use std::time::Duration;

/// One ActiveSync request as an iPhone sends it (plain query, 16.1).
pub(crate) async fn post(
    http: &reqwest::Client,
    login: Login,
    device: &str,
    command: &str,
    xml: &str,
) -> reqwest::Response {
    let url = format!(
        "https://127.0.0.1:{}/Microsoft-Server-ActiveSync?Cmd={command}&User={}&DeviceId={device}&DeviceType=iPhone",
        login.port, login.name
    );
    let body = wbxml::encode(&wbxml::from_xml(xml).expect("request XML"));
    http.post(url)
        .header("Content-Type", "application/vnd.ms-sync.wbxml")
        .header("MS-ASProtocolVersion", "16.1")
        .header("User-Agent", "Apple-iPhone17C3/2301.341")
        .basic_auth(login.name, Some(login.secret))
        .body(body)
        .send()
        .await
        .expect("request")
}

/// The Inbox's id in a FolderSync answer (the Add whose Type is 2).
pub(crate) fn inbox_id(element: &Element) -> Option<String> {
    if element.tag.name() == "Add" {
        let field = |name: &str| {
            element
                .children()
                .iter()
                .find(|c| c.tag.name() == name)
                .and_then(|c| c.as_str())
                .map(str::to_string)
        };
        if field("Type").as_deref() == Some("2") {
            return field("ServerId");
        }
    }
    element.children().iter().find_map(inbox_id)
}

pub async fn waits_hold_no_request_slot(account: &Account) {
    let login = Login {
        port: account.http_listener_port,
        name: account.name(),
        secret: account.secret(),
    };
    let http = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(120))
        .build()
        .expect("client");
    let folder_sync = r#"<FolderSync xmlns="FolderHierarchy:"><SyncKey>0</SyncKey></FolderSync>"#;
    // Each device learns its folders first (a Ping names them).
    let mut inbox = String::new();
    for n in 0..6 {
        let res = post(
            &http,
            login,
            &format!("ApplSLOTS{n}"),
            "FolderSync",
            folder_sync,
        )
        .await;
        assert_eq!(res.status(), 200, "FolderSync of device {n}");
        let answer = wbxml::decode(&res.bytes().await.expect("body")).expect("FolderSync answer");
        inbox = inbox_id(&answer).expect("the Inbox in FolderSync");
    }
    let ping = format!(
        r#"<Ping xmlns="Ping:"><HeartbeatInterval>60</HeartbeatInterval><Folders><Folder><Id>{inbox}</Id><Class>Email</Class></Folder></Folders></Ping>"#
    );
    // Six waits open together, more than the four slots: each must be
    // accepted and wait, not be refused.
    //
    // They start a moment apart. A Ping holds its slot until it begins to
    // wait: while it reads the device's state, saves the Ping and
    // subscribes to changes. Sent in the same instant, the fifth and sixth
    // arrived while four were still in that part and got 400 (no slot),
    // which is the limit doing its work, not a wait holding a slot. On
    // RocksDB that part is over in microseconds and the check failed only
    // on a busy machine; on PostgreSQL it is several round trips and it
    // failed every time ("Ping 3 answered at once (Ok(400))", 2026-12-04).
    // A phone does not open six Pings in one instant either.
    let mut waits = Vec::new();
    for n in 0..6 {
        let (http, ping) = (http.clone(), ping.clone());
        waits.push(tokio::spawn(async move {
            post(&http, login, &format!("ApplSLOTS{n}"), "Ping", &ping)
                .await
                .status()
        }));
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    for (n, wait) in waits.iter_mut().enumerate() {
        if wait.is_finished() {
            // Say what it answered: a refusal (400, no slot) and an early
            // Ping answer (200) are different faults.
            let status = wait.await;
            panic!("Ping {n} answered at once ({status:?}) instead of waiting");
        }
    }
    // While they wait, the account's other requests still get through.
    let res = post(&http, login, "ApplSLOTS0", "FolderSync", folder_sync).await;
    assert_eq!(res.status(), 200, "a request while six Pings wait");
    for wait in waits {
        wait.abort();
    }
}
