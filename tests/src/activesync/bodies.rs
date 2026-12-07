/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Message bodies as an iPhone fetches them, for an Outlook reply chain
//! (tests/resources/activesync/outlook-reply-chain.eml: Word HTML in
//! windows-1252, VML, conditional comments, banner tables, six quoted
//! messages, a picture by Content-ID and a disclaimer in its own part).
//! iPhone Mail drew such a chain with every block on top of the others
//! (2026-12-07): bodies were cut mid-part or mid-tag where the phone's size
//! limit fell, marked cut when whole, and several HTML parts went as
//! several documents in one. Here: MIME comes back byte for byte, cut only
//! between whole parts; HTML comes back as the sender's one document, cut
//! only where its markup is closed.

use super::slots::{Login, post};
use crate::utils::{account::Account, server::TestServer};
use activesync_proto::wbxml::{self, Content, Element};
use jmap_client::mailbox::{self, Role};
use std::time::Duration;

const CHAIN: &[u8] = include_bytes!("../../resources/activesync/outlook-reply-chain.eml");

pub async fn outlook_reply_chain(test: &TestServer, account: &Account) {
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
        .email_import(
            CHAIN.to_vec(),
            [inbox.clone()],
            None::<Vec<&str>>,
            Some(1_796_634_180),
        )
        .await
        .expect("import");
    let id = email.id().expect("an id").to_string();
    test.wait_for_tasks_skip_not_due().await;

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
    let device = "ApplBODIES1";
    let res = post(
        &http,
        login,
        device,
        "FolderSync",
        r#"<FolderSync xmlns="FolderHierarchy:"><SyncKey>0</SyncKey></FolderSync>"#,
    )
    .await;
    assert_eq!(res.status(), 200, "FolderSync");
    // Each fetch's future owns what it uses, so the closure runs again.
    let inbox = inbox.as_str();
    let fetch = |options: String| {
        let (http, id) = (http.clone(), id.clone());
        async move {
            let xml = format!(
                r#"<ItemOperations xmlns="ItemOperations:" xmlns:airsync="AirSync:" xmlns:airsyncbase="AirSyncBase:"><Fetch><Store>Mailbox</Store><airsync:CollectionId>{inbox}</airsync:CollectionId><airsync:ServerId>{id}</airsync:ServerId><Options>{options}</Options></Fetch></ItemOperations>"#
            );
            let res = post(&http, login, device, "ItemOperations", &xml).await;
            assert_eq!(res.status(), 200, "ItemOperations");
            let answer = wbxml::decode(&res.bytes().await.expect("body")).expect("WBXML");
            find(&answer, "Body").cloned().expect("a Body")
        }
    };
    let text = std::str::from_utf8(CHAIN).expect("ASCII");

    // MIME, whole: the stored message, byte for byte.
    let body = fetch(mime(None)).await;
    assert_eq!(field(&body, "Type"), Some("4"));
    assert_eq!(data(&body), CHAIN, "the MIME sent is the message as stored");
    assert_eq!(field(&body, "Truncated"), None);

    // MIME with a limit in the middle of the picture: cut before the
    // picture's part, so the HTML part arrives whole.
    let picture = text
        .find("--_related_\r\nContent-Type: image/png")
        .expect("picture");
    let body = fetch(mime(Some(picture + 10_000))).await;
    assert_eq!(field(&body, "Truncated"), Some("1"));
    assert_eq!(data(&body), &CHAIN[..picture]);
    assert_eq!(
        field(&body, "EstimatedDataSize"),
        Some(CHAIN.len().to_string().as_str())
    );

    // HTML, whole: one document, the sender's markup, declared UTF-8, the
    // disclaimer inside its body, not marked cut (the picture is not text).
    let body = fetch(html(None)).await;
    assert_eq!(field(&body, "Type"), Some("2"));
    assert_eq!(field(&body, "Truncated"), None);
    let sent = String::from_utf8(data(&body).to_vec()).expect("UTF-8");
    assert_eq!(
        field(&body, "EstimatedDataSize"),
        Some(sent.len().to_string().as_str())
    );
    for tag in ["<html", "<head>", "<body", "</body>", "</html>"] {
        assert_eq!(sent.matches(tag).count(), 1, "{tag}");
    }
    assert!(sent.contains(r#"content="text/html; charset=utf-8""#));
    assert!(sent.contains("I\u{2019}m free about 30 minutes"));
    assert!(sent.contains("<!--[if gte vml 1]><v:shape"));
    assert!(sent.contains("<p class=MsoNormal>Nested quote 1<o:p></o:p></p></blockquote>"));
    let disclaimer = sent
        .find("CONFIDENTIALITY NOTICE: This e-mail &lt;and&gt;")
        .expect("disclaimer");
    assert!(disclaimer < sent.find("</body>").expect("</body>"));

    // HTML with a limit inside the style sheet, and one inside the chain:
    // the markup that is sent is closed.
    let style = sent.find("<style><!--").expect("style");
    for limit in [style + 300, sent.len() / 2] {
        let body = fetch(html(Some(limit))).await;
        assert_eq!(field(&body, "Truncated"), Some("1"));
        let cut = std::str::from_utf8(data(&body)).expect("UTF-8");
        assert!(
            cut.len() <= limit && sent.starts_with(cut),
            "a prefix within {limit}"
        );
        assert_eq!(cut.matches("<!--").count(), cut.matches("-->").count());
        assert_eq!(
            cut.matches("<style").count(),
            cut.matches("</style").count()
        );
        assert!(cut.rfind('<').is_none_or(|at| cut[at..].contains('>')));
    }

    client.email_destroy(&id).await.expect("removed");
}

fn mime(limit: Option<usize>) -> String {
    format!(
        "<airsync:MIMESupport>2</airsync:MIMESupport><airsyncbase:BodyPreference><airsyncbase:Type>4</airsyncbase:Type>{}</airsyncbase:BodyPreference>",
        truncation(limit)
    )
}

fn html(limit: Option<usize>) -> String {
    format!(
        "<airsyncbase:BodyPreference><airsyncbase:Type>2</airsyncbase:Type>{}</airsyncbase:BodyPreference>",
        truncation(limit)
    )
}

fn truncation(limit: Option<usize>) -> String {
    limit.map_or(String::new(), |limit| {
        format!("<airsyncbase:TruncationSize>{limit}</airsyncbase:TruncationSize>")
    })
}

/// The first element named `name` in `element` or below.
fn find<'a>(element: &'a Element, name: &str) -> Option<&'a Element> {
    if element.tag.name() == name {
        return Some(element);
    }
    element
        .children()
        .iter()
        .find_map(|child| find(child, name))
}

fn field<'a>(body: &'a Element, name: &str) -> Option<&'a str> {
    body.children()
        .iter()
        .find(|child| child.tag.name() == name)
        .and_then(|child| child.as_str())
}

/// The bytes of a Body's Data, sent as text or as opaque bytes.
fn data(body: &Element) -> &[u8] {
    match &body
        .children()
        .iter()
        .find(|c| c.tag.name() == "Data")
        .expect("Data")
        .content
    {
        Content::Text(text) => text.as_bytes(),
        Content::Opaque(bytes) => bytes,
        other => panic!("Data holds {other:?}"),
    }
}
