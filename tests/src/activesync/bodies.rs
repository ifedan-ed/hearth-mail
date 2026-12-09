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
use mail_parser::MessageParser;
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

/// An Exchange Online reply (tests/resources/activesync/outlook-clinic-reply.eml:
/// multipart/related around multipart/alternative, the HTML in UTF-8
/// quoted-printable with a signature table, a bold line, small print,
/// three quoted messages and two signature pictures by Content-ID),
/// listed by Sync as an iPhone lists a folder: a new device, key 0, then
/// key 1 with the body options. Each way a phone may ask comes back as
/// one readable body: MIME byte for byte, or the sender's one HTML
/// document with its pictures as inline attachments named by their
/// Content-ID.
///
/// With `HEARTH_MAIL_BODY_DUMP` set to a folder, each body is also written
/// there (`<name>.html`, `<name>.eml`) for a look in a browser engine.
pub async fn outlook_clinic_reply(test: &TestServer, account: &Account) {
    const MESSAGE: &[u8] = include_bytes!("../../resources/activesync/outlook-clinic-reply.eml");
    const LOGO: &str = "image001.png@01DB4A2E.5F3C1B20";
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
        .email_import(MESSAGE.to_vec(), [inbox.clone()], None::<Vec<&str>>, None)
        .await
        .expect("import");
    let id = email.id().expect("an id").to_string();
    // A new device's first listing reads the search index on RocksDB.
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
    let dump = std::env::var_os("HEARTH_MAIL_BODY_DUMP").map(std::path::PathBuf::from);
    // The message's ApplicationData as a new device lists the Inbox with
    // `options`.
    let list = |device: &'static str, options: &'static str, id: &str| {
        let (http, id) = (http.clone(), id.to_string());
        async move {
            let res = post(
                &http,
                login,
                device,
                "FolderSync",
                r#"<FolderSync xmlns="FolderHierarchy:"><SyncKey>0</SyncKey></FolderSync>"#,
            )
            .await;
            assert_eq!(res.status(), 200, "FolderSync");
            let folders = wbxml::decode(&res.bytes().await.expect("body")).expect("WBXML");
            let inbox = super::slots::inbox_id(&folders).expect("the Inbox");
            let res = post(
                &http,
                login,
                device,
                "Sync",
                &format!(
                    r#"<Sync xmlns="AirSync:"><Collections><Collection><SyncKey>0</SyncKey><CollectionId>{inbox}</CollectionId></Collection></Collections></Sync>"#
                ),
            )
            .await;
            assert_eq!(res.status(), 200, "Sync key 0");
            let res = post(
                &http,
                login,
                device,
                "Sync",
                &format!(
                    r#"<Sync xmlns="AirSync:" xmlns:airsyncbase="AirSyncBase:"><Collections><Collection><SyncKey>1</SyncKey><CollectionId>{inbox}</CollectionId><DeletesAsMoves>1</DeletesAsMoves><GetChanges>1</GetChanges><WindowSize>25</WindowSize><Options><FilterType>3</FilterType>{options}</Options></Collection></Collections></Sync>"#
                ),
            )
            .await;
            assert_eq!(res.status(), 200, "Sync key 1");
            let answer = wbxml::decode(&res.bytes().await.expect("body")).expect("WBXML");
            added(&answer, &id)
                .cloned()
                .expect("the message in the Sync")
        }
    };
    let save = |name: &str, extension: &str, bytes: &[u8]| {
        if let Some(dir) = &dump {
            std::fs::create_dir_all(dir).expect("dump folder");
            std::fs::write(dir.join(format!("{name}.{extension}")), bytes).expect("dump");
        }
    };

    // MIME, as the iPhone replay asks: the message as stored.
    let data = list(
        "ApplCLINIC1",
        "<airsyncbase:BodyPreference><airsyncbase:Type>4</airsyncbase:Type><airsyncbase:TruncationSize>500000</airsyncbase:TruncationSize></airsyncbase:BodyPreference><MIMESupport>2</MIMESupport>",
        &id,
    )
    .await;
    let body = find(&data, "Body").expect("Body");
    assert_eq!(field(body, "Type"), Some("4"));
    assert_eq!(field(body, "Truncated"), None);
    assert_eq!(self::data(body), MESSAGE);
    save("mime", "eml", self::data(body));

    // HTML: the sender's one document, whole, and the pictures as inline
    // attachments the document names by Content-ID.
    let data = list(
        "ApplCLINIC2",
        "<airsyncbase:BodyPreference><airsyncbase:Type>2</airsyncbase:Type><airsyncbase:TruncationSize>200000</airsyncbase:TruncationSize></airsyncbase:BodyPreference>",
        &id,
    )
    .await;
    let body = find(&data, "Body").expect("Body");
    assert_eq!(field(body, "Type"), Some("2"));
    assert_eq!(field(body, "Truncated"), None);
    let html = std::str::from_utf8(self::data(body)).expect("UTF-8");
    save("html", "html", html.as_bytes());
    for tag in ["<html", "<head>", "<body", "</body>", "</html>"] {
        assert_eq!(html.matches(tag).count(), 1, "{tag}");
    }
    assert!(
        html.starts_with("<!DOCTYPE html>\r\n<html xmlns:v="),
        "{}",
        &html[..80]
    );
    assert!(html.contains("we\u{2019}ll text a reminder"));
    assert!(html.contains(&format!("src=\"cid:{LOGO}\"")));
    assert!(html.contains("Small print: this e-mail"));
    assert_eq!(html.matches("Opening hours change").count(), 3);
    let inline: Vec<(Option<&str>, Option<&str>)> = find(&data, "Attachments")
        .map(|attachments| {
            attachments
                .children()
                .iter()
                .map(|attachment| {
                    (
                        field(attachment, "ContentId"),
                        field(attachment, "IsInline"),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        inline,
        [
            (Some(LOGO), Some("1")),
            (Some("image002.png@01DB4A2E.5F3C1B20"), Some("1"))
        ]
    );

    // Both kinds named, HTML first: the first the device lists applies.
    let data = list(
        "ApplCLINIC3",
        "<airsyncbase:BodyPreference><airsyncbase:Type>2</airsyncbase:Type><airsyncbase:TruncationSize>200000</airsyncbase:TruncationSize></airsyncbase:BodyPreference><airsyncbase:BodyPreference><airsyncbase:Type>4</airsyncbase:Type></airsyncbase:BodyPreference><MIMESupport>2</MIMESupport>",
        &id,
    )
    .await;
    let body = find(&data, "Body").expect("Body");
    assert_eq!(field(body, "Type"), Some("2"));
    assert_eq!(self::data(body), html.as_bytes());

    // A small limit, as a phone asks for a first look: a prefix whose
    // markup is closed, marked cut, with the full size.
    let data = list(
        "ApplCLINIC4",
        "<airsyncbase:BodyPreference><airsyncbase:Type>2</airsyncbase:Type><airsyncbase:TruncationSize>5120</airsyncbase:TruncationSize></airsyncbase:BodyPreference>",
        &id,
    )
    .await;
    let body = find(&data, "Body").expect("Body");
    assert_eq!(field(body, "Truncated"), Some("1"));
    assert_eq!(
        field(body, "EstimatedDataSize"),
        Some(html.len().to_string().as_str())
    );
    let cut = std::str::from_utf8(self::data(body)).expect("UTF-8");
    save("html-5120", "html", cut.as_bytes());
    assert!(cut.len() <= 5120 && html.starts_with(cut));
    assert_eq!(cut.matches("<!--").count(), cut.matches("-->").count());
    assert_eq!(
        cut.matches("<style").count(),
        cut.matches("</style").count()
    );

    client.email_destroy(&id).await.expect("removed");

    // A web-mail reply that quotes a newsletter
    // (tests/resources/activesync/owa-reply-quoted-notice.eml, made up):
    // no doctype, and the newsletter's `html, div {height:100%
    // !important}` among the reply's styles. The HTML goes with a doctype in front, so the phone lays it
    // out in standards mode, and with that one height commented out, for
    // a phone that shows it inside a quirks-mode page of its own;
    // otherwise it is the sender's document.
    const NOTICE: &[u8] = include_bytes!("../../resources/activesync/owa-reply-quoted-notice.eml");
    let email = client
        .email_import(NOTICE.to_vec(), [inbox.clone()], None::<Vec<&str>>, None)
        .await
        .expect("import");
    let id = email.id().expect("an id").to_string();
    test.wait_for_tasks_skip_not_due().await;
    let data = list(
        "ApplNOTICE1",
        "<airsyncbase:BodyPreference><airsyncbase:Type>2</airsyncbase:Type></airsyncbase:BodyPreference>",
        &id,
    )
    .await;
    let body = find(&data, "Body").expect("Body");
    assert_eq!(field(body, "Type"), Some("2"));
    assert_eq!(field(body, "Truncated"), None);
    let html = std::str::from_utf8(self::data(body)).expect("UTF-8");
    save("owa-notice", "html", html.as_bytes());
    let stored = MessageParser::default()
        .parse(NOTICE)
        .and_then(|message| message.body_html(0).map(|html| html.into_owned()))
        .expect("the HTML part");
    assert_eq!(
        html,
        format!(
            "<!DOCTYPE html>\r\n{}",
            // Line ends as JMAP's body values give them.
            stored
                .replace("\r\n", "\n")
                .replace("charset=Windows-1252", "charset=utf-8")
                .replace(
                    "html, div {height:100% !important;",
                    "html, div {/*height:100% !important*/;"
                )
        )
    );
    // The whole message as iPhone Mail fetches it (MIME, no limit): the
    // stored message but for its HTML part, repaired the same way, still
    // quoted-printable in Windows-1252.
    let data = list(
        "ApplNOTICE3",
        "<airsyncbase:BodyPreference><airsyncbase:Type>4</airsyncbase:Type></airsyncbase:BodyPreference><MIMESupport>2</MIMESupport>",
        &id,
    )
    .await;
    let body = find(&data, "Body").expect("Body");
    assert_eq!(field(body, "Type"), Some("4"));
    assert_eq!(field(body, "Truncated"), None);
    let mime = self::data(body).to_vec();
    save("owa-notice-mime", "eml", &mime);
    assert_ne!(mime, NOTICE);
    let parsed = MessageParser::default().parse(&mime).expect("parses");
    assert_eq!(
        parsed.body_html(0).expect("the HTML part"),
        format!(
            "<!DOCTYPE html>\r\n{}",
            stored.replace(
                "html, div {height:100% !important;",
                "html, div {/*height:100% !important*/;"
            )
        )
    );
    let original = MessageParser::default().parse(NOTICE).expect("parses");
    assert_eq!(parsed.body_text(0), original.body_text(0));
    let html_start = std::str::from_utf8(NOTICE)
        .expect("ASCII")
        .find("Content-Type: text/html")
        .expect("the HTML part");
    assert_eq!(&mime[..html_start], &NOTICE[..html_start]);
    assert!(
        std::str::from_utf8(&mime)
            .expect("ASCII")
            .contains("Content-Transfer-Encoding: quoted-printable\r\n\r\n<!DOCTYPE html>\r\n")
    );

    // The first look the phone asks for (its Inbox options): words only.
    let data = list(
        "ApplNOTICE2",
        "<airsyncbase:BodyPreference><airsyncbase:Type>1</airsyncbase:Type><airsyncbase:TruncationSize>500</airsyncbase:TruncationSize></airsyncbase:BodyPreference>",
        &id,
    )
    .await;
    let body = find(&data, "Body").expect("Body");
    assert_eq!(field(body, "Type"), Some("1"));
    assert!(
        std::str::from_utf8(self::data(body))
            .expect("UTF-8")
            .starts_with("Hi Sam,")
    );
    client.email_destroy(&id).await.expect("removed");
}

/// The `ApplicationData` of the Sync `Add` for `server_id`.
fn added<'a>(element: &'a Element, server_id: &str) -> Option<&'a Element> {
    if element.tag.name() == "Add" && field(element, "ServerId") == Some(server_id) {
        return element
            .children()
            .iter()
            .find(|child| child.tag.name() == "ApplicationData");
    }
    element
        .children()
        .iter()
        .find_map(|child| added(child, server_id))
}
