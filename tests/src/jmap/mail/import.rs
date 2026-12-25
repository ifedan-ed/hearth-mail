/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Email/import of a message the server already holds: one that was
//! delivered (Hearth imports it again when its snooze ends) and one attached
//! to another message.

use crate::utils::{account::Account, server::TestServer, smtp::SmtpConnection};
use email::mailbox::INBOX_ID;
use serde_json::{Value, json};
use types::id::Id;

const INNER: &str = concat!(
    "From: carol@remote.org\r\n",
    "To: bill@remote.org\r\n",
    "Subject: Inner\r\n",
    "\r\n",
    "This is the text of the attached message, from its first word to its last.",
);

pub async fn test(test: &TestServer) {
    println!("Running Email Import tests...");
    let account = test.account("jdoe@example.com");

    let mut lmtp = SmtpConnection::connect().await;
    lmtp.ingest(
        "bill@remote.org",
        &["jdoe@example.com"],
        &format!(
            concat!(
                "From: bill@remote.org\r\n",
                "To: jdoe@example.com\r\n",
                "Subject: Outer\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/mixed; boundary=\"b\"\r\n",
                "\r\n",
                "--b\r\n",
                "Content-Type: text/plain\r\n",
                "\r\n",
                "This is the text of the delivered message, from its first word to its last.\r\n",
                "--b\r\n",
                "Content-Type: application/x-notes; name=\"notes.bin\"\r\n",
                "Content-Disposition: attachment; filename=\"notes.bin\"\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "VGhlIG5vdGVzIG9mIHRoZSBtZWV0aW5nLCB3aG9sZS4=\r\n",
                "--b\r\n",
                "Content-Type: message/rfc822\r\n",
                "Content-Disposition: attachment; filename=\"inner.eml\"\r\n",
                "\r\n",
                "{}",
                "\r\n--b--\r\n",
            ),
            INNER
        ),
    )
    .await;

    let mut id = None;
    for _ in 0..30 {
        let query = account
            .jmap_method_calls(json!([[
                "Email/query",
                {"accountId": account.id_string()},
                "q"
            ]]))
            .await;
        id = query.method_response()["ids"][0]
            .as_str()
            .map(str::to_string);
        if id.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let id = id.expect("the message was not delivered");
    let delivered = read(account, &id).await;
    assert!(
        text(&delivered).starts_with("This is the text of the delivered message"),
        "{delivered}"
    );
    let raw = download(account, &delivered).await;
    assert!(raw.contains("Delivered-To: "), "{raw}");

    // The delivered message: the copy reads as the original does
    let copy_id = import(account, &delivered).await;
    let copy = read(account, &copy_id).await;
    assert_eq!(text(&copy), text(&delivered));
    assert_eq!(download(account, &copy).await, raw);
    let attachments = delivered["attachments"].as_array().unwrap();
    assert_eq!(attachments.len(), 2, "{delivered}");
    assert_eq!(
        download(account, &attachments[0]).await,
        "The notes of the meeting, whole."
    );
    for (n, attachment) in attachments.iter().enumerate() {
        assert_eq!(
            download(account, &copy["attachments"][n]).await,
            download(account, attachment).await,
        );
    }

    // The message attached to it
    let inner_id = import(account, &attachments[1]).await;
    let inner = read(account, &inner_id).await;
    assert_eq!(inner["subject"], "Inner");
    assert!(
        text(&inner).starts_with("This is the text of the attached message"),
        "{inner}"
    );
    assert_eq!(download(account, &inner).await.trim_end(), INNER);

    test.destroy_all_mailboxes(account).await;
    test.assert_is_empty().await;
}

/// Imports the blob of a message or a part into the Inbox; the new id.
async fn import(account: &Account, from: &Value) -> String {
    let mut mailbox_ids = serde_json::Map::new();
    mailbox_ids.insert(Id::from(INBOX_ID).to_string(), true.into());
    let response = account
        .jmap_method_calls(json!([[
            "Email/import",
            {
                "accountId": account.id_string(),
                "emails": {"i0": {"blobId": from["blobId"], "mailboxIds": mailbox_ids}}
            },
            "i"
        ]]))
        .await;
    response.method_response()["created"]["i0"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("not imported: {:?}", response.method_response()))
        .to_string()
}

async fn read(account: &Account, id: &str) -> Value {
    account
        .jmap_method_calls(json!([[
            "Email/get",
            {
                "accountId": account.id_string(),
                "ids": [id],
                "properties": ["blobId", "subject", "textBody", "attachments", "bodyValues"],
                "fetchTextBodyValues": true
            },
            "g"
        ]]))
        .await
        .method_response()["list"][0]
        .clone()
}

/// The text of the message's first text part.
fn text(email: &Value) -> &str {
    let part_id = email["textBody"][0]["partId"].as_str().unwrap();
    email["bodyValues"][part_id]["value"].as_str().unwrap()
}

/// The blob of a message or a part, as text.
async fn download(account: &Account, of: &Value) -> String {
    let client = account.jmap_client().await;
    let blob_id = of["blobId"].as_str().unwrap();
    String::from_utf8(client.download(blob_id).await.unwrap()).unwrap()
}
