/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Email/import of a message the server already holds: one that was
//! delivered (Hearth imports it again when its snooze ends) and one attached
//! to another message.

use crate::utils::{account::Account, server::TestServer, smtp::SmtpConnection};
use email::{
    cache::{MessageCacheFetch, email::MessageCacheAccess},
    mailbox::INBOX_ID,
    message::metadata::MessageMetadata,
};
use serde_json::{Value, json};
use std::str::FromStr;
use store::{
    Serialize, ValueKey,
    write::{AlignedBytes, Archive, Archiver, BatchBuilder},
};
use types::{collection::Collection, field::EmailField, id::Id};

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

    repair(test, account, &id).await;

    test.destroy_all_mailboxes(account).await;
    test.assert_is_empty().await;
}

/// The one-time repair of messages imported before the stored bytes were
/// compared: the delivered message is given the record such an import made.
async fn repair(test: &TestServer, account: &Account, id: &str) {
    use services::hearth_mail_import_repair::{Outcome, repair};

    let server = &test.server;
    let sound = read(account, id).await;
    assert_eq!(repair(server).await.unwrap(), Outcome::default());

    let account_id = account.id().document_id();
    let document_id = Id::from_str(id).unwrap().document_id();
    let metadata = server
        .store()
        .get_value::<Archive<AlignedBytes>>(ValueKey::property(
            account_id,
            Collection::Email,
            document_id,
            EmailField::Metadata,
        ))
        .await
        .unwrap()
        .unwrap();
    let mut metadata = metadata.deserialize::<MessageMetadata>().unwrap();
    assert_ne!(metadata.blob_body_offset, metadata.root_part().offset_body);
    metadata.blob_body_offset = metadata.root_part().offset_body;
    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(account_id)
        .with_collection(Collection::Email)
        .with_document(document_id)
        .set(
            EmailField::Metadata,
            Archiver::new(metadata).serialize().unwrap(),
        );
    server.store().write(batch.build_all()).await.unwrap();
    let damaged = read(account, id).await;
    assert!(!text(&damaged).starts_with("This is the text"), "{damaged}");
    let uids = || async {
        server
            .get_cached_messages(account_id)
            .await
            .unwrap()
            .email_by_id(&document_id)
            .unwrap()
            .mailboxes
            .iter()
            .map(|m| (m.mailbox_id, m.uid))
            .collect::<Vec<_>>()
    };
    let old_uids = uids().await;

    assert_eq!(
        repair(server).await.unwrap(),
        Outcome {
            damaged: 1,
            repaired: 1,
            unclear: 0
        }
    );
    let repaired = read(account, id).await;
    assert_eq!(text(&repaired), text(&sound));
    assert_eq!(
        download(account, &repaired["attachments"][0]).await,
        "The notes of the meeting, whole."
    );
    // A new UID, so an IMAP program fetches it again
    let new_uids = uids().await;
    assert_eq!(new_uids.len(), old_uids.len());
    assert!(
        new_uids
            .iter()
            .zip(&old_uids)
            .all(|(new, old)| new.0 == old.0 && new.1 > old.1)
    );
    assert_eq!(repair(server).await.unwrap(), Outcome::default());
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
