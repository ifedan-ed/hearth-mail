/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Repairs, once, the messages that came back from snooze damaged
//! (docs/progress.md, 2026-12-25).
//!
//! Hearth ends a snooze by importing the message again. Until this version
//! Email/import kept the stored bytes of a delivered message but worked out
//! where its text starts with the headers added on delivery (Delivered-To,
//! X-Spam-Status) counted in, which the stored bytes don't have. So the copy
//! was read from about 50 characters into its text, and its attachments
//! were cut. Nothing was lost: one number, `blob_body_offset`, is wrong.
//!
//! A message is repaired only when all of this holds, so nothing else is
//! ever touched:
//!
//! - its record says no headers were added (as an import's does), and yet
//!   its headers begin with one this server adds;
//! - the stored bytes don't begin with those headers, but the headers end
//!   with exactly the stored bytes' own;
//! - a fresh parse of the added headers and the stored bytes together puts
//!   every part where the record has it.
//!
//! All accounts are looked through first and the count is logged; then each
//! message is corrected, in one asserted write, so a message changed
//! meanwhile is left for the next start. The message gets a new UID in each
//! of its folders, because an IMAP program keeps what it fetched under the
//! old one, and is indexed for search again. A note in the store says the
//! step has run; without damage that is all it writes.

use common::{BuildServer, Inner, Server, storage::index::ObjectIndexBuilder};
use email::message::{
    ingest::EmailIngest,
    metadata::{MessageData, MessageMetadata, build_metadata_contents},
};
use mail_parser::MessageParser;
use registry::schema::{
    enums::IndexDocumentType,
    prelude::ObjectType,
    structs::{Task, TaskIndexDocument, TaskStatus},
};
use std::{sync::Arc, time::Duration};
use store::{
    Deserialize, IterateParams, SUBSPACE_HEARTH_MAIL, Serialize, U32_LEN, ValueKey,
    registry::RegistryQuery,
    roaring::RoaringBitmap,
    write::{
        AlignedBytes, AnyClass, Archive, Archiver, BatchBuilder, ValueClass,
        key::DeserializeBigEndian,
    },
};
use trc::AddContext;
use types::{
    blob_hash::BlobHash,
    collection::{Collection, VanishedCollection},
    field::EmailField,
};

/// Set once the step has run on a store (`B`, beside the other one-time
/// steps of common::manager::shipped_limits).
const DONE_KEY: &[u8] = b"Bi";
/// How long after the start it runs: sign-ins and deliveries go first.
const START_DELAY: Duration = Duration::from_secs(60);

/// What was found and done.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Messages whose text is read from the wrong place.
    pub damaged: usize,
    /// How many of them were corrected.
    pub repaired: usize,
    /// Messages that look like it but whose stored bytes don't fit their
    /// record; left as they are and logged.
    pub unclear: usize,
}

/// A message as its record has it, to be compared with its stored bytes.
struct Candidate {
    account_id: u32,
    document_id: u32,
    blob_hash: BlobHash,
    raw_headers: Vec<u8>,
}

enum Finding {
    Sound,
    /// The text starts here in the stored bytes.
    Damaged(u32),
    Unclear,
}

pub fn spawn_import_repair(inner: Arc<Inner>) {
    tokio::spawn(async move {
        tokio::time::sleep(START_DELAY).await;
        let server = inner.build_server();
        if let Err(err) = run_once(&server).await {
            // The note isn't written: the next start tries again
            trc::error!(err.details("Failed to look for messages damaged by a snooze"));
        }
    });
}

async fn run_once(server: &Server) -> trc::Result<()> {
    let note = ValueClass::Any(AnyClass {
        subspace: SUBSPACE_HEARTH_MAIL,
        key: DONE_KEY.to_vec(),
    });
    if server
        .store()
        .get_value::<String>(ValueKey::from(note.clone()))
        .await
        .caused_by(trc::location!())?
        .is_some()
    {
        return Ok(());
    }
    let outcome = repair(server).await?;
    if outcome.repaired == outcome.damaged {
        let mut batch = BatchBuilder::new();
        batch.set(note, b"done".to_vec());
        server
            .store()
            .write(batch.build_all())
            .await
            .caused_by(trc::location!())?;
    }
    Ok(())
}

/// Counts the damaged messages of every account, then corrects them.
pub async fn repair(server: &Server) -> trc::Result<Outcome> {
    let mut outcome = Outcome::default();
    let mut damaged = Vec::new();
    let accounts = server
        .registry()
        .query::<RoaringBitmap>(RegistryQuery::new(ObjectType::Account))
        .await
        .caused_by(trc::location!())?;
    for account_id in accounts {
        for candidate in candidates(server, account_id).await? {
            match compare(server, &candidate).await? {
                Finding::Sound => {}
                Finding::Damaged(body_offset) => damaged.push((candidate, body_offset)),
                Finding::Unclear => {
                    outcome.unclear += 1;
                    trc::event!(
                        Store(trc::StoreEvent::UnexpectedError),
                        AccountId = candidate.account_id,
                        DocumentId = candidate.document_id,
                        Details = "A message's stored bytes don't fit its record; left as it is",
                    );
                }
            }
        }
    }
    outcome.damaged = damaged.len();
    report("Messages damaged by a snooze, found", outcome.damaged);

    for (candidate, body_offset) in damaged {
        match correct(server, &candidate, body_offset).await {
            Ok(true) => outcome.repaired += 1,
            // Deleted meanwhile: nothing left to correct
            Ok(false) => outcome.damaged -= 1,
            Err(err) => {
                trc::error!(
                    err.account_id(candidate.account_id)
                        .document_id(candidate.document_id)
                        .details("Failed to repair a message damaged by a snooze")
                );
            }
        }
    }
    if outcome.damaged > 0 {
        report("Messages damaged by a snooze, repaired", outcome.repaired);
        server.notify_task_queue();
    }
    Ok(outcome)
}

fn report(what: &'static str, total: usize) {
    trc::event!(
        Server(trc::ServerEvent::Startup),
        Details = what,
        Total = total,
    );
}

/// Whether raw headers begin with one this server adds on delivery.
fn begins_with_added_header(raw_headers: &[u8]) -> bool {
    [&b"Delivered-To: "[..], b"X-Spam-Status: "]
        .iter()
        .any(|header| raw_headers.starts_with(header))
}

/// The account's messages whose records say no headers were added and yet
/// begin with one that is.
async fn candidates(server: &Server, account_id: u32) -> trc::Result<Vec<Candidate>> {
    let key = |document_id| ValueKey {
        account_id,
        collection: Collection::Email.into(),
        document_id,
        class: ValueClass::Property(EmailField::Metadata.into()),
    };
    let mut found = Vec::new();
    server
        .store()
        .iterate(IterateParams::new(key(0), key(u32::MAX)), |key, value| {
            let document_id = key.deserialize_be_u32(key.len() - U32_LEN)?;
            let archive = <Archive<AlignedBytes> as Deserialize>::deserialize(value)?;
            let metadata = archive.unarchive::<MessageMetadata>()?;
            if metadata.root_part().offset_body == metadata.blob_body_offset
                && begins_with_added_header(&metadata.raw_headers)
            {
                found.push(Candidate {
                    account_id,
                    document_id,
                    blob_hash: BlobHash::from(&metadata.blob_hash),
                    raw_headers: metadata.raw_headers.to_vec(),
                });
            }
            Ok(true)
        })
        .await
        .add_context(|err| err.account_id(account_id).caused_by(trc::location!()))?;
    Ok(found)
}

/// Compares a candidate's record with its stored bytes.
async fn compare(server: &Server, candidate: &Candidate) -> trc::Result<Finding> {
    let Some(blob) = server
        .blob_store()
        .get_blob(candidate.blob_hash.as_slice(), 0..usize::MAX)
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(Finding::Unclear);
    };
    // The headers are the stored message's own, as in mail moved here from
    // another server
    if blob.starts_with(&candidate.raw_headers) {
        return Ok(Finding::Sound);
    }
    let Some(body_offset) = own_body_offset(&candidate.raw_headers, &blob) else {
        return Ok(Finding::Unclear);
    };

    // Where a fresh parse of the same bytes puts every part
    let added = candidate.raw_headers.len() - body_offset;
    let mut raw = Vec::with_capacity(added + blob.len());
    raw.extend_from_slice(&candidate.raw_headers[..added]);
    raw.extend_from_slice(&blob);
    let Some(fresh) = MessageParser::new()
        .parse(&raw)
        .map(build_metadata_contents)
    else {
        return Ok(Finding::Unclear);
    };
    let Some(metadata) = metadata_of(server, candidate).await? else {
        return Ok(Finding::Sound);
    };
    let stored = metadata
        .deserialize::<MessageMetadata>()
        .caused_by(trc::location!())?;
    let is_same = fresh.len() == stored.contents.len()
        && fresh.iter().zip(stored.contents.iter()).all(|(a, b)| {
            a.parts.len() == b.parts.len()
                && a.parts.iter().zip(b.parts.iter()).all(|(a, b)| {
                    (a.offset_header, a.offset_body, a.offset_end)
                        == (b.offset_header, b.offset_body, b.offset_end)
                })
        });
    Ok(if is_same {
        Finding::Damaged(body_offset as u32)
    } else {
        Finding::Unclear
    })
}

/// Where the body starts in the stored bytes, when `raw_headers` are the
/// stored message's own headers with others before them.
fn own_body_offset(raw_headers: &[u8], blob: &[u8]) -> Option<usize> {
    // Header parsing alone doesn't say where the body starts: it is after the
    // empty line that follows the last header
    let headers_end = MessageParser::new()
        .parse_headers(blob)?
        .headers()
        .iter()
        .map(|header| header.offset_end as usize)
        .max()?;
    let rest = blob.get(headers_end..)?;
    let blank = rest.iter().position(|b| *b == b'\n')?;
    if !rest[..blank].iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    let body_offset = headers_end + blank + 1;
    (body_offset > 0
        && body_offset < raw_headers.len()
        && raw_headers.ends_with(blob.get(..body_offset)?))
    .then_some(body_offset)
}

async fn metadata_of(
    server: &Server,
    candidate: &Candidate,
) -> trc::Result<Option<Archive<AlignedBytes>>> {
    server
        .store()
        .get_value::<Archive<AlignedBytes>>(ValueKey::property(
            candidate.account_id,
            Collection::Email,
            candidate.document_id,
            EmailField::Metadata,
        ))
        .await
        .caused_by(trc::location!())
}

/// Corrects one message. False when it is gone.
async fn correct(server: &Server, candidate: &Candidate, body_offset: u32) -> trc::Result<bool> {
    let (account_id, document_id) = (candidate.account_id, candidate.document_id);
    let Some(archive) = metadata_of(server, candidate).await? else {
        return Ok(false);
    };
    let mut metadata = archive
        .deserialize::<MessageMetadata>()
        .caused_by(trc::location!())?;
    metadata.blob_body_offset = body_offset;

    let Some(data) = server
        .store()
        .get_value::<Archive<AlignedBytes>>(ValueKey::archive(
            account_id,
            Collection::Email,
            document_id,
        ))
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(false);
    };
    let data = data
        .to_unarchived::<MessageData>()
        .caused_by(trc::location!())?;
    let mut new_data = data.inner.to_builder();
    let uids = server
        .assign_email_ids(
            account_id,
            new_data
                .mailboxes
                .iter()
                .map(|m| m.mailbox_id)
                .collect::<Vec<_>>(),
            false,
        )
        .await
        .caused_by(trc::location!())?;
    let mut old_uids = Vec::with_capacity(new_data.mailboxes.len());
    for (mailbox, uid) in new_data.mailboxes.iter_mut().zip(uids) {
        old_uids.push((mailbox.mailbox_id, mailbox.uid));
        mailbox.uid = uid;
    }

    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(account_id)
        .with_collection(Collection::Email)
        .with_document(document_id)
        .assert_value(EmailField::Metadata, &archive)
        .set(
            EmailField::Metadata,
            Archiver::new(metadata)
                .serialize()
                .caused_by(trc::location!())?,
        )
        .custom(
            ObjectIndexBuilder::new()
                .with_current(data)
                .with_changes(new_data.seal()),
        )
        .caused_by(trc::location!())?
        .schedule_task(Task::IndexDocument(TaskIndexDocument {
            account_id: account_id.into(),
            document_id: document_id.into(),
            document_type: IndexDocumentType::Email,
            status: TaskStatus::now(),
        }));
    for old_uid in old_uids {
        batch.log_vanished_item(VanishedCollection::Email, old_uid);
    }
    server
        .commit_batch(batch)
        .await
        .caused_by(trc::location!())
        .map(|_| true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_added_headers_before_the_messages_own_are_found() {
        let blob = b"From: a@b.c\r\nSubject: Hi\r\n\r\nBody";
        let headers = b"From: a@b.c\r\nSubject: Hi\r\n\r\n";
        let added = [&b"Delivered-To: x@y.z\r\n"[..], headers].concat();
        assert!(begins_with_added_header(&added));
        assert_eq!(own_body_offset(&added, blob), Some(headers.len()));

        // The message's own headers alone, and another message's
        assert!(!begins_with_added_header(headers));
        assert_eq!(own_body_offset(headers, blob), None);
        assert_eq!(
            own_body_offset(&added, b"From: other@b.c\r\nSubject: Hi\r\n\r\nBody"),
            None
        );
    }
}
