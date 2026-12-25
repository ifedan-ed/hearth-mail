/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use std::{collections::HashMap, time::Instant};

use common::{network::SessionStream, storage::index::ObjectIndexBuilder};
use email::{
    mailbox::INBOX_ID,
    message::{delete::EmailDeletion, metadata::MessageData},
};
use registry::schema::enums::Permission;
use store::{roaring::RoaringBitmap, write::BatchBuilder};
use trc::AddContext;
use types::collection::{Collection, VanishedCollection};

use crate::{Session, State, protocol::response::Response};

impl<T: SessionStream> Session<T> {
    pub async fn handle_dele(&mut self, msgs: Vec<u32>) -> trc::Result<()> {
        // Validate access
        self.state
            .access_token()
            .enforce_permission(Permission::Pop3Dele)?;

        let op_start = Instant::now();
        let mailbox = self.state.mailbox_mut();
        let mut response = Vec::new();

        for msg in &msgs {
            if let Some(message) = mailbox.message_mut_any(*msg) {
                if !message.deleted {
                    response.extend_from_slice(format!("+OK message {msg} deleted\r\n").as_bytes());
                    message.deleted = true;
                } else {
                    response.extend_from_slice(
                        format!("-ERR message {msg} already deleted\r\n").as_bytes(),
                    );
                }
            } else {
                response.extend_from_slice("-ERR no such message\r\n".as_bytes());
            }
        }

        trc::event!(
            Pop3(trc::Pop3Event::Delete),
            SpanId = self.session_id,
            Total = msgs.len(),
            Elapsed = op_start.elapsed()
        );

        self.write_bytes(response).await
    }

    pub async fn handle_rset(&mut self) -> trc::Result<()> {
        let op_start = Instant::now();
        let mut count = 0;
        let mailbox = self.state.mailbox_mut();
        for message in &mut mailbox.messages {
            if message.deleted {
                count += 1;
                message.deleted = false;
            }
        }

        trc::event!(
            Pop3(trc::Pop3Event::Reset),
            SpanId = self.session_id,
            Total = count as u64,
            Elapsed = op_start.elapsed()
        );

        self.write_ok(format!("{count} messages undeleted")).await
    }

    pub async fn handle_quit(&mut self) -> trc::Result<()> {
        let op_start = Instant::now();
        let mut deleted_docs = Vec::new();

        if let State::Authenticated { mailbox, .. } = &self.state {
            let mut deleted = RoaringBitmap::new();
            let mut uids = HashMap::new();
            for message in &mailbox.messages {
                if message.deleted {
                    deleted.insert(message.id);
                    uids.insert(message.id, message.uid);
                    deleted_docs.push(trc::Value::from(message.id));
                }
            }

            if !deleted.is_empty() {
                let num_deleted = deleted.len();
                let mut batch = BatchBuilder::new();

                // Hearth Mail: a POP3 program sees and deletes the inbox
                // only. A message filed elsewhere since the session began
                // stays where it is, and one that is in another folder too
                // only leaves the inbox; both were deleted outright before
                batch
                    .with_account_id(mailbox.account_id)
                    .with_collection(Collection::Email);
                let mut inbox_only = RoaringBitmap::new();
                self.server
                    .archives(
                        mailbox.account_id,
                        Collection::Email,
                        &deleted,
                        |document_id, data_| {
                            let data = data_
                                .to_unarchived::<MessageData>()
                                .caused_by(trc::location!())?;
                            let Some(uid) = data
                                .inner
                                .message_uid(INBOX_ID)
                                .filter(|uid| uids.get(&document_id) == Some(uid))
                            else {
                                return Ok(true);
                            };
                            if data.inner.mailboxes.len() == 1 {
                                inbox_only.insert(document_id);
                            } else {
                                let mut new_data = data.inner.to_builder();
                                new_data.remove_mailbox(INBOX_ID);
                                batch.with_document(document_id);
                                batch.log_vanished_item(VanishedCollection::Email, (INBOX_ID, uid));
                                batch
                                    .custom(
                                        ObjectIndexBuilder::new()
                                            .with_current(data)
                                            .with_changes(new_data.seal()),
                                    )
                                    .caused_by(trc::location!())?
                                    .commit_point();
                            }

                            Ok(true)
                        },
                    )
                    .await
                    .caused_by(trc::location!())?;

                let not_deleted = self
                    .server
                    .emails_delete(
                        mailbox.account_id,
                        self.state.access_token().tenant_id(),
                        &mut batch,
                        inbox_only,
                    )
                    .await
                    .caused_by(trc::location!())?;

                if !batch.is_empty() {
                    self.server
                        .commit_batch(batch)
                        .await
                        .caused_by(trc::location!())?;
                    self.server.notify_task_queue();
                }
                if not_deleted.is_empty() {
                    self.write_ok(format!(
                        concat!(
                            types::brand!(),
                            " POP3 bids you farewell ({} messages deleted)."
                        ),
                        num_deleted
                    ))
                    .await?;
                } else {
                    self.write_bytes(
                        Response::Err::<u32>("Some messages could not be deleted".into())
                            .serialize(),
                    )
                    .await?;
                }
            } else {
                self.write_ok(concat!(
                    types::brand!(),
                    " POP3 bids you farewell (no messages deleted)."
                ))
                .await?;
            }
        } else {
            self.write_ok(concat!(types::brand!(), " POP3 bids you farewell."))
                .await?;
        }

        trc::event!(
            Pop3(trc::Pop3Event::Quit),
            SpanId = self.session_id,
            DocumentId = deleted_docs,
            Elapsed = op_start.elapsed()
        );

        Ok(())
    }
}
