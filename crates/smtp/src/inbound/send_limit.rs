/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail: the daily sending limit at DATA. The count and the rule are
//! common::auth::send_limit; this is where a submitted message meets them.
//!
//! It runs for every message a signed-in account submits: SMTP submission
//! and JMAP EmailSubmission both end in `Session::queue_message`, so one
//! check covers both. Mail arriving from other servers is never counted.
//! It runs last, after every check that can still refuse the message, so
//! a refused message is never counted; when queueing itself then fails,
//! the recipients are given back.

use crate::core::Session;
use common::{
    auth::send_limit::{SendAllowance, SendReservation},
    network::SessionStream,
};
use std::borrow::Cow;
use trc::SmtpEvent;

/// Why a message was not counted: the reply that refuses it, and the
/// limit when it was the limit (not a store failure), for JMAP to report.
pub(crate) struct SendRefusal {
    pub reply: Cow<'static, [u8]>,
    pub limit: Option<u32>,
}

impl<T: SessionStream> Session<T> {
    /// Counts the `recipients` the signed-in account named for this
    /// message. `Ok(None)` for a session nobody signed in to. Takes the
    /// session shared: DATA holds borrows of the settings across it.
    pub(crate) async fn reserve_daily_recipients(
        &self,
        recipients: usize,
    ) -> Result<Option<SendReservation>, SendRefusal> {
        let Some(account) = self
            .data
            .authenticated_as
            .as_ref()
            .map(|a| a.account.clone())
        else {
            return Ok(None);
        };
        let recipients = u32::try_from(recipients).unwrap_or(u32::MAX);
        match self
            .server
            .reserve_daily_recipients(&account, recipients)
            .await
        {
            Ok(SendAllowance::Counted(reservation)) => Ok(Some(reservation)),
            Ok(SendAllowance::Refused { limit }) => {
                trc::event!(
                    Smtp(SmtpEvent::DailySendLimit),
                    SpanId = self.data.session_id,
                    AccountId = account.id,
                    Limit = limit,
                    Total = recipients,
                );
                Err(SendRefusal {
                    reply: daily_limit_reply(limit).into_bytes().into(),
                    limit: Some(limit),
                })
            }
            Err(err) => {
                trc::error!(
                    err.span_id(self.data.session_id)
                        .details("Failed to count recipients against the daily sending limit")
                );
                Err(SendRefusal {
                    reply: (&b"451 4.3.0 Unable to accept message at this time.\r\n"[..]).into(),
                    limit: None,
                })
            }
        }
    }

    /// Gives back recipients counted for a message that then wasn't
    /// accepted.
    pub(crate) async fn release_daily_recipients(&self, reservation: Option<SendReservation>) {
        if let Some(reservation) = reservation
            && let Err(err) = self.server.release_daily_recipients(reservation).await
        {
            trc::error!(
                err.span_id(self.data.session_id)
                    .details("Failed to give back recipients of a message not accepted")
            );
        }
    }
}

/// The refusal, worded as Gmail words its own, with the limit in it.
pub fn daily_limit_reply(limit: u32) -> String {
    format!("550 5.4.5 Daily sending limit reached ({limit} recipients a day); try again later\r\n")
}

/// The same refusal for a JMAP client, without the SMTP code.
pub fn daily_limit_description(limit: u32) -> String {
    format!("Daily sending limit reached ({limit} recipients a day); try again later")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_is_the_owners_wording() {
        assert_eq!(
            daily_limit_reply(500),
            "550 5.4.5 Daily sending limit reached (500 recipients a day); try again later\r\n"
        );
        assert_eq!(
            daily_limit_description(500),
            "Daily sending limit reached (500 recipients a day); try again later"
        );
    }
}
