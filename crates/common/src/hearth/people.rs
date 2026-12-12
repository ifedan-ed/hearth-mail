/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! "Who matches what was typed?", asked of Hearth for mail programs that
//! look addresses up as one types: ActiveSync's ResolveRecipients, its GAL
//! Search and Find (Outlook, iPhone Mail and Android's Exchange clients).
//! Hearth answers from its people search, the same suggestions its own
//! composer gives: the directory's members, the person's contacts and
//! their Other contacts, never the person's own addresses.
//!
//! The contract (Hearth's internal/mailchannel, `GET /internal/mail/people`):
//! `?account=<mailbox address>&q=<typed>&limit=<n>` with the channel's
//! bearer key, answered `{"people": [{"name", "email", "kind", "photo"}]}`,
//! best match first; a mailbox Hearth knows no owner of gets
//! `{"people": []}`. Hearth bounds `limit` to [`MAX_PEOPLE`].
//!
//! Nothing is cached: every keystroke asks something new, and an answer
//! of Hearth's is an indexed read or two. Each request waits at most
//! [`TIMEOUT`], a little over Hearth's own two seconds for this answer,
//! so Hearth's refusal arrives before this side gives up. A failure is
//! `Err` with the reason; the caller answers from this server's own
//! directory then (activesync's search.rs).

use super::HearthChannel;
use std::time::Duration;

/// The most one request waits: Hearth gives this answer two seconds.
pub const TIMEOUT: Duration = Duration::from_millis(2500);
/// The most people Hearth gives in one answer.
pub const MAX_PEOPLE: usize = 100;

/// One person Hearth suggests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HearthPerson {
    /// The name to show; the address when Hearth has none.
    pub name: String,
    /// The address, as Hearth folds it (A to Z lower-cased).
    pub email: String,
}

impl HearthChannel {
    /// The people Hearth suggests to the owner of mailbox `account` (its
    /// own first address, never an alias) for `typed`, at most `limit`,
    /// best first. `Err` when Hearth didn't give a clear answer.
    pub async fn people(
        &self,
        account: &str,
        typed: &str,
        limit: usize,
    ) -> Result<Vec<HearthPerson>, String> {
        #[derive(serde::Deserialize)]
        struct People {
            people: Vec<Person>,
        }
        #[derive(serde::Deserialize)]
        struct Person {
            #[serde(default)]
            name: String,
            email: String,
        }
        let limit = limit.clamp(1, MAX_PEOPLE).to_string();
        let answer = self
            .get(
                "people",
                &[("account", account), ("q", typed), ("limit", &limit)],
                TIMEOUT,
            )
            .await?;
        if answer.status != 200 {
            return Err(format!("status {}", answer.status));
        }
        Ok(answer
            .json::<People>()?
            .people
            .into_iter()
            .filter(|person| !person.email.trim().is_empty())
            .map(|person| HearthPerson {
                name: if person.name.trim().is_empty() {
                    person.email.clone()
                } else {
                    person.name
                },
                email: person.email,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hearth::testing::{KEY, Reply, StandIn, channel};

    #[tokio::test]
    async fn asks_hearth_with_the_key_and_reads_the_people() {
        let hearth = StandIn::start(|request| {
            if request.contains("account=ann%40example.com") && request.contains("q=car") {
                Reply::ok(
                    r#"{"people":[{"name":"Carol Clark","email":"carol@example.org","kind":"person","photo":""},
                    {"name":"","email":"cara@example.net","kind":"other","photo":""},
                    {"name":"No address","email":"","kind":"contact","photo":""}]}"#,
                )
            } else {
                Reply::ok(r#"{"people":[]}"#)
            }
        })
        .await;
        let channel = hearth.channel();
        let people = channel.people("ann@example.com", "car", 20).await.unwrap();
        assert_eq!(
            people,
            vec![
                HearthPerson {
                    name: "Carol Clark".into(),
                    email: "carol@example.org".into()
                },
                // No name: the address stands for it.
                HearthPerson {
                    name: "cara@example.net".into(),
                    email: "cara@example.net".into()
                },
            ]
        );
        // The contract's request: a GET on the endpoint, the account, the
        // words and the limit in the query, the bearer key
        assert_eq!(
            hearth.last_request_line(),
            "GET /internal/mail/people?account=ann%40example.com&q=car&limit=20 HTTP/1.1"
        );
        assert!(
            hearth.requests.lock().unwrap()[0]
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&format!("authorization: Bearer {KEY}")))
        );
        // Nobody: an answer too, not a failure
        assert_eq!(
            channel.people("joe@example.com", "car", 500).await.unwrap(),
            vec![]
        );
        // The limit is Hearth's bound at most
        assert!(hearth.last_request_line().contains("&limit=100 "));
    }

    #[tokio::test]
    async fn every_failure_is_an_error() {
        // A wrong key: Hearth answers 401
        let hearth = StandIn::start(|_| Reply::ok(r#"{"people":[]}"#)).await;
        assert!(
            channel(&hearth.base, "a-wrong-key-0123456789abcdef0123456789")
                .people("ann@example.com", "car", 20)
                .await
                .is_err()
        );
        // A garbled answer, another shape, an error status
        for reply in [
            Reply::ok("not json"),
            Reply::ok(r#"{"known":[]}"#),
            Reply::status("500 Internal Server Error", r#"{"error":"internal"}"#),
            Reply::status("400 Bad Request", r#"{"error":"bad_request"}"#),
        ] {
            let hearth = StandIn::start(move |_| reply.clone()).await;
            assert!(
                hearth
                    .channel()
                    .people("ann@example.com", "car", 20)
                    .await
                    .is_err()
            );
        }
        // Nobody listening
        assert!(
            channel("http://127.0.0.1:9", KEY)
                .people("ann@example.com", "car", 20)
                .await
                .is_err()
        );
        // Too slow: given up after TIMEOUT
        let hearth = StandIn::start(|_| {
            Reply::ok(r#"{"people":[]}"#).after(Duration::from_secs(10))
        })
        .await;
        let started = std::time::Instant::now();
        assert!(
            hearth
                .channel()
                .people("ann@example.com", "car", 20)
                .await
                .is_err()
        );
        assert!(started.elapsed() < TIMEOUT * 2, "{:?}", started.elapsed());
    }
}
