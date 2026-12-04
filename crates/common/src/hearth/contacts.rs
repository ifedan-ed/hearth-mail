/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! "Is this sender in the recipient's contacts?", asked of Hearth for the
//! spam filter's address-book override.
//!
//! The contract (docs/integration.md, section 1b):
//! `GET {INBUXA_HEARTH_URL}/internal/mail/contacts/known?account=<mailbox
//! address>&emails=<sender>` with the channel's bearer key, answered
//! `{"known": ["<address>", ...]}`: the addresses asked about that Hearth
//! finds in the person's contacts, their "Other contacts" or the
//! directory, lowercased.
//!
//! Delivery never waits on it for long and never fails because of it: one
//! request per (account, sender) at most every [`CACHE_TTL`], a
//! [`TIMEOUT`] on each, and any failure (timeout, refused, wrong key,
//! wrong status, bad body) counts as "not known", so the message is
//! scored as it would be without the lookup. A failure is logged once and
//! then held for the same [`CACHE_TTL`], so a Hearth that is down costs a
//! sender's mail one wait, not one per message.

use super::HearthChannel;
use std::time::Duration;
use utils::cache::CacheWithTtl;

/// How long one answer is reused, per account and sender.
pub const CACHE_TTL: Duration = Duration::from_secs(5 * 60);
/// The most a delivery waits for an answer.
pub const TIMEOUT: Duration = Duration::from_millis(300);
/// Room for about 16,000 cached answers.
const CACHE_WEIGHT: u64 = 2 * 1024 * 1024;

/// The answers kept, keyed by account id and lowercased sender (1 known,
/// 0 not).
pub(super) struct KnownCache(CacheWithTtl<String, u64>);

impl KnownCache {
    pub(super) fn new() -> Self {
        Self(CacheWithTtl::new(CACHE_WEIGHT, 128))
    }
}

impl HearthChannel {
    /// Whether `sender` is in the contacts of whoever owns the mailbox
    /// `account` (its own first address, never an alias). False whenever
    /// the answer isn't a clear yes, so mail is never held up or trusted
    /// by mistake.
    pub async fn is_known_contact(&self, account_id: u32, account: &str, sender: &str) -> bool {
        // Hearth compares addresses lowercased and answers them so
        let sender = sender.to_lowercase();
        let key = format!("{account_id}\0{sender}");
        if let Some(known) = self.contacts.0.get(&key) {
            return known == 1;
        }
        let known = match self.ask_known(account, &sender).await {
            Ok(known) => known,
            Err(reason) => {
                // An event of its own at warning level: the old lookup
                // reported failures as `spam.classify`, a debug event, so
                // at the default log level a dead lookup said nothing
                trc::event!(
                    Spam(trc::SpamEvent::ContactsLookupError),
                    Details = "Contacts lookup failed; scored without it",
                    Reason = reason,
                    Url = self.url().to_string(),
                );
                false
            }
        };
        self.contacts.0.insert(key, known as u64, CACHE_TTL);
        known
    }

    async fn ask_known(&self, account: &str, sender: &str) -> Result<bool, String> {
        #[derive(serde::Deserialize)]
        struct Known {
            known: Vec<String>,
        }
        let answer = self
            .get(
                "contacts/known",
                &[("account", account), ("emails", sender)],
                TIMEOUT,
            )
            .await?;
        if answer.status != 200 {
            return Err(format!("status {}", answer.status));
        }
        Ok(answer
            .json::<Known>()?
            .known
            .iter()
            .any(|address| address.eq_ignore_ascii_case(sender)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hearth::testing::{KEY, Reply, StandIn, channel};

    #[tokio::test]
    async fn asks_hearth_with_the_key_and_reads_the_known_list() {
        let hearth = StandIn::start(|request| {
            // Known: bob, for ann's mailbox only
            if request.contains("account=ann%40example.com")
                && request.contains("emails=bob%40example.org")
            {
                Reply::ok(r#"{"known":["bob@example.org"]}"#)
            } else {
                Reply::ok(r#"{"known":[]}"#)
            }
        })
        .await;
        let channel = hearth.channel();

        assert!(
            channel
                .is_known_contact(1, "ann@example.com", "Bob@Example.org")
                .await
        );
        // The request is the contract's: a GET on the endpoint, the
        // account and the lowercased sender in the query, the bearer key
        assert_eq!(
            hearth.last_request_line(),
            "GET /internal/mail/contacts/known?account=ann%40example.com&emails=bob%40example.org HTTP/1.1"
        );
        assert!(
            hearth.requests.lock().unwrap()[0]
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&format!("authorization: Bearer {KEY}")))
        );

        // An address Hearth doesn't list, and another mailbox asking
        // about the same sender
        assert!(
            !channel
                .is_known_contact(1, "ann@example.com", "eve@example.net")
                .await
        );
        assert!(
            !channel
                .is_known_contact(2, "joe@example.com", "bob@example.org")
                .await
        );
        assert_eq!(hearth.hits(), 3);
    }

    #[tokio::test]
    async fn an_answer_is_cached_per_account_and_sender() {
        let hearth = StandIn::start(|_| Reply::ok(r#"{"known":["bob@example.org"]}"#)).await;
        let channel = hearth.channel();
        for sender in ["bob@example.org", "BOB@example.org", "bob@example.org"] {
            assert!(
                channel
                    .is_known_contact(1, "ann@example.com", sender)
                    .await
            );
        }
        assert_eq!(hearth.hits(), 1);
        // Another account asks again
        assert!(
            channel
                .is_known_contact(2, "joe@example.com", "bob@example.org")
                .await
        );
        assert_eq!(hearth.hits(), 2);
        // Five minutes, as the plan sets it
        assert_eq!(CACHE_TTL, Duration::from_secs(300));
    }

    #[tokio::test]
    async fn every_failure_is_not_known_and_fast() {
        // A wrong key: Hearth answers 401
        let hearth = StandIn::start(|_| Reply::ok(r#"{"known":["bob@example.org"]}"#)).await;
        let wrong = channel(&hearth.base, "a-wrong-key-0123456789abcdef0123456789");
        assert!(
            !wrong
                .is_known_contact(1, "ann@example.com", "bob@example.org")
                .await
        );
        assert_eq!(hearth.hits(), 1);
        // The failure is held too: the next message from that sender
        // doesn't wait on a Hearth that just refused
        assert!(
            !wrong
                .is_known_contact(1, "ann@example.com", "bob@example.org")
                .await
        );
        assert_eq!(hearth.hits(), 1);

        // A garbled answer, the old endpoint's shape, an error status
        for reply in [
            Reply::ok("not json"),
            Reply::ok(r#"{"known": true}"#),
            Reply::status("500 Internal Server Error", r#"{"error":"internal"}"#),
            Reply::status("404 Not Found", r#"{"error":"not_found"}"#),
        ] {
            let hearth = StandIn::start(move |_| reply.clone()).await;
            assert!(
                !hearth
                    .channel()
                    .is_known_contact(1, "ann@example.com", "bob@example.org")
                    .await
            );
        }

        // Nobody listening
        assert!(
            !channel("http://127.0.0.1:9", KEY)
                .is_known_contact(1, "ann@example.com", "bob@example.org")
                .await
        );

        // Too slow: given up after TIMEOUT, not after Hearth's 5 seconds
        let hearth = StandIn::start(|_| {
            Reply::ok(r#"{"known":["bob@example.org"]}"#).after(Duration::from_secs(5))
        })
        .await;
        let started = std::time::Instant::now();
        assert!(
            !hearth
                .channel()
                .is_known_contact(1, "ann@example.com", "bob@example.org")
                .await
        );
        assert!(started.elapsed() < TIMEOUT * 3, "{:?}", started.elapsed());
    }

    /// The speed the plan asks about (docs/integration.md, section 1b):
    /// what one uncached lookup adds to a delivery on this side, over an
    /// open connection to a stand-in on the same machine. Not run with the
    /// other tests: `cargo test -p common contacts_lookup_speed -- --ignored
    /// --nocapture` prints the numbers.
    #[tokio::test]
    #[ignore = "a measurement, not a check"]
    async fn contacts_lookup_speed() {
        let hearth = StandIn::start(|_| Reply::ok(r#"{"known":[]}"#)).await;
        let channel = hearth.channel();
        // The first ask opens the connection; it is reported apart
        let started = std::time::Instant::now();
        channel
            .is_known_contact(1, "ann@example.com", "first@example.org")
            .await;
        let first = started.elapsed();
        let mut uncached = Vec::new();
        for n in 0..500 {
            let sender = format!("sender{n}@example.org");
            let started = std::time::Instant::now();
            channel
                .is_known_contact(1, "ann@example.com", &sender)
                .await;
            uncached.push(started.elapsed());
        }
        let mut cached = Vec::new();
        for n in 0..500 {
            let sender = format!("sender{n}@example.org");
            let started = std::time::Instant::now();
            channel
                .is_known_contact(1, "ann@example.com", &sender)
                .await;
            cached.push(started.elapsed());
        }
        assert_eq!(hearth.hits(), 501);
        uncached.sort();
        cached.sort();
        println!(
            "contacts lookup: first (with connect) {first:?}; 500 uncached p50 {:?} p95 {:?} max {:?}; 500 cached p50 {:?} p95 {:?}",
            uncached[250], uncached[475], uncached[499], cached[250], cached[475]
        );
    }
}
