/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail: the daily sending limit (docs/decisions.md, 2026-12-05).
//!
//! - out of the box an account sends to 500 recipients in 24 hours, by
//!   SMTP submission and by JMAP EmailSubmission alike, and the 501st is
//!   refused (550 5.4.5 over SMTP, overQuota over JMAP);
//! - a message that would cross the limit is refused whole: none of its
//!   recipients are counted, and a smaller one still fits after it;
//! - SMTP and JMAP share one count, and local recipients count;
//! - an account's own limit (quotas.maxDailyRecipients) wins over the
//!   server's default (x:Email maxDailyRecipients), and a new default
//!   reaches every account without one; the API refuses values out of range;
//! - the window rolls: a recipient counts for at least 24 hours and is
//!   gone after 25, and a refused message's recipients are never kept;
//! - the counter's cost per submission is measured and printed.
//!
//! Runs on the store the suite is given (RocksDB, PostgreSQL with HM_PG=1):
//! the counts live in the data store's counters, as a deployment keeps them.

use crate::{
    smtp::session::{TestSession, VerifyResponse},
    utils::{
        http::HttpRequest,
        server::{TestServer, TestServerBuilder},
    },
};
use common::auth::send_limit::{BUCKET_SECS, SendAllowance};
use jmap_proto::error::set::SetErrorType;
use registry::schema::{
    prelude::{ObjectType, Property},
    structs::{Email, Expression, MtaStageAuth},
};
use registry::types::error::ValidationError;
use reqwest::Method;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use store::write::now;
use types::id::Id;

const ADMIN: &str = "admin@example.com";
const ANN: &str = "ann@example.com";
const CLEO: &str = "cleo@example.com";
const DORA: &str = "dora@example.com";
const ERIN: &str = "erin@example.com";
const FRANK: &str = "frank@example.com";
const GUS: &str = "gus@example.com";
const SECRET: &str = "a long enough secret for the test";

/// The recipients each test message goes to at most: well under the
/// SMTP stage's 100 recipients a message.
const BATCH: usize = 50;

/// A throwaway server with the six senders, its data named `name`.
async fn server(name: &str) -> (TestServer, Vec<Id>) {
    let mut test = TestServerBuilder::new(name)
        .await
        .with_default_listeners()
        .await
        // Submission offers PLAIN, as a real submission port does
        .with_object(MtaStageAuth {
            sasl_mechanisms: Expression {
                else_: "[plain, login]".into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        // Nothing leaves: the queued messages are only counted
        .capture_queue()
        .build()
        .await;
    let admin = test.create_admin_account(ADMIN).await;
    test.insert_account(admin);
    let admin = test.account(ADMIN);
    let mut ids = Vec::new();
    for (name, who) in [
        (ANN, "Ann"),
        (CLEO, "Cleo"),
        (DORA, "Dora"),
        (ERIN, "Erin"),
        (FRANK, "Frank"),
        (GUS, "Gus"),
    ] {
        ids.push(
            admin
                .create_user_account(name, SECRET, who, &[], vec![])
                .await
                .id(),
        );
    }
    (test, ids)
}

// 1 and 2: the default limit over SMTP and over JMAP
#[tokio::test(flavor = "multi_thread")]
pub async fn send_limit_tests() {
    let (test, _) = server("send_limit_tests").await;

    // 1. SMTP, the default of 500: 450 recipients pass; a message of 51,
    // which would make 501, is refused whole; the 50 that make exactly
    // 500 still pass; then one more recipient is refused
    for batch in 0..9 {
        smtp_send(&test, ANN, &remote(batch, BATCH), "250").await;
    }
    let refused = smtp_send(&test, ANN, &remote(9, BATCH + 1), "550").await;
    assert_eq!(
        refused,
        "550 5.4.5 Daily sending limit reached (500 recipients a day); try again later"
    );
    smtp_send(&test, ANN, &remote(9, BATCH), "250").await;
    let refused = smtp_send(&test, ANN, &remote(10, 1), "550 5.4.5").await;
    assert!(refused.contains("(500 recipients a day)"), "{refused}");

    // 2. JMAP, the same: 450 pass, 51 refused whole, 50 pass, then one
    // more refused as overQuota with the description
    let cleo = Jmap::start(CLEO).await;
    for batch in 0..9 {
        cleo.submit(&remote(batch, BATCH)).await.unwrap();
    }
    let refused = cleo.submit(&remote(9, BATCH + 1)).await.unwrap_err();
    assert_over_quota(&refused, 500);
    cleo.submit(&remote(9, BATCH)).await.unwrap();
    let refused = cleo.submit(&remote(10, 1)).await.unwrap_err();
    assert_over_quota(&refused, 500);
    // one count for both: Cleo is refused over SMTP too
    smtp_send(&test, CLEO, &remote(11, 1), "550 5.4.5").await;

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

// 3 and 4: an account's own limit and the server's default, through the
// management API as Hearth's admin writes them
#[tokio::test(flavor = "multi_thread")]
pub async fn send_limit_tests_settings() {
    let (mut test, ids) = server("send_limit_tests_settings").await;
    let dora_id = ids[2];
    let admin = test.account(ADMIN);

    // 3. An account's own limit, and local recipients counting: Dora may
    // send to 3, the server's own mailboxes included
    admin
        .registry_update_object(
            ObjectType::Account,
            dora_id,
            json!({"quotas/maxDailyRecipients": 3}),
        )
        .await;
    smtp_send(&test, DORA, &[ANN, ERIN], "250").await;
    let dora = Jmap::start(DORA).await;
    dora.submit(&[GUS.to_string()]).await.unwrap();
    let refused = smtp_send(&test, DORA, &[ANN], "550 5.4.5").await;
    assert!(refused.contains("(3 recipients a day)"), "{refused}");
    assert_over_quota(&dora.submit(&[ERIN.to_string()]).await.unwrap_err(), 3);

    // The API keeps both within 1 to 1,000,000
    for value in [0, 1_000_001] {
        let error = admin
            .registry_update_object_expect_err(
                ObjectType::Email,
                Id::singleton(),
                json!({"maxDailyRecipients": value}),
            )
            .await;
        assert_eq!(error.type_, SetErrorType::ValidationFailed);
        assert!(
            names_out_of_range(&error.validation_errors, Property::MaxDailyRecipients),
            "{value}: {error:?}"
        );
        let error = admin
            .registry_update_object_expect_err(
                ObjectType::Account,
                dora_id,
                json!({"quotas/maxDailyRecipients": value}),
            )
            .await;
        assert_eq!(error.type_, SetErrorType::ValidationFailed);
        assert!(
            names_out_of_range(&error.validation_errors, Property::Quotas),
            "{value}: {error:?}"
        );
    }

    // 4. A new server default reaches an account that has no limit of its
    // own (Erin), and leaves one that has (Dora at 3)
    admin
        .registry_update_object(
            ObjectType::Email,
            Id::singleton(),
            json!({"maxDailyRecipients": 2}),
        )
        .await;
    admin.reload_settings().await;
    test.reload_core();
    smtp_send(&test, ERIN, &[ANN, DORA], "250").await;
    let refused = smtp_send(&test, ERIN, &[ANN], "550 5.4.5").await;
    assert!(refused.contains("(2 recipients a day)"), "{refused}");
    let refused = smtp_send(&test, DORA, &[ANN], "550 5.4.5").await;
    assert!(refused.contains("(3 recipients a day)"), "{refused}");
    // Dora's own limit removed: the default is hers again, and her three
    // are over it
    test.account(ADMIN)
        .registry_update_object(
            ObjectType::Account,
            dora_id,
            json!({"quotas/maxDailyRecipients": null}),
        )
        .await;
    let refused = smtp_send(&test, DORA, &[ANN], "550 5.4.5").await;
    assert!(refused.contains("(2 recipients a day)"), "{refused}");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

// 5 and 6: the rolling window, and the counter's cost
#[tokio::test(flavor = "multi_thread")]
pub async fn send_limit_tests_window() {
    let (test, ids) = server("send_limit_tests_window").await;
    let (frank_id, gus_id) = (ids[4], ids[5]);
    let admin = test.account(ADMIN);
    assert_eq!(Email::default().max_daily_recipients, 500);

    // 5. The window rolls. Frank may send to 10; the clock is moved, not
    // waited for. Times are a week ahead, so nothing real has touched them
    admin
        .registry_update_object(
            ObjectType::Account,
            frank_id,
            json!({"quotas/maxDailyRecipients": 10}),
        )
        .await;
    let frank = test.server.account(frank_id.document_id()).await.unwrap();
    let sent = (now() + 7 * 86_400) / BUCKET_SECS * BUCKET_SECS + 600;
    let bucket = sent / BUCKET_SECS;
    let reserve = |recipients: u32, at: u64| {
        let server = test.server.clone();
        let frank = frank.clone();
        async move {
            server
                .reserve_daily_recipients_at(&frank, recipients, at)
                .await
                .unwrap()
        }
    };
    assert!(matches!(reserve(10, sent).await, SendAllowance::Counted(_)));
    // an hour on: full; and the refused one is not kept (it would still
    // be inside the window at the end)
    assert_eq!(
        reserve(1, sent + BUCKET_SECS).await,
        SendAllowance::Refused { limit: 10 }
    );
    // 24 hours after the send: still counted
    assert_eq!(
        reserve(1, sent + 24 * BUCKET_SECS).await,
        SendAllowance::Refused { limit: 10 }
    );
    // the last second of the window that still holds the send's hour
    assert_eq!(
        reserve(1, (bucket + 25) * BUCKET_SECS - 1).await,
        SendAllowance::Refused { limit: 10 }
    );
    // the next hour: the 10 have gone, and nothing refused was kept, so all
    // 10 fit again
    assert!(matches!(
        reserve(10, (bucket + 25) * BUCKET_SECS).await,
        SendAllowance::Counted(_)
    ));

    // 6. What the counter costs a submission: Gus, with room for every
    // round, counted the way a submission is
    admin
        .registry_update_object(
            ObjectType::Account,
            gus_id,
            json!({"quotas/maxDailyRecipients": 1_000_000}),
        )
        .await;
    let gus = test.server.account(gus_id.document_id()).await.unwrap();
    let mut times = Vec::with_capacity(200);
    for _ in 0..200 {
        let started = Instant::now();
        assert!(matches!(
            test.server.reserve_daily_recipients(&gus, 5).await.unwrap(),
            SendAllowance::Counted(_)
        ));
        times.push(started.elapsed());
    }
    println!(
        "daily sending limit, cost per submission on {}: {}",
        std::env::var("STORE").unwrap_or_else(|_| "the default store".into()),
        summary(times)
    );

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// `count` distinct remote addresses, numbered apart per batch.
fn remote(batch: usize, count: usize) -> Vec<String> {
    (0..count)
        .map(|n| format!("r{batch}-{n}@example.net"))
        .collect()
}

/// One message from `from` to `to` over SMTP submission; the DATA reply
/// (its first line), checked to start with `expected`.
async fn smtp_send<S: AsRef<str>>(
    test: &TestServer,
    from: &str,
    to: &[S],
    expected: &str,
) -> String {
    let mut session = test.new_mta_session();
    session.data.remote_ip_str = "10.0.0.1".into();
    session.data.remote_ip = "10.0.0.1".parse().unwrap();
    session.eval_session_params().await;
    session.stream.tls = true;
    session.ehlo("client.example.net").await;
    session.auth_plain(from, SECRET, "235 2.7.0").await;
    session.mail_from(from, "250").await;
    for to in to {
        session.rcpt_to(to.as_ref(), "250").await;
    }
    session.ingest(b"DATA\r\n").await.unwrap();
    session.response().assert_code("354");
    session
        .ingest(format!("From: {from}\r\nSubject: test\r\n\r\nHello\r\n.\r\n").as_bytes())
        .await
        .unwrap();
    let reply = session.response().join("\r\n");
    assert!(
        reply.starts_with(expected),
        "expected {expected}, got {reply}"
    );
    reply
}

/// A JMAP client of one account, with what a submission needs.
struct Jmap {
    user: &'static str,
    account_id: String,
    drafts: String,
    identity: String,
}

impl Jmap {
    async fn start(user: &'static str) -> Self {
        let session = HttpRequest::with_credentials(8899, user, SECRET)
            .send_full(Method::GET, "/jmap/session", None, None)
            .await;
        assert_eq!(session.status, 200, "{}", session.body);
        let session: Value = serde_json::from_str(&session.body).unwrap();
        let account_id = session["primaryAccounts"]["urn:ietf:params:jmap:mail"]
            .as_str()
            .unwrap()
            .to_string();
        let answers = call(
            user,
            json!([
                ["Mailbox/get", {"accountId": account_id, "properties": ["role"]}, "0"],
                ["Identity/get", {"accountId": account_id}, "1"],
            ]),
        )
        .await;
        let drafts = answers[0][1]["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mailbox| mailbox["role"] == "drafts")
            .expect("a Drafts mailbox")["id"]
            .as_str()
            .unwrap()
            .to_string();
        let identity = match answers[1][1]["list"][0]["id"].as_str() {
            Some(id) => id.to_string(),
            None => {
                let created = call(
                    user,
                    json!([["Identity/set", {"accountId": account_id,
                        "create": {"i": {"name": user, "email": user}}}, "0"]]),
                )
                .await;
                created[0][1]["created"]["i"]["id"]
                    .as_str()
                    .unwrap_or_else(|| panic!("no identity: {created}"))
                    .to_string()
            }
        };
        Jmap {
            user,
            account_id,
            drafts,
            identity,
        }
    }

    /// Creates a draft and submits it to `to` in one request: the
    /// submission's id, or its SetError.
    async fn submit<S: AsRef<str>>(&self, to: &[S]) -> Result<String, Value> {
        let rcpt_to = to
            .iter()
            .map(|to| json!({"email": to.as_ref()}))
            .collect::<Vec<_>>();
        let answers = call(
            self.user,
            json!([
                ["Email/set", {"accountId": self.account_id, "create": {"e": {
                    "mailboxIds": {self.drafts.clone(): true},
                    "from": [{"email": self.user}],
                    "to": [{"email": to[0].as_ref()}],
                    "subject": "test",
                    "bodyValues": {"b": {"value": "Hello"}},
                    "textBody": [{"partId": "b", "type": "text/plain"}],
                }}}, "0"],
                ["EmailSubmission/set", {"accountId": self.account_id, "create": {"s": {
                    "emailId": "#e",
                    "identityId": self.identity,
                    "envelope": {"mailFrom": {"email": self.user}, "rcptTo": rcpt_to},
                }}}, "1"],
            ]),
        )
        .await;
        assert!(
            answers[0][1]["created"]["e"]["id"].is_string(),
            "draft not created: {answers}"
        );
        let submission = &answers[1][1];
        match submission["created"]["s"]["id"].as_str() {
            Some(id) => Ok(id.to_string()),
            None => Err(submission["notCreated"]["s"].clone()),
        }
    }
}

/// One JMAP request with `calls`; its methodResponses.
async fn call(user: &str, calls: Value) -> Value {
    let body = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail",
                  "urn:ietf:params:jmap:submission"],
        "methodCalls": calls,
    });
    let response = HttpRequest::with_credentials(8899, user, SECRET)
        .send_full(
            Method::POST,
            "/jmap",
            Some(body.to_string().into_bytes()),
            Some("application/json"),
        )
        .await;
    assert_eq!(response.status, 200, "{}", response.body);
    serde_json::from_str::<Value>(&response.body).unwrap()["methodResponses"].clone()
}

/// Whether the refusal names `property` as below 1 or above 1,000,000.
fn names_out_of_range(errors: &[ValidationError], property: Property) -> bool {
    errors.iter().any(|error| match error {
        ValidationError::MinValue {
            property: p,
            required,
        } => *p == property && *required == 1,
        ValidationError::MaxValue {
            property: p,
            required,
        } => *p == property && *required == 1_000_000,
        _ => false,
    })
}

fn assert_over_quota(error: &Value, limit: u32) {
    assert_eq!(error["type"], "overQuota", "{error}");
    assert_eq!(
        error["description"],
        format!("Daily sending limit reached ({limit} recipients a day); try again later"),
        "{error}"
    );
}

fn summary(mut times: Vec<Duration>) -> String {
    times.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    format!(
        "p50 {:.3} ms, p95 {:.3} ms, max {:.3} ms (n={})",
        ms(times[times.len() / 2]),
        ms(times[times.len() * 95 / 100]),
        ms(*times.last().unwrap()),
        times.len()
    )
}
