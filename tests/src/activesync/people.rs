/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Addresses looked up as one types, from Hearth (crates/activesync
//! commands/search.rs, common::hearth::people): with the channel to Hearth
//! set, ResolveRecipients, GAL Search and Find's GAL criterion answer with
//! Hearth's people for the signed-in mailbox's own address; with Hearth
//! away (nothing listening), they answer from this server's directory as
//! before, never with an error. A stand-in plays Hearth's internal
//! listener, as the delivery test's contacts lookup does.

use super::replay;
use crate::utils::{account::Account, server::TestServer};
use common::hearth::{HearthChannel, settings::HearthSettings};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The key the stand-in takes (made up for the test, not key-shaped).
const KEY: &str = "people-test-key-with-enough-characters-in-it";

/// Hearth's answer for `car` and for Carol's address: one contact.
const CAROL: &str = r#"{"people":[{"name":"Carol Clark","email":"carol@example.org","kind":"contact","photo":""}]}"#;

/// A stand-in for Hearth's internal listener: Carol for bob's mailbox and
/// the words `car` or her address, nobody otherwise; every request line
/// kept. Returns its base URL and the lines.
async fn stand_in() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let lines = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let lines = lines.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let line = request.lines().next().unwrap_or_default().to_string();
                lines.lock().unwrap().push(line.clone());
                let keyed = request
                    .to_lowercase()
                    .contains(&format!("authorization: bearer {KEY}"));
                let carol = line
                    .starts_with("GET /internal/mail/people?account=bob%40example.com&")
                    && (line.contains("&q=car&") || line.contains("&q=carol%40example.org&"));
                let (status, body) = match (keyed, carol) {
                    (false, _) => ("401 Unauthorized", r#"{"error":"unauthorized"}"#),
                    (true, true) => ("200 OK", CAROL),
                    (true, false) => ("200 OK", r#"{"people":[]}"#),
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    (url, seen)
}

/// The server's channel to Hearth set to `base`, or none.
fn set_hearth(test: &TestServer, base: Option<&str>) {
    let mut core = (*test.server.inner.shared_core.load_full()).clone();
    core.hearth = base.map(|base| {
        Arc::new(
            HearthChannel::new(HearthSettings {
                base: base.parse().unwrap(),
                key: KEY.into(),
            })
            .unwrap(),
        )
    });
    test.server.inner.shared_core.store(Arc::new(core));
}

/// What a phone asks: names typed into To, the address list as Search
/// and as Find.
const FROM_HEARTH: &str = r#"
@device PeopleA1B2C3D4E5F6 Outlook Outlook-iOS-Android/1.0 16.1 plain

>>> ResolveRecipients
<ResolveRecipients xmlns="ResolveRecipients:"><To>car</To><To>carol@example.org</To><To>nobody</To></ResolveRecipients>
<<< 200
<ResolveRecipients xmlns="ResolveRecipients:">
  <Status>1</Status>
  <Response><To>car</To><Status>1</Status><RecipientCount>1</RecipientCount>
    <Recipient><DisplayName>Carol Clark</DisplayName><EmailAddress>carol@example.org</EmailAddress></Recipient>
  </Response>
  <Response><To>carol@example.org</To><Status>1</Status><RecipientCount>1</RecipientCount></Response>
  <Response><To>nobody</To><Status>4</Status><RecipientCount>0</RecipientCount></Response>
</ResolveRecipients>

>>> Search
<Search xmlns="Search:"><Store><Name>GAL</Name><Query>car</Query><Options><Range>0-9</Range></Options></Store></Search>
<<< 200
<Search xmlns="Search:" xmlns:gal="GAL:">
  <Status>1</Status>
  <Response><Store><Status>1</Status>
    <Result><Properties><gal:DisplayName>Carol Clark</gal:DisplayName><gal:EmailAddress>carol@example.org</gal:EmailAddress></Properties></Result>
    <Range>0-0</Range><Total>1</Total>
  </Store></Response>
</Search>

>>> Find
<Find xmlns="Find:"><SearchId>4a7c1e2b-1111-4222-8333-944455556666</SearchId>
  <ExecuteSearch><GalSearchCriterion><Query><FreeText>car</FreeText></Query><Options><Range>0-9</Range></Options></GalSearchCriterion></ExecuteSearch>
</Find>
<<< 200
<Find xmlns="Find:" xmlns:gal="GAL:">
  <Status>1</Status>
  <Response><Status>1</Status>
    <Result><Properties><gal:DisplayName>Carol Clark</gal:DisplayName><gal:EmailAddress>carol@example.org</gal:EmailAddress></Properties></Result>
    <Total>1</Total>
  </Response>
</Find>
"#;

/// The same question with Hearth away: answered, from the directory
/// (which has no Carol), not refused.
const HEARTH_AWAY: &str = r#"
@device PeopleA1B2C3D4E5F6 Outlook Outlook-iOS-Android/1.0 16.1 plain

>>> ResolveRecipients
<ResolveRecipients xmlns="ResolveRecipients:"><To>car</To></ResolveRecipients>
<<< 200
<ResolveRecipients xmlns="ResolveRecipients:">
  <Status>1</Status>
  <Response><To>car</To><Status>4</Status><RecipientCount>0</RecipientCount></Response>
</ResolveRecipients>

>>> Search
<Search xmlns="Search:"><Store><Name>GAL</Name><Query>car</Query><Options><Range>0-9</Range></Options></Store></Search>
<<< 200
<Search xmlns="Search:"><Status>1</Status><Response><Store><Status>1</Status><Total>0</Total></Store></Response></Search>
"#;

pub async fn from_hearth_or_the_directory(test: &TestServer, account: &Account) {
    let (base, seen) = stand_in().await;
    set_hearth(test, Some(&base));
    replay::run("people from Hearth", FROM_HEARTH, test, account).await;
    {
        let seen = seen.lock().unwrap();
        // One question a name typed and one a search; each as the
        // mailbox's own address, with the words and a limit.
        assert_eq!(seen.len(), 5, "{seen:?}");
        assert!(
            seen.iter().all(|line| line
                .starts_with("GET /internal/mail/people?account=bob%40example.com&q=")
                && line.contains("&limit=")),
            "{seen:?}"
        );
    }

    // Nothing listening: the directory answers.
    set_hearth(test, Some("http://127.0.0.1:9"));
    replay::run("people with Hearth away", HEARTH_AWAY, test, account).await;
    set_hearth(test, None);
}
