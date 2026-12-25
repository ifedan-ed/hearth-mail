/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Every mailbox signs in with a Hearth app password (docs/integration.md,
//! section 6), against a throwaway server and a stand-in for Hearth's
//! internal listener.
//!
//! What is shown, in order:
//!
//! - without the channel no mailbox signs in, and nobody is asked (the
//!   test build's own stand-in, which answers from stored hashes for the
//!   other suites, is turned off for this);
//! - with it, IMAP, SMTP submission, JMAP and ActiveSync (HTTP Basic) sign
//!   in with a password only Hearth knows, Hearth is told the protocol and
//!   the client's address, and the session is the account's, mail only;
//! - an administrator's Hearth app password reads and sends mail on every
//!   protocol and opens nothing else: no management API, no registry, no
//!   API keys, no settings change;
//! - the account's stored password is no way in: Hearth is asked about
//!   it like any other, and its "no" stands;
//! - a password neither side knows is refused, and asked about each time;
//! - a revoked app password works until its cache entry runs out and not
//!   after (the time is injected, two seconds here);
//! - Hearth naming an account this server doesn't have, a group, or
//!   another account than the one signed in as is a refusal; a locked
//!   account stays shut, cached or not; the recovery administrator never
//!   reaches Hearth, and `user%master` is no way to sign in as another;
//! - Hearth's lockout and a Hearth that is down are a temporary failure on
//!   every protocol, never a sign-in;
//! - Hearth's lockout is kept for its wait, per login and password;
//! - an API key administers and reads no mail, and a bearer token that
//!   isn't an API key signs nothing in;
//! - no wrong password counts here: Hearth's "no", however many accounts
//!   it is for, never blocks an address and never makes an account wait;
//! - the time a sign-in takes: 1,000 not yet cached and 1,000 cached
//!   (printed).
//!
//! And, each on a server of its own (`hearth_auth_tests_*`): the login must
//! be a person's mailbox address here; at most 64 sign-ins wait for
//! Hearth; an outage bans nobody; a mailbox's sign-ins end at once when
//! Hearth says so.

use crate::{
    smtp::session::TestSession,
    utils::{
        http::HttpRequest,
        imap::{ImapConnection, Type},
        jmap::JmapUtils,
        server::{TestServer, TestServerBuilder},
    },
};
use ahash::AHashMap;
use base64::{Engine, engine::general_purpose::STANDARD};
use common::{
    Server,
    auth::{AccessToken, AuthRequest},
    hearth::{HearthChannel, auth::SignInProtocol, settings::HearthSettings},
};
use directory::Credentials;
use hearth_mail_features::audit::Via;
use registry::schema::{
    enums::Permission,
    prelude::{ObjectType, Property},
    structs::{self, Expression, Imap, MtaStageAuth},
};
use reqwest::Method;
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KEY: &str = "a-key-for-the-stand-in-of-forty-characters";
const ADMIN: &str = "admin@example.com";
const ANN: &str = "ann@example.com";
const ANN_STORED: &str = "ann stored + extra safety";
const BOB: &str = "bob@only.example.org";
const BOB_STORED: &str = "bob stored + extra safety";
/// Bob's address in Ann's domain
const BOBBY: &str = "bobby@example.com";
/// An account the test locks
const CLEO: &str = "cleo@example.com";
const CLEO_STORED: &str = "cleo stored + extra safety";
const REGISTRY: &[&str] = &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap:registry"];
const MAIL: &[&str] = &["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"];
/// How long the stand-in's yes is remembered in this test.
const TTL: Duration = Duration::from_secs(2);

/// What the stand-in does with a request.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Answers from its list of app passwords.
    Up,
    /// Closes every connection without an answer.
    Down,
    /// 429 `{"error":"locked"}` with `Retry-After: 2`.
    Locked,
    /// As `Up`, each answer a second and a half late (under the channel's
    /// two-second limit), so sign-ins pile up waiting for it.
    Slow,
}

struct State {
    mode: Mode,
    /// (login, secret) -> the mailbox Hearth names
    passwords: AHashMap<(String, String), String>,
    /// The body of every `POST /internal/mail/auth` that had the key
    asked: Vec<Value>,
}

/// Hearth's `POST /internal/mail/auth`, as its contract says it answers.
#[derive(Clone)]
struct Hearth {
    url: String,
    state: Arc<Mutex<State>>,
}

impl Hearth {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hearth = Hearth {
            url: format!("http://{}", listener.local_addr().unwrap()),
            state: Arc::new(Mutex::new(State {
                mode: Mode::Up,
                passwords: AHashMap::new(),
                asked: Vec::new(),
            })),
        };
        let state = hearth.state.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(serve(socket, state.clone()));
            }
        });
        hearth
    }

    fn set(&self, mode: Mode) {
        self.state.lock().unwrap().mode = mode;
    }

    /// Makes `secret` an app password of `account`, used with `login`.
    fn grant(&self, login: &str, secret: &str, account: &str) {
        self.state
            .lock()
            .unwrap()
            .passwords
            .insert((login.into(), secret.into()), account.into());
    }

    fn revoke(&self, login: &str, secret: &str) {
        self.state
            .lock()
            .unwrap()
            .passwords
            .remove(&(login.to_string(), secret.to_string()));
    }

    fn asked(&self) -> usize {
        self.state.lock().unwrap().asked.len()
    }

    fn last(&self) -> Value {
        self.state.lock().unwrap().asked.last().cloned().unwrap()
    }

    /// The channel a server configured for this stand-in has, remembering
    /// a yes for `ttl`.
    fn channel(&self, ttl: Duration) -> Arc<HearthChannel> {
        Arc::new(
            HearthChannel::new(HearthSettings {
                base: self.url.parse().unwrap(),
                key: KEY.into(),
            })
            .unwrap()
            .with_auth_cache_ttl(ttl),
        )
    }
}

/// One connection to the stand-in: requests answered one after another,
/// the connection kept open as Hearth keeps it.
async fn serve(mut socket: tokio::net::TcpStream, state: Arc<Mutex<State>>) {
    let mut buf = Vec::new();
    loop {
        // One request: the head, then as many bytes as it announces
        let (head_end, length) = loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= end + 4 + length {
                    break (end, length);
                }
            }
            let mut chunk = [0u8; 4096];
            match socket.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let body = buf[head_end + 4..head_end + 4 + length].to_vec();
        buf.drain(..head_end + 4 + length);

        let (slow, status, extra, answer) = {
            let mut state = state.lock().unwrap();
            if state.mode == Mode::Down {
                return;
            }
            let has_key = head
                .to_lowercase()
                .contains(&format!("authorization: bearer {KEY}").to_lowercase());
            let slow = state.mode == Mode::Slow;
            let (status, extra, answer) = if !head.starts_with("POST /internal/mail/auth ") {
                (404, "", json!({"error": "not_found"}))
            } else if !has_key {
                (401, "", json!({"error": "unauthorized"}))
            } else {
                let asked: Value = serde_json::from_slice(&body).unwrap();
                let login = asked["login"].as_str().unwrap_or_default().to_string();
                let secret = asked["secret"].as_str().unwrap_or_default().to_string();
                state.asked.push(asked);
                if state.mode == Mode::Locked {
                    (429, "retry-after: 2\r\n", json!({"error": "locked"}))
                } else if let Some(account) = state.passwords.get(&(login.clone(), secret.clone()))
                {
                    (200, "", json!({"account": account, "scopes": ["mail"]}))
                } else if (login == ANN || login == BOB) && secret.starts_with("speed-") {
                    // The speed run's (and the cap's) app passwords, a new
                    // one each time, each for the login's own mailbox
                    (200, "", json!({"account": login, "scopes": ["mail"]}))
                } else {
                    (401, "", json!({"error": "invalid"}))
                }
            };
            (slow, status, extra, answer)
        };
        if slow {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        let answer = answer.to_string();
        let reply = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\n\r\n{answer}",
            answer.len()
        );
        if socket.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// Gives the server its channel to the stand-in. A reload of the settings
/// builds the server's configuration anew from the environment, which in a
/// test has no channel, so this is called again after each one.
fn install(test: &mut TestServer, channel: Option<Arc<HearthChannel>>) {
    let mut core = (*test.server.inner.shared_core.load_full()).clone();
    core.hearth = channel;
    test.server.inner.shared_core.store(Arc::new(core));
    test.reload_core();
}

/// The last line of an IMAP sign-in on a new connection.
async fn imap(user: &str, pass: &str) -> String {
    let mut imap = imap_sign_in_sent(user, pass).await;
    imap.read(Type::Tagged).await.pop().unwrap_or_default()
}

/// As [`imap`], for a sign-in that waits for a slow Hearth: the plain read
/// gives up after 1.5 s, which is the stand-in's slow answer alone, so
/// this one waits up to ten seconds for the tagged reply.
async fn imap_waiting_for_hearth(user: &str, pass: &str) -> String {
    let mut imap = imap_sign_in_sent(user, pass).await;
    let (mut lines, _) = imap
        .read_until(Duration::from_secs(10), |line| line.starts_with("_x "))
        .await;
    lines.pop().unwrap_or_default()
}

/// A new IMAP connection that has sent `AUTHENTICATE PLAIN` (tag `_x`).
async fn imap_sign_in_sent(user: &str, pass: &str) -> ImapConnection {
    let mut imap = ImapConnection::connect(b"_x ").await;
    let creds = STANDARD.encode(format!("\0{user}\0{pass}"));
    imap.send(&format!(
        "AUTHENTICATE PLAIN {{{}+}}\r\n{creds}",
        creds.len()
    ))
    .await;
    imap
}

/// An SMTP submission session that has said EHLO over TLS.
async fn submission(test: &TestServer) -> smtp::core::Session<crate::smtp::session::DummyIo> {
    let mut session = test.new_mta_session();
    session.data.remote_ip_str = "10.0.0.1".into();
    session.data.remote_ip = "10.0.0.1".parse().unwrap();
    session.eval_session_params().await;
    session.stream.tls = true;
    session.ehlo("client.example.net").await;
    session
}

/// `GET /jmap/session` with HTTP Basic, as a JMAP client starts.
async fn jmap(user: &str, pass: &str) -> crate::utils::http::HttpResponseFull {
    HttpRequest::with_credentials(8899, user, pass)
        .send_full(Method::GET, "/jmap/session", None, None)
        .await
}

/// A sign-in as the protocols make it, from `ip`.
async fn sign_in(
    server: &Server,
    user: &str,
    pass: &str,
    ip: &str,
) -> trc::Result<common::auth::AccessToken> {
    server
        .authenticate_as(
            &AuthRequest::from_credentials(
                Credentials::Basic {
                    username: user.into(),
                    secret: pass.into(),
                },
                0,
                ip.parse::<IpAddr>().unwrap(),
            ),
            SignInProtocol::Imap,
        )
        .await
}

/// One JMAP method call over HTTP Basic: the method's answer (its name
/// and arguments), or the HTTP status and body when the request failed.
async fn jmap_call(
    user: &str,
    pass: &str,
    using: &[&str],
    method: &str,
    arguments: Value,
) -> Result<(String, Value), (u16, String)> {
    let body = json!({"using": using, "methodCalls": [[method, arguments, "0"]]});
    let response = HttpRequest::with_credentials(8899, user, pass)
        .send_full(
            Method::POST,
            "/jmap",
            Some(body.to_string().into_bytes()),
            Some("application/json"),
        )
        .await;
    if response.status != 200 {
        return Err((response.status.as_u16(), response.body));
    }
    let answer: Value = serde_json::from_str(&response.body).unwrap();
    let call = answer["methodResponses"][0].clone();
    Ok((
        call[0].as_str().unwrap_or_default().to_string(),
        call[1].clone(),
    ))
}

/// Whether a JMAP call was refused for want of permission: a forbidden
/// method error, a 403, or a create refused as forbidden.
fn is_forbidden(answer: &Result<(String, Value), (u16, String)>) -> bool {
    match answer {
        Ok((name, arguments)) => {
            (name == "error" && arguments["type"] == "forbidden")
                || arguments["notCreated"]
                    .as_object()
                    .is_some_and(|refused| refused.values().all(|e| e["type"] == "forbidden"))
        }
        Err((status, _)) => *status == 403,
    }
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// One JMAP method call with a bearer token: the method's answer (its
/// name and arguments), or the HTTP status and body.
async fn jmap_bearer_call(
    token: &str,
    using: &[&str],
    method: &str,
    arguments: Value,
) -> Result<(String, Value), (u16, String)> {
    let body = json!({"using": using, "methodCalls": [[method, arguments, "0"]]});
    let response = http()
        .post("https://127.0.0.1:8899/jmap")
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap_or_default();
    if status != 200 {
        return Err((status, text));
    }
    let answer: Value = serde_json::from_str(&text).unwrap();
    let call = answer["methodResponses"][0].clone();
    Ok((
        call[0].as_str().unwrap_or_default().to_string(),
        call[1].clone(),
    ))
}

/// A bearer token's sign-in as a mail program makes it (no HTTP cache).
async fn bearer(server: &Server, token: &str) -> trc::Result<AccessToken> {
    server
        .authenticate_as(
            &AuthRequest::from_credentials(
                Credentials::Bearer {
                    username: None,
                    token: token.to_string(),
                },
                0,
                "127.0.0.1".parse::<IpAddr>().unwrap(),
            ),
            SignInProtocol::Imap,
        )
        .await
}

/// Reads no mail and sends none.
fn has_no_mail(token: &AccessToken) -> bool {
    [
        Permission::ImapAuthenticate,
        Permission::Pop3Authenticate,
        Permission::SieveAuthenticate,
        Permission::EmailSend,
        Permission::JmapEmailGet,
        Permission::JmapMailboxGet,
    ]
    .iter()
    .all(|permission| !token.has_permission(*permission))
}

fn is_ban(err: &trc::Error) -> bool {
    err.matches(trc::EventType::Security(
        trc::SecurityEvent::AuthenticationBan,
    ))
}

fn is_unavailable(err: &trc::Error) -> bool {
    err.matches(trc::EventType::Auth(trc::AuthEvent::HearthUnavailable))
}

/// The account's own wait after wrong passwords (common::auth::lockout).
fn is_wait(err: &trc::Error) -> bool {
    err.matches(trc::EventType::Auth(trc::AuthEvent::SignInWait))
}

/// p50, p95 and the longest of `times`, in milliseconds.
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

/// A throwaway server as the tests here need it, its data named `name`.
async fn server(name: &str) -> TestServer {
    TestServerBuilder::new(name)
        .await
        .with_default_listeners()
        .await
        // The test's IMAP client speaks without TLS
        .with_object(Imap {
            allow_plain_text_auth: true,
            ..Default::default()
        })
        .await
        // Submission offers PLAIN and holds a sender to their own
        // addresses, as a real submission port does
        .with_object(MtaStageAuth {
            sasl_mechanisms: Expression {
                else_: "[plain, login]".into(),
                ..Default::default()
            },
            must_match_sender: Expression {
                else_: "true".into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .build()
        .await
}

#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests() {
    let mut test = server("hearth_auth_tests").await;
    let admin = test.create_admin_account(ADMIN).await;
    test.insert_account(admin);
    let admin = test.account(ADMIN);
    let ann = admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[BOBBY], vec![])
        .await;
    let cleo = admin
        .create_user_account(CLEO, CLEO_STORED, "Cleo Clark", &[], vec![])
        .await;
    admin
        .create_group_account("team@example.com", "Team", &[])
        .await;

    let hearth = Hearth::start().await;
    for (secret, account) in [
        ("hearth-imap", ANN),
        ("hearth-smtp", ANN),
        ("hearth-jmap", ANN),
        ("hearth-eas", ANN),
        ("hearth-revocable", ANN),
        ("hearth-ghost", "ghost@example.com"),
        // Hearth naming a group, and another person than the one signing in
        ("hearth-group", "team@example.com"),
        ("hearth-other", BOB),
    ] {
        hearth.grant(ANN, secret, account);
    }
    hearth.grant(BOB, "hearth-bob", BOB);
    // Hearth knows Bob's mailbox by its own address only, never by an alias
    hearth.grant(BOB, "hearth-bobby", BOB);
    hearth.grant(ADMIN, "hearth-admin", ADMIN);
    hearth.grant(CLEO, "hearth-cleo", CLEO);

    // 1. No channel: no mailbox signs in, with any password, and nobody
    // is asked
    common::hearth::stand_in::set_enabled(false);
    install(&mut test, None);
    for password in ["hearth-imap", ANN_STORED] {
        let line = imap(ANN, password).await;
        assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    }
    let mut session = submission(&test).await;
    session.auth_plain(ANN, ANN_STORED, "535 5.7.8").await;
    assert_eq!(jmap(ANN, ANN_STORED).await.status, 401);
    assert_eq!(hearth.asked(), 0);
    common::hearth::stand_in::set_enabled(true);

    // 2. With the channel: IMAP
    let channel = hearth.channel(TTL);
    install(&mut test, Some(channel.clone()));
    let line = imap(ANN, "hearth-imap").await;
    assert!(line.contains(" OK "), "{line}");
    assert_eq!(hearth.asked(), 1);
    assert_eq!(
        hearth.last(),
        json!({"login": ANN, "secret": "hearth-imap", "protocol": "imap", "remoteIp": "127.0.0.1"})
    );

    // SMTP submission: signed in as Ann, so her address may send and
    // another's may not
    let mut session = submission(&test).await;
    session.auth_plain(ANN, "hearth-smtp", "235 2.7.0").await;
    session.mail_from(ANN, "250").await;
    let mut session = submission(&test).await;
    session.auth_plain(ANN, "hearth-smtp", "235 2.7.0").await;
    session.mail_from(BOB, "501 5.5.4").await;
    // (the second sign-in was answered from the cache)
    assert_eq!(hearth.asked(), 2);
    assert_eq!(
        hearth.last(),
        json!({"login": ANN, "secret": "hearth-smtp", "protocol": "smtp", "remoteIp": "10.0.0.1"})
    );

    // JMAP over HTTP Basic: Ann's account and its mail
    let with_hearth = jmap(ANN, "hearth-jmap").await;
    assert_eq!(with_hearth.status, 200, "{}", with_hearth.body);
    assert_eq!(hearth.asked(), 3);
    assert_eq!(hearth.last()["protocol"], "jmap");
    let session_object: Value = serde_json::from_str(&with_hearth.body).unwrap();
    assert_eq!(session_object["username"], ANN);
    let primary = session_object["primaryAccounts"].as_object().unwrap();
    for capability in [
        "urn:ietf:params:jmap:mail",
        "urn:ietf:params:jmap:submission",
        "urn:ietf:params:jmap:vacationresponse",
        "urn:ietf:params:jmap:sieve",
    ] {
        assert_eq!(
            primary.get(capability).and_then(|id| id.as_str()),
            Some(ann.id_string()),
            "{capability}"
        );
    }
    assert!(!primary.contains_key("https://www.fastmail.com/dev/maskedemail"));
    // The same account, read at the server, and mail only: the account's
    // mail permissions and none of its others, with its own origin
    let server = test.server.clone();
    let via_hearth = sign_in(&server, ANN, "hearth-jmap", "127.0.0.1")
        .await
        .unwrap();
    assert_eq!(via_hearth.account_id(), ann.id().document_id());
    for permission in [
        Permission::ImapAuthenticate,
        Permission::EmailSend,
        Permission::JmapEmailGet,
        Permission::JmapEmailSubmissionCreate,
        Permission::SieveAuthenticate,
        Permission::Pop3Authenticate,
    ] {
        assert!(via_hearth.has_permission(permission), "{permission:?}");
    }
    for permission in [
        Permission::SysApiKeyCreate,
        Permission::SysAccountSettingsUpdate,
    ] {
        assert!(!via_hearth.has_permission(permission), "{permission:?}");
    }
    assert_eq!(via_hearth.origin(), Some(&Via::HearthAppPassword));
    assert!(via_hearth.expires_at().is_some());

    // ActiveSync: a phone's first request
    let eas = HttpRequest::with_credentials(8899, ANN, "hearth-eas")
        .send_full(Method::OPTIONS, "/Microsoft-Server-ActiveSync", None, None)
        .await;
    assert_eq!(eas.status, 200, "{}", eas.body);
    assert_eq!(hearth.last()["protocol"], "activesync");
    assert_eq!(hearth.last()["secret"], "hearth-eas");

    // 2b. An administrator's Hearth app password: mail on every protocol,
    // and nothing else. Its powers are the mail ones, never the account's
    // administration
    let asked_before_admin = hearth.asked();
    assert!(imap(ADMIN, "hearth-admin").await.contains(" OK "));
    let mut session = submission(&test).await;
    session.auth_plain(ADMIN, "hearth-admin", "235 2.7.0").await;
    session.mail_from(ADMIN, "250").await;
    let mailboxes = jmap_call(
        ADMIN,
        "hearth-admin",
        MAIL,
        "Mailbox/get",
        json!({"accountId": test.account(ADMIN).id_string()}),
    )
    .await;
    assert!(
        matches!(&mailboxes, Ok((name, _)) if name == "Mailbox/get"),
        "{mailboxes:?}"
    );
    // The registry through JMAP: no account list, no API key, no account
    // change
    let account_id = test.account(ADMIN).id_string().to_string();
    for (method, arguments) in [
        ("x:Account/query", json!({})),
        (
            "x:ApiKey/set",
            json!({"create": {"k": {"description": "from a phone"}}}),
        ),
        (
            "x:Account/set",
            json!({"update": {account_id.clone(): {"description": "changed"}}}),
        ),
    ] {
        let answer = jmap_call(ADMIN, "hearth-admin", REGISTRY, method, arguments).await;
        assert!(is_forbidden(&answer), "{method}: {answer:?}");
    }
    // The management API's own paths take no password and never ask Hearth
    let asked_before_api = hearth.asked();
    let api = HttpRequest::with_credentials(8899, ADMIN, "hearth-admin")
        .send_full(Method::GET, "/api/schema", None, None)
        .await;
    assert_eq!(api.status, 401, "{}", api.body);
    assert_eq!(hearth.asked(), asked_before_api);
    // The session itself, read at the server
    let admin_via_hearth = sign_in(&server, ADMIN, "hearth-admin", "127.0.0.1")
        .await
        .unwrap();
    for permission in [
        Permission::SysAccountGet,
        Permission::SysAccountUpdate,
        Permission::SysAccountSettingsUpdate,
        Permission::SysApiKeyCreate,
        Permission::SysDomainUpdate,
        Permission::Impersonate,
    ] {
        assert!(
            !admin_via_hearth.has_permission(permission),
            "{permission:?}"
        );
    }
    assert!(hearth.asked() > asked_before_admin);

    // 3. The stored password is no way in: Hearth is asked about it like
    // any other, and its "no" stands (Hearth does not know it)
    let asked = hearth.asked();
    let line = imap(ANN, ANN_STORED).await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert_eq!(hearth.asked(), asked + 1);
    assert_eq!(jmap(ANN, ANN_STORED).await.status, 401);

    // 4. A password nobody knows: refused, and never remembered
    let asked = hearth.asked();
    for n in 1..=2 {
        let line = imap(ANN, "nobody knows this one").await;
        assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
        assert_eq!(hearth.asked(), asked + n);
    }
    let mut session = submission(&test).await;
    session
        .auth_plain(ANN, "nobody knows this one", "535 5.7.8")
        .await;
    assert_eq!(jmap(ANN, "nobody knows this one").await.status, 401);

    // 5. Revoked: good while its entry lasts, refused once it is gone, on
    // a socket protocol and through the HTTP sign-in cache alike
    assert!(imap(ANN, "hearth-revocable").await.contains(" OK "));
    assert_eq!(jmap(ANN, "hearth-revocable").await.status, 200);
    hearth.revoke(ANN, "hearth-revocable");
    let asked = hearth.asked();
    assert!(imap(ANN, "hearth-revocable").await.contains(" OK "));
    assert_eq!(jmap(ANN, "hearth-revocable").await.status, 200);
    assert_eq!(hearth.asked(), asked, "answered from the cache");
    tokio::time::sleep(TTL + Duration::from_millis(600)).await;
    let line = imap(ANN, "hearth-revocable").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert_eq!(jmap(ANN, "hearth-revocable").await.status, 401);

    // 6. Hearth names a mailbox this server doesn't have: a refusal, and
    // no account appears
    let line = imap(ANN, "hearth-ghost").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert!(
        test.server
            .account_id_from_email("ghost@example.com", false)
            .await
            .unwrap()
            .is_none()
    );

    // 6b. Hearth names a group, or a person other than the one signing in:
    // refused, whatever Hearth says. Bob's address in Ann's domain is his:
    // Hearth's yes for that login opens his mailbox
    for secret in ["hearth-group", "hearth-other"] {
        let line = imap(ANN, secret).await;
        assert!(
            line.contains("NO [AUTHENTICATIONFAILED]"),
            "{secret}: {line}"
        );
    }
    assert!(
        sign_in(&server, ANN, "hearth-other", "127.0.0.1")
            .await
            .is_err()
    );
    // An alias of his own opens it too (the address the mailbox had before
    // it was renamed): Hearth is asked with the mailbox's own address
    assert!(imap(BOBBY, "hearth-bobby").await.contains(" OK "));
    assert_eq!(hearth.last()["login"], BOB);
    // but not with a wrong password, nor with another person's, and a
    // lockout is the mailbox's whichever address was typed
    assert!(
        imap(BOBBY, "hearth-imap")
            .await
            .contains("NO [AUTHENTICATIONFAILED]")
    );
    hearth.set(Mode::Locked);
    let asked = hearth.asked();
    for login in [BOBBY, BOB] {
        let err = sign_in(&server, login, "bob guesses", "127.0.0.1")
            .await
            .unwrap_err();
        assert!(is_wait(&err), "{login}: {err:?}");
    }
    assert_eq!(hearth.asked(), asked + 1);
    hearth.set(Mode::Up);
    assert!(imap(BOB, "hearth-bob").await.contains(" OK "));

    // 6c. The recovery administrator is this server's own: Hearth never
    // hears of it. `user%master` is a login like any other: Hearth is
    // asked, and no one signs in as another
    let asked = hearth.asked();
    assert!(
        sign_in(&server, "admin", "popolna_zapora", "127.0.0.1")
            .await
            .is_ok()
    );
    assert!(
        sign_in(&server, "admin", "a guess", "127.0.0.1")
            .await
            .is_err()
    );
    assert_eq!(hearth.asked(), asked);
    let master = format!("{ANN}%{ADMIN}");
    let line = imap(&master, "hearth-admin").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert_eq!(hearth.asked(), asked + 1);

    // 6d. A locked account stays shut with a Hearth app password, whether
    // Hearth's yes is fresh or remembered, and opens again when unlocked.
    // The lock drops the account's token and with it Hearth's remembered
    // yes, so the first sign-in after it asks Hearth; the yes it gets is
    // remembered and refused all the same
    assert!(imap(CLEO, "hearth-cleo").await.contains(" OK "));
    let lock = test
        .account(ADMIN)
        .jmap_request(
            &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"],
            json!([["hearth-mail:AccountLock/set", {
                "accountId": test.account(ADMIN).id_string(),
                "create": {"l": {"accountId": cleo.id_string(), "reason": "test"}}
            }, "0"]]),
        )
        .await;
    assert!(
        lock.0.pointer("/methodResponses/0/1/created/l").is_some(),
        "{}",
        lock.0
    );
    let asked = hearth.asked();
    let line = imap(CLEO, "hearth-cleo").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "fresh: {line}");
    assert_eq!(hearth.asked(), asked + 1, "the lock forgot Hearth's yes");
    let line = imap(CLEO, "hearth-cleo").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "cached: {line}");
    assert_eq!(hearth.asked(), asked + 1, "the yes was remembered");
    tokio::time::sleep(TTL + Duration::from_millis(600)).await;
    let line = imap(CLEO, "hearth-cleo").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "fresh: {line}");
    assert_eq!(hearth.asked(), asked + 2, "asked again");
    let unlock = test
        .account(ADMIN)
        .jmap_request(
            &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"],
            json!([["hearth-mail:AccountLock/set", {
                "accountId": test.account(ADMIN).id_string(),
                "reason": "Back",
                "destroy": [cleo.id_string()]
            }, "0"]]),
        )
        .await;
    assert!(
        unlock
            .0
            .pointer("/methodResponses/0/1/destroyed/0")
            .is_some(),
        "{}",
        unlock.0
    );
    assert!(imap(CLEO, "hearth-cleo").await.contains(" OK "));

    // 7. Hearth's lockout: try again later on every protocol, never a
    // sign-in, even for a password Hearth would accept
    hearth.set(Mode::Locked);
    hearth.grant(ANN, "hearth-fresh", ANN);
    let line = imap(ANN, "hearth-fresh").await;
    assert!(line.contains("NO [UNAVAILABLE]"), "{line}");
    let mut session = submission(&test).await;
    session.auth_plain(ANN, "hearth-fresh", "454 4.7.0").await;
    let locked = jmap(ANN, "hearth-fresh").await;
    assert_eq!(locked.status, 503, "{}", locked.body);
    assert!(
        matches!(locked.retry_after(), Some(1..=2)),
        "{:?}",
        locked.retry_after()
    );
    // ActiveSync too: 503 with Retry-After, which phones wait out and
    // retry by themselves, never 401, after which iOS asks for the
    // password and stops syncing the account (2026-12-07)
    let eas = HttpRequest::with_credentials(8899, ANN, "hearth-fresh")
        .send_full(Method::OPTIONS, "/Microsoft-Server-ActiveSync", None, None)
        .await;
    assert_eq!(eas.status, 503, "{}", eas.body);
    assert!(
        matches!(eas.retry_after(), Some(1..=2)),
        "{:?}",
        eas.retry_after()
    );
    // Kept for its wait, for that login and password: a hundred tries
    // cost Hearth nothing more
    let asked = hearth.asked();
    for _ in 0..100 {
        let err = sign_in(&server, ANN, "hearth-fresh", "127.0.0.1")
            .await
            .unwrap_err();
        assert!(is_wait(&err), "{err:?}");
    }
    assert_eq!(hearth.asked(), asked);

    // 8. Hearth down: the same, and no stored password is a way around it
    hearth.set(Mode::Down);
    let line = imap(ANN, "hearth-fresh").await;
    assert!(line.contains("NO [UNAVAILABLE]"), "{line}");
    let mut session = submission(&test).await;
    session.auth_plain(ANN, "hearth-fresh", "454 4.7.0").await;
    assert_eq!(jmap(ANN, "hearth-fresh").await.status, 503);
    let line = imap(ANN, ANN_STORED).await;
    assert!(line.contains("NO [UNAVAILABLE]"), "{line}");
    assert_eq!(jmap(ANN, ANN_STORED).await.status, 503);
    hearth.set(Mode::Up);
    // Up again; Ann's login is asked about once the lockout's wait is over,
    // and the phone's retry of the same request signs in
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(imap(ANN, "hearth-fresh").await.contains(" OK "));
    let eas = HttpRequest::with_credentials(8899, ANN, "hearth-fresh")
        .send_full(Method::OPTIONS, "/Microsoft-Server-ActiveSync", None, None)
        .await;
    assert_eq!(eas.status, 200, "{}", eas.body);

    // 9. An API key administers and opens no mail; a bearer token that
    // isn't an API key signs nothing in
    let key = test.account(ADMIN).api_key().await.to_string();
    let answer = jmap_bearer_call(&key, REGISTRY, "x:Account/query", json!({})).await;
    assert!(
        matches!(&answer, Ok((name, _)) if name == "x:Account/query"),
        "{answer:?}"
    );
    let answer = jmap_bearer_call(
        &key,
        MAIL,
        "Mailbox/get",
        json!({"accountId": test.account(ADMIN).id_string()}),
    )
    .await;
    assert!(is_forbidden(&answer), "{answer:?}");
    let by_key = bearer(&server, &key).await.unwrap();
    assert!(has_no_mail(&by_key));
    assert!(by_key.has_permission(Permission::SysAccountGet));
    // (the second is shaped as a JWT, as an OAuth server's token would be)
    let jwt_shaped = ["header", "claims", "signature"]
        .map(|part| STANDARD.encode(part))
        .join(".");
    for token in ["not-a-key", jwt_shaped.as_str()] {
        assert!(bearer(&server, token).await.is_err(), "{token}");
    }

    // 10. No wrong password counts here, with the block for spraying set
    // to more than three accounts in a minute
    let admin = test.account(ADMIN);
    admin
        .registry_update_setting(
            structs::Security {
                auth_ban_rate: Some(structs::Rate {
                    count: 3,
                    period: registry::types::duration::Duration::from_millis(60_000),
                }),
                ..Default::default()
            },
            &[Property::AuthBanRate],
        )
        .await;
    admin.reload_settings().await;
    install(&mut test, Some(channel.clone()));
    let server = test.server.clone();
    // Hearth's lockout and an outage are a try-later, and count nothing
    for mode in [Mode::Locked, Mode::Down] {
        hearth.set(mode);
        for attempt in 0..8 {
            let err = sign_in(&server, BOB, "a guess", "10.9.9.1")
                .await
                .unwrap_err();
            // Hearth's lockout is a wait; an outage is a check that could
            // not be made
            let expected = if mode == Mode::Locked {
                is_wait(&err)
            } else {
                is_unavailable(&err)
            };
            assert!(expected, "attempt {attempt}: {err:?}");
        }
        // The lockout's wait over before the next mode
        tokio::time::sleep(Duration::from_millis(2100)).await;
    }
    // Hearth's "no" is the protocol's ordinary failure, every time: for
    // one account eight times, and for eight different accounts from one
    // address, never a block and never a wait here (Hearth's own lockout
    // counts per account)
    hearth.set(Mode::Up);
    for n in 0..16 {
        let login = if n < 8 {
            BOB.to_string()
        } else {
            format!("person{n}@only.example.org")
        };
        let err = sign_in(&server, &login, "a guess", "10.9.9.2")
            .await
            .unwrap_err();
        assert!(
            err.matches(trc::EventType::Auth(trc::AuthEvent::Failed)),
            "{login}, attempt {n}: {err:?}"
        );
    }
    assert!(
        !server.is_ip_blocked("10.9.9.2".parse().unwrap()),
        "wrong passwords blocked the address"
    );

    // 11. Speed: 1,000 sign-ins Hearth must be asked about and the same
    // 1,000 again from the cache. The entries are kept for an hour here,
    // not SUCCESS_TTL: on a busy machine the first 1,000 alone can take
    // longer than five minutes, and the earliest entries would run out
    // before they are read again. How long an entry lasts does not change
    // what a lookup costs; running out is step 5's test.
    install(
        &mut test,
        Some(hearth.channel(Duration::from_secs(60 * 60))),
    );
    let server = test.server.clone();
    let secrets = (0..1000).map(|n| format!("speed-{n}")).collect::<Vec<_>>();
    let asked = hearth.asked();
    let mut cold = Vec::with_capacity(1000);
    for secret in &secrets {
        let started = Instant::now();
        sign_in(&server, ANN, secret, "127.0.0.1").await.unwrap();
        cold.push(started.elapsed());
    }
    assert_eq!(hearth.asked(), asked + 1000);
    let mut warm = Vec::with_capacity(1000);
    for secret in &secrets {
        let started = Instant::now();
        sign_in(&server, ANN, secret, "127.0.0.1").await.unwrap();
        warm.push(started.elapsed());
    }
    assert_eq!(hearth.asked(), asked + 1000, "all from the cache");
    println!("hearth sign-in, asked:  {}", summary(cold));
    println!("hearth sign-in, cached: {}", summary(warm));

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

// The tests below each start a server of their own, so each check runs
// (and can fail) on its own.

/// What each test below starts from: a server with the administrator
/// ADMIN, and a stand-in for Hearth the server has its channel to.
async fn with_channel(name: &str) -> (TestServer, Hearth, Arc<HearthChannel>) {
    let mut test = server(name).await;
    let admin = test.create_admin_account(ADMIN).await;
    test.insert_account(admin);
    let hearth = Hearth::start().await;
    let channel = hearth.channel(TTL);
    install(&mut test, Some(channel.clone()));
    (test, hearth, channel)
}

#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_login_must_be_a_mailbox() {
    let (test, hearth, _channel) = with_channel("hearth_auth_tests_login_must_be_a_mailbox").await;
    let admin = test.account(ADMIN);
    admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    admin
        .create_group_account("team@example.com", "Team", &[])
        .await;
    let domain = admin.find_or_create_domain("example.com").await;
    admin
        .registry_create_object(structs::MailingList {
            name: "news".to_string(),
            recipients: registry::types::map::Map::new(vec![ANN.to_string()]),
            domain_id: domain,
            ..Default::default()
        })
        .await;
    let logins = [
        "team@example.com",
        "news@example.com",
        "nobody@example.com",
        "ann@nowhere.example",
    ];
    for login in logins.iter().chain([&ANN]) {
        hearth.grant(login, "hearth-yes", ANN);
    }
    // Ann's own login opens her mailbox
    assert!(imap(ANN, "hearth-yes").await.contains(" OK "));
    let server = test.server.clone();
    for login in logins {
        let asked = hearth.asked();
        let line = imap(login, "hearth-yes").await;
        assert!(
            line.contains("NO [AUTHENTICATIONFAILED]"),
            "{login}: {line}"
        );
        // Every login reaches Hearth, whose yes the binding refuses
        assert_eq!(hearth.asked(), asked + 1, "{login}: Hearth was asked");
        assert_eq!(hearth.last()["login"], login);
        // Also when the yes is remembered
        let err = sign_in(&server, login, "hearth-yes", "127.0.0.1")
            .await
            .unwrap_err();
        assert!(
            err.matches(trc::EventType::Auth(trc::AuthEvent::Failed)),
            "{login}: {err:?}"
        );
    }
    println!("hearth_auth_tests_login_must_be_a_mailbox: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_waiting_sign_ins_are_capped() {
    use common::hearth::auth::MAX_IN_FLIGHT;
    let (test, hearth, _channel) =
        with_channel("hearth_auth_tests_waiting_sign_ins_are_capped").await;
    let admin = test.account(ADMIN);
    admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    let server = test.server.clone();

    hearth.set(Mode::Slow);
    let mut waiting = tokio::task::JoinSet::new();
    for n in 0..MAX_IN_FLIGHT {
        let server = server.clone();
        waiting.spawn(async move {
            sign_in(&server, BOB, &format!("speed-{n}"), "10.7.7.1")
                .await
                .map(|token| token.account_id())
        });
    }
    // Let them all reach Hearth
    tokio::time::sleep(Duration::from_millis(500)).await;
    let asked = hearth.asked();
    assert_eq!(asked, MAX_IN_FLIGHT, "all of them are waiting for Hearth");
    for n in 0..6 {
        let started = Instant::now();
        let err = sign_in(&server, BOB, &format!("speed-late-{n}"), "10.7.7.2")
            .await
            .unwrap_err();
        assert!(is_unavailable(&err), "attempt {n}: {err:?}");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "answered at once: {:?}",
            started.elapsed()
        );
    }
    assert_eq!(hearth.asked(), asked, "Hearth heard none of them");
    let mut signed_in = 0;
    while let Some(done) = waiting.join_next().await {
        done.unwrap().expect("a waiting sign-in");
        signed_in += 1;
    }
    assert_eq!(signed_in, MAX_IN_FLIGHT);
    // Room again, and the address that met the cap six times isn't banned
    hearth.set(Mode::Up);
    sign_in(&server, BOB, "speed-late-0", "10.7.7.2")
        .await
        .expect("room again, no ban");
    println!("hearth_auth_tests_waiting_sign_ins_are_capped: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_an_outage_bans_nobody() {
    let (mut test, hearth, channel) = with_channel("hearth_auth_tests_outage").await;
    let admin = test.account(ADMIN);
    admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    admin
        .registry_update_setting(
            structs::Security {
                auth_ban_rate: Some(structs::Rate {
                    count: 3,
                    period: registry::types::duration::Duration::from_millis(60_000),
                }),
                ..Default::default()
            },
            &[Property::AuthBanRate],
        )
        .await;
    admin.reload_settings().await;
    install(&mut test, Some(channel.clone()));
    let server = test.server.clone();

    hearth.set(Mode::Down);
    for attempt in 0..20 {
        let login = if attempt % 2 == 0 {
            ANN
        } else {
            "nobody@example.com"
        };
        let err = sign_in(&server, login, &format!("hearth-{attempt}"), "10.20.0.1")
            .await
            .unwrap_err();
        assert!(
            is_unavailable(&err) && !is_ban(&err),
            "attempt {attempt}: {err:?}"
        );
    }
    // The protocols' try-later replies, from a client on this host
    let line = imap(ANN, "hearth-imap-outage").await;
    assert!(line.contains("NO [UNAVAILABLE]"), "{line}");
    let mut session = submission(&test).await;
    session
        .auth_plain(ANN, "hearth-smtp-outage", "454 4.7.0")
        .await;
    assert_eq!(jmap(ANN, "hearth-jmap-outage").await.status, 503);

    // Hearth back: its "no" is an ordinary failure every time, and nothing
    // here makes the account wait or blocks the address (Hearth counts)
    hearth.set(Mode::Up);
    for attempt in 0..8 {
        let err = sign_in(&server, ANN, "a wrong guess", "10.20.0.1")
            .await
            .unwrap_err();
        assert!(
            err.matches(trc::EventType::Auth(trc::AuthEvent::Failed)),
            "attempt {attempt}: {err:?}"
        );
    }
    assert!(!server.is_ip_blocked("10.20.0.1".parse().unwrap()));
    println!("hearth_auth_tests_an_outage_bans_nobody: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// `POST /api/hearth/end-sign-ins` as Hearth calls it, with `key` as the
/// bearer token: the answer's status.
async fn end_sign_ins(key: Option<&str>, body: &str) -> u16 {
    end_sign_ins_from(key, body, None).await
}

/// As [`end_sign_ins`], through a reverse proxy that names the caller
/// `forwarded` in X-Forwarded-For (the test client is on loopback, a
/// trusted proxy).
async fn end_sign_ins_from(key: Option<&str>, body: &str, forwarded: Option<&str>) -> u16 {
    let mut request = http()
        .post("https://127.0.0.1:8899/api/hearth/end-sign-ins")
        .header("content-type", "application/json")
        .body(body.to_string());
    if let Some(key) = key {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    if let Some(forwarded) = forwarded {
        request = request.header("x-forwarded-for", forwarded);
    }
    request.send().await.unwrap().status().as_u16()
}

/// Hearth's provisioning key: an API key of the server's administrator.
async fn provisioning_key(admin: &crate::utils::account::Account) -> String {
    admin
        .registry_create([structs::ApiKey {
            description: "Hearth provisioning".into(),
            ..Default::default()
        }])
        .await
        .created(0)
        .text_field("secret")
        .to_string()
}

/// A mailbox's app-password sign-ins end at once when Hearth says so (an
/// app password revoked, the person disabled or deleted), however long
/// the channel would still remember Hearth's yes: new IMAP, submission and
/// JMAP (HTTP) sign-ins are refused, an IMAP IDLE is ended, and the
/// mailbox's other passwords and other mailboxes keep working. The same
/// when the account itself changes here (a new password, as Hearth sets
/// one on a departed person's kept mailbox). 2026-12-10: a deleted
/// person's phone password still opened the mailbox over IMAP for 3.5
/// minutes, until the remembered yes ran out.
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_ended_sign_ins_stop_at_once() {
    let mut test = server("hearth_auth_tests_ended_sign_ins_stop_at_once").await;
    let admin = test.create_admin_account(ADMIN).await;
    test.insert_account(admin);
    let hearth = Hearth::start().await;
    // An hour: within this test only an ended sign-in refuses a yes
    let channel = hearth.channel(Duration::from_secs(3600));
    install(&mut test, Some(channel.clone()));
    let admin = test.account(ADMIN);
    admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    let bob = admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    hearth.grant(ANN, "hearth-ann", ANN);
    hearth.grant(ANN, "hearth-ann-laptop", ANN);
    hearth.grant(BOB, "hearth-bob", BOB);
    let key = provisioning_key(&admin).await;
    let key = Some(key.as_str());

    // Signed in everywhere; the second round answered from what is
    // remembered (the channel's yes, the HTTP sign-in cache)
    for _ in 0..2 {
        assert!(imap(ANN, "hearth-ann").await.contains(" OK "));
        assert!(imap(ANN, "hearth-ann-laptop").await.contains(" OK "));
        assert_eq!(jmap(ANN, "hearth-ann").await.status, 200);
        assert!(imap(BOB, "hearth-bob").await.contains(" OK "));
    }
    let mut session = submission(&test).await;
    session.auth_plain(ANN, "hearth-ann", "235 2.7.0").await;
    // A mail program sitting in IDLE with the password about to go
    let mut idle = ImapConnection::connect(b"_y ").await;
    idle.authenticate(ANN, "hearth-ann").await;
    idle.send("SELECT INBOX").await;
    idle.assert_read(Type::Tagged, imap_proto::ResponseType::Ok)
        .await;
    idle.send("IDLE").await;
    idle.assert_read(Type::Continuation, imap_proto::ResponseType::Ok)
        .await;

    // One that stays connected and busy, outside IDLE, and Bob's
    let mut busy = ImapConnection::connect(b"_b ").await;
    busy.authenticate(ANN, "hearth-ann").await;
    let mut bobs = ImapConnection::connect(b"_o ").await;
    bobs.authenticate(BOB, "hearth-bob").await;

    // Revoked in Hearth: without word from Hearth the yes still answers
    hearth.revoke(ANN, "hearth-ann");
    let asked = hearth.asked();
    assert!(imap(ANN, "hearth-ann").await.contains(" OK "));
    assert_eq!(hearth.asked(), asked, "answered from what is remembered");

    // Refused: no key, a body without an address
    let ann_ended = json!({"account": "Ann@Example.com"}).to_string();
    assert_eq!(end_sign_ins(None, &ann_ended).await, 401);
    assert_eq!(end_sign_ins(key, "{}").await, 400);
    assert_eq!(end_sign_ins(key, "not json").await, 400);
    // Through a reverse proxy from outside the private network, with the
    // key: unknown, whatever the proxy's own address (the listener reads
    // no forwarding header for its limits here; 204 before 2026-12-12)
    assert_eq!(
        end_sign_ins_from(key, &ann_ended, Some("8.8.8.8")).await,
        404
    );
    assert!(imap(ANN, "hearth-ann").await.contains(" OK "));
    // From the private network through it: as Hearth's own call
    let nobody = json!({"account": "nobody@example.com"}).to_string();
    assert_eq!(end_sign_ins_from(key, &nobody, Some("10.0.0.7")).await, 204);
    // An address nobody has: nothing to end, and no fault
    let nobody = json!({"account": "nobody@example.com"}).to_string();
    assert_eq!(end_sign_ins(key, &nobody).await, 204);
    assert!(imap(ANN, "hearth-ann").await.contains(" OK "));

    // Hearth says Ann's sign-ins ended (any case): refused at once on
    // every protocol, and the IDLE is ended so its program signs in again
    assert_eq!(end_sign_ins(key, &ann_ended).await, 204);
    let line = imap(ANN, "hearth-ann").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert_eq!(jmap(ANN, "hearth-ann").await.status, 401);
    let mut session = submission(&test).await;
    session.auth_plain(ANN, "hearth-ann", "535 5.7.8").await;
    let (lines, closed) = idle.read_for(Duration::from_secs(3)).await;
    assert!(
        closed && lines.iter().any(|line| line.starts_with("* BYE")),
        "{lines:?} closed: {closed}"
    );
    // The busy one ends at its next command; Bob's goes on
    busy.send("STATUS INBOX (MESSAGES)").await;
    let (lines, closed) = busy.read_for(Duration::from_secs(3)).await;
    assert!(
        closed && lines.len() == 1 && lines[0].starts_with("* BYE"),
        "{lines:?} closed: {closed}"
    );
    bobs.send("STATUS INBOX (MESSAGES)").await;
    bobs.assert_read(Type::Tagged, imap_proto::ResponseType::Ok)
        .await;
    // Ann's other password asks Hearth once and still opens her mailbox;
    // Bob's is still answered from what is remembered
    let asked = hearth.asked();
    assert!(imap(ANN, "hearth-ann-laptop").await.contains(" OK "));
    assert_eq!(hearth.asked(), asked + 1);
    assert!(imap(BOB, "hearth-bob").await.contains(" OK "));
    assert_eq!(hearth.asked(), asked + 1);

    // The account changed here (a new password, as Hearth sets one on a
    // departed person's kept mailbox): Hearth's yes goes with its token
    hearth.revoke(BOB, "hearth-bob");
    assert!(imap(BOB, "hearth-bob").await.contains(" OK "));
    let password = json!({"@type": "Password", "secret": "a new one nobody knows"});
    admin
        .registry_update_object(
            ObjectType::Account,
            bob.id(),
            json!({"credentials": {"0": password}}),
        )
        .await;
    let line = imap(BOB, "hearth-bob").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    bobs.send("STATUS INBOX (MESSAGES)").await;
    let (lines, closed) = bobs.read_for(Duration::from_secs(3)).await;
    assert!(
        closed && lines.len() == 1 && lines[0].starts_with("* BYE"),
        "{lines:?} closed: {closed}"
    );
    println!("hearth_auth_tests_ended_sign_ins_stop_at_once: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// A session stays open when Hearth's yes for its sign-in runs out: the
/// yes (five minutes live, a second here) says when Hearth is asked at the
/// next sign-in, not how long a mail program may stay connected.
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_a_session_outlives_the_yes() {
    let mut test = server("hearth_auth_tests_a_session_outlives_the_yes").await;
    let admin = test.create_admin_account(ADMIN).await;
    test.insert_account(admin);
    let hearth = Hearth::start().await;
    install(&mut test, Some(hearth.channel(Duration::from_secs(1))));
    test.account(ADMIN)
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    hearth.grant(ANN, "hearth-ann", ANN);

    let mut busy = ImapConnection::connect(b"_b ").await;
    busy.authenticate(ANN, "hearth-ann").await;
    let mut idle = ImapConnection::connect(b"_y ").await;
    idle.authenticate(ANN, "hearth-ann").await;
    idle.send("IDLE").await;
    idle.assert_read(Type::Continuation, imap_proto::ResponseType::Ok)
        .await;
    let mut stream = http()
        .get("https://127.0.0.1:8899/jmap/eventsource/?types=*&closeafter=no&ping=1")
        .basic_auth(ANN, Some("hearth-ann"))
        .send()
        .await
        .unwrap();
    assert_eq!(stream.status().as_u16(), 200);

    tokio::time::sleep(Duration::from_secs(4)).await;
    busy.send("STATUS INBOX (MESSAGES)").await;
    busy.assert_read(Type::Tagged, imap_proto::ResponseType::Ok)
        .await;
    let (lines, closed) = idle.read_for(Duration::from_secs(1)).await;
    assert!(!closed && lines.is_empty(), "{lines:?} closed: {closed}");
    // The pings of the first seconds are read at once; two more seconds of
    // them show the stream is still open
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(2) {
        let chunk = tokio::time::timeout(Duration::from_secs(3), stream.chunk())
            .await
            .expect("a ping within three seconds")
            .unwrap();
        assert!(chunk.is_some(), "the event stream ended");
    }
    println!("hearth_auth_tests_a_session_outlives_the_yes: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// A yes Hearth gave just before a revoke, for sign-ins still waiting for
/// it when Hearth said the sign-ins ended, opens those sign-ins (Hearth
/// said yes to them) and is not kept: the next IMAP and JMAP sign-ins are
/// refused at once. Before 2026-12-12 the late yes was remembered after
/// the forgetting had run, by the channel and by the HTTP sign-in cache,
/// and kept opening the mailbox for five minutes.
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_a_yes_from_before_the_end_is_not_kept() {
    let mut test = server("hearth_auth_tests_a_yes_from_before_the_end_is_not_kept").await;
    let admin = test.create_admin_account(ADMIN).await;
    test.insert_account(admin);
    let hearth = Hearth::start().await;
    // An hour: within this test only an ended sign-in refuses a yes
    let channel = hearth.channel(Duration::from_secs(3600));
    install(&mut test, Some(channel.clone()));
    let admin = test.account(ADMIN);
    admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    hearth.grant(ANN, "hearth-ann", ANN);
    let key = provisioning_key(&admin).await;

    // Hearth answers a second and a half late, its yes decided when asked
    hearth.set(Mode::Slow);
    let asked = hearth.asked();
    let imap_waiting = tokio::spawn(imap_waiting_for_hearth(ANN, "hearth-ann"));
    let jmap_waiting = tokio::spawn(jmap(ANN, "hearth-ann"));
    while hearth.asked() < asked + 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Revoked, and Hearth says so, while both wait for the yes
    hearth.revoke(ANN, "hearth-ann");
    let ann_ended = json!({"account": ANN}).to_string();
    assert_eq!(end_sign_ins(Some(&key), &ann_ended).await, 204);
    assert!(imap_waiting.await.unwrap().contains(" OK "));
    assert_eq!(jmap_waiting.await.unwrap().status, 200);

    // Hearth is asked again, and its no stands
    hearth.set(Mode::Up);
    let line = imap(ANN, "hearth-ann").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert_eq!(jmap(ANN, "hearth-ann").await.status, 401);
    println!("hearth_auth_tests_a_yes_from_before_the_end_is_not_kept: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}
