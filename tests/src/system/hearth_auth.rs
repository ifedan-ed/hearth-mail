/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Mail programs signing in with a Hearth app password
//! (docs/integration.md, section 6), against a throwaway server and a
//! stand-in for Hearth's internal listener.
//!
//! What is shown, in order:
//!
//! - without the channel a password this server doesn't hold is refused
//!   and nobody is asked;
//! - with it, IMAP, SMTP submission, JMAP and ActiveSync (HTTP Basic) sign
//!   in with a password only Hearth knows, Hearth is told the protocol and
//!   the client's address, and the session is the account's own;
//! - a stored password is checked here and Hearth never hears of it;
//! - a password neither side knows is refused, and asked about each time;
//! - a revoked app password works until its cache entry runs out and not
//!   after (the time is injected, two seconds here);
//! - Hearth naming an account this server doesn't have is a refusal;
//! - Hearth's lockout and a Hearth that is down are a temporary failure on
//!   every protocol, never a sign-in, while stored passwords keep working;
//! - `hearthAuthOnly` on a domain refuses its stored passwords, at once
//!   and without a restart, and gives them back when switched off;
//! - what counts toward the ban for repeated failures;
//! - the time a sign-in takes: 1,000 not yet cached, 1,000 cached, and a
//!   stored password for comparison (printed).

use crate::{
    smtp::session::TestSession,
    utils::{
        http::HttpRequest,
        imap::{ImapConnection, Type},
        server::{TestServer, TestServerBuilder},
    },
};
use ahash::AHashMap;
use base64::{Engine, engine::general_purpose::STANDARD};
use common::{
    Server,
    auth::AuthRequest,
    hearth::{HearthChannel, auth::SignInProtocol, settings::HearthSettings},
};
use directory::Credentials;
use registry::schema::{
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
use types::id::Id;

const KEY: &str = "a-key-for-the-stand-in-of-forty-characters";
const ADMIN: &str = "admin@example.com";
const ANN: &str = "ann@example.com";
const ANN_STORED: &str = "ann stored + extra safety";
const BOB: &str = "bob@only.example.org";
const BOB_STORED: &str = "bob stored + extra safety";
/// How long the stand-in's yes is remembered in this test.
const TTL: Duration = Duration::from_secs(2);

/// What the stand-in does with a request.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Answers from its list of app passwords.
    Up,
    /// Closes every connection without an answer.
    Down,
    /// 429 `{"error":"locked"}` with `Retry-After: 120`.
    Locked,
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

        let (status, extra, answer) = {
            let mut state = state.lock().unwrap();
            if state.mode == Mode::Down {
                return;
            }
            let has_key = head
                .to_lowercase()
                .contains(&format!("authorization: bearer {KEY}").to_lowercase());
            if !head.starts_with("POST /internal/mail/auth ") {
                (404, "", json!({"error": "not_found"}))
            } else if !has_key {
                (401, "", json!({"error": "unauthorized"}))
            } else {
                let asked: Value = serde_json::from_slice(&body).unwrap();
                let login = asked["login"].as_str().unwrap_or_default().to_string();
                let secret = asked["secret"].as_str().unwrap_or_default().to_string();
                state.asked.push(asked);
                if state.mode == Mode::Locked {
                    (429, "retry-after: 120\r\n", json!({"error": "locked"}))
                } else if let Some(account) = state.passwords.get(&(login.clone(), secret.clone()))
                {
                    (200, "", json!({"account": account, "scopes": ["mail"]}))
                } else if login == ANN && secret.starts_with("speed-") {
                    // The speed run's app passwords, a new one each time
                    (200, "", json!({"account": ANN, "scopes": ["mail"]}))
                } else {
                    (401, "", json!({"error": "invalid"}))
                }
            }
        };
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

/// Turns a domain's `hearthAuthOnly` on or off through the registry, as
/// the console does, and checks it was saved.
async fn set_hearth_only(
    test: &mut TestServer,
    channel: &Arc<HearthChannel>,
    domain: Id,
    on: bool,
) {
    let admin = test.account(ADMIN);
    admin
        .registry_update_object(ObjectType::Domain, domain, json!({"hearthAuthOnly": on}))
        .await;
    assert_eq!(
        admin
            .registry_get::<structs::Domain>(domain)
            .await
            .hearth_auth_only,
        on
    );
    install(test, Some(channel.clone()));
}

/// The last line of an IMAP sign-in on a new connection.
async fn imap(user: &str, pass: &str) -> String {
    let mut imap = ImapConnection::connect(b"_x ").await;
    let creds = STANDARD.encode(format!("\0{user}\0{pass}"));
    imap.send(&format!(
        "AUTHENTICATE PLAIN {{{}+}}\r\n{creds}",
        creds.len()
    ))
    .await;
    imap.read(Type::Tagged).await.pop().unwrap_or_default()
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
                    mfa_token: None,
                },
                0,
                ip.parse::<IpAddr>().unwrap(),
            ),
            SignInProtocol::Imap,
        )
        .await
}

fn is_ban(err: &trc::Error) -> bool {
    err.matches(trc::EventType::Security(
        trc::SecurityEvent::AuthenticationBan,
    ))
}

fn is_unavailable(err: &trc::Error) -> bool {
    err.matches(trc::EventType::Auth(trc::AuthEvent::HearthUnavailable))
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

#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests() {
    let mut test = TestServerBuilder::new("hearth_auth_tests")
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
        .await;
    let admin = test.create_admin_account(ADMIN).await;
    test.insert_account(admin);
    let admin = test.account(ADMIN);
    let ann = admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    let bob = admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;

    let hearth = Hearth::start().await;
    for (secret, account) in [
        ("hearth-imap", ANN),
        ("hearth-smtp", ANN),
        ("hearth-jmap", ANN),
        ("hearth-eas", ANN),
        ("hearth-revocable", ANN),
        ("hearth-ghost", "ghost@example.com"),
    ] {
        hearth.grant(ANN, secret, account);
    }
    hearth.grant(BOB, "hearth-bob", BOB);

    // 1. No channel: nothing changes and nobody is asked
    let line = imap(ANN, "hearth-imap").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert!(imap(ANN, ANN_STORED).await.contains(" OK "));
    assert_eq!(hearth.asked(), 0);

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

    // JMAP over HTTP Basic: the session a stored password gives
    let with_hearth = jmap(ANN, "hearth-jmap").await;
    assert_eq!(with_hearth.status, 200, "{}", with_hearth.body);
    assert_eq!(hearth.asked(), 3);
    assert_eq!(hearth.last()["protocol"], "jmap");
    let with_stored = jmap(ANN, ANN_STORED).await;
    assert_eq!(with_stored.status, 200);
    let (a, b): (Value, Value) = (
        serde_json::from_str(&with_hearth.body).unwrap(),
        serde_json::from_str(&with_stored.body).unwrap(),
    );
    assert_eq!(a["username"], ANN);
    assert_eq!(a["primaryAccounts"], b["primaryAccounts"]);
    assert_eq!(a["accounts"], b["accounts"]);
    assert_eq!(a["capabilities"], b["capabilities"]);
    // The same permissions, read at the server
    let server = test.server.clone();
    let via_hearth = sign_in(&server, ANN, "hearth-jmap", "127.0.0.1")
        .await
        .unwrap();
    let via_stored = sign_in(&server, ANN, ANN_STORED, "127.0.0.1")
        .await
        .unwrap();
    assert_eq!(via_hearth.account_id(), ann.id().document_id());
    assert_eq!(via_hearth.account_id(), via_stored.account_id());
    assert_eq!(via_hearth.permissions(), via_stored.permissions());
    assert!(via_hearth.expires_at().is_some() && via_stored.expires_at().is_none());

    // ActiveSync: a phone's first request
    let eas = HttpRequest::with_credentials(8899, ANN, "hearth-eas")
        .send_full(Method::OPTIONS, "/Microsoft-Server-ActiveSync", None, None)
        .await;
    assert_eq!(eas.status, 200, "{}", eas.body);
    assert_eq!(hearth.last()["protocol"], "activesync");
    assert_eq!(hearth.last()["secret"], "hearth-eas");
    let asked = hearth.asked();

    // 3. A stored password is this server's business alone
    assert!(imap(ANN, ANN_STORED).await.contains(" OK "));
    assert!(imap(BOB, BOB_STORED).await.contains(" OK "));
    assert_eq!(hearth.asked(), asked);

    // 4. A password nobody knows: refused, and never remembered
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
    assert_eq!(locked.retry_after(), Some(120));
    assert!(imap(ANN, ANN_STORED).await.contains(" OK "));

    // 8. Hearth down: the same, and stored passwords still work
    hearth.set(Mode::Down);
    let line = imap(ANN, "hearth-fresh").await;
    assert!(line.contains("NO [UNAVAILABLE]"), "{line}");
    let mut session = submission(&test).await;
    session.auth_plain(ANN, "hearth-fresh", "454 4.7.0").await;
    assert_eq!(jmap(ANN, "hearth-fresh").await.status, 503);
    assert!(imap(ANN, ANN_STORED).await.contains(" OK "));
    assert_eq!(jmap(ANN, ANN_STORED).await.status, 200);
    hearth.set(Mode::Up);
    assert!(imap(ANN, "hearth-fresh").await.contains(" OK "));

    // 9. hearthAuthOnly on Bob's domain: his stored password is refused
    // from the next sign-in, Hearth's word alone counts, and Ann's domain
    // is untouched
    set_hearth_only(&mut test, &channel, only_domain, true).await;
    let line = imap(BOB, BOB_STORED).await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert_eq!(hearth.last()["login"], BOB, "Hearth was asked instead");
    assert_eq!(jmap(BOB, BOB_STORED).await.status, 401);
    let mut session = submission(&test).await;
    session.auth_plain(BOB, BOB_STORED, "535 5.7.8").await;
    assert!(imap(BOB, "hearth-bob").await.contains(" OK "));
    assert!(imap(ANN, ANN_STORED).await.contains(" OK "));
    // With Hearth down his stored password is no way in either
    hearth.set(Mode::Down);
    let line = imap(BOB, BOB_STORED).await;
    assert!(line.contains("NO [UNAVAILABLE]"), "{line}");
    hearth.set(Mode::Up);
    // Switched off, his stored password is good again
    set_hearth_only(&mut test, &channel, only_domain, false).await;
    assert!(imap(BOB, BOB_STORED).await.contains(" OK "));
    let _ = bob;
    let admin = test.account(ADMIN);

    // 10. What counts toward the ban for repeated failures (three in a
    // minute here)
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
    let channel = hearth.channel(TTL);
    set_hearth_only(&mut test, &channel, only_domain, true).await;
    let server = test.server.clone();
    // Hearth's lockout and an outage don't: nothing was checked here
    for mode in [Mode::Locked, Mode::Down] {
        hearth.set(mode);
        for attempt in 0..8 {
            let err = sign_in(&server, BOB, "a guess", "10.9.9.1")
                .await
                .unwrap_err();
            assert!(is_unavailable(&err), "attempt {attempt}: {err:?}");
        }
    }
    // Hearth's refusal does, like a wrong password
    hearth.set(Mode::Up);
    let mut banned = false;
    for _ in 0..8 {
        let err = sign_in(&server, BOB, "a guess", "10.9.9.2")
            .await
            .unwrap_err();
        if is_ban(&err) {
            banned = true;
            break;
        }
        assert!(err.matches(trc::EventType::Auth(trc::AuthEvent::Failed)));
    }
    assert!(banned, "Hearth's refusals must end in a ban");
    // And so does a wrong stored password while Hearth is away: guessing
    // the passwords held here is never free
    hearth.set(Mode::Down);
    let mut banned = false;
    for _ in 0..8 {
        let err = sign_in(&server, "carl@example.com", "a guess", "10.9.9.3")
            .await
            .unwrap_err();
        if is_ban(&err) {
            banned = true;
            break;
        }
        assert!(is_unavailable(&err), "{err:?}");
    }
    assert!(banned, "wrong stored passwords must end in a ban");
    hearth.set(Mode::Up);

    // 11. Speed, with the real cache time: 1,000 sign-ins Hearth must be
    // asked about, the same 1,000 again from the cache, and a stored
    // password for comparison
    install(
        &mut test,
        Some(hearth.channel(common::hearth::auth::SUCCESS_TTL)),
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
    let mut stored = Vec::with_capacity(100);
    for _ in 0..100 {
        let started = Instant::now();
        sign_in(&server, ANN, ANN_STORED, "127.0.0.1")
            .await
            .unwrap();
        stored.push(started.elapsed());
    }
    println!("hearth sign-in, asked:  {}", summary(cold));
    println!("hearth sign-in, cached: {}", summary(warm));
    println!("stored password:        {}", summary(stored));

    if test.is_reset() {
        test.temp_dir.delete();
    }
}
