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
//!   the client's address, and the session is the account's, mail only;
//! - an administrator's Hearth app password reads and sends mail on every
//!   protocol and opens nothing else: no management API, no registry, no
//!   API keys or app passwords, no password or settings change;
//! - a stored password is checked here and Hearth never hears of it;
//! - a password neither side knows is refused, and asked about each time;
//! - a revoked app password works until its cache entry runs out and not
//!   after (the time is injected, two seconds here);
//! - Hearth naming an account this server doesn't have, a group, or
//!   another account than the one signed in as is a refusal; a locked
//!   account stays shut, cached or not; master-user sign-ins and the
//!   recovery administrator never reach Hearth;
//! - Hearth's lockout and a Hearth that is down are a temporary failure on
//!   every protocol, never a sign-in, while stored passwords keep working;
//! - Hearth's lockout is kept for its wait, per login and password: a
//!   hundred tries of one held-back password cost Hearth one request, and
//!   another password is asked;
//! - `hearthAuthOnly` on a domain refuses its stored passwords, at once
//!   and without a restart (an alias login too), and gives them back when
//!   switched off; it can't be turned on without the channel, nor without
//!   the phone bridge (the ActiveSync DAV bridge) set for Hearth;
//! - on such a domain OAuth gives mail to nobody: the sign-in page refuses
//!   a stored password except an administrator's admin console, whose
//!   token reaches no mail; a refresh token from before the switch brings
//!   no mail back;
//! - on a Hearth-checked domain no wrong password counts here: Hearth's
//!   "no", however many accounts it is for, never blocks an address and
//!   never makes an account wait (Hearth's own lockout does that);
//! - the time a sign-in takes: 1,000 not yet cached, 1,000 cached, and a
//!   stored password for comparison (printed).
//!
//! And, each on a server of its own (`hearth_auth_tests_*`): switching
//! `hearthAuthOnly` drops the domain's cached HTTP sign-ins; an
//! administrator's console on such a domain has no way to mail (no app
//! password or API key for itself, no message download, no
//! impersonation, no master sign-in) while its ordinary pages work; the
//! login must be a person's mailbox address here; an external directory's
//! token obeys the switch; at most 64 sign-ins wait for Hearth.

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
    dav_bridge::{DavSettings, RawSettings},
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
use types::id::Id;

const KEY: &str = "a-key-for-the-stand-in-of-forty-characters";
const ADMIN: &str = "admin@example.com";
const ANN: &str = "ann@example.com";
const ANN_STORED: &str = "ann stored + extra safety";
const BOB: &str = "bob@only.example.org";
const BOB_STORED: &str = "bob stored + extra safety";
/// Bob's address in Ann's domain
const BOBBY: &str = "bobby@example.com";
/// An administrator in Bob's domain (only.example.org)
const BOSS: &str = "boss@only.example.org";
/// What `create_admin_account` gives an administrator
const ADMIN_STORED: &str = "these_pretzels_are_making_me_thirsty";
/// An account the test locks
const CLEO: &str = "cleo@example.com";
const CLEO_STORED: &str = "cleo stored + extra safety";
/// The admin console's built-in client and where it returns
const CONSOLE_CLIENT: &str = "hearth-mail-admin";
const CONSOLE: &str = "https://console.example.org";
const CALLBACK: &str = "https://console.example.org/oauth/callback";
const APP_REDIRECT: &str = "com.example.app:/cb";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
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

/// Gives the server the phone bridge's settings, or takes them away (the
/// test process has none: its environment sets no HEARTH_MAIL_DAV_URL). Only
/// the registry's write rule reads them here, so a reload that drops them
/// again does no harm.
fn install_bridge(test: &mut TestServer, bridge: Option<DavSettings>) {
    let mut core = (*test.server.inner.shared_core.load_full()).clone();
    core.dav_bridge = bridge;
    test.server.inner.shared_core.store(Arc::new(core));
    test.reload_core();
}

/// The phone bridge as a deployment beside Hearth sets it, but for how it
/// signs in to the cloud (`passthrough` is Hearth's).
fn bridge(auth: &str) -> DavSettings {
    common::dav_bridge::parse(RawSettings {
        url: Some("http://hearth:8080/remote.php/dav"),
        auth: Some(auth),
        scheduling: Some("server"),
        missing_folders: Some("leave"),
        private_network: Some("true"),
    })
    .expect("valid settings")
    .expect("the bridge on")
}

/// Turns a domain's `hearthAuthOnly` on or off through the registry, as
/// the console does, and checks it was saved.
async fn set_hearth_only(
    test: &mut TestServer,
    channel: &Arc<HearthChannel>,
    domain: Id,
    on: bool,
) {
    // The switch is refused without the channel and the phone bridge set
    // for Hearth: give both first (a reload since may have dropped them),
    // and the channel again after the reload this write causes
    install(test, Some(channel.clone()));
    install_bridge(test, Some(bridge("passthrough")));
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

/// The OAuth sign-in page's password sign-in for `client`: the page's
/// answer (`"type": "authenticated"` with a code, or a failure).
/// A request the page refuses outright (an HTTP error) comes back as
/// `{"type": "httpError", "status": ...}`.
async fn oauth_sign_in(client: &str, redirect: &str, user: &str, pass: &str) -> Value {
    let response = http()
        .post("https://127.0.0.1:8899/api/auth")
        .header("content-type", "application/json")
        .body(
            json!({
                "type": "authCode", "accountName": user, "accountSecret": pass,
                "clientId": client, "redirectUri": redirect,
                "codeChallenge": PKCE_CHALLENGE, "codeChallengeMethod": "S256"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap_or_default();
    match serde_json::from_str::<Value>(&body) {
        Ok(answer) if status == 200 => answer,
        _ => json!({"type": "httpError", "status": status, "body": body}),
    }
}

/// The token endpoint's answer for a code or a refresh token.
async fn oauth_token(form: &[(&str, &str)]) -> Value {
    http()
        .post("https://127.0.0.1:8899/auth/token")
        .form(form)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()
}

/// A code from the sign-in page exchanged for tokens.
async fn oauth_tokens(client: &str, redirect: &str, user: &str, pass: &str) -> Value {
    let page = oauth_sign_in(client, redirect, user, pass).await;
    assert_eq!(page["type"], "authenticated", "{page}");
    oauth_token(&[
        ("grant_type", "authorization_code"),
        ("code", page["client_code"].as_str().unwrap()),
        ("client_id", client),
        ("redirect_uri", redirect),
        ("code_verifier", PKCE_VERIFIER),
    ])
    .await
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

/// A Basic sign-in as the OAuth page makes it, for the console or not.
async fn page_sign_in(
    server: &Server,
    user: &str,
    pass: &str,
    console: bool,
) -> trc::Result<AccessToken> {
    server
        .authenticate_for_client(
            &AuthRequest::from_credentials(
                Credentials::Basic {
                    username: user.into(),
                    secret: pass.into(),
                    mfa_token: None,
                },
                0,
                "127.0.0.1".parse::<IpAddr>().unwrap(),
            ),
            console,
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
    let bob = admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[BOBBY], vec![])
        .await;
    let cleo = admin
        .create_user_account(CLEO, CLEO_STORED, "Cleo Clark", &[], vec![])
        .await;
    admin
        .create_group_account("team@example.com", "Team", &[])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;
    let boss = test.create_admin_account(BOSS).await;
    test.insert_account(boss);
    let admin = test.account(ADMIN);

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
    hearth.grant(BOBBY, "hearth-bobby", BOB);
    hearth.grant(ADMIN, "hearth-admin", ADMIN);
    hearth.grant(CLEO, "hearth-cleo", CLEO);

    // 0. hearthAuthOnly can't be turned on without the channel: it would
    // be a switch that does nothing
    let refused = admin
        .registry_update_object_expect_err(
            ObjectType::Domain,
            only_domain,
            json!({"hearthAuthOnly": true}),
        )
        .await;
    assert_eq!(
        refused.properties.as_deref(),
        Some(&["hearthAuthOnly".to_string()][..]),
        "{:?}",
        refused.description
    );
    assert!(
        !admin
            .registry_get::<structs::Domain>(only_domain)
            .await
            .hearth_auth_only
    );

    // 0b. Nor with the channel but without the phone bridge set for
    // Hearth: phones there would get an Exchange account whose calendars
    // and contacts stay empty. No bridge, and a bridge that signs in to
    // its cloud another way, are refused, each naming what is missing.
    let channel = hearth.channel(TTL);
    install(&mut test, Some(channel.clone()));
    for (settings, named) in [
        (None, "HEARTH_MAIL_DAV_URL"),
        (
            Some(bridge("app-password")),
            "HEARTH_MAIL_DAV_AUTH=passthrough",
        ),
    ] {
        install_bridge(&mut test, settings);
        let admin = test.account(ADMIN);
        let refused = admin
            .registry_update_object_expect_err(
                ObjectType::Domain,
                only_domain,
                json!({"hearthAuthOnly": true}),
            )
            .await;
        assert_eq!(
            refused.properties.as_deref(),
            Some(&["hearthAuthOnly".to_string()][..]),
            "{:?}",
            refused.description
        );
        let description = refused.description.unwrap_or_default();
        assert!(
            description.contains("phone bridge") && description.contains(named),
            "{description}"
        );
        assert!(
            !admin
                .registry_get::<structs::Domain>(only_domain)
                .await
                .hearth_auth_only
        );
    }
    // With the bridge set for Hearth the switch is taken; off again, and
    // the channel taken away, for what follows
    set_hearth_only(&mut test, &channel, only_domain, true).await;
    set_hearth_only(&mut test, &channel, only_domain, false).await;
    install(&mut test, None);
    install_bridge(&mut test, None);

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

    // JMAP over HTTP Basic: the same account and its mail, and no more
    // than the stored password's session (masked addresses, which make
    // new addresses, are not mail and are left out)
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
    let (a_primary, b_primary) = (
        a["primaryAccounts"].as_object().unwrap(),
        b["primaryAccounts"].as_object().unwrap(),
    );
    for capability in [
        "urn:ietf:params:jmap:mail",
        "urn:ietf:params:jmap:submission",
        "urn:ietf:params:jmap:vacationresponse",
        "urn:ietf:params:jmap:sieve",
    ] {
        assert_eq!(
            a_primary.get(capability),
            b_primary.get(capability),
            "{capability}"
        );
        assert!(a_primary.contains_key(capability), "{capability}");
    }
    assert!(
        a_primary
            .keys()
            .all(|capability| b_primary.contains_key(capability)),
        "{a_primary:?}"
    );
    assert!(!a_primary.contains_key("https://www.fastmail.com/dev/maskedemail"));
    assert_eq!(
        a["accounts"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        b["accounts"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>()
    );
    // The same account, read at the server, and mail only: the account's
    // mail permissions and none of its others, with its own origin
    let server = test.server.clone();
    let via_hearth = sign_in(&server, ANN, "hearth-jmap", "127.0.0.1")
        .await
        .unwrap();
    let via_stored = sign_in(&server, ANN, ANN_STORED, "127.0.0.1")
        .await
        .unwrap();
    assert_eq!(via_hearth.account_id(), ann.id().document_id());
    assert_eq!(via_hearth.account_id(), via_stored.account_id());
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
        Permission::SysAppPasswordCreate,
        Permission::SysApiKeyCreate,
        Permission::SysAccountPasswordUpdate,
        Permission::SysAccountSettingsUpdate,
    ] {
        assert!(via_stored.has_permission(permission), "{permission:?}");
        assert!(!via_hearth.has_permission(permission), "{permission:?}");
    }
    assert_eq!(via_hearth.origin(), Some(&Via::HearthAppPassword));
    assert!(via_hearth.expires_at().is_some() && via_stored.expires_at().is_none());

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
    let eas = HttpRequest::with_credentials(8899, ADMIN, "hearth-admin")
        .send_full(Method::OPTIONS, "/Microsoft-Server-ActiveSync", None, None)
        .await;
    assert_eq!(eas.status, 200, "{}", eas.body);
    // The registry through JMAP: no account list, no API key, no app
    // password, no password or settings change
    let account_id = test.account(ADMIN).id_string().to_string();
    for (method, arguments) in [
        ("x:Account/query", json!({})),
        (
            "x:ApiKey/set",
            json!({"create": {"k": {"description": "from a phone"}}}),
        ),
        (
            "x:AppPassword/set",
            json!({"create": {"p": {"description": "from a phone"}}}),
        ),
        (
            "x:Account/set",
            json!({"update": {account_id.clone(): {"description": "changed"}}}),
        ),
    ] {
        let answer = jmap_call(ADMIN, "hearth-admin", REGISTRY, method, arguments).await;
        assert!(is_forbidden(&answer), "{method}: {answer:?}");
    }
    // And the stored password, for comparison, may
    let answer = jmap_call(ADMIN, ADMIN_STORED, REGISTRY, "x:Account/query", json!({})).await;
    assert!(
        matches!(&answer, Ok((name, _)) if name == "x:Account/query"),
        "{answer:?}"
    );
    // The management API's own paths never ask Hearth: refused unasked
    let asked_before_api = hearth.asked();
    let api = HttpRequest::with_credentials(8899, ADMIN, "hearth-admin")
        .send_full(Method::GET, "/api/account", None, None)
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
        Permission::SysAccountPasswordUpdate,
        Permission::SysAccountSettingsUpdate,
        Permission::SysApiKeyCreate,
        Permission::SysAppPasswordCreate,
        Permission::SysDomainUpdate,
        Permission::Impersonate,
    ] {
        assert!(
            !admin_via_hearth.has_permission(permission),
            "{permission:?}"
        );
    }
    assert!(hearth.asked() > asked_before_admin);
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

    // 6b. Hearth names a group, or a person other than the one signing in:
    // refused, whatever Hearth says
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

    // 6c. Master-user sign-ins and the recovery administrator are this
    // server's own: Hearth never hears of them
    let asked = hearth.asked();
    let master = format!("{ANN}%{ADMIN}");
    assert!(imap(&master, ADMIN_STORED).await.contains(" OK "));
    let line = imap(&master, "hearth-admin").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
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
    // Up again; Ann's login is asked about once the lockout's wait is over,
    // and the phone's retry of the same request signs in
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(imap(ANN, "hearth-fresh").await.contains(" OK "));
    let eas = HttpRequest::with_credentials(8899, ANN, "hearth-fresh")
        .send_full(Method::OPTIONS, "/Microsoft-Server-ActiveSync", None, None)
        .await;
    assert_eq!(eas.status, 200, "{}", eas.body);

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
    // Signing in with his address in Ann's domain changes nothing: the
    // account's own domain decides, and Hearth's yes for that login opens
    // his mailbox, as the login is his
    let line = imap(BOBBY, BOB_STORED).await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert_eq!(hearth.last()["login"], BOBBY);
    assert!(imap(BOBBY, "hearth-bobby").await.contains(" OK "));
    // Hearth's lockout is kept here for its wait, for that login and
    // password: on this domain, where no stored password is tried, a
    // hundred tries of one held-back password at Bob's login cost Hearth
    // one request, and count nothing here. Another password is asked, so
    // a right one is never shut out by a wrong one's wait
    hearth.set(Mode::Locked);
    let asked = hearth.asked();
    for n in 0..100 {
        let err = sign_in(&server, BOB, "a revoked password", "10.9.8.7")
            .await
            .unwrap_err();
        assert!(is_wait(&err), "try {n}: {err:?}");
    }
    assert_eq!(hearth.asked(), asked + 1);
    let err = sign_in(&server, BOB, "another password", "10.9.8.7")
        .await
        .unwrap_err();
    assert!(is_wait(&err), "{err:?}");
    assert_eq!(hearth.asked(), asked + 2, "another password is asked");
    hearth.set(Mode::Up);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    // With Hearth down his stored password is no way in either
    hearth.set(Mode::Down);
    let line = imap(BOB, BOB_STORED).await;
    assert!(line.contains("NO [UNAVAILABLE]"), "{line}");
    hearth.set(Mode::Up);
    // Switched off, his stored password is good again
    set_hearth_only(&mut test, &channel, only_domain, false).await;
    assert!(imap(BOB, BOB_STORED).await.contains(" OK "));

    // 9b. OAuth on a hearthAuthOnly domain: no token reaches mail, from
    // a stored password or from a token issued before the switch. The
    // console's client is registered for its address (as HEARTH_MAIL_ADMIN_URL
    // does), and an app's, plus one claiming the console's redirect
    let admin = test.account(ADMIN);
    let set = admin
        .jmap_request(
            &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"],
            json!([["hearth-mail:FrontEnds/set", {
                "accountId": admin.id_string(),
                "update": {"singleton": {"adminUrl": CONSOLE}}
            }, "0"]]),
        )
        .await;
    assert!(
        set.0.pointer("/methodResponses/0/1/updated").is_some(),
        "{}",
        set.0
    );
    let register = |redirect: &'static str| async move {
        let client = HttpRequest::with_credentials(8899, ADMIN, ADMIN_STORED)
            .post::<Value>("/auth/register", &json!({"redirect_uris": [redirect]}))
            .await
            .unwrap();
        client["client_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{client}"))
            .to_string()
    };
    let app = register(APP_REDIRECT).await;
    let imitator = register(CALLBACK).await;
    assert_ne!(imitator, CONSOLE_CLIENT);

    // Before the switch: Bob's app gets a token that reads mail, and a
    // refresh token
    let before = oauth_tokens(&app, APP_REDIRECT, BOB, BOB_STORED).await;
    let access = before["access_token"].as_str().unwrap().to_string();
    let refresh = before["refresh_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no refresh token: {before}"))
        .to_string();
    let token = bearer(&server, &access).await.unwrap();
    assert!(token.has_permission(Permission::ImapAuthenticate));

    set_hearth_only(&mut test, &channel, only_domain, true).await;
    let server = test.server.clone();
    // The token from before, and a new one from its refresh token, open
    // nothing
    assert!(bearer(&server, &access).await.is_err());
    let renewed = oauth_token(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &refresh),
        ("client_id", &app),
    ])
    .await;
    if let Some(renewed) = renewed["access_token"].as_str() {
        assert!(bearer(&server, renewed).await.is_err(), "renewed token");
    }
    // The sign-in page: Bob's stored password for his app, or even for
    // the console, is refused; so is the administrator's for an app, and
    // for a client that only claims the console's redirect
    for (client, redirect, user, pass) in [
        (app.as_str(), APP_REDIRECT, BOB, BOB_STORED),
        (CONSOLE_CLIENT, CALLBACK, BOB, BOB_STORED),
        (app.as_str(), APP_REDIRECT, BOSS, ADMIN_STORED),
        (imitator.as_str(), CALLBACK, BOSS, ADMIN_STORED),
    ] {
        let page = oauth_sign_in(client, redirect, user, pass).await;
        assert_ne!(page["type"], "authenticated", "{client} {user}: {page}");
    }
    // The console's id with another client's redirect gets no code
    let page = oauth_sign_in(CONSOLE_CLIENT, APP_REDIRECT, BOSS, ADMIN_STORED).await;
    let code = page["client_code"].as_str().unwrap_or_default().to_string();
    if page["type"] == "authenticated" {
        let token = oauth_token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", CONSOLE_CLIENT),
            ("redirect_uri", APP_REDIRECT),
            ("code_verifier", PKCE_VERIFIER),
        ])
        .await;
        assert!(token["access_token"].is_null(), "{token}");
    }
    // The administrator's console sign-in works, and its token administers
    // but reaches no mail: not over IMAP or any mail permission, and the
    // JMAP mail methods refuse it
    let console = oauth_tokens(CONSOLE_CLIENT, CALLBACK, BOSS, ADMIN_STORED).await;
    let console_access = console["access_token"].as_str().unwrap().to_string();
    let token = bearer(&server, &console_access).await.unwrap();
    assert!(has_no_mail(&token));
    assert!(token.has_permission(Permission::SysAccountGet));
    let boss_id = test.account(BOSS).id_string().to_string();
    let call = |using: &'static [&'static str], method: &'static str, arguments: Value| {
        let access = console_access.clone();
        async move {
            let body = json!({"using": using, "methodCalls": [[method, arguments, "0"]]});
            http()
                .post("https://127.0.0.1:8899/jmap")
                .bearer_auth(access)
                .header("content-type", "application/json")
                .body(body.to_string())
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    let mailboxes = call(MAIL, "Mailbox/get", json!({"accountId": boss_id})).await;
    assert_eq!(
        mailboxes["methodResponses"][0][1]["type"], "forbidden",
        "{mailboxes}"
    );
    let accounts = call(REGISTRY, "x:Account/query", json!({})).await;
    assert_eq!(
        accounts["methodResponses"][0][0], "x:Account/query",
        "{accounts}"
    );
    // The same rule at the server, for the device flow (never the console)
    // and for a passkey's session (the page passes it through the same
    // check)
    assert!(
        page_sign_in(&server, BOSS, ADMIN_STORED, false)
            .await
            .is_err()
    );
    assert!(page_sign_in(&server, BOB, BOB_STORED, true).await.is_err());
    assert!(has_no_mail(
        &page_sign_in(&server, BOSS, ADMIN_STORED, true)
            .await
            .unwrap()
    ));
    let boss_full = AccessToken::new(
        server
            .access_token(test.account(BOSS).id().document_id())
            .await
            .unwrap(),
        "127.0.0.1".parse().unwrap(),
    )
    .unwrap();
    assert!(
        server
            .hearth_auth_only_session(boss_full.clone(), false, "127.0.0.1".parse().unwrap())
            .await
            .is_err()
    );
    assert!(has_no_mail(
        &server
            .hearth_auth_only_session(boss_full, true, "127.0.0.1".parse().unwrap())
            .await
            .unwrap()
    ));
    // Accounts in other domains are untouched
    assert_eq!(
        oauth_sign_in(&app, APP_REDIRECT, ANN, ANN_STORED).await["type"],
        "authenticated"
    );
    set_hearth_only(&mut test, &channel, only_domain, false).await;
    let _ = bob;
    let admin = test.account(ADMIN);

    // 10. On a Hearth-checked domain nothing counts here, with the block
    // for spraying set to more than three accounts in a minute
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
    // Hearth's lockout and an outage are a try-later, and count nothing
    for mode in [Mode::Locked, Mode::Down] {
        hearth.set(mode);
        for attempt in 0..8 {
            let err = sign_in(&server, BOB, "a guess", "10.9.9.1")
                .await
                .unwrap_err();
            // Hearth's lockout is a wait, as the account's own; an outage
            // is a check that could not be made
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
    // one account eight times, and for eight different accounts of the
    // domain from one address (spraying anywhere else), never a block
    // and never a wait here (Hearth's own lockout counts per account)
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
        "a Hearth-checked domain's wrong passwords blocked the address"
    );
    // A Hearth that can't be asked never counts, even after a stored
    // password was refused (hearth_auth_tests_an_outage_bans_nobody)
    hearth.set(Mode::Down);
    for attempt in 0..8 {
        let err = sign_in(&server, "carl@example.com", "a guess", "10.9.9.3")
            .await
            .unwrap_err();
        assert!(is_unavailable(&err), "attempt {attempt}: {err:?}");
    }
    hearth.set(Mode::Up);

    // 11. Speed: 1,000 sign-ins Hearth must be asked about, the same 1,000
    // again from the cache, and a stored password for comparison. The
    // entries are kept for an hour here, not SUCCESS_TTL: a sign-in Hearth
    // is asked about takes about 250 ms in a debug build (as long as a
    // stored password's), so on a busy machine the first 1,000 alone can take longer than five
    // minutes and the earliest entries would run out before they are read
    // again (seen 2026-12-06: 127 asked again). How long an entry lasts
    // does not change what a lookup costs; running out is step 5's test.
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

// The tests below each start a server of their own, so each check runs
// (and can fail) on its own. They follow the security review's second
// round (docs/decisions.md): the switch drops cached HTTP sign-ins; an
// administrator's console on a hearthAuthOnly domain has no way to mail;
// a login must be a person's mailbox address here; external-directory
// tokens obey the switch; at most MAX_IN_FLIGHT sign-ins wait for Hearth.

/// A person in a domain with an external (OIDC) directory.
const DORA: &str = "dora@oidc.example.org";
/// The one opaque token the stand-in provider knows: Dora's.
const DORA_TOKEN: &str = "dora-opaque-token";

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

/// Registers the admin console's address (as HEARTH_MAIL_ADMIN_URL does), so
/// its built-in client may sign in at CALLBACK.
async fn register_console(test: &TestServer) {
    let admin = test.account(ADMIN);
    let set = admin
        .jmap_request(
            &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"],
            json!([["hearth-mail:FrontEnds/set", {
                "accountId": admin.id_string(),
                "update": {"singleton": {"adminUrl": CONSOLE}}
            }, "0"]]),
        )
        .await;
    assert!(
        set.0.pointer("/methodResponses/0/1/updated").is_some(),
        "{}",
        set.0
    );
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

/// The status of a GET with a bearer token, and its body.
async fn get_bearer(token: &str, path: &str) -> (u16, String) {
    let response = http()
        .get(format!("https://127.0.0.1:8899{path}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    (
        response.status().as_u16(),
        response.text().await.unwrap_or_default(),
    )
}

/// A message in Ann's inbox, put there with her stored password through
/// JMAP: the blob id of the message.
async fn message_of_ann(ann_id: &str) -> String {
    message_in(ANN, ANN_STORED, ann_id).await
}

/// A message in the inbox of `account_id`, put there through JMAP by
/// `user` with its stored password (its own account, or another one by
/// impersonation): the blob id of the message.
async fn message_in(user: &str, pass: &str, account_id: &str) -> String {
    let raw = "From: ann@example.com\r\nTo: ann@example.com\r\nSubject: Kept\r\n\r\nA line.\r\n";
    let upload = HttpRequest::with_credentials(8899, user, pass)
        .send_full(
            Method::POST,
            &format!("/jmap/upload/{account_id}/"),
            Some(raw.as_bytes().to_vec()),
            Some("message/rfc822"),
        )
        .await;
    assert!(
        matches!(upload.status.as_u16(), 200 | 201),
        "{}",
        upload.body
    );
    let uploaded: Value = serde_json::from_str(&upload.body).unwrap();
    let (_, mailboxes) = jmap_call(
        user,
        pass,
        MAIL,
        "Mailbox/get",
        json!({"accountId": account_id}),
    )
    .await
    .unwrap();
    let inbox = mailboxes["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mailbox| mailbox["role"] == "inbox")
        .unwrap_or_else(|| panic!("{mailboxes}"))["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, imported) = jmap_call(
        user,
        pass,
        MAIL,
        "Email/import",
        json!({"accountId": account_id, "emails": {"m": {
            "blobId": uploaded["blobId"], "mailboxIds": {inbox: true}
        }}}),
    )
    .await
    .unwrap();
    imported["created"]["m"]["blobId"]
        .as_str()
        .unwrap_or_else(|| panic!("{imported}"))
        .to_string()
}

/// The same blob named by its hash alone, as a superuser blob id (the
/// form FetchAnyBlob opens).
fn superuser_blob_id(blob_id: &str) -> String {
    let mut blob = types::blob::BlobId::from_base32(blob_id).unwrap();
    blob.class = types::blob::BlobClass::Reserved {
        account_id: u32::MAX,
        expires: u64::MAX,
    };
    blob.to_string()
}

/// What an administrator's admin console session on a hearthAuthOnly
/// domain (`console`, an access token, from either console sign-in) may
/// and may not do. It reads the console's pages (its permission list,
/// accounts, domains, the queue); it creates an account, renames one and
/// resets another person's stored password (ordinary administration: the
/// grant rule reads the administrator's own permissions, and that
/// person's stored password still opens no mail on such a domain); it
/// adds no credential to its own account by any registry object (app
/// password, API key, its password, its account's credentials, a
/// passkey); it reads no mail.
async fn console_administers(test: &TestServer, console: &str, only_domain: Id) {
    let server = test.server.clone();
    let boss_id = test.account(BOSS).id_string().to_string();
    let session = bearer(&server, console).await.unwrap();
    assert!(has_no_mail(&session));
    assert!(
        server
            .account_id_from_email(BOB, false)
            .await
            .unwrap()
            .is_some()
    );
    let bob_id = Id::from(
        server
            .account_id_from_email(BOB, false)
            .await
            .unwrap()
            .unwrap(),
    )
    .to_string();

    // Administration: a new account, a rename, another person's password
    let mut carl = serde_json::to_value(structs::Account::User(structs::UserAccount {
        name: "carl".to_string(),
        domain_id: only_domain,
        credentials: registry::types::list::List::from_iter([structs::Credential::Password(
            structs::PasswordCredential {
                secret: "carl stored + extra safety".to_string(),
                ..Default::default()
            },
        )]),
        ..Default::default()
    }))
    .unwrap();
    crate::utils::registry::remove_server_set_props(ObjectType::Account, &mut carl);
    let created = jmap_bearer_call(
        console,
        REGISTRY,
        "x:Account/set",
        json!({"create": {"c": carl}}),
    )
    .await;
    let carl_id = match &created {
        Ok((_, set)) => set["created"]["c"]["id"].as_str().map(str::to_string),
        Err(_) => None,
    }
    .unwrap_or_else(|| panic!("an account is created: {created:?}"));
    for (account_id, change) in [
        (carl_id.as_str(), json!({"name": "carla"})),
        (
            bob_id.as_str(),
            json!({"credentials/0/secret": "bob reset + extra safety"}),
        ),
    ] {
        let changed = jmap_bearer_call(
            console,
            REGISTRY,
            "x:Account/set",
            json!({"update": {account_id: change}}),
        )
        .await;
        assert!(
            matches!(&changed, Ok((_, set)) if set["updated"].get(account_id).is_some()),
            "{change}: {changed:?}"
        );
    }
    // Bob's new stored password opens no mail on his domain
    let line = imap(BOB, "bob reset + extra safety").await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");

    // The pages: the permissions it shows pages by, the account and
    // domain lists and records, the queue
    let (status, body) = get_bearer(console, "/api/account").await;
    assert_eq!(status, 200, "{body}");
    for shown in [
        "sysAccountQuery",
        "sysAccountGet",
        "sysAccountCreate",
        "sysAccountUpdate",
        "sysDomainQuery",
        "sysDomainGet",
        "sysDomainUpdate",
        "sysQueuedMessageQuery",
    ] {
        assert!(body.contains(&format!("\"{shown}\"")), "{shown}: {body}");
    }
    for hidden in [
        "impersonate",
        "fetchAnyBlob",
        "sysApiKeyCreate",
        "sysAppPasswordCreate",
        "jmapEmailGet",
    ] {
        assert!(!body.contains(&format!("\"{hidden}\"")), "{hidden}: {body}");
    }
    for (method, arguments) in [
        ("x:Account/query", json!({})),
        ("x:Account/get", json!({"ids": [bob_id]})),
        ("x:Domain/query", json!({})),
        ("x:Domain/get", json!({"ids": [only_domain.to_string()]})),
        ("x:QueuedMessage/query", json!({})),
    ] {
        let answer = jmap_bearer_call(console, REGISTRY, method, arguments).await;
        assert!(
            matches!(&answer, Ok((name, _)) if name == method),
            "{method}: {answer:?}"
        );
    }

    // No second account becomes a way to others' mail: the console grants
    // no impersonation (nor fetch-any-blob, journal or legal-hold reading),
    // and so changes no account that holds it, such as the other domain's
    // administrator (whose new password would sign in as master)
    let mut helper = serde_json::to_value(structs::Account::User(structs::UserAccount {
        name: "helper".to_string(),
        domain_id: server
            .domain("example.com")
            .await
            .unwrap()
            .unwrap()
            .id
            .into(),
        credentials: registry::types::list::List::from_iter([structs::Credential::Password(
            structs::PasswordCredential {
                secret: "helper stored + extra safety".to_string(),
                ..Default::default()
            },
        )]),
        permissions: structs::Permissions::Merge(structs::PermissionsList {
            disabled_permissions: Default::default(),
            enabled_permissions: registry::types::map::Map::new(vec![Permission::Impersonate]),
        }),
        ..Default::default()
    }))
    .unwrap();
    crate::utils::registry::remove_server_set_props(ObjectType::Account, &mut helper);
    let refused = jmap_bearer_call(
        console,
        REGISTRY,
        "x:Account/set",
        json!({"create": {"h": helper}}),
    )
    .await;
    assert!(
        matches!(&refused, Ok((_, set)) if set["notCreated"]["h"]["type"] == "forbidden"),
        "an account with impersonation: {refused:?}"
    );
    let admin_id = test.account(ADMIN).id_string().to_string();
    let refused = jmap_bearer_call(
        console,
        REGISTRY,
        "x:Account/set",
        json!({"update": {admin_id.clone(): {"credentials/0/secret": "admin reset + extra safety"}}}),
    )
    .await;
    assert!(
        matches!(&refused, Ok((_, set)) if set["notUpdated"][&admin_id]["type"] == "forbidden"),
        "the password of an impersonation holder: {refused:?}"
    );

    // No credential for its own account, by any object
    for (method, arguments) in [
        (
            "x:AppPassword/set",
            json!({"create": {"p": {"description": "from the console"}}}),
        ),
        (
            "x:ApiKey/set",
            json!({"create": {"k": {"description": "from the console"}}}),
        ),
        (
            "x:AccountPassword/set",
            json!({"update": {"singleton": {
                "currentSecret": ADMIN_STORED, "secret": "boss new + extra safety"
            }}}),
        ),
    ] {
        let answer = jmap_bearer_call(console, REGISTRY, method, arguments).await;
        assert!(
            is_forbidden(&answer)
                || matches!(&answer, Ok((_, set))
                    if set["notUpdated"]["singleton"]["type"] == "forbidden"),
            "{method}: {answer:?}"
        );
    }
    let own = jmap_bearer_call(
        console,
        REGISTRY,
        "x:Account/set",
        json!({"update": {boss_id.clone(): {"credentials/0/secret": "boss new + extra safety"}}}),
    )
    .await;
    assert!(
        matches!(&own, Ok((_, set)) if set["notUpdated"][&boss_id]["type"] == "forbidden"),
        "{own:?}"
    );
    let passkey = jmap_bearer_call(
        console,
        &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"],
        "hearth-mail:Passkey/set",
        json!({"accountId": boss_id, "create": {"phone": {"name": "Phone"}}}),
    )
    .await;
    assert!(
        matches!(&passkey, Ok((_, set)) if set["notCreated"]["phone"]["type"] == "forbidden"),
        "{passkey:?}"
    );
    // Its own password is unchanged: it still signs the console in
    assert!(
        page_sign_in(&server, BOSS, ADMIN_STORED, true)
            .await
            .is_ok()
    );

    // No mail by the session
    let mailboxes =
        jmap_bearer_call(console, MAIL, "Mailbox/get", json!({"accountId": boss_id})).await;
    assert!(is_forbidden(&mailboxes), "{mailboxes:?}");
}

/// Switching hearthAuthOnly drops the HTTP sign-ins cached for the
/// domain's accounts: a JMAP client that signed in with a stored password
/// before the switch is refused on its very next request, not up to an
/// hour later. Sessions of accounts in other domains stay cached.
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_switch_drops_cached_http_sign_ins() {
    let (mut test, _hearth, channel) =
        with_channel("hearth_auth_tests_switch_drops_cached_http_sign_ins").await;
    let admin = test.account(ADMIN);
    admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;
    let cache_key = |user: &str, pass: &str| STANDARD.encode(format!("{user}:{pass}"));

    // Two JMAP clients signed in with stored passwords, Bob's and Ann's:
    // the second request of each is answered from the HTTP sign-in cache
    for (user, pass) in [(BOB, BOB_STORED), (ANN, ANN_STORED)] {
        for _ in 0..2 {
            assert_eq!(jmap(user, pass).await.status, 200, "{user}");
        }
        assert!(
            test.server
                .inner
                .cache
                .http_auth
                .get(cache_key(user, pass).as_str())
                .is_some(),
            "{user}'s sign-in is cached"
        );
    }

    // On: Bob's cached sign-in is gone, and his next request is refused
    set_hearth_only(&mut test, &channel, only_domain, true).await;
    assert!(
        test.server
            .inner
            .cache
            .http_auth
            .get(cache_key(BOB, BOB_STORED).as_str())
            .is_none(),
        "Bob's cached sign-in was dropped"
    );
    assert_eq!(jmap(BOB, BOB_STORED).await.status, 401);
    // Ann's domain is another: her session is still cached and works
    assert!(
        test.server
            .inner
            .cache
            .http_auth
            .get(cache_key(ANN, ANN_STORED).as_str())
            .is_some(),
        "Ann's cached sign-in stays"
    );
    assert_eq!(jmap(ANN, ANN_STORED).await.status, 200);

    // Off again: Bob's stored password signs in on the next request
    set_hearth_only(&mut test, &channel, only_domain, false).await;
    assert_eq!(jmap(BOB, BOB_STORED).await.status, 200);
    println!("hearth_auth_tests_switch_drops_cached_http_sign_ins: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// On a hearthAuthOnly domain an administrator's admin console has no way
/// to mail around the switch: it can't make an app password or API key
/// for itself, can't download a message (by its account or by its hash),
/// and has no impersonation; and signing in as someone else with that
/// administrator's password is refused. As the console it still reads
/// and administers (`console_administers`), and an ordinary user's console
/// sign-in is refused as before. Each refusal is shown possible
/// first, with the stored password of an administrator in another domain.
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_console_has_no_way_to_mail() {
    let (mut test, _hearth, channel) =
        with_channel("hearth_auth_tests_console_has_no_way_to_mail").await;
    let admin = test.account(ADMIN);
    let ann = admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;
    let boss = test.create_admin_account(BOSS).await;
    test.insert_account(boss);
    register_console(&test).await;
    let ann_id = ann.id_string().to_string();
    let blob = message_of_ann(&ann_id).await;
    let master = format!("{ANN}%{BOSS}");

    // What an administrator's stored password does where the switch is off
    let download = HttpRequest::with_credentials(8899, ADMIN, ADMIN_STORED)
        .send_full(
            Method::GET,
            &format!("/jmap/download/{ann_id}/{blob}/m.eml"),
            None,
            None,
        )
        .await;
    assert_eq!(download.status, 200, "{}", download.body);
    assert!(download.body.contains("Subject: Kept"));
    for (method, arguments) in [
        (
            "x:AppPassword/set",
            json!({"create": {"p": {"description": "made by ADMIN"}}}),
        ),
        (
            "x:ApiKey/set",
            json!({"create": {"k": {"description": "made by ADMIN"}}}),
        ),
    ] {
        let answer = jmap_call(ADMIN, ADMIN_STORED, REGISTRY, method, arguments).await;
        assert!(
            matches!(&answer, Ok((name, made))
                if name == method
                    && made["created"].as_object().is_some_and(|made| made.len() == 1)),
            "{method}: {answer:?}"
        );
    }
    assert!(imap(&master, ADMIN_STORED).await.contains(" OK "));

    // The switch on for the console administrator's domain
    set_hearth_only(&mut test, &channel, only_domain, true).await;
    let console = oauth_tokens(CONSOLE_CLIENT, CALLBACK, BOSS, ADMIN_STORED).await;
    let console = console["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("{console}"))
        .to_string();
    install(&mut test, Some(channel.clone()));
    let server = test.server.clone();
    let session = bearer(&server, &console).await.unwrap();
    assert!(has_no_mail(&session));
    for permission in [
        Permission::Impersonate,
        Permission::FetchAnyBlob,
        Permission::SysApiKeyCreate,
        Permission::SysAppPasswordCreate,
    ] {
        assert!(!session.has_permission(permission), "{permission:?}");
    }
    // No app password or API key for itself
    for (method, arguments) in [
        (
            "x:AppPassword/set",
            json!({"create": {"p": {"description": "from the console"}}}),
        ),
        (
            "x:ApiKey/set",
            json!({"create": {"k": {"description": "from the console"}}}),
        ),
    ] {
        let answer = jmap_bearer_call(&console, REGISTRY, method, arguments).await;
        assert!(is_forbidden(&answer), "{method}: {answer:?}");
    }
    // No message, by its account or by its hash
    for blob in [blob.clone(), superuser_blob_id(&blob)] {
        let (status, body) =
            get_bearer(&console, &format!("/jmap/download/{ann_id}/{blob}/m.eml")).await;
        assert_ne!(status, 200, "{blob}: {body}");
        assert!(!body.contains("Subject: Kept"));
    }
    // No signing in as someone else with the console administrator's
    // password, on any protocol
    let line = imap(&master, ADMIN_STORED).await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert!(
        sign_in(&server, &master, ADMIN_STORED, "127.0.0.1")
            .await
            .is_err()
    );
    // Nor signing in as an account of the switched domain with the
    // password of a master on another domain (Hearth is the only way to
    // Bob's mail); as an account elsewhere, that master still may
    let line = imap(&format!("{BOB}%{ADMIN}"), ADMIN_STORED).await;
    assert!(line.contains("NO [AUTHENTICATIONFAILED]"), "{line}");
    assert!(
        imap(&format!("{ANN}%{ADMIN}"), ADMIN_STORED)
            .await
            .contains(" OK ")
    );

    // What it may and may not do as the console
    console_administers(&test, &console, only_domain).await;
    // An ordinary user's console sign-in is refused as before
    let page = oauth_sign_in(CONSOLE_CLIENT, CALLBACK, BOB, BOB_STORED).await;
    assert_ne!(page["type"], "authenticated", "{page}");
    println!("hearth_auth_tests_console_has_no_way_to_mail: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// The login is what Hearth's yes is bound to: it must be the address of
/// a person's account here, and Hearth must name that account. A group's
/// address, a list's, an address nobody has here and a domain this server
/// doesn't know are refused, though Hearth says yes and names Ann, and
/// though Hearth was asked. Each is a refusal, never a temporary failure
/// (a group's address is refused by the account check before Hearth).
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
        // A group's address is refused before Hearth (no one signs in to
        // a group, stored password or not); the others reach Hearth, whose
        // yes the binding refuses
        if login != "team@example.com" {
            assert_eq!(hearth.asked(), asked + 1, "{login}: Hearth was asked");
            assert_eq!(hearth.last()["login"], login);
        }
        // Also when the yes is remembered
        let err = sign_in(&server, login, "hearth-yes", "127.0.0.1")
            .await
            .unwrap_err();
        assert!(
            login == "team@example.com"
                || err.matches(trc::EventType::Auth(trc::AuthEvent::Failed)),
            "{login}: {err:?}"
        );
    }
    println!("hearth_auth_tests_login_must_be_a_mailbox: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// A stand-in OIDC provider: its discovery document, an empty key set,
/// and a userinfo endpoint that knows one opaque token (Dora's). One
/// request per connection. Returns its address, the issuer.
async fn oidc_provider() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let base = issuer.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let base = base.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let mut chunk = [0u8; 4096];
                    match socket.read(&mut chunk).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_lowercase();
                let (status, body) = if head.starts_with("get /.well-known/openid-configuration ") {
                    (
                        200,
                        json!({
                            "issuer": base,
                            "jwks_uri": format!("{base}/jwks"),
                            "userinfo_endpoint": format!("{base}/userinfo"),
                            "token_endpoint": format!("{base}/token"),
                            "authorization_endpoint": format!("{base}/auth"),
                        }),
                    )
                } else if head.starts_with("get /jwks ") {
                    (200, json!({"keys": []}))
                } else if head.starts_with("get /userinfo ")
                    && head.contains(&format!("authorization: bearer {DORA_TOKEN}"))
                {
                    (200, json!({"sub": "dora", "email": DORA}))
                } else {
                    (401, json!({"error": "invalid_token"}))
                };
                let body = body.to_string();
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    issuer
}

/// A bearer token's sign-in naming `user`, as IMAP's XOAUTH2 makes it.
async fn named_bearer(server: &Server, user: &str, token: &str) -> trc::Result<AccessToken> {
    server
        .authenticate_as(
            &AuthRequest::from_credentials(
                Credentials::Bearer {
                    username: Some(user.to_string()),
                    token: token.to_string(),
                },
                0,
                "127.0.0.1".parse::<IpAddr>().unwrap(),
            ),
            SignInProtocol::Imap,
        )
        .await
}

/// A bearer token from a domain's external (OIDC) directory obeys the
/// switch like this server's own tokens: it reaches mail while the switch
/// is off, and is refused while it is on.
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_directory_tokens_obey_the_switch() {
    let (mut test, _hearth, channel) =
        with_channel("hearth_auth_tests_directory_tokens_obey_the_switch").await;
    let admin = test.account(ADMIN);
    let issuer = oidc_provider().await;
    let directory = admin
        .registry_create_object(structs::Directory::Oidc(structs::OidcDirectory {
            description: "Stand-in provider".to_string(),
            issuer_url: issuer,
            claim_username: "email".to_string(),
            require_audience: Some("hearth-mail-test".to_string()),
            opaque_tokens: Some(registry::schema::enums::OidcOpaqueTokens::Userinfo),
            ..Default::default()
        }))
        .await;
    let domain = admin
        .registry_create_object(structs::Domain {
            is_enabled: true,
            name: "oidc.example.org".to_string(),
            certificate_management: structs::CertificateManagement::Manual,
            dns_management: structs::DnsManagement::Manual,
            dkim_management: structs::DkimManagement::Manual,
            directory_id: Some(directory),
            ..Default::default()
        })
        .await;
    install(&mut test, Some(channel.clone()));

    // Off: the provider's token signs Dora in, with mail
    let server = test.server.clone();
    let session = named_bearer(&server, DORA, DORA_TOKEN)
        .await
        .expect("the directory's token signs in");
    assert!(session.has_permission(Permission::ImapAuthenticate));
    assert_eq!(session.origin(), Some(&Via::Directory));
    // (a token the provider doesn't know is refused, whatever the switch)
    assert!(named_bearer(&server, DORA, "unknown").await.is_err());

    // On: the same token is refused
    set_hearth_only(&mut test, &channel, domain, true).await;
    let server = test.server.clone();
    let err = named_bearer(&server, DORA, DORA_TOKEN).await.unwrap_err();
    assert!(
        err.matches(trc::EventType::Auth(trc::AuthEvent::Failed)),
        "{err:?}"
    );

    // Off again: it signs in
    set_hearth_only(&mut test, &channel, domain, false).await;
    let server = test.server.clone();
    assert!(named_bearer(&server, DORA, DORA_TOKEN).await.is_ok());
    println!("hearth_auth_tests_directory_tokens_obey_the_switch: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// At most MAX_IN_FLIGHT sign-ins wait for Hearth at once: with that many
/// waiting on a slow Hearth, the next ones are told at once to try again
/// later, are never signed in and never counted toward the ban (more of
/// them than the ban allows), and the waiting ones all sign in. Bob's
/// domain takes Hearth's word only, so no stored password is tried (a
/// wrong one would count, by design).
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_waiting_sign_ins_are_capped() {
    use common::hearth::auth::MAX_IN_FLIGHT;
    let (mut test, hearth, channel) =
        with_channel("hearth_auth_tests_waiting_sign_ins_are_capped").await;
    let admin = test.account(ADMIN);
    admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;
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
    set_hearth_only(&mut test, &channel, only_domain, true).await;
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

/// The console's access token from Hearth's signed assertion naming
/// `acct` (HEARTH_MAIL_CONSOLE_SIGNIN=hearth), as the console gets it: `None`
/// when the server issues no code for it.
async fn hearth_console_token(
    signer: &crate::system::console_signin::Signer,
    acct: &str,
    jti: &str,
) -> Option<String> {
    use crate::system::console_signin as cs;
    let assertion = signer.sign(&cs::with(cs::claims(jti), "acct", json!(acct)));
    let answer = cs::authorize(
        CONSOLE_CLIENT,
        CALLBACK,
        &[("hearth_assertion", &assertion)],
    )
    .await;
    if answer.status != 302 {
        return None;
    }
    let back = reqwest::Url::parse(&answer.location).ok()?;
    let code = back
        .query_pairs()
        .find(|(name, _)| name == "code")?
        .1
        .into_owned();
    let token = cs::exchange(CONSOLE_CLIENT, &code).await;
    token["access_token"].as_str().map(str::to_string)
}

/// The admin console signed in through Hearth (a one-use assertion, not a
/// stored password) on a hearthAuthOnly domain: the same session as the
/// password console there, so it reads and administers, makes no
/// credential for its own account and reads no mail
/// (`console_administers`); an ordinary user named by an assertion gets
/// no console.
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_hearth_console_on_a_hearth_only_domain() {
    use crate::system::console_signin as cs;
    let (mut test, _hearth, channel) =
        with_channel("hearth_auth_tests_hearth_console_on_a_hearth_only_domain").await;
    let admin = test.account(ADMIN);
    admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;
    let boss = test.create_admin_account(BOSS).await;
    test.insert_account(boss);
    register_console(&test).await;
    set_hearth_only(&mut test, &channel, only_domain, true).await;

    // The console signs in through Hearth. The settings are environment
    // variables of this process, so they are removed again however this
    // test ends: a failure here must not leave the next test's server
    // in Hearth's console mode
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            for name in [cs::MODE, cs::ADMIN_URL, cs::HEARTH_URL, cs::KEY_FILE] {
                // SAFETY: the integration suite runs one test at a time
                // (--test-threads=1)
                unsafe { std::env::remove_var(name) };
            }
        }
    }
    let _restore = Restore;
    let signer = cs::Signer::new();
    let key_file = format!("{}/hearth-console.pub", test.tmp_dir());
    std::fs::write(&key_file, signer.public_pem()).unwrap();
    cs::settings(
        &test,
        &[
            (cs::MODE, Some("hearth")),
            (cs::ADMIN_URL, Some(CONSOLE)),
            (cs::HEARTH_URL, Some(cs::ISSUER)),
            (cs::KEY_FILE, Some(&key_file)),
        ],
    )
    .await;
    install(&mut test, Some(channel.clone()));

    let console = hearth_console_token(&signer, BOSS, "boss-0000000000000001")
        .await
        .expect("Hearth's assertion signs the administrator in");
    console_administers(&test, &console, only_domain).await;
    // An ordinary user named by an assertion: no console session
    if let Some(token) = hearth_console_token(&signer, BOB, "bob-00000000000000001").await {
        assert!(bearer(&test.server, &token).await.is_err());
    }

    // Back to the console's own sign-in for whatever runs next
    cs::settings(
        &test,
        &[cs::MODE, cs::ADMIN_URL, cs::HEARTH_URL, cs::KEY_FILE].map(|name| (name, None)),
    )
    .await;
    println!("hearth_auth_tests_hearth_console_on_a_hearth_only_domain: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// An alias address.
const DANA: &str = "dana@example.com";
const DANA_ALIAS: &str = "dana@only.example.org";
const DANA_STORED: &str = "dana stored + extra safety";

/// One rule decides who is Hearth-checked, for sign-ins, sessions and the
/// cache drop alike: an account with its own address or an alias on a
/// hearthAuthOnly domain. Dana's own address is in an ordinary domain and
/// her alias in the switched one: once it is on, her cached HTTP sign-in
/// is dropped and her stored password opens nothing, by either address,
/// on a mail program or on the server's own pages.
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_an_alias_on_a_switched_domain() {
    let (mut test, _hearth, channel) =
        with_channel("hearth_auth_tests_an_alias_on_a_switched_domain").await;
    let admin = test.account(ADMIN);
    admin
        .create_user_account(DANA, DANA_STORED, "Dana Dale", &[DANA_ALIAS], vec![])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;
    let cache_key = STANDARD.encode(format!("{DANA}:{DANA_STORED}"));
    for _ in 0..2 {
        assert_eq!(jmap(DANA, DANA_STORED).await.status, 200);
    }
    assert!(
        test.server
            .inner
            .cache
            .http_auth
            .get(cache_key.as_str())
            .is_some()
    );
    assert!(imap(DANA, DANA_STORED).await.contains(" OK "));

    set_hearth_only(&mut test, &channel, only_domain, true).await;
    let server = test.server.clone();
    assert!(
        test.server
            .inner
            .cache
            .http_auth
            .get(cache_key.as_str())
            .is_none(),
        "Dana's cached sign-in was dropped"
    );
    assert_eq!(jmap(DANA, DANA_STORED).await.status, 401);
    for login in [DANA, DANA_ALIAS] {
        let line = imap(login, DANA_STORED).await;
        assert!(
            line.contains("NO [AUTHENTICATIONFAILED]"),
            "{login}: {line}"
        );
        assert!(
            page_sign_in(&server, login, DANA_STORED, false)
                .await
                .is_err(),
            "{login}: the server's own pages"
        );
    }

    set_hearth_only(&mut test, &channel, only_domain, false).await;
    assert!(imap(DANA, DANA_STORED).await.contains(" OK "));
    println!("hearth_auth_tests_an_alias_on_a_switched_domain: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// The three links of the way around the switch the third review found,
/// each checked on its own (all are reported, then the test fails): a
/// console session on the switched domain gives a second account
/// impersonation, or resets the password of one that has it (1); that
/// account signs in as master to a switched mailbox (2); or it makes an
/// app password or API key for a switched account (3).
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_no_way_around_through_another_account() {
    let (mut test, _hearth, channel) =
        with_channel("hearth_auth_tests_no_way_around_through_another_account").await;
    let admin = test.account(ADMIN);
    let ann = admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    let bob = admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;
    let boss = test.create_admin_account(BOSS).await;
    test.insert_account(boss);
    register_console(&test).await;
    set_hearth_only(&mut test, &channel, only_domain, true).await;
    let console = oauth_tokens(CONSOLE_CLIENT, CALLBACK, BOSS, ADMIN_STORED).await;
    let console = console["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("{console}"))
        .to_string();
    install(&mut test, Some(channel.clone()));
    let mut failures = Vec::new();

    // (1) The console grants impersonation to no one, and changes no
    // account that has it
    let example_com: Id = test
        .account(ADMIN)
        .find_or_create_domain("example.com")
        .await;
    let mut helper = serde_json::to_value(structs::Account::User(structs::UserAccount {
        name: "helper".to_string(),
        domain_id: example_com,
        credentials: registry::types::list::List::from_iter([structs::Credential::Password(
            structs::PasswordCredential {
                secret: "helper stored + extra safety".to_string(),
                ..Default::default()
            },
        )]),
        permissions: structs::Permissions::Merge(structs::PermissionsList {
            disabled_permissions: Default::default(),
            enabled_permissions: registry::types::map::Map::new(vec![Permission::Impersonate]),
        }),
        ..Default::default()
    }))
    .unwrap();
    crate::utils::registry::remove_server_set_props(ObjectType::Account, &mut helper);
    let answer = jmap_bearer_call(
        &console,
        REGISTRY,
        "x:Account/set",
        json!({"create": {"h": helper}}),
    )
    .await;
    if !matches!(&answer, Ok((_, set)) if set["notCreated"]["h"]["type"] == "forbidden") {
        failures.push(format!(
            "(1) the console made an account with impersonation: {answer:?}"
        ));
    }
    // (another administrator than ADMIN, whose password the checks below
    // use: on a build where this reset works, they still prove their own)
    let keeper = test.create_admin_account("keeper@example.com").await;
    let keeper_id = keeper.id_string().to_string();
    let answer = jmap_bearer_call(
        &console,
        REGISTRY,
        "x:Account/set",
        json!({"update": {keeper_id.clone(): {"credentials/0/secret": "keeper reset + extra safety"}}}),
    )
    .await;
    if !matches!(&answer, Ok((_, set)) if set["notUpdated"][&keeper_id]["type"] == "forbidden") {
        failures.push(format!(
            "(1) the console reset an impersonation holder's password: {answer:?}"
        ));
    }

    // (2) A master on another domain doesn't sign in as Bob
    let line = imap(&format!("{BOB}%{ADMIN}"), ADMIN_STORED).await;
    if !line.contains("NO [AUTHENTICATIONFAILED]") {
        failures.push(format!("(2) a master signed in as Bob: {line}"));
    }
    // (as Ann, in the ordinary domain, it still does)
    assert!(
        imap(&format!("{ANN}%{ADMIN}"), ADMIN_STORED)
            .await
            .contains(" OK ")
    );

    // (3) No app password or API key for Bob, even from the other domain's
    // administrator's full session; for Ann there still is
    for (method, account, made) in [
        ("x:AppPassword/set", bob.id_string(), false),
        ("x:ApiKey/set", bob.id_string(), false),
        ("x:AppPassword/set", ann.id_string(), true),
    ] {
        let answer = jmap_call(
            ADMIN,
            ADMIN_STORED,
            REGISTRY,
            method,
            json!({"accountId": account, "create": {"n": {"description": "by ADMIN"}}}),
        )
        .await;
        let created = matches!(&answer, Ok((_, set)) if set["created"]["n"].is_object());
        if made {
            assert!(created, "{method} for Ann: {answer:?}");
        } else if created || !is_forbidden(&answer) {
            // (refused either as the account isn't the session's to reach,
            // impersonation never reaching Bob, or by the credential rule)
            failures.push(format!("(3) {method} for Bob: {answer:?}"));
        }
    }

    assert!(failures.is_empty(), "{failures:#?}");
    println!("hearth_auth_tests_no_way_around_through_another_account: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// Impersonation never reaches a switched mailbox, whoever holds it, and
/// the console can't hand it out by the side doors the re-read of
/// 521b761a found. Each path is checked on its own (all are reported,
/// then the test fails): JMAP Email/get by an administrator of another
/// domain (1), downloads of a message there, by account and by hash
/// (fetch-any-blob) (2), a role that later includes the administrators'
/// role (3), the default roles (4).
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_impersonation_never_reaches_a_switched_mailbox() {
    let (mut test, _hearth, channel) = with_channel("hearth_auth_tests_impersonation").await;
    let admin = test.account(ADMIN);
    let bob = admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;
    let boss = test.create_admin_account(BOSS).await;
    test.insert_account(boss);
    register_console(&test).await;
    let bob_id = bob.id_string().to_string();
    let system_role = *test
        .account(ADMIN)
        .registry_query_ids(
            ObjectType::Role,
            [(Property::Description, "system")],
            Vec::<&str>::new(),
        )
        .await
        .first()
        .expect("the administrators' role");

    // Before the switch: ADMIN (example.com, impersonation) puts a message
    // in Bob's mailbox and reads it
    let blob = message_in(ADMIN, ADMIN_STORED, &bob_id).await;
    let read = jmap_call(
        ADMIN,
        ADMIN_STORED,
        MAIL,
        "Email/get",
        json!({"accountId": bob_id, "ids": null}),
    )
    .await;
    assert!(
        matches!(&read, Ok((name, _)) if name == "Email/get"),
        "{read:?}"
    );

    set_hearth_only(&mut test, &channel, only_domain, true).await;
    {
        let checked = test.server.inner.cache.hearth_checked.load();
        assert!(
            checked.accounts.contains(&bob.id().document_id()),
            "the Hearth-checked list: {checked:?}"
        );
    }
    // What the start reads to stop without the channel (boot.rs)
    assert_eq!(
        common::hearth::switched_domain_names(test.server.registry())
            .await
            .unwrap(),
        vec!["only.example.org".to_string()]
    );
    let console = oauth_tokens(CONSOLE_CLIENT, CALLBACK, BOSS, ADMIN_STORED).await;
    let console = console["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("{console}"))
        .to_string();
    install(&mut test, Some(channel.clone()));
    let mut failures = Vec::new();

    // (1) JMAP by impersonation
    let read = jmap_call(
        ADMIN,
        ADMIN_STORED,
        MAIL,
        "Email/get",
        json!({"accountId": bob_id, "ids": null}),
    )
    .await;
    if matches!(&read, Ok((name, _)) if name == "Email/get") {
        failures.push(format!("(1) ADMIN read Bob's mail over JMAP: {read:?}"));
    }

    // (2) Downloads: by Bob's account, and by the hash alone
    for blob in [blob.clone(), superuser_blob_id(&blob)] {
        let download = HttpRequest::with_credentials(8899, ADMIN, ADMIN_STORED)
            .send_full(
                Method::GET,
                &format!("/jmap/download/{bob_id}/{blob}/m.eml"),
                None,
                None,
            )
            .await;
        if download.status == 200 {
            failures.push(format!("(2) ADMIN downloaded Bob's message as {blob}"));
        }
    }

    // (3) A harmless role, later made to include the administrators' role
    let role = serde_json::to_value(structs::Role {
        description: "plain".to_string(),
        ..Default::default()
    })
    .unwrap();
    let made = jmap_bearer_call(
        &console,
        REGISTRY,
        "x:Role/set",
        json!({"create": {"r": role}}),
    )
    .await;
    let role_id = match &made {
        Ok((_, set)) => set["created"]["r"]["id"].as_str().map(str::to_string),
        Err(_) => None,
    }
    .unwrap_or_else(|| panic!("a plain role is made: {made:?}"));
    let included = serde_json::to_value(registry::types::map::Map::new(vec![system_role])).unwrap();
    let answer = jmap_bearer_call(
        &console,
        REGISTRY,
        "x:Role/set",
        json!({"update": {role_id.clone(): {"roleIds": included.clone()}}}),
    )
    .await;
    if !matches!(&answer, Ok((_, set)) if set["notUpdated"][&role_id]["type"] == "forbidden") {
        failures.push(format!(
            "(3) the console made a role include the administrators': {answer:?}"
        ));
    }

    // (4) The default roles
    let answer = jmap_bearer_call(
        &console,
        REGISTRY,
        "x:Authentication/set",
        json!({"update": {"singleton": {"defaultUserRoleIds": included}}}),
    )
    .await;
    if !matches!(&answer, Ok((_, set)) if set["notUpdated"]["singleton"]["type"] == "forbidden") {
        failures.push(format!(
            "(4) the console gave every user the administrators' role: {answer:?}"
        ));
    }

    assert!(failures.is_empty(), "{failures:#?}");
    println!("hearth_auth_tests_impersonation_never_reaches_a_switched_mailbox: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// A queued message is that mail too: fetch-any-blob, by the queue's
/// hash-only blob id, doesn't open one sent by a Hearth-checked account
/// (signed in, its own address as the return path). Shown possible
/// before the switch, with the queue paused so the message stays.
#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_auth_tests_queued_mail_of_a_switched_account() {
    let (mut test, _hearth, channel) = with_channel("hearth_auth_tests_queued").await;
    let admin = test.account(ADMIN);
    admin
        .create_user_account(ANN, ANN_STORED, "Ann Archer", &[], vec![])
        .await;
    admin
        .create_user_account(BOB, BOB_STORED, "Bob Baker", &[], vec![])
        .await;
    let only_domain: Id = admin.find_or_create_domain("only.example.org").await;
    let admin_id = test.account(ADMIN).id_string().to_string();
    test.server
        .inner
        .ipc
        .queue_tx
        .send(common::ipc::QueueEvent::Paused(true))
        .await
        .unwrap();

    // Bob sends to Ann with his stored password, before the switch
    let mut session = submission(&test).await;
    session.auth_plain(BOB, BOB_STORED, "235 2.7.0").await;
    session
        .send_message(
            BOB,
            &[ANN],
            "From: bob@only.example.org\r\nTo: ann@example.com\r\nSubject: Queued\r\n\r\nA line.\r\n",
            "250",
        )
        .await;
    let (_, queued) = jmap_call(
        ADMIN,
        ADMIN_STORED,
        REGISTRY,
        "x:QueuedMessage/get",
        json!({"ids": null}),
    )
    .await
    .unwrap();
    let blob = queued["list"][0]["blobId"]
        .as_str()
        .unwrap_or_else(|| panic!("a queued message: {queued}"))
        .to_string();
    let download = || async {
        HttpRequest::with_credentials(8899, ADMIN, ADMIN_STORED)
            .send_full(
                Method::GET,
                &format!("/jmap/download/{admin_id}/{blob}/m.eml"),
                None,
                None,
            )
            .await
    };
    let before = download().await;
    assert_eq!(before.status, 200, "{}", before.body);
    assert!(before.body.contains("Subject: Queued"));

    // On: the same download is refused
    set_hearth_only(&mut test, &channel, only_domain, true).await;
    let after = download().await;
    assert_ne!(after.status, 200, "{}", after.body);
    assert!(!after.body.contains("Subject: Queued"));

    test.server
        .inner
        .ipc
        .queue_tx
        .send(common::ipc::QueueEvent::Paused(false))
        .await
        .unwrap();
    println!("hearth_auth_tests_queued_mail_of_a_switched_account: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// An outage of Hearth bans nobody: with the channel down, twenty sign-ins
/// from one address (a login with a stored password, given another
/// password, as an app password would be; and a login nobody has) are
/// each a try-later on every protocol, never a ban or a wait, with the
/// block for spraying set to more than three accounts a minute. With
/// Hearth back, wrong passwords for Ann (her domain is not Hearth-checked)
/// count again: after three free ones her account waits.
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

    // Hearth back: its "no" counts, and Ann's account waits
    hearth.set(Mode::Up);
    for attempt in 0..4 {
        let err = sign_in(&server, ANN, "a wrong guess", "10.20.0.1")
            .await
            .unwrap_err();
        assert!(
            err.matches(trc::EventType::Auth(trc::AuthEvent::Failed)),
            "attempt {attempt}: {err:?}"
        );
    }
    let err = sign_in(&server, ANN, "a wrong guess", "10.20.0.1")
        .await
        .unwrap_err();
    assert!(is_wait(&err) && !is_ban(&err), "{err:?}");
    println!("hearth_auth_tests_an_outage_bans_nobody: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// `POST /api/hearth/end-sign-ins` as Hearth calls it, with `key` as the
/// bearer token: the answer's status.
async fn end_sign_ins(key: Option<&str>, body: &str) -> u16 {
    let mut request = http()
        .post("https://127.0.0.1:8899/api/hearth/end-sign-ins")
        .header("content-type", "application/json")
        .body(body.to_string());
    if let Some(key) = key {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    request.send().await.unwrap().status().as_u16()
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
    // Hearth's provisioning key: an API key of a server administrator
    let key = admin
        .registry_create([structs::ApiKey {
            description: "Hearth provisioning".into(),
            ..Default::default()
        }])
        .await
        .created(0)
        .text_field("secret")
        .to_string();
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
    println!("hearth_auth_tests_ended_sign_ins_stop_at_once: ok");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}
