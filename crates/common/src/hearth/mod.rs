/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The channel to Hearth: the one place this server calls out to the
//! suite it belongs to.
//!
//! Hearth keeps the people, their contacts and their app passwords, and
//! serves a small internal API for the mail server on a listener of its
//! own (`/internal/mail/*`, never on its public port). Every request
//! carries the shared key as a bearer token. This module holds the
//! transport (one HTTP client, the base URL, the key); what is asked over
//! it lives beside it, one file per question:
//!
//! - [`contacts`]: "is this sender in the recipient's contacts?", for the
//!   spam filter.
//! - [`auth`]: "is this a valid Hearth app password for mail?", for mail
//!   programs signing in with a password this server doesn't hold.
//!
//! The channel is optional. Without its two settings ([`settings`]) the
//! server runs as a plain mail server and nothing here is used.
//!
//! The key is never logged: it is not in `Debug`, and errors from the
//! HTTP client are reported without the request they belong to.

pub mod auth;
pub mod contacts;
pub mod settings;

use reqwest::{Url, header::RETRY_AFTER};
use settings::HearthSettings;
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

/// The channel the server started with, kept for its whole life: the
/// settings come from the environment, so they can't change while it
/// runs, and a settings reload must keep the caches it holds.
static INSTALLED: OnceLock<Option<Arc<HearthChannel>>> = OnceLock::new();

/// Reads the channel's settings as the server starts and keeps the
/// channel for [`installed`]. `Err` is the reason the start must stop.
/// Calling it again changes nothing.
pub fn install_from_env() -> Result<(), String> {
    let channel = match HearthSettings::from_env()? {
        Some(settings) => Some(Arc::new(HearthChannel::new(settings)?)),
        None => None,
    };
    INSTALLED.get_or_init(|| channel);
    Ok(())
}

/// The channel the server started with; `None` when it isn't configured
/// (or in a process that never read the settings, such as a test).
pub fn installed() -> Option<Arc<HearthChannel>> {
    INSTALLED.get().cloned().flatten()
}

/// The names of the domains with `hearthAuthOnly` on, read from the
/// registry (for the start-up rule below). Domains are numbered registry
/// objects, so they are queried and read one by one (`list` reads only
/// the unnumbered settings objects).
pub async fn switched_domain_names(registry: &store::RegistryStore) -> trc::Result<Vec<String>> {
    let mut names = Vec::new();
    for id in registry
        .query::<Vec<types::id::Id>>(store::registry::RegistryQuery::new(
            registry::schema::prelude::ObjectType::Domain,
        ))
        .await?
    {
        if let Some(domain) = registry
            .object::<registry::schema::structs::Domain>(id)
            .await?
            && domain.hearth_auth_only
        {
            names.push(domain.name);
        }
    }
    Ok(names)
}

/// The start-up rule for `hearthAuthOnly` (`x:Domain`). A domain that
/// takes Hearth app passwords only needs two things the server reads from
/// the environment at start:
///
/// - the channel to Hearth: without it every mail program's sign-in there
///   is refused and counted against the bans, a lockout nobody chose,
///   hidden behind failed sign-ins;
/// - the ActiveSync DAV bridge set for Hearth
///   ([`crate::dav_bridge::check_for_hearth`]): without it a phone signs
///   in and gets an Exchange account whose calendars and contacts stay
///   empty.
///
/// The registry refuses to turn the switch on without both, but the
/// settings can be taken away later, so the start checks again. `Err` is
/// the reason the start must stop, naming the domains and every setting
/// missing. `hearth_only`: the names of the domains with the switch on.
pub fn check_hearth_only_domains<'x>(
    hearth_only: impl IntoIterator<Item = &'x str>,
    channel_configured: bool,
    bridge: Option<&crate::dav_bridge::DavSettings>,
) -> Result<(), String> {
    let names = hearth_only.into_iter().collect::<Vec<_>>();
    if names.is_empty() {
        return Ok(());
    }
    let mut missing = Vec::new();
    if !channel_configured {
        missing.push(
            "the channel to Hearth is not configured (HEARTH_MAIL_HEARTH_URL and \
             HEARTH_MAIL_HEARTH_KEY_FILE): every mail program's sign-in there would be refused"
                .to_string(),
        );
    }
    if let Err(settings) = crate::dav_bridge::check_for_hearth(bridge) {
        missing.push(format!(
            "the phone bridge is not set for Hearth (needs {settings}): phones would get \
             empty calendars and contacts"
        ));
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "hearthAuthOnly is on for {} but {}. Set what is missing, or turn hearthAuthOnly \
             off for those domains (the admin console works without it).",
            names.join(", "),
            missing.join("; and ")
        ))
    }
}

/// One answer from Hearth: the status and the body, for the caller to
/// read as its endpoint defines.
pub(crate) struct Answer {
    pub status: u16,
    /// `Retry-After` in seconds, when Hearth sent one.
    pub retry_after: Option<u64>,
    pub body: Vec<u8>,
}

impl Answer {
    /// The body as the JSON shape `T`, or why it isn't.
    pub fn json<'x, T: serde::Deserialize<'x>>(&'x self) -> Result<T, String> {
        serde_json::from_slice(&self.body).map_err(|err| format!("unreadable answer: {err}"))
    }
}

pub struct HearthChannel {
    base: Url,
    key: String,
    client: reqwest::Client,
    contacts: contacts::KnownCache,
    auth: auth::AuthCache,
}

impl std::fmt::Debug for HearthChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key
        f.debug_struct("HearthChannel")
            .field("base", &self.base.as_str())
            .finish_non_exhaustive()
    }
}

impl HearthChannel {
    /// A channel to the Hearth at `settings.base`.
    pub fn new(settings: HearthSettings) -> Result<Self, String> {
        // One client for everything asked of Hearth, so its connections
        // are kept open and reused: a lookup then costs one round trip on
        // an open connection, not a connect. Each request sets its own
        // time limit; nothing here follows redirects, since Hearth's
        // internal API never sends one and a key must not follow one.
        let client = reqwest::Client::builder()
            .user_agent(concat!(types::brand!(), " hearth channel"))
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(90))
            // Straight to Hearth, never through a proxy: reqwest otherwise
            // takes HTTP_PROXY, HTTPS_PROXY and ALL_PROXY from the
            // environment (hyper-util's Matcher::from_system, read
            // whatever the crate's features), and every request carries
            // the key, and soon people's passwords
            .no_proxy()
            .build()
            .map_err(|err| format!("Failed to build the Hearth channel's client: {err}"))?;
        Ok(Self {
            base: settings.base,
            key: settings.key,
            client,
            contacts: contacts::KnownCache::new(),
            auth: auth::AuthCache::new(auth::SUCCESS_TTL),
        })
    }

    /// The same channel remembering a sign-in Hearth accepted for `ttl`
    /// rather than [`auth::SUCCESS_TTL`]. For tests of what happens when
    /// an entry runs out, which can't wait five minutes; the server
    /// itself never calls it.
    pub fn with_auth_cache_ttl(mut self, ttl: Duration) -> Self {
        self.auth = auth::AuthCache::new(ttl);
        self
    }

    /// The Hearth this talks to, for logs.
    pub fn url(&self) -> &str {
        self.base.as_str()
    }

    /// `GET {base}/internal/mail/{endpoint}?{query}`, given up after
    /// `timeout` (connecting included).
    pub(crate) async fn get(
        &self,
        endpoint: &str,
        query: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<Answer, String> {
        let mut url = self.endpoint(endpoint)?;
        url.query_pairs_mut().extend_pairs(query);
        self.send(self.client.get(url), timeout).await
    }

    /// `POST {base}/internal/mail/{endpoint}` with `body` as JSON, given
    /// up after `timeout` (connecting included).
    pub(crate) async fn post(
        &self,
        endpoint: &str,
        body: &serde_json::Value,
        timeout: Duration,
    ) -> Result<Answer, String> {
        let url = self.endpoint(endpoint)?;
        let body = serde_json::to_vec(body).map_err(|err| err.to_string())?;
        self.send(
            self.client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body),
            timeout,
        )
        .await
    }

    fn endpoint(&self, endpoint: &str) -> Result<Url, String> {
        self.base
            .join(&format!("internal/mail/{endpoint}"))
            .map_err(|err| format!("bad endpoint {endpoint}: {err}"))
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        timeout: Duration,
    ) -> Result<Answer, String> {
        let mut response = request
            .bearer_auth(&self.key)
            .timeout(timeout)
            .send()
            .await
            .map_err(describe)?;
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(retry_after_seconds);
        // Hearth's answers are a few hundred bytes; read at most
        // MAX_ANSWER, so a wrong URL (a big page) or a broken peer can't
        // make the server buffer whatever it sends
        if response
            .content_length()
            .is_some_and(|len| len > MAX_ANSWER as u64)
        {
            return Err(too_large());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(describe)? {
            if body.len() + chunk.len() > MAX_ANSWER {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Answer {
            status,
            retry_after,
            body,
        })
    }
}

/// `Retry-After` as a number of seconds: digits only (the HTTP-date form
/// and anything else is `None`, as if there were none). A number too large
/// for u64 is u64::MAX rather than `None`: it means "a very long wait", and
/// whoever uses it bounds it (`auth::lock_wait`).
fn retry_after_seconds(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(value.parse().unwrap_or(u64::MAX))
}

/// The most of an answer's body that is read.
const MAX_ANSWER: usize = 64 * 1024;

fn too_large() -> String {
    format!("answer larger than {} KiB", MAX_ANSWER / 1024)
}

/// An HTTP client error in words, without the URL: that names the
/// account and addresses asked about, which don't belong in every log
/// line, and the base is logged beside it anyway.
fn describe(err: reqwest::Error) -> String {
    let err = err.without_url();
    if err.is_timeout() {
        "timed out".to_string()
    } else if err.is_connect() {
        format!("can't connect: {err}")
    } else {
        err.to_string()
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A stand-in for Hearth's internal listener for this crate's tests:
    //! a tiny HTTP server that records what it was asked and answers as
    //! told.

    use super::{HearthChannel, settings::HearthSettings};
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    /// The key the stand-in accepts.
    pub const KEY: &str = "test-key-0123456789abcdef0123456789";

    /// What the stand-in answers a request that carries the right key.
    #[derive(Clone)]
    pub struct Reply {
        pub status: &'static str,
        /// More header lines, each ending in CRLF.
        pub headers: &'static str,
        pub body: String,
        pub delay: Duration,
    }

    impl Reply {
        pub fn ok(body: impl Into<String>) -> Self {
            Self::status("200 OK", body)
        }

        pub fn status(status: &'static str, body: impl Into<String>) -> Self {
            Reply {
                status,
                headers: "",
                body: body.into(),
                delay: Duration::ZERO,
            }
        }

        pub fn with_headers(mut self, headers: &'static str) -> Self {
            self.headers = headers;
            self
        }

        pub fn after(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }
    }

    /// The running stand-in: where it listens and every request it got
    /// (the request line, headers and body as sent).
    pub struct StandIn {
        pub base: String,
        pub requests: Arc<Mutex<Vec<String>>>,
    }

    impl StandIn {
        /// Starts a stand-in that answers each request with what `reply`
        /// makes of it. A request without the right key gets Hearth's 401
        /// and `reply` isn't asked.
        pub async fn start(reply: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let requests = Arc::new(Mutex::new(Vec::new()));
            let seen = requests.clone();
            let reply = Arc::new(reply);
            tokio::spawn(async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        return;
                    };
                    let seen = seen.clone();
                    let reply = reply.clone();
                    tokio::spawn(async move {
                        // Connections are kept open, as Hearth keeps them,
                        // so a second request costs no connect
                        while let Some(request) = read_request(&mut socket).await {
                            seen.lock().unwrap().push(request.clone());
                            let authorized = request.lines().any(|line| {
                                line.eq_ignore_ascii_case(&format!("authorization: Bearer {KEY}"))
                            });
                            let answer = if authorized {
                                (*reply)(&request)
                            } else {
                                Reply::status("401 Unauthorized", r#"{"error":"unauthorized"}"#)
                            };
                            tokio::time::sleep(answer.delay).await;
                            let text = format!(
                                "HTTP/1.1 {}\r\ncontent-type: application/json\r\n{}content-length: {}\r\n\r\n{}",
                                answer.status,
                                answer.headers,
                                answer.body.len(),
                                answer.body
                            );
                            if socket.write_all(text.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            });
            StandIn { base, requests }
        }

        /// How many requests arrived so far.
        pub fn hits(&self) -> usize {
            self.requests.lock().unwrap().len()
        }

        /// The first line of the last request, such as
        /// `GET /internal/mail/contacts/known?account=... HTTP/1.1`.
        pub fn last_request_line(&self) -> String {
            self.requests
                .lock()
                .unwrap()
                .last()
                .and_then(|request| request.lines().next().map(str::to_string))
                .unwrap_or_default()
        }

        /// A channel to this stand-in with the key it accepts.
        pub fn channel(&self) -> HearthChannel {
            channel(&self.base, KEY)
        }
    }

    /// Reads one request (its head, and the body `content-length`
    /// announces) from `socket`; `None` when the client closed it.
    async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<String> {
        let mut bytes = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if let Some(head_end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&bytes[..head_end]).to_lowercase();
                let body_len = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|len| len.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if bytes.len() >= head_end + 4 + body_len {
                    return Some(String::from_utf8_lossy(&bytes).to_string());
                }
            }
            match socket.read(&mut buf).await {
                Ok(n) if n > 0 => bytes.extend_from_slice(&buf[..n]),
                _ => return None,
            }
        }
    }

    /// A channel to `base` using `key`.
    pub fn channel(base: &str, key: &str) -> HearthChannel {
        HearthChannel::new(HearthSettings {
            base: base.parse().unwrap(),
            key: key.to_string(),
        })
        .unwrap()
    }

    /// A body bigger than the cap, announced (content-length) or not
    /// (read until the peer closes): refused, never buffered whole.
    #[tokio::test]
    async fn an_answer_over_the_cap_is_refused() {
        // The contract's cap, written out: the test holds the code to it
        const CAP: usize = 64 * 1024;
        let big = "x".repeat(CAP + 1);
        let announced = StandIn::start(move |_| Reply::ok(big.clone())).await;
        let err = announced
            .channel()
            .get("contacts/known", &[], Duration::from_secs(2))
            .await
            .err()
            .expect("refused");
        assert!(err.contains("larger than 64 KiB"), "{err}");

        // No length: the body runs until the connection closes
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
                .await;
            let chunk = vec![b'x'; 16 * 1024];
            for _ in 0..8 {
                if socket.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        });
        let err = channel(&base, KEY)
            .get("contacts/known", &[], Duration::from_secs(2))
            .await
            .err()
            .expect("refused");
        assert!(err.contains("larger than 64 KiB"), "{err}");

        // At the cap is fine
        let fits = "x".repeat(CAP);
        let at_cap = StandIn::start(move |_| Reply::ok(fits.clone())).await;
        let answer = at_cap
            .channel()
            .get("contacts/known", &[], Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(answer.body.len(), CAP);
    }

    /// A hearthAuthOnly domain stops the start, naming the domains and
    /// what is missing, on a server without the channel or without the
    /// DAV bridge set for Hearth; with both, or with no such domain, the
    /// start goes on.
    #[test]
    fn hearth_only_domains_need_the_channel_and_the_bridge() {
        use crate::dav_bridge::{RawSettings, parse};
        let bridge = |auth| {
            parse(RawSettings {
                url: Some("http://hearth:8080/remote.php/dav"),
                auth: Some(auth),
                scheduling: Some("server"),
                missing_folders: Some("leave"),
                private_network: Some("true"),
            })
            .expect("ok")
            .expect("on")
        };
        let hearth = bridge("passthrough");
        use super::check_hearth_only_domains as check;

        // No channel (the bridge set): the channel is named, not the bridge
        let err = check(["only.example.org", "b.example"], false, Some(&hearth))
            .expect_err("must stop the start");
        assert!(err.contains("only.example.org, b.example"), "{err}");
        assert!(err.contains("HEARTH_MAIL_HEARTH_URL"), "{err}");
        assert!(!err.contains("HEARTH_MAIL_DAV"), "{err}");

        // The channel but no bridge: the bridge's settings are named
        let err = check(["only.example.org"], true, None).expect_err("must stop the start");
        assert!(err.contains("only.example.org"), "{err}");
        assert!(err.contains("HEARTH_MAIL_DAV_URL"), "{err}");
        assert!(err.contains("HEARTH_MAIL_DAV_AUTH=passthrough"), "{err}");
        assert!(!err.contains("HEARTH_MAIL_HEARTH_URL"), "{err}");

        // A bridge set for another sign-in: the value that differs is named
        let err = check(["only.example.org"], true, Some(&bridge("app-password")))
            .expect_err("must stop the start");
        assert!(err.contains("HEARTH_MAIL_DAV_AUTH=passthrough"), "{err}");

        // Neither: both are named
        let err = check(["only.example.org"], false, None).expect_err("must stop the start");
        assert!(
            err.contains("HEARTH_MAIL_HEARTH_URL") && err.contains("HEARTH_MAIL_DAV_URL"),
            "{err}"
        );

        // Both, or no such domain: the start goes on
        assert!(check(["only.example.org"], true, Some(&hearth)).is_ok());
        assert!(check(std::iter::empty(), false, None).is_ok());
        assert!(check(std::iter::empty(), true, None).is_ok());
    }

    #[tokio::test]
    async fn debug_never_shows_the_key() {
        let shown = format!("{:?}", channel("http://127.0.0.1:9", KEY));
        assert!(shown.contains("http://127.0.0.1:9/"), "{shown}");
        assert!(!shown.contains(KEY), "{shown}");
    }
}
