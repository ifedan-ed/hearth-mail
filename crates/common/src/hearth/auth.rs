/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! "Is this a valid Hearth app password for mail?", asked of Hearth when
//! a mail program signs in with a password this server doesn't hold.
//!
//! The contract (docs/integration.md, section 6):
//! `POST {INBUXA_HEARTH_URL}/internal/mail/auth` with the channel's bearer
//! key and `{"login", "secret", "protocol", "remoteIp"}`, answered
//!
//! - 200 `{"account": "<mailbox address>", "scopes": ["mail"]}`: the
//!   secret is an app password with the Mail scope of the person who owns
//!   that mailbox;
//! - 401 `{"error":"invalid"}`: anything else, with one answer for all so
//!   nothing is learned;
//! - 429, with `Retry-After`: Hearth's own lockout applies.
//!
//! This file only asks and remembers. What a verdict means for a sign-in
//! (which account it opens, what the client is told) is decided where
//! sign-ins are checked (`common::auth::hearth`).
//!
//! What is remembered: a success, for [`SUCCESS_TTL`], under the SHA-256
//! of the login and the secret. The secret itself is never kept, and
//! neither is a refusal: a wrong password is asked again every time, so
//! Hearth's rate limit and lockout see each attempt, and an app password
//! made a moment ago works at once. A revoked app password stops working
//! when its entry runs out, five minutes at most.
//!
//! Hearth that can't be reached, is too slow ([`TIMEOUT`]) or answers
//! something else is [`Verdict::Unavailable`]: never a success and never a
//! reason to accept anything.

use super::HearthChannel;
use sha2::{Digest, Sha256};
use std::{net::IpAddr, time::Duration};
use store::write::now;
use utils::cache::{CacheItemWeight, CacheWithTtl};

/// How long a success is reused before Hearth is asked again.
pub const SUCCESS_TTL: Duration = Duration::from_secs(5 * 60);
/// The most a sign-in waits for Hearth.
pub const TIMEOUT: Duration = Duration::from_secs(2);
/// The cache's bound: room for about 20,000 successes, the least recently
/// used going first.
const CACHE_WEIGHT: u64 = 4 * 1024 * 1024;
/// The scope an app password needs to open mail.
const MAIL_SCOPE: &str = "mail";

/// The kind of mail program signing in, as Hearth records it in the
/// person's sign-in history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInProtocol {
    Imap,
    Smtp,
    Pop3,
    Sieve,
    ActiveSync,
    Jmap,
}

impl SignInProtocol {
    /// The name the contract gives it.
    pub fn as_str(&self) -> &'static str {
        match self {
            SignInProtocol::Imap => "imap",
            SignInProtocol::Smtp => "smtp",
            SignInProtocol::Pop3 => "pop3",
            SignInProtocol::Sieve => "sieve",
            SignInProtocol::ActiveSync => "activesync",
            SignInProtocol::Jmap => "jmap",
        }
    }
}

/// Hearth's answer about one login and secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// A valid app password for the mailbox `account`. `until` (seconds
    /// since the epoch) is when this answer runs out here: nothing built
    /// on it, such as a cached HTTP sign-in, may outlast it.
    Valid { account: String, until: u64 },
    /// Not a valid app password for mail.
    Refused,
    /// Hearth's lockout applies; it asked for `retry_after` seconds' wait.
    Locked { retry_after: Option<u64> },
    /// No answer could be had, and why.
    Unavailable(String),
}

/// A remembered success.
#[derive(Clone)]
struct Verified {
    account: String,
    until: u64,
}

impl CacheItemWeight for Verified {
    fn weight(&self) -> u64 {
        (std::mem::size_of::<Verified>() + self.account.len()) as u64
    }
}

/// The successes kept, keyed by the hex SHA-256 of login, NUL, secret.
pub(super) struct AuthCache {
    entries: CacheWithTtl<String, Verified>,
    ttl: Duration,
}

impl AuthCache {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            entries: CacheWithTtl::new(CACHE_WEIGHT, 200),
            ttl,
        }
    }
}

/// The cache key: a digest, so the cache never holds a secret and a dump
/// of it opens nothing. The NUL keeps ("ab", "c") apart from ("a", "bc");
/// neither a login nor a password can contain one in any mail protocol.
fn cache_key(login: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(login.as_bytes());
    hasher.update([0u8]);
    hasher.update(secret.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl HearthChannel {
    /// A yes Hearth gave for exactly this login and secret less than the
    /// cache time ago: the mailbox, and when the answer runs out. Costs a
    /// hash and a map lookup, so a sign-in can look here before anything
    /// slower.
    pub fn remembered(&self, login: &str, secret: &str) -> Option<(String, u64)> {
        self.auth
            .entries
            .get(&cache_key(login, secret))
            .map(|verified| (verified.account, verified.until))
    }

    /// Asks Hearth whether `secret` is a valid mail app password for
    /// `login` (what the client typed, unchanged), or answers from a
    /// success remembered less than the cache time ago.
    pub async fn check_app_password(
        &self,
        login: &str,
        secret: &str,
        protocol: SignInProtocol,
        remote_ip: IpAddr,
    ) -> Verdict {
        if let Some((account, until)) = self.remembered(login, secret) {
            return Verdict::Valid { account, until };
        }
        let key = cache_key(login, secret);
        let verdict = self.ask_auth(login, secret, protocol, remote_ip).await;
        if let Verdict::Valid { account, until } = &verdict {
            self.auth.entries.insert(
                key,
                Verified {
                    account: account.clone(),
                    until: *until,
                },
                self.auth.ttl,
            );
        }
        verdict
    }

    async fn ask_auth(
        &self,
        login: &str,
        secret: &str,
        protocol: SignInProtocol,
        remote_ip: IpAddr,
    ) -> Verdict {
        #[derive(serde::Deserialize)]
        struct Granted {
            account: String,
            scopes: Vec<String>,
        }
        #[derive(serde::Deserialize)]
        struct Refusal {
            error: String,
        }
        let body = serde_json::json!({
            "login": login,
            "secret": secret,
            "protocol": protocol.as_str(),
            "remoteIp": remote_ip.to_string(),
        });
        let answer = match self.post("auth", &body, TIMEOUT).await {
            Ok(answer) => answer,
            Err(reason) => return Verdict::Unavailable(reason),
        };
        match answer.status {
            200 => match answer.json::<Granted>() {
                // Only what the contract promises opens a mailbox: an
                // account and the Mail scope. A 200 without them is a
                // fault on Hearth's side, not a sign-in
                Ok(granted)
                    if !granted.account.is_empty()
                        && granted.scopes.iter().any(|scope| scope == MAIL_SCOPE) =>
                {
                    Verdict::Valid {
                        account: granted.account.to_lowercase(),
                        until: now() + self.auth.ttl.as_secs(),
                    }
                }
                Ok(_) => Verdict::Unavailable("a 200 without an account and the mail scope".into()),
                Err(reason) => Verdict::Unavailable(reason),
            },
            // Hearth answers 401 twice: `invalid` for credentials that
            // open nothing, `unauthorized` when it didn't accept this
            // server's own key. Only the first is the client's doing; the
            // second must not be counted against people as wrong
            // passwords, so it is a fault of the channel
            401 => match answer.json::<Refusal>() {
                Ok(refusal) if refusal.error == "invalid" => Verdict::Refused,
                _ => Verdict::Unavailable("Hearth refused the channel's key (401)".into()),
            },
            429 => Verdict::Locked {
                retry_after: answer.retry_after,
            },
            status => Verdict::Unavailable(format!("status {status}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hearth::testing::{KEY, Reply, StandIn, channel};
    use std::net::Ipv4Addr;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const GRANTED: &str = r#"{"account":"Ann@Example.com","scopes":["mail"]}"#;

    /// A stand-in that accepts ann's app password "hearth-app-pw" and
    /// refuses everything else, as Hearth does.
    async fn hearth() -> StandIn {
        StandIn::start(|request| {
            if request.contains(r#""login":"ann@example.com""#)
                && request.contains(r#""secret":"hearth-app-pw""#)
            {
                Reply::ok(GRANTED)
            } else {
                Reply::status("401 Unauthorized", r#"{"error":"invalid"}"#)
            }
        })
        .await
    }

    async fn check(channel: &HearthChannel, login: &str, secret: &str) -> Verdict {
        channel
            .check_app_password(login, secret, SignInProtocol::Imap, IP)
            .await
    }

    #[tokio::test]
    async fn posts_the_contracts_body_with_the_key() {
        let hearth = hearth().await;
        let channel = hearth.channel();
        let verdict = channel
            .check_app_password(
                "ann@example.com",
                "hearth-app-pw",
                SignInProtocol::ActiveSync,
                IP,
            )
            .await;
        // The account comes back lowercased, with the time it runs out
        let Verdict::Valid { account, until } = verdict else {
            panic!("{verdict:?}");
        };
        assert_eq!(account, "ann@example.com");
        assert!(until >= now() + SUCCESS_TTL.as_secs() - 2, "{until}");

        let request = hearth.requests.lock().unwrap()[0].clone();
        assert!(
            request.starts_with("POST /internal/mail/auth HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&format!("authorization: Bearer {KEY}")))
        );
        let body: serde_json::Value =
            serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "login": "ann@example.com",
                "secret": "hearth-app-pw",
                "protocol": "activesync",
                "remoteIp": "203.0.113.7",
            })
        );
        // Every protocol has the contract's name
        assert_eq!(
            [
                SignInProtocol::Imap,
                SignInProtocol::Smtp,
                SignInProtocol::Pop3,
                SignInProtocol::Sieve,
                SignInProtocol::ActiveSync,
                SignInProtocol::Jmap
            ]
            .map(|protocol| protocol.as_str()),
            ["imap", "smtp", "pop3", "sieve", "activesync", "jmap"]
        );
    }

    #[tokio::test]
    async fn a_success_is_cached_and_a_refusal_never() {
        let hearth = hearth().await;
        let channel = hearth.channel();
        for _ in 0..3 {
            assert!(matches!(
                check(&channel, "ann@example.com", "hearth-app-pw").await,
                Verdict::Valid { .. }
            ));
        }
        assert_eq!(hearth.hits(), 1);

        // A wrong secret is asked every time, and the right one's entry
        // doesn't answer for it (nor for another login with that secret)
        for _ in 0..3 {
            assert_eq!(
                check(&channel, "ann@example.com", "wrong").await,
                Verdict::Refused
            );
        }
        assert_eq!(hearth.hits(), 4);
        assert_eq!(
            check(&channel, "bob@example.com", "hearth-app-pw").await,
            Verdict::Refused
        );
        assert_eq!(hearth.hits(), 5);
    }

    #[tokio::test]
    async fn the_cache_holds_a_digest_never_the_secret() {
        let key = cache_key("ann@example.com", "hearth-app-pw");
        assert_eq!(key.len(), 64);
        assert!(key.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert!(!key.contains("hearth-app-pw"));
        // SHA-256 of login, NUL, secret
        assert_eq!(
            key,
            Sha256::digest(b"ann@example.com\0hearth-app-pw")
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        // The NUL keeps the two parts apart
        assert_ne!(cache_key("ab", "c"), cache_key("a", "bc"));
    }

    #[tokio::test]
    async fn a_revoked_password_is_refused_once_its_entry_is_gone() {
        let revoked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = revoked.clone();
        let hearth = StandIn::start(move |_| {
            if flag.load(std::sync::atomic::Ordering::SeqCst) {
                Reply::status("401 Unauthorized", r#"{"error":"invalid"}"#)
            } else {
                Reply::ok(GRANTED)
            }
        })
        .await;
        let channel = hearth
            .channel()
            .with_auth_cache_ttl(Duration::from_millis(300));
        assert!(matches!(
            check(&channel, "ann@example.com", "hearth-app-pw").await,
            Verdict::Valid { .. }
        ));
        revoked.store(true, std::sync::atomic::Ordering::SeqCst);
        // Within the cache time the remembered success still answers
        assert!(matches!(
            check(&channel, "ann@example.com", "hearth-app-pw").await,
            Verdict::Valid { .. }
        ));
        assert_eq!(hearth.hits(), 1);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            check(&channel, "ann@example.com", "hearth-app-pw").await,
            Verdict::Refused
        );
        assert_eq!(hearth.hits(), 2);
    }

    #[tokio::test]
    async fn a_lockout_is_passed_on_with_its_wait_and_not_cached() {
        let hearth = StandIn::start(|_| {
            Reply::status("429 Too Many Requests", r#"{"error":"locked"}"#)
                .with_headers("retry-after: 120\r\n")
        })
        .await;
        let channel = hearth.channel();
        for _ in 0..2 {
            assert_eq!(
                check(&channel, "ann@example.com", "hearth-app-pw").await,
                Verdict::Locked {
                    retry_after: Some(120)
                }
            );
        }
        assert_eq!(hearth.hits(), 2);
    }

    #[tokio::test]
    async fn anything_else_is_unavailable_never_a_success() {
        // The channel's own key refused: a fault of the channel, not a
        // wrong password (it must not count against the person)
        let hearth = hearth().await;
        let wrong_key = channel(&hearth.base, "a-wrong-key-0123456789abcdef0123456789");
        assert_eq!(
            check(&wrong_key, "ann@example.com", "hearth-app-pw").await,
            Verdict::Unavailable("Hearth refused the channel's key (401)".into())
        );
        // An error, a 401 or a 200 that isn't the contract's
        for reply in [
            Reply::status("401 Unauthorized", "denied"),
            Reply::status("500 Internal Server Error", r#"{"error":"internal"}"#),
            Reply::status("404 Not Found", r#"{"error":"not_found"}"#),
            Reply::ok("not json"),
            Reply::ok(r#"{"account":"ann@example.com","scopes":["files"]}"#),
            Reply::ok(r#"{"account":"","scopes":["mail"]}"#),
            Reply::ok(r#"{"scopes":["mail"]}"#),
        ] {
            let hearth = StandIn::start(move |_| reply.clone()).await;
            let channel = hearth.channel();
            for _ in 0..2 {
                assert!(matches!(
                    check(&channel, "ann@example.com", "hearth-app-pw").await,
                    Verdict::Unavailable(_)
                ));
            }
            // Not remembered either
            assert_eq!(hearth.hits(), 2);
        }

        // Nobody listening
        assert!(matches!(
            check(&channel("http://127.0.0.1:9", KEY), "ann@example.com", "x").await,
            Verdict::Unavailable(_)
        ));

        // Too slow: given up after TIMEOUT, not after Hearth's 10 seconds
        let hearth = StandIn::start(|_| Reply::ok(GRANTED).after(Duration::from_secs(10))).await;
        let started = std::time::Instant::now();
        assert_eq!(
            check(&hearth.channel(), "ann@example.com", "hearth-app-pw").await,
            Verdict::Unavailable("timed out".into())
        );
        assert!(
            started.elapsed() < TIMEOUT + Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn the_cache_is_bounded() {
        let hearth = StandIn::start(|request| {
            // Each login is its own account
            let login = request
                .split(r#""login":""#)
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or_default();
            Reply::ok(format!(r#"{{"account":"{login}","scopes":["mail"]}}"#))
        })
        .await;
        let channel = hearth.channel();
        // What one entry weighs: the key, the value, and its expiry time
        let weight = cache_key("user00000@example.com", "pw").weight()
            + Verified {
                account: "user00000@example.com".into(),
                until: 0,
            }
            .weight()
            + std::mem::size_of::<std::time::Instant>() as u64;
        // More successes than the cache has room for
        let many = (CACHE_WEIGHT / weight) as usize + 2000;
        let mut tasks = tokio::task::JoinSet::new();
        let channel = std::sync::Arc::new(channel);
        for chunk in 0..16 {
            let channel = channel.clone();
            tasks.spawn(async move {
                for n in (chunk..many).step_by(16) {
                    let login = format!("user{n:05}@example.com");
                    assert!(matches!(
                        check(&channel, &login, "pw").await,
                        Verdict::Valid { .. }
                    ));
                }
            });
        }
        while tasks.join_next().await.is_some() {}
        assert_eq!(hearth.hits(), many);
        // Not all of them are still held, and what is held fits the room
        let held = (0..many)
            .filter(|n| {
                channel
                    .remembered(&format!("user{n:05}@example.com"), "pw")
                    .is_some()
            })
            .count();
        assert!(held > 0 && held < many, "{held} of {many} held");
        assert!(
            held as u64 * weight <= CACHE_WEIGHT,
            "{held} entries of {weight} bytes in {CACHE_WEIGHT}"
        );
    }
}
