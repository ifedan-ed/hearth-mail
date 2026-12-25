/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! "Is this a valid Hearth app password for mail?", asked of Hearth when
//! a mail program signs in with a password this server doesn't hold.
//!
//! The contract (docs/integration.md, section 6):
//! `POST {HEARTH_MAIL_HEARTH_URL}/internal/mail/auth` with the channel's bearer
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
//! at once when Hearth says the account's sign-ins ended
//! (`POST /api/hearth/end-sign-ins`, an app password revoked or the person
//! disabled or deleted) or the account changes here (its credentials, a
//! lock): every success naming the account is forgotten then
//! ([`HearthChannel::forget_accounts`], from the cache invalidation).
//! Otherwise, when its entry runs out, five minutes at most.
//!
//! Forgetting alone could not end a yes still on its way: a sign-in that
//! asked Hearth just before a revoke gets its yes after the forgetting ran,
//! and would put it in the cache for five more minutes. So every end of
//! sign-ins is also counted ([`Revocations`], a revocation generation): a
//! sign-in notes the count before it asks ([`HearthChannel::epoch`]), its
//! yes is remembered with that count, and a remembered yes answers only
//! while no end of the account's sign-ins came after it
//! ([`HearthChannel::is_current`], checked on every cached hit, here and
//! by the HTTP sign-in cache). The yes still opens the one sign-in that
//! asked: Hearth gave it before the revoke.
//!
//! Hearth that can't be reached, is too slow ([`TIMEOUT`]) or answers
//! something else is [`Verdict::Unavailable`]: never a success and never a
//! reason to accept anything.
//!
//! A lockout (429) is remembered too, for the wait Hearth names (held
//! between [`MIN_LOCK_WAIT`] and [`MAX_LOCK_WAIT`]), under the login, the
//! secret and the client's network: the same wrong password sent again
//! from there is answered here, any other password is asked. Hearth holds
//! back a wrong app password, never the login, and lets a right one
//! through at once; kept per login alone, one revoked password still on a
//! phone shut that phone's new, right password out for an hour
//! (2026-12-07, a reinstalled phone profile). Guesses with a new password
//! each time reach Hearth, which refuses a held-back network or account
//! from Valkey alone; MAX_IN_FLIGHT bounds them.

use super::HearthChannel;
use ahash::AHashMap;
use aws_lc_rs::hmac;
use std::{
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};
use store::write::now;
use tokio::sync::Semaphore;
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
/// The most sign-ins that wait for Hearth at once. One more is a temporary
/// failure at once, so a burst of guesses can't pile requests on Hearth
/// or hold this server's tasks (each waits up to TIMEOUT).
pub const MAX_IN_FLIGHT: usize = 64;
/// How long a lockout is answered here when Hearth's 429 names no wait.
pub const LOCK_WAIT_WITHOUT_RETRY_AFTER: u64 = 60;
/// The shortest wait a lockout is held here: a `Retry-After: 0` still
/// holds the login for a second, so a burst can't go straight through.
pub const MIN_LOCK_WAIT: u64 = 1;
/// The longest wait a lockout is held here, an hour, whatever Hearth's
/// `Retry-After` says: a wrong or huge value (up to u64::MAX) must neither
/// overflow the clock arithmetic nor lock a login here for a year.
pub const MAX_LOCK_WAIT: u64 = 3600;

/// The wait a lockout is held here, from the 429's `Retry-After` in
/// seconds (`None` when it had none): [`LOCK_WAIT_WITHOUT_RETRY_AFTER`]
/// without one, and always between [`MIN_LOCK_WAIT`] and
/// [`MAX_LOCK_WAIT`].
pub fn lock_wait(retry_after: Option<u64>) -> u64 {
    retry_after
        .unwrap_or(LOCK_WAIT_WITHOUT_RETRY_AFTER)
        .clamp(MIN_LOCK_WAIT, MAX_LOCK_WAIT)
}

/// The network a client address counts in, as Hearth counts it
/// (Hearth's internal/auth/tries, `Network`): an IPv4 address on its own,
/// an IPv6 address by its /64, since one host usually holds a whole /64
/// and could otherwise step through it to dodge the lockout. An IPv4
/// address written as IPv6 (`::ffff:a.b.c.d`) is the IPv4 address.
fn network(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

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
    /// Hearth's lockout applies, for `retry_after` more seconds. `fresh`:
    /// Hearth said so just now (it was asked); otherwise the lockout is one
    /// remembered here, and Hearth wasn't asked again.
    Locked { retry_after: u64, fresh: bool },
    /// No answer could be had, and why.
    Unavailable(String),
}

/// A remembered success.
#[derive(Clone)]
struct Verified {
    account: String,
    until: u64,
    /// [`Revocations::count`] when Hearth was asked.
    epoch: u64,
}

/// The ends of sign-ins announced here, counted, so that a yes asked
/// before one is never reused, whenever it arrived (the module says why).
/// Every end adds one to `count` and marks what it ended with the new
/// count; a yes asked at count `e` is current while every mark that
/// concerns it is at most `e`.
#[derive(Default)]
struct Revocations {
    /// Ends so far.
    count: u64,
    /// The count at the last end of every account's sign-ins
    /// ([`HearthChannel::forget_all`]).
    all: u64,
    /// The count at the last end of each mailbox's sign-ins (its own
    /// address, lower case), and when it was. A mark older than the cache
    /// time is dropped: every yes asked before it has run out (each is
    /// kept at most the cache time from its asking, here and in the HTTP
    /// sign-in cache), so it can contradict nothing.
    accounts: AHashMap<String, (u64, Instant)>,
}

impl Revocations {
    /// Counts an end of sign-ins and gives its mark.
    fn next(&mut self) -> u64 {
        self.count += 1;
        self.count
    }

    /// Drops the marks no remembered yes can still be older than.
    fn prune(&mut self, ttl: Duration) {
        let keep = ttl + Duration::from_secs(1);
        self.accounts.retain(|_, (_, at)| at.elapsed() <= keep);
    }

    fn is_current(&self, account: &str, epoch: u64) -> bool {
        epoch >= self.all
            && self
                .accounts
                .get(account)
                .is_none_or(|(mark, _)| epoch >= *mark)
    }
}

impl CacheItemWeight for Verified {
    fn weight(&self) -> u64 {
        (std::mem::size_of::<Verified>() + self.account.len()) as u64
    }
}

/// A lockout Hearth announced, kept until it ends.
#[derive(Clone)]
struct Lockout {
    until: u64,
}

impl CacheItemWeight for Lockout {
    fn weight(&self) -> u64 {
        std::mem::size_of::<Lockout>() as u64
    }
}

/// What the channel keeps about sign-ins.
pub(super) struct AuthCache {
    /// Successes, keyed by [`AuthCache::cache_key`].
    entries: CacheWithTtl<String, Verified>,
    /// Lockouts Hearth announced (429), keyed by [`AuthCache::lock_key`]:
    /// until one ends, that login and secret from that network is answered
    /// here, so a client repeating a held-back password costs Hearth
    /// nothing; another password, or the same from elsewhere, is asked.
    locked: CacheWithTtl<String, Lockout>,
    /// The ends of sign-ins, counted ([`Revocations`]).
    revocations: Mutex<Revocations>,
    /// Room for the requests waiting for Hearth (MAX_IN_FLIGHT).
    in_flight: Semaphore,
    /// The key of the cache's digests: random, made at start and never
    /// stored, so a dump of the cache can't be tested against guesses
    /// offline.
    key: hmac::Key,
    ttl: Duration,
}

impl AuthCache {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            entries: CacheWithTtl::new(CACHE_WEIGHT, 200),
            locked: CacheWithTtl::new(CACHE_WEIGHT / 16, 200),
            revocations: Mutex::default(),
            in_flight: Semaphore::new(MAX_IN_FLIGHT),
            key: hmac::Key::new(hmac::HMAC_SHA256, &store::rand::random::<[u8; 32]>()),
            ttl,
        }
    }

    /// HMAC of the parts, NUL between them (no login, password or protocol
    /// name can contain one in any mail protocol), in hex.
    fn digest(&self, parts: &[&str]) -> String {
        let mut ctx = hmac::Context::with_key(&self.key);
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                ctx.update(&[0u8]);
            }
            ctx.update(part.as_bytes());
        }
        ctx.sign()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// The key of a remembered success: the protocol is part of it, so a
    /// yes for an IMAP sign-in never opens an HTTP one (or the other way
    /// round). Each protocol asks Hearth once per cache time, and Hearth's
    /// sign-in history shows each.
    fn cache_key(&self, protocol: SignInProtocol, login: &str, secret: &str) -> String {
        self.digest(&["ok", protocol.as_str(), login, secret])
    }

    /// The key of a lockout: the login, lowercased, the secret and the
    /// client's network ([`network`]), whatever the protocol. Without the
    /// secret a held-back wrong password would refuse the right one too;
    /// without the network one attacker's address would lock the person
    /// out on every phone and network they use. Hearth does neither.
    fn lock_key(&self, login: &str, secret: &str, remote_ip: IpAddr) -> String {
        self.digest(&["locked", &login.to_lowercase(), secret, &network(remote_ip)])
    }
}

impl HearthChannel {
    /// A yes Hearth gave for exactly this login, secret and protocol less
    /// than the cache time ago: the mailbox, and when the answer runs out.
    /// Costs an HMAC and a map lookup, so a sign-in can look here before
    /// anything slower.
    pub fn remembered(
        &self,
        login: &str,
        secret: &str,
        protocol: SignInProtocol,
    ) -> Option<(String, u64)> {
        let key = self.auth.cache_key(protocol, login, secret);
        let verified = self.auth.entries.get(&key)?;
        if !self.is_current(&verified.account, verified.epoch) {
            // Asked before the account's sign-ins ended (the module says
            // how that can be): never an answer
            self.auth.entries.remove(&key);
            return None;
        }
        Some((verified.account, verified.until))
    }

    /// The count of ends of sign-ins so far: what a sign-in notes before
    /// it asks Hearth, so that whatever it builds on the answer can be
    /// checked with [`HearthChannel::is_current`] later.
    pub fn epoch(&self) -> u64 {
        self.revocations().count
    }

    /// Whether a yes for the mailbox `account` (its own address, lower
    /// case) from a sign-in that noted `epoch` before asking may still be
    /// used: no end of the mailbox's sign-ins, nor of everyone's, since.
    pub fn is_current(&self, account: &str, epoch: u64) -> bool {
        self.revocations().is_current(account, epoch)
    }

    fn revocations(&self) -> std::sync::MutexGuard<'_, Revocations> {
        // Nothing panics while holding it; a poisoned lock still holds
        // whole counts
        self.auth
            .revocations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Ends the sign-ins of these mailboxes (their own addresses, lower
    /// case, as Hearth names a mailbox in its answer): every success
    /// Hearth gave for them, remembered or still on its way, stops
    /// answering, so the next sign-in of any of their mail programs asks
    /// Hearth again. Called when an account's sign-ins end
    /// (`Server::invalidate_local_caches`): a revoked app password, or a
    /// person disabled or deleted in Hearth, must not keep opening the
    /// mailbox for the rest of the cache time. Lockouts are kept: they
    /// only ever refuse.
    pub fn forget_accounts(&self, accounts: &ahash::AHashSet<String>) {
        if accounts.is_empty() {
            return;
        }
        {
            let mut revocations = self.revocations();
            let mark = revocations.next();
            let now = Instant::now();
            for account in accounts {
                revocations.accounts.insert(account.clone(), (mark, now));
            }
            revocations.prune(self.auth.ttl);
        }
        // The entries go too, for their room; the marks alone already
        // keep them from answering
        self.auth
            .entries
            .retain_values(|_, verified| !accounts.contains(&verified.account));
    }

    /// Ends every sign-in remembered here: for when the accounts whose
    /// sign-ins ended can't be told (their records could not be read).
    pub fn forget_all(&self) {
        {
            let mut revocations = self.revocations();
            revocations.all = revocations.next();
            revocations.prune(self.auth.ttl);
        }
        self.auth.entries.clear();
    }

    /// Asks Hearth whether `secret` is a valid mail app password for
    /// `login` (the mailbox's own address, or what the client typed when
    /// that is no mailbox here), or answers from what is
    /// remembered: a success less than the cache time ago, or a lockout of
    /// this login and secret from this network that hasn't ended. With MAX_IN_FLIGHT requests already waiting for
    /// Hearth, the answer is `Unavailable` at once.
    pub async fn check_app_password(
        &self,
        login: &str,
        secret: &str,
        protocol: SignInProtocol,
        remote_ip: IpAddr,
    ) -> Verdict {
        if let Some((account, until)) = self.remembered(login, secret, protocol) {
            return Verdict::Valid { account, until };
        }
        let lock_key = self.auth.lock_key(login, secret, remote_ip);
        let now = now();
        if let Some(lockout) = self.auth.locked.get(&lock_key)
            && lockout.until > now
        {
            return Verdict::Locked {
                retry_after: lockout.until - now,
                fresh: false,
            };
        }
        let Ok(_permit) = self.auth.in_flight.try_acquire() else {
            return Verdict::Unavailable(format!(
                "{MAX_IN_FLIGHT} sign-ins already waiting for Hearth"
            ));
        };
        // Noted before asking: an end of sign-ins from here on outdates
        // the answer
        let epoch = self.epoch();
        let verdict = self.ask_auth(login, secret, protocol, remote_ip).await;
        match &verdict {
            // A yes that is already outdated opens this sign-in only
            // (remembered() would refuse it anyway; it takes no room)
            Verdict::Valid { account, until } if self.is_current(account, epoch) => {
                self.auth.entries.insert(
                    self.auth.cache_key(protocol, login, secret),
                    Verified {
                        account: account.clone(),
                        until: *until,
                        epoch,
                    },
                    self.auth.ttl,
                )
            }
            // `retry_after` is at most MAX_LOCK_WAIT (ask_auth), so the
            // sum can't overflow; saturating all the same, as it is a clock
            Verdict::Locked { retry_after, .. } => self.auth.locked.insert(
                lock_key,
                Lockout {
                    until: now.saturating_add(*retry_after),
                },
                Duration::from_secs(*retry_after),
            ),
            _ => {}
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
            // The wait Hearth names, kept here so this login and secret
            // aren't asked about again from that network before it ends, held between
            // MIN_LOCK_WAIT and MAX_LOCK_WAIT (`lock_wait`); a 429 without
            // one is held for LOCK_WAIT_WITHOUT_RETRY_AFTER
            429 => Verdict::Locked {
                retry_after: lock_wait(answer.retry_after),
                fresh: true,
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
    async fn the_cache_holds_a_keyed_digest_never_the_secret() {
        let cache = AuthCache::new(SUCCESS_TTL);
        let key = cache.cache_key(SignInProtocol::Imap, "ann@example.com", "hearth-app-pw");
        assert_eq!(key.len(), 64);
        assert!(key.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert!(!key.contains("hearth-app-pw"));
        // Not a plain hash anyone can compute from a guess: keyed with a
        // secret made at start, so another start gives another digest
        let other = AuthCache::new(SUCCESS_TTL);
        assert_ne!(
            key,
            other.cache_key(SignInProtocol::Imap, "ann@example.com", "hearth-app-pw")
        );
        // The NUL keeps the parts apart, and the protocol is one of them
        assert_ne!(
            cache.cache_key(SignInProtocol::Imap, "ab", "c"),
            cache.cache_key(SignInProtocol::Imap, "a", "bc")
        );
        assert_ne!(
            key,
            cache.cache_key(SignInProtocol::Jmap, "ann@example.com", "hearth-app-pw")
        );
    }

    /// A yes for one protocol answers that protocol only: an IMAP sign-in
    /// remembered never opens an HTTP session, which asks Hearth itself.
    #[tokio::test]
    async fn a_success_is_remembered_per_protocol() {
        let hearth = hearth().await;
        let channel = hearth.channel();
        for protocol in [SignInProtocol::Imap, SignInProtocol::Imap] {
            assert!(matches!(
                channel
                    .check_app_password("ann@example.com", "hearth-app-pw", protocol, IP)
                    .await,
                Verdict::Valid { .. }
            ));
        }
        assert_eq!(hearth.hits(), 1);
        assert!(
            channel
                .remembered("ann@example.com", "hearth-app-pw", SignInProtocol::Jmap)
                .is_none()
        );
        assert!(matches!(
            channel
                .check_app_password("ann@example.com", "hearth-app-pw", SignInProtocol::Jmap, IP)
                .await,
            Verdict::Valid { .. }
        ));
        assert_eq!(hearth.hits(), 2);
        assert!(
            hearth
                .last_request_line()
                .starts_with("POST /internal/mail/auth")
        );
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

    /// When an account's sign-ins end, its remembered successes go at
    /// once, whatever the cache time left; another account's stay.
    #[tokio::test]
    async fn ended_sign_ins_are_forgotten_at_once() {
        let hearth = StandIn::start(|request| {
            if request.contains(r#""login":"bob@example.com""#) {
                Reply::ok(r#"{"account":"bob@example.com","scopes":["mail"]}"#)
            } else {
                Reply::ok(GRANTED)
            }
        })
        .await;
        // An hour: only forgetting can end these entries in this test
        let channel = hearth
            .channel()
            .with_auth_cache_ttl(Duration::from_secs(3600));
        for login in ["ann@example.com", "bob@example.com"] {
            assert!(matches!(
                check(&channel, login, "hearth-app-pw").await,
                Verdict::Valid { .. }
            ));
        }
        assert_eq!(hearth.hits(), 2);
        channel.forget_accounts(&["ann@example.com".to_string()].into_iter().collect());
        assert!(
            channel
                .remembered("ann@example.com", "hearth-app-pw", SignInProtocol::Imap)
                .is_none()
        );
        assert!(
            channel
                .remembered("bob@example.com", "hearth-app-pw", SignInProtocol::Imap)
                .is_some()
        );
        // Ann's next sign-in asks Hearth; Bob's is still answered here
        check(&channel, "ann@example.com", "hearth-app-pw").await;
        check(&channel, "bob@example.com", "hearth-app-pw").await;
        assert_eq!(hearth.hits(), 3);
        channel.forget_all();
        assert!(
            channel
                .remembered("bob@example.com", "hearth-app-pw", SignInProtocol::Imap)
                .is_none()
        );
    }

    /// A yes Hearth gave just before a revoke, arriving after the
    /// account's sign-ins ended here, answers its own sign-in (Hearth said
    /// yes to it) and is never reused: Hearth is asked again. Before
    /// 2026-12-12 it went into the cache after the forgetting had run, and
    /// opened the mailbox for five more minutes.
    #[tokio::test]
    async fn a_yes_asked_before_sign_ins_ended_is_not_remembered() {
        let hearth = StandIn::start(|_| Reply::ok(GRANTED).after(Duration::from_millis(400))).await;
        let channel = std::sync::Arc::new(
            hearth
                .channel()
                .with_auth_cache_ttl(Duration::from_secs(3600)),
        );
        let asking = tokio::spawn({
            let channel = channel.clone();
            async move { check(&channel, "ann@example.com", "hearth-app-pw").await }
        });
        // The request is with Hearth; meanwhile Ann's sign-ins end
        while hearth.hits() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        channel.forget_accounts(&["ann@example.com".to_string()].into_iter().collect());
        assert!(matches!(asking.await.unwrap(), Verdict::Valid { .. }));
        assert!(
            channel
                .remembered("ann@example.com", "hearth-app-pw", SignInProtocol::Imap)
                .is_none(),
            "a yes from before the end of sign-ins was remembered"
        );
        check(&channel, "ann@example.com", "hearth-app-pw").await;
        assert_eq!(hearth.hits(), 2, "Hearth is asked again");
        // Asked after the end: remembered as usual
        check(&channel, "ann@example.com", "hearth-app-pw").await;
        assert_eq!(hearth.hits(), 2);

        // The same when every yes is forgotten (forget_all)
        let asking = tokio::spawn({
            let channel = channel.clone();
            async move { check(&channel, "ann@example.com", "other-pw").await }
        });
        while hearth.hits() == 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        channel.forget_all();
        assert!(matches!(asking.await.unwrap(), Verdict::Valid { .. }));
        assert!(
            channel
                .remembered("ann@example.com", "other-pw", SignInProtocol::Imap)
                .is_none()
        );
    }

    /// Hearth's 429 is kept for its Retry-After: until it ends the same
    /// login and password (any protocol, any case of the login) from that
    /// address is answered here and Hearth hears nothing more, so a client
    /// repeating a held-back password costs Hearth nothing. Another
    /// password is asked: Hearth holds back a wrong password, never the
    /// login, so the right one signs in during the wait (2026-12-07: a
    /// phone still sending its revoked profile password had its new one
    /// refused here for an hour). Other logins are asked as usual, and
    /// after the wait the password is asked again.
    #[tokio::test]
    async fn a_lockout_is_kept_for_its_wait_and_answered_here() {
        let locked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = locked.clone();
        let hearth = StandIn::start(move |request| {
            if request.contains(r#""login":"ann@example.com""#)
                && request.contains(r#""secret":"hearth-app-pw""#)
            {
                Reply::ok(GRANTED)
            } else if flag.load(std::sync::atomic::Ordering::SeqCst)
                && request.contains(r#""login":"ann@example.com""#)
            {
                Reply::status("429 Too Many Requests", r#"{"error":"locked"}"#)
                    .with_headers("retry-after: 2\r\n")
            } else {
                Reply::status("401 Unauthorized", r#"{"error":"invalid"}"#)
            }
        })
        .await;
        let channel = hearth.channel();
        assert_eq!(
            check(&channel, "ann@example.com", "revoked-pw").await,
            Verdict::Locked {
                retry_after: 2,
                fresh: true
            }
        );
        // The same password 100 more times, by other protocols and spellings
        for n in 1..=100 {
            let login = if n % 2 == 0 {
                "ann@example.com"
            } else {
                "Ann@Example.com"
            };
            let verdict = channel
                .check_app_password(login, "revoked-pw", SignInProtocol::Jmap, IP)
                .await;
            assert!(
                matches!(verdict, Verdict::Locked { fresh: false, retry_after } if retry_after <= 2),
                "{verdict:?}"
            );
        }
        assert_eq!(hearth.hits(), 1, "Hearth asked once for 101 sign-ins");
        // The right password, from the same address during the wait: asked,
        // and signed in
        let verdict = check(&channel, "ann@example.com", "hearth-app-pw").await;
        assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
        assert_eq!(hearth.hits(), 2);
        // Another wrong password is asked too, and held on its own
        assert!(matches!(
            check(&channel, "ann@example.com", "guess-2").await,
            Verdict::Locked { fresh: true, .. }
        ));
        assert_eq!(hearth.hits(), 3);
        // Another login is still asked
        assert_eq!(
            check(&channel, "bob@example.com", "x").await,
            Verdict::Refused
        );
        assert_eq!(hearth.hits(), 4);
        // The wait over (and the lock lifted on Hearth's side): asked again
        locked.store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        assert_eq!(
            check(&channel, "ann@example.com", "revoked-pw").await,
            Verdict::Refused
        );
        assert_eq!(hearth.hits(), 5);

        // A 429 without Retry-After is kept for the documented wait
        let hearth =
            StandIn::start(|_| Reply::status("429 Too Many Requests", r#"{"error":"locked"}"#))
                .await;
        assert_eq!(
            check(&hearth.channel(), "ann@example.com", "x").await,
            Verdict::Locked {
                retry_after: LOCK_WAIT_WITHOUT_RETRY_AFTER,
                fresh: true
            }
        );
    }

    /// A lockout holds one login and password from one network: the same login from
    /// another address is asked as usual (Hearth locks per secret and per
    /// network, and so must this server's memory of it), and so is the
    /// same address for another login. An IPv6 client counts by its /64,
    /// as Hearth counts it, so stepping through one's own /64 doesn't dodge
    /// it; another /64 is another network.
    #[tokio::test]
    async fn a_lockout_holds_one_login_from_one_network() {
        const ELSEWHERE: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        // Hearth locks ann's login from IP only; ann's phone elsewhere
        // signs in with her app password
        let hearth = StandIn::start(|request| {
            if request.contains(r#""login":"ann@example.com""#)
                && request.contains(r#""remoteIp":"203.0.113.7""#)
            {
                Reply::status("429 Too Many Requests", r#"{"error":"locked"}"#)
                    .with_headers("retry-after: 30\r\n")
            } else if request.contains(r#""login":"ann@example.com""#)
                && request.contains(r#""secret":"hearth-app-pw""#)
            {
                Reply::ok(GRANTED)
            } else {
                Reply::status("401 Unauthorized", r#"{"error":"invalid"}"#)
            }
        })
        .await;
        let channel = hearth.channel();
        assert!(matches!(
            check(&channel, "ann@example.com", "guess").await,
            Verdict::Locked { fresh: true, .. }
        ));
        // The same guess from the attacker's address: answered here,
        // Hearth not asked
        assert!(matches!(
            check(&channel, "ann@example.com", "guess").await,
            Verdict::Locked { fresh: false, .. }
        ));
        assert_eq!(hearth.hits(), 1);
        // From her phone's address: asked, and signed in
        let verdict = channel
            .check_app_password(
                "ann@example.com",
                "hearth-app-pw",
                SignInProtocol::Imap,
                ELSEWHERE,
            )
            .await;
        assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
        assert_eq!(hearth.hits(), 2);
        // Another login from the attacker's address is asked too
        assert_eq!(
            check(&channel, "bob@example.com", "x").await,
            Verdict::Refused
        );
        assert_eq!(hearth.hits(), 3);

        // IPv6: the /64 is the network
        let hearth = StandIn::start(|_| {
            Reply::status("429 Too Many Requests", r#"{"error":"locked"}"#)
                .with_headers("retry-after: 30\r\n")
        })
        .await;
        let channel = hearth.channel();
        let from = |ip: &str| {
            channel.check_app_password(
                "ann@example.com",
                "guess",
                SignInProtocol::Imap,
                ip.parse().unwrap(),
            )
        };
        assert!(matches!(
            from("2001:db8:1:2::1").await,
            Verdict::Locked { fresh: true, .. }
        ));
        assert!(matches!(
            from("2001:db8:1:2:ffff::9").await,
            Verdict::Locked { fresh: false, .. }
        ));
        assert_eq!(hearth.hits(), 1);
        assert!(matches!(
            from("2001:db8:1:3::1").await,
            Verdict::Locked { fresh: true, .. }
        ));
        assert_eq!(hearth.hits(), 2);
        // An IPv4 address written as IPv6 is that IPv4 address
        assert!(matches!(
            from("203.0.113.9").await,
            Verdict::Locked { fresh: true, .. }
        ));
        assert!(matches!(
            from("::ffff:203.0.113.9").await,
            Verdict::Locked { fresh: false, .. }
        ));
        assert_eq!(hearth.hits(), 3);
    }

    /// Whatever Hearth's Retry-After says, a lockout is held here between
    /// a second and an hour: zero is a second, none is the documented
    /// minute, a year or a number near (or past) u64::MAX is an hour, and
    /// none of them overflows the clock arithmetic.
    #[tokio::test]
    async fn retry_after_is_held_between_a_second_and_an_hour() {
        for (header, held) in [
            ("retry-after: 0\r\n", 1),
            ("", 60),
            ("retry-after: 31536000\r\n", 3600),
            ("retry-after: 18446744073709551614\r\n", 3600),
            ("retry-after: 18446744073709551615\r\n", 3600),
            ("retry-after: 99999999999999999999999\r\n", 3600),
            ("retry-after: 120\r\n", 120),
        ] {
            let hearth = StandIn::start(move |_| {
                Reply::status("429 Too Many Requests", r#"{"error":"locked"}"#).with_headers(header)
            })
            .await;
            let channel = hearth.channel();
            assert_eq!(
                check(&channel, "ann@example.com", "x").await,
                Verdict::Locked {
                    retry_after: held,
                    fresh: true
                },
                "{header:?}"
            );
            // Remembered with that wait, no longer
            let verdict = check(&channel, "ann@example.com", "x").await;
            assert!(
                matches!(verdict, Verdict::Locked { fresh: false, retry_after } if retry_after <= held),
                "{header:?}: {verdict:?}"
            );
            assert_eq!(hearth.hits(), 1, "{header:?}");
        }
    }

    /// No more than MAX_IN_FLIGHT sign-ins wait for Hearth at once; the
    /// next is told at once that Hearth can't be asked.
    #[tokio::test]
    async fn sign_ins_waiting_for_hearth_are_capped() {
        let hearth = StandIn::start(|_| Reply::ok(GRANTED).after(Duration::from_millis(800))).await;
        let channel = std::sync::Arc::new(hearth.channel());
        let mut waiting = tokio::task::JoinSet::new();
        for n in 0..MAX_IN_FLIGHT {
            let channel = channel.clone();
            waiting.spawn(async move {
                channel
                    .check_app_password(
                        &format!("u{n}@example.com"),
                        "pw",
                        SignInProtocol::Imap,
                        IP,
                    )
                    .await
            });
        }
        // Let them all reach Hearth
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = std::time::Instant::now();
        let verdict = check(&channel, "late@example.com", "pw").await;
        assert!(
            matches!(&verdict, Verdict::Unavailable(reason) if reason.contains("already waiting")),
            "{verdict:?}"
        );
        assert!(started.elapsed() < Duration::from_millis(100));
        while let Some(done) = waiting.join_next().await {
            assert!(matches!(done.unwrap(), Verdict::Valid { .. }));
        }
        // Room again once they are answered
        assert!(matches!(
            check(&channel, "late@example.com", "pw").await,
            Verdict::Valid { .. }
        ));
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
            // A redirect is never followed (the key must not go with it)
            Reply::status("302 Found", "").with_headers("location: http://127.0.0.1:9/x\r\n"),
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
        let weight = AuthCache::new(SUCCESS_TTL)
            .cache_key(SignInProtocol::Imap, "user00000@example.com", "pw")
            .weight()
            + Verified {
                account: "user00000@example.com".into(),
                until: 0,
                epoch: 0,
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
                    .remembered(
                        &format!("user{n:05}@example.com"),
                        "pw",
                        SignInProtocol::Imap,
                    )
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
