/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail: what wrong passwords cost, modelled on Gmail and on
//! Hearth's own smart lockout (Hearth's internal/auth/tries): waits that
//! grow per ACCOUNT, a device that signed in before is never held back by
//! strangers, and only spraying (many different accounts tried from one
//! address) blocks an address, for a while. It replaces the ban of an
//! address after 100 wrong passwords a day, which never ended by default
//! and shut out a whole home or office behind one NAT address after one
//! phone with an old password (docs/decisions.md, 2026-12-06).
//!
//! Since 2026-12-10 it guards one login only: the recovery administrator's
//! (auth::authentication). Every mailbox signs in with a Hearth app
//! password, and Hearth counts those tries itself.
//!
//! - Per account, counted by the login as typed (lower case), so a login
//!   that matches no account is counted the same and the answers never
//!   tell which exist. A stranger (an address the account never signed in
//!   from) has [`STRANGER_FREE`] free wrong passwords, then waits 1, 2, 4,
//!   8 ... minutes after each further one, at most the cap
//!   (`HEARTH_MAIL_SIGNIN_MAX_WAIT_MINUTES`, [`DEFAULT_MAX_WAIT_MINUTES`] by
//!   default). While the account waits, a stranger's sign-in is refused
//!   with the protocol's "try again later" before its password is looked
//!   at (`AuthEvent::SignInWait`). A count lives a day from its first
//!   wrong password; a right one clears it.
//! - A known device (an address the account signed in from, remembered
//!   [`KNOWN_DAYS`] days) has a count of its own with [`KNOWN_FREE`] free
//!   wrong passwords, so a stranger's guesses never shut the owner out,
//!   and the owner's mistakes never add to the strangers' count.
//! - Spraying: a stranger's wrong password counts the account against its
//!   address too. When more different accounts than `x:Security`
//!   `authBanRate` allows had one within its period (20 an hour by
//!   default), the address is blocked for `authBanPeriod` (an hour by
//!   default). The block ends.
//! - API keys count toward nothing: they can't be guessed, and a client
//!   whose keys were revoked (Hearth's server among them) must never block
//!   its own address. A refused one fails and is logged as before.
//! - An allowed address (`x:AllowedIp`, loopback included) is never
//!   blocked; the waits of the accounts it signs in to still apply.
//! - On a Hearth-checked domain (`hearthAuthOnly`) nothing is counted here:
//!   Hearth counts per account itself, its "no" is the protocol's ordinary
//!   failure and its wait the protocol's "try again later"
//!   (auth::hearth). No wrong password there ever blocks an address.
//!
//! Everything lives in the in-memory store (the database without Redis):
//! one key read before a password is checked, a few writes after a wrong
//! one, one after a right one.

use crate::{KV_RATE_LIMIT_AUTH, KV_SIGN_IN, Server, network::ip_to_bytes};
use registry::schema::enums::BlockReason;
use std::{net::IpAddr, sync::OnceLock, time::Duration};
use store::{dispatch::lookup::KeyValue, write::now};
use trc::AddContext;

/// Wrong passwords a stranger may make before the account waits.
pub const STRANGER_FREE: i64 = 3;
/// Wrong passwords a known device may make before it waits.
pub const KNOWN_FREE: i64 = 10;
/// The first wait; each further wrong password doubles it, up to the cap.
pub const FIRST_WAIT: Duration = Duration::from_secs(60);
/// How long an account's count lives after its first wrong password.
pub const COUNT_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// How long an address is remembered as a known device of an account.
pub const KNOWN_DAYS: u64 = 90;

/// The setting that caps the wait, in minutes, and its default.
pub const MAX_WAIT_ENV: &str = "HEARTH_MAIL_SIGNIN_MAX_WAIT_MINUTES";
pub const DEFAULT_MAX_WAIT_MINUTES: u64 = 60;

static MAX_WAIT: OnceLock<Duration> = OnceLock::new();

/// Reads the cap once at start; a value that is not a whole number of
/// minutes from 1 to 1440 stops the start with the reason.
pub fn install_from_env() -> Result<(), String> {
    let wait = parse_max_wait(std::env::var(MAX_WAIT_ENV).ok().as_deref())?;
    let _ = MAX_WAIT.set(wait);
    Ok(())
}

fn parse_max_wait(value: Option<&str>) -> Result<Duration, String> {
    let minutes = match value {
        None => DEFAULT_MAX_WAIT_MINUTES,
        Some(value) => value
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|minutes| (1..=1440).contains(minutes))
            .ok_or_else(|| {
                format!(
                    "{MAX_WAIT_ENV} must be a whole number of minutes from 1 to 1440, not {value:?}"
                )
            })?,
    };
    Ok(Duration::from_secs(minutes * 60))
}

/// The cap: as set at start (a server started without `install_from_env`,
/// the test harness, has the documented default).
fn max_wait() -> Duration {
    *MAX_WAIT.get_or_init(|| Duration::from_secs(DEFAULT_MAX_WAIT_MINUTES * 60))
}

/// The wait after the `failures`-th wrong password of a count that has
/// `free` free ones: none, then 1, 2, 4 ... minutes, at most `cap`.
pub fn wait_after(failures: i64, free: i64, cap: Duration) -> Duration {
    if failures <= free {
        return Duration::ZERO;
    }
    let doublings = (failures - free - 1).min(20) as u32;
    FIRST_WAIT.saturating_mul(1 << doublings).min(cap)
}

/// One sign-in attempt's place in the lockout: whose count it adds to.
pub struct SignInGuard {
    login: String,
    ip: IpAddr,
    known: bool,
}

impl SignInGuard {
    /// The key of this attempt's count (`kind` c) or wait (`kind` w): the
    /// strangers' of the account, or this known device's own.
    fn key(&self, kind: u8) -> Vec<u8> {
        let mut key = vec![kind];
        if self.known {
            key.push(b'k');
            key.extend_from_slice(&ip_to_bytes(&self.ip));
        } else {
            key.push(b's');
        }
        key.push(0);
        key.extend_from_slice(self.login.as_bytes());
        key
    }

    fn known_key(login: &str, ip: &IpAddr) -> Vec<u8> {
        let mut key = vec![b'd'];
        key.extend_from_slice(&ip_to_bytes(ip));
        key.push(0);
        key.extend_from_slice(login.as_bytes());
        key
    }

    /// The guard of a sign-in with this login from this address.
    pub async fn begin(server: &Server, login: &str, ip: IpAddr) -> trc::Result<Self> {
        let login = login.to_lowercase();
        let known = server
            .in_memory_store()
            .key_exists(KeyValue::<()>::build_key(
                KV_SIGN_IN,
                Self::known_key(&login, &ip),
            ))
            .await
            .caused_by(trc::location!())?;
        Ok(Self { login, ip, known })
    }

    /// Refuses the attempt while its count waits, with the seconds left.
    pub async fn check_wait(&self, server: &Server) -> trc::Result<()> {
        let until = server
            .in_memory_store()
            .key_get::<String>(KeyValue::<()>::build_key(KV_SIGN_IN, self.key(b'w')))
            .await
            .caused_by(trc::location!())?
            .and_then(|until| until.parse::<u64>().ok());
        match until {
            Some(until) if until > now() => Err(trc::AuthEvent::SignInWait
                .into_err()
                .ctx(trc::Key::AccountName, self.login.clone())
                .ctx(trc::Key::RemoteIp, self.ip)
                .ctx(trc::Key::Expires, until - now())),
            _ => Ok(()),
        }
    }

    /// A right password: the address becomes a known device of the
    /// account, and the count it was judged by starts again.
    pub async fn succeeded(&self, server: &Server) -> trc::Result<()> {
        let store = server.in_memory_store();
        store
            .key_set(
                KeyValue::with_prefix(KV_SIGN_IN, Self::known_key(&self.login, &self.ip), vec![])
                    .expires(KNOWN_DAYS * 24 * 60 * 60),
            )
            .await?;
        // The count is a counter with an expiry marker beside it; both go,
        // or a counter without its marker would outlive its day
        let count = KeyValue::<()>::build_key(KV_SIGN_IN, self.key(b'c'));
        store.counter_delete(count.clone()).await?;
        store.key_delete(count).await?;
        store
            .key_delete(KeyValue::<()>::build_key(KV_SIGN_IN, self.key(b'w')))
            .await
    }

    /// A wrong password: counted, a wait set when the count calls for one,
    /// and for a stranger the account counted against the address. Says
    /// whether the address is now blocked for spraying.
    pub async fn failed(&self, server: &Server) -> trc::Result<bool> {
        let store = server.in_memory_store();
        let failures = store
            .counter_incr(
                KeyValue::with_prefix(KV_SIGN_IN, self.key(b'c'), 1)
                    .expires(COUNT_LIFETIME.as_secs()),
                true,
            )
            .await?;
        let free = if self.known {
            KNOWN_FREE
        } else {
            STRANGER_FREE
        };
        let wait = wait_after(failures, free, max_wait());
        if !wait.is_zero() {
            store
                .key_set(
                    KeyValue::with_prefix(
                        KV_SIGN_IN,
                        self.key(b'w'),
                        (now() + wait.as_secs()).to_string().into_bytes(),
                    )
                    .expires(wait.as_secs()),
                )
                .await?;
        }
        if self.known {
            return Ok(false);
        }
        server.is_spraying(self.ip, &self.login).await
    }
}

impl Server {
    /// Counts `login` against `ip` among the accounts with a wrong password
    /// from it in `authBanRate`'s period; blocks the address for
    /// `authBanPeriod` once more different accounts than the rate's count
    /// had one. Says whether it is blocked.
    pub async fn is_spraying(&self, ip: IpAddr, login: &str) -> trc::Result<bool> {
        let Some(rate) = &self.core.network.security.auth_fail_rate else {
            return Ok(false);
        };
        if self.is_ip_allowed(ip) {
            return Ok(false);
        }
        let period = rate.period.as_secs().max(1);
        let store = self.in_memory_store();
        let address = ip_to_bytes(&ip);
        let mut pair = address.clone();
        pair.push(0);
        pair.extend_from_slice(login.as_bytes());
        let first_for_account = store
            .counter_incr(
                KeyValue::with_prefix(KV_RATE_LIMIT_AUTH, pair, 1).expires(period),
                true,
            )
            .await?
            == 1;
        if !first_for_account {
            return Ok(false);
        }
        let accounts = store
            .counter_incr(
                KeyValue::with_prefix(KV_RATE_LIMIT_AUTH, address, 1).expires(period),
                true,
            )
            .await?;
        if accounts > rate.count as i64 {
            self.block_ip(ip, BlockReason::AuthFailure)
                .await
                .map(|_| true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(60 * 60);

    #[test]
    fn waits_grow_and_stop_at_the_cap() {
        let waits: Vec<u64> = (1..=11)
            .map(|n| wait_after(n, STRANGER_FREE, HOUR).as_secs() / 60)
            .collect();
        assert_eq!(waits, vec![0, 0, 0, 1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(wait_after(10, KNOWN_FREE, HOUR), Duration::ZERO);
        assert_eq!(wait_after(11, KNOWN_FREE, HOUR), FIRST_WAIT);
        assert_eq!(wait_after(1000, STRANGER_FREE, HOUR), HOUR);
    }

    #[test]
    fn the_cap_is_one_explicit_setting() {
        assert_eq!(parse_max_wait(None), Ok(HOUR));
        assert_eq!(parse_max_wait(Some("15")), Ok(Duration::from_secs(15 * 60)));
        for wrong in ["0", "1441", "1h", "", "-5"] {
            assert!(parse_max_wait(Some(wrong)).is_err(), "{wrong}");
        }
    }
}
