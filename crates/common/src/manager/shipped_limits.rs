/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail: the limits earlier versions shipped and this one does not
//! (docs/decisions.md, 2026-12-05, "No shipped limits that refuse ordinary
//! use"). A new store never gets them. A store that an earlier version set
//! up has them as stored settings, so they are taken out here, once, at
//! the first start of this version:
//!
//! - the two inbound throttles earlier versions created on first start
//!   ("Sender IP throttle", 5 SMTP sessions a second per address, and
//!   "Sender address to recipient throttle", 25 messages an hour from one
//!   sender domain to one recipient), each only when it is still exactly
//!   as shipped (name, switched on, keys, rate, no condition);
//! - the HTTP limit of 100 requests a minute per address for requests
//!   without a sign-in (`x:Http` `rateLimitAnonymous`) and the ban of an
//!   address after 35 refused recipients a day (`x:Security`
//!   `abuseBanRate`), each only when it still holds the shipped value.
//!
//! One rule decides, with no guessing: a setting that is exactly the old
//! shipped one, in a store this step has not run on, is the shipped
//! default and goes; anything else is the administrator's and stays. The
//! step records that it ran, so a throttle an administrator makes later
//! with the very same values is never touched. Each removal is logged.

use registry::{
    schema::{
        enums::MtaInboundThrottleKey,
        prelude::Object,
        structs::{Http, MtaInboundThrottle, Rate, Security},
    },
    types::{duration::Duration, map::Map},
};
use store::{
    SUBSPACE_INBUXA, ValueKey,
    registry::{
        bootstrap::Bootstrap,
        write::{RegistryWrite, RegistryWriteResult},
    },
    write::{AnyClass, BatchBuilder, ValueClass},
};
use trc::AddContext;
use types::id::Id;

/// Set once the step has run on a store (`B`: first boot defaults, the
/// owner the store layout gives this byte; `Bd` and `Bl` are taken by the
/// first boot note and the defaults lease).
pub const DONE_KEY: &[u8] = b"Bt";

fn done_key() -> ValueClass {
    ValueClass::Any(AnyClass {
        subspace: SUBSPACE_INBUXA,
        key: DONE_KEY.to_vec(),
    })
}

/// The two inbound throttles earlier versions created on a new store,
/// exactly as they were written.
pub(crate) fn old_shipped_throttles() -> [MtaInboundThrottle; 2] {
    [
        MtaInboundThrottle {
            description: "Sender IP throttle".to_string(),
            enable: true,
            key: Map::new(vec![MtaInboundThrottleKey::RemoteIp]),
            rate: Rate {
                count: 5,
                period: Duration::from_millis(1000),
            },
            ..Default::default()
        },
        MtaInboundThrottle {
            description: "Sender address to recipient throttle".to_string(),
            enable: true,
            key: Map::new(vec![
                MtaInboundThrottleKey::SenderDomain,
                MtaInboundThrottleKey::Rcpt,
            ]),
            rate: Rate {
                count: 25,
                period: Duration::from_millis(60 * 60 * 1000),
            },
            ..Default::default()
        },
    ]
}

/// The old shipped `x:Http` `rateLimitAnonymous`: 100 a minute.
pub(crate) fn old_anonymous_http_rate() -> Rate {
    Rate {
        count: 100,
        period: Duration::from_millis(60 * 1000),
    }
}

/// The old shipped `x:Security` `abuseBanRate`: 35 a day.
pub(crate) fn old_abuse_ban_rate() -> Rate {
    Rate {
        count: 35,
        period: Duration::from_millis(24 * 60 * 60 * 1000),
    }
}

/// Clears `rate` when it holds exactly the old shipped value. Says whether
/// it did.
fn clear_if_shipped(rate: &mut Option<Rate>, shipped: &Rate) -> bool {
    if rate.as_ref() == Some(shipped) {
        *rate = None;
        true
    } else {
        false
    }
}

/// Runs the step on a store that has not had it. Called on every normal
/// start from the defaults; costs one key read once it has run.
pub(crate) async fn remove_old_shipped_limits(bp: &mut Bootstrap) -> trc::Result<()> {
    if bp
        .data_store
        .get_value::<String>(ValueKey::from(done_key()))
        .await
        .caused_by(trc::location!())?
        .is_some()
    {
        return Ok(());
    }

    let shipped = old_shipped_throttles();
    for stored in bp.registry.list::<MtaInboundThrottle>().await? {
        if !shipped.contains(&stored.object) {
            continue;
        }
        let result = bp.registry.write(RegistryWrite::delete(stored.id)).await?;
        if !matches!(result, RegistryWriteResult::Success(_)) {
            return Err(failed("an inbound throttle", result));
        }
        removed(&format!(
            "inbound throttle \"{}\" ({})",
            stored.object.description, stored.id
        ));
    }

    // The singletons are read as stored: one never saved has no value to
    // remove, and the new built-in default (no limit) applies to it.
    if let Some(mut http) = bp.registry.object::<Http>(Id::singleton()).await?
        && clear_if_shipped(&mut http.rate_limit_anonymous, &old_anonymous_http_rate())
    {
        write_singleton(bp, Object::from(http), "the HTTP settings").await?;
        removed("HTTP limit of 100 requests a minute per address without a sign-in");
    }
    if let Some(mut security) = bp.registry.object::<Security>(Id::singleton()).await?
        && clear_if_shipped(&mut security.abuse_ban_rate, &old_abuse_ban_rate())
    {
        write_singleton(bp, Object::from(security), "the security settings").await?;
        removed("ban of an address after 35 refused recipients a day");
    }

    let mut batch = BatchBuilder::new();
    batch.set(done_key(), b"done".to_vec());
    bp.data_store
        .write(batch.build_all())
        .await
        .caused_by(trc::location!())
        .map(|_| ())
}

async fn write_singleton(bp: &mut Bootstrap, object: Object, what: &str) -> trc::Result<()> {
    let result = bp.registry.write(RegistryWrite::insert(&object)).await?;
    if matches!(result, RegistryWriteResult::Success(_)) {
        Ok(())
    } else {
        Err(failed(what, result))
    }
}

/// The log line of one removal.
fn removed(what: &str) {
    trc::event!(
        Server(trc::ServerEvent::Startup),
        Details = "Removed a limit earlier versions shipped by default",
        Reason = what.to_string(),
    );
}

fn failed(what: &str, result: RegistryWriteResult) -> trc::Error {
    trc::StoreEvent::UnexpectedError
        .into_err()
        .details(format!(
            "Failed to remove a limit earlier versions shipped from {what}."
        ))
        .reason(result.to_string())
        .caused_by(trc::location!())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A throttle an administrator made or changed is never taken for the
    /// shipped one: any difference keeps it.
    #[test]
    fn only_the_exact_shipped_throttles_match() {
        let shipped = old_shipped_throttles();
        let [ip, sender] = shipped.clone();
        assert!(shipped.contains(&ip) && shipped.contains(&sender));

        let mut stricter = ip.clone();
        stricter.rate.count = 2;
        let mut renamed = ip.clone();
        renamed.description = "Office throttle".to_string();
        let mut switched_off = sender.clone();
        switched_off.enable = false;
        let mut conditional = ip;
        conditional.match_.else_ = "remote_ip = '10.0.0.1'".to_string();
        for changed in [stricter, renamed, switched_off, conditional] {
            assert!(!shipped.contains(&changed), "{changed:?}");
        }
    }

    #[test]
    fn a_rate_is_cleared_only_when_it_is_the_shipped_one() {
        let shipped = old_abuse_ban_rate();
        let mut stored = Some(shipped.clone());
        assert!(clear_if_shipped(&mut stored, &shipped));
        assert_eq!(stored, None);

        let mut own = Some(Rate {
            count: 50,
            period: shipped.period,
        });
        assert!(!clear_if_shipped(&mut own, &shipped));
        assert!(own.is_some());

        let mut none = None;
        assert!(!clear_if_shipped(&mut none, &shipped));
    }

    /// The note shares its first byte with the defaults lease, which is
    /// held while this step runs: one key for both made the step think it
    /// had already run (found by the integration test).
    #[test]
    fn the_note_has_a_key_of_its_own() {
        assert_ne!(DONE_KEY, crate::manager::defaults_lease::LEASE_KEY);
        assert_ne!(DONE_KEY, b"Bd", "the first boot note");
    }

    /// The built-in defaults no longer carry the two singleton limits, so a
    /// store that never saved them has none.
    #[test]
    fn the_built_in_defaults_have_no_per_address_limits() {
        assert_eq!(Http::default().rate_limit_anonymous, None);
        assert_eq!(Security::default().abuse_ban_rate, None);
        // Kept: the failed sign-in ban and the per-account HTTP limit
        assert!(Security::default().auth_ban_rate.is_some());
        assert!(Http::default().rate_limit_authenticated.is_some());
    }
}
