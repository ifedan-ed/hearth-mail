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
//!
//! A second step, on its own note, moves three more defaults that changed
//! (decisions.md, 2026-12-05, "Mail limits sized for ordinary use"), each
//! field only when it still holds exactly the old shipped value, and keeps
//! every other field of the stored setting as it is:
//!
//! - `x:Jmap` `maxConcurrentRequests` and `maxConcurrentUploads`: 4 goes
//!   (no per-account cap);
//! - `x:Email` `maxAttachmentSize`: 50 MB becomes 20 MB;
//! - `x:MtaStageData` `maxMessages`: 10 messages per SMTP session become
//!   100.
//!
//! A third, on its own note, moves the failed sign-in ban to the lockout's
//! block for spraying (decisions.md, 2026-12-06, "Smart lockout"): its
//! rate (`x:Security` `authBanRate`) from the shipped 100 a day to 20 an
//! hour, and its length (`authBanPeriod`) from either value shipped before
//! (no end, the built-in default, or 30 days, what new installs were
//! given) to an hour.
//!
//! A fourth, on its own note, switches `hearthAuthOnly` on for every
//! domain stored with it off (decisions.md, 2026-12-10, "One mode: every
//! sign-in through Hearth"). The server no longer reads the property:
//! every mailbox signs in through Hearth. It stays on the wire, always
//! true, because Hearth reads it to know its app passwords open the
//! domain's mailboxes.

use registry::{
    schema::{
        enums::MtaInboundThrottleKey,
        prelude::{Object, ObjectType},
        structs::{
            Domain, Email, Expression, Http, Jmap, MtaInboundThrottle, MtaStageData, Rate, Security,
        },
    },
    types::{duration::Duration, map::Map},
};
use store::{
    SUBSPACE_HEARTH_MAIL, ValueKey,
    registry::{
        bootstrap::Bootstrap,
        write::{RegistryWrite, RegistryWriteResult},
    },
    write::{AnyClass, BatchBuilder, ValueClass},
};
use trc::AddContext;
use types::id::Id;

/// Set once the limits step has run on a store (`B`: first boot defaults,
/// the owner the store layout gives this byte; `Bd` and `Bl` are taken by
/// the first boot note and the defaults lease).
pub const DONE_KEY: &[u8] = b"Bt";

/// Set once the step for the changed defaults has run on a store.
pub const DEFAULTS_DONE_KEY: &[u8] = b"Bm";

/// Set once the failed sign-in ban step has run on a store.
pub const AUTH_BAN_DONE_KEY: &[u8] = b"Ba";

/// Set once every stored domain has `hearthAuthOnly` on.
pub const HEARTH_ONLY_DONE_KEY: &[u8] = b"Bh";

/// The block for spraying this version ships (an hour, after more than 20
/// accounts an hour), and the failed sign-in ban shipped before it (no end
/// or 30 days, after 100 wrong passwords a day).
fn auth_ban_period() -> Duration {
    Duration::from_millis(60 * 60 * 1000)
}

fn old_new_install_auth_ban_period() -> Duration {
    Duration::from_millis(30 * 24 * 60 * 60 * 1000)
}

fn auth_ban_rate() -> Rate {
    Rate {
        count: 20,
        period: Duration::from_millis(60 * 60 * 1000),
    }
}

fn old_auth_ban_rate() -> Rate {
    Rate {
        count: 100,
        period: Duration::from_millis(24 * 60 * 60 * 1000),
    }
}

/// Moves a failed sign-in ban's rate and length that hold a value shipped
/// before to this version's, each on its own; any other value is the
/// administrator's. Names what it changed.
fn update_auth_ban(security: &mut Security) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if security.auth_ban_rate == Some(old_auth_ban_rate()) {
        security.auth_ban_rate = Some(auth_ban_rate());
        changed.push("failed sign-in ban: 100 wrong passwords a day, now 20 accounts an hour");
    }
    if security
        .auth_ban_period
        .is_none_or(|period| period == old_new_install_auth_ban_period())
    {
        security.auth_ban_period = Some(auth_ban_period());
        changed.push("failed sign-in ban: no end or 30 days, now 1 hour");
    }
    changed
}

/// Runs the failed sign-in ban step on a store that has not had it. A store
/// that never saved its security settings has the new built-in values
/// already. Addresses already banned keep the end they were given.
pub(crate) async fn update_old_auth_ban(bp: &mut Bootstrap) -> trc::Result<()> {
    if has_run(bp, AUTH_BAN_DONE_KEY).await? {
        return Ok(());
    }
    if let Some(mut security) = bp.registry.object::<Security>(Id::singleton()).await? {
        let changed = update_auth_ban(&mut security);
        if !changed.is_empty() {
            write_singleton(bp, Object::from(security), "the security settings").await?;
            changed.into_iter().for_each(moved);
        }
    }
    mark_run(bp, AUTH_BAN_DONE_KEY).await
}

/// Switches `hearthAuthOnly` on for the domains stored with it off, on a
/// store that has not had this step. New domains have it on by default,
/// and the registry refuses it off (jmap registry mapping, domain.rs).
pub(crate) async fn switch_on_hearth_only(bp: &mut Bootstrap) -> trc::Result<()> {
    if has_run(bp, HEARTH_ONLY_DONE_KEY).await? {
        return Ok(());
    }
    for id in bp
        .registry
        .query::<Vec<Id>>(store::registry::RegistryQuery::new(ObjectType::Domain))
        .await?
    {
        let Some(old) = bp.registry.object::<Domain>(id).await? else {
            continue;
        };
        if old.hearth_auth_only {
            continue;
        }
        let name = old.name.clone();
        let mut new = old.clone();
        new.hearth_auth_only = true;
        let (old, new) = (Object::from(old), Object::from(new));
        let result = bp
            .registry
            .write(RegistryWrite::update(id, &new, &old))
            .await?;
        if !matches!(result, RegistryWriteResult::Success(_)) {
            return Err(failed("a domain", result));
        }
        moved(&format!(
            "domain {name}: hearthAuthOnly on (every sign-in through Hearth)"
        ));
    }
    mark_run(bp, HEARTH_ONLY_DONE_KEY).await
}

fn note_key(key: &[u8]) -> ValueClass {
    ValueClass::Any(AnyClass {
        subspace: SUBSPACE_HEARTH_MAIL,
        key: key.to_vec(),
    })
}

/// Whether a one-time step has run on this store.
async fn has_run(bp: &Bootstrap, key: &[u8]) -> trc::Result<bool> {
    bp.data_store
        .get_value::<String>(ValueKey::from(note_key(key)))
        .await
        .caused_by(trc::location!())
        .map(|note| note.is_some())
}

/// Records that a one-time step has run, after all of its changes.
async fn mark_run(bp: &Bootstrap, key: &[u8]) -> trc::Result<()> {
    let mut batch = BatchBuilder::new();
    batch.set(note_key(key), b"done".to_vec());
    bp.data_store
        .write(batch.build_all())
        .await
        .caused_by(trc::location!())
        .map(|_| ())
}

/// JMAP's per-account concurrency as earlier versions shipped it.
const OLD_JMAP_CONCURRENCY: u64 = 4;
/// The largest attachment earlier versions shipped, and this one's.
const OLD_ATTACHMENT_SIZE: u64 = 50_000_000;
const ATTACHMENT_SIZE: u64 = 20_000_000;
/// Messages per SMTP session earlier versions shipped, and this one's.
const OLD_SESSION_MESSAGES: &str = "10";
const SESSION_MESSAGES: &str = "100";

/// Takes away each JMAP concurrency cap still at the old shipped 4; any
/// other value is the administrator's. Names the fields it changed.
fn drop_old_jmap_concurrency(jmap: &mut Jmap) -> Vec<&'static str> {
    let mut changed = Vec::new();
    for (field, name) in [
        (
            &mut jmap.max_concurrent_requests,
            "JMAP maxConcurrentRequests 4, now none",
        ),
        (
            &mut jmap.max_concurrent_uploads,
            "JMAP maxConcurrentUploads 4, now none",
        ),
    ] {
        if *field == Some(OLD_JMAP_CONCURRENCY) {
            *field = None;
            changed.push(name);
        }
    }
    changed
}

/// Lowers the largest attachment from the old shipped 50 MB to 20 MB.
fn lower_old_attachment_size(email: &mut Email) -> bool {
    if email.max_attachment_size == OLD_ATTACHMENT_SIZE {
        email.max_attachment_size = ATTACHMENT_SIZE;
        true
    } else {
        false
    }
}

/// Raises messages per SMTP session from the old shipped 10 to 100: only
/// the plain shipped expression, never one with conditions of its own.
fn raise_old_session_messages(data: &mut MtaStageData) -> bool {
    let shipped = Expression {
        else_: OLD_SESSION_MESSAGES.to_string(),
        ..Default::default()
    };
    if data.max_messages == shipped {
        data.max_messages.else_ = SESSION_MESSAGES.to_string();
        true
    } else {
        false
    }
}

/// Runs the step for the changed defaults on a store that has not had it.
/// A setting the store never saved needs nothing: the built-in default is
/// already the new one.
pub(crate) async fn update_old_shipped_defaults(bp: &mut Bootstrap) -> trc::Result<()> {
    if has_run(bp, DEFAULTS_DONE_KEY).await? {
        return Ok(());
    }
    if let Some(mut jmap) = bp.registry.object::<Jmap>(Id::singleton()).await? {
        let changed = drop_old_jmap_concurrency(&mut jmap);
        if !changed.is_empty() {
            write_singleton(bp, Object::from(jmap), "the JMAP settings").await?;
            changed.into_iter().for_each(moved);
        }
    }
    if let Some(mut email) = bp.registry.object::<Email>(Id::singleton()).await?
        && lower_old_attachment_size(&mut email)
    {
        write_singleton(bp, Object::from(email), "the email settings").await?;
        moved("largest attachment 50 MB, now 20 MB");
    }
    if let Some(mut data) = bp.registry.object::<MtaStageData>(Id::singleton()).await?
        && raise_old_session_messages(&mut data)
    {
        write_singleton(bp, Object::from(data), "the SMTP DATA settings").await?;
        moved("messages per SMTP session 10, now 100");
    }
    mark_run(bp, DEFAULTS_DONE_KEY).await
}

/// The log line of one default moved to this version's.
fn moved(what: &str) {
    trc::event!(
        Server(trc::ServerEvent::Startup),
        Details = "Moved a default earlier versions shipped to this version's",
        Reason = what.to_string(),
    );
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
    if has_run(bp, DONE_KEY).await? {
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

    mark_run(bp, DONE_KEY).await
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
            "Failed to change a limit earlier versions shipped in {what}."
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
        let keys = [DONE_KEY, DEFAULTS_DONE_KEY, AUTH_BAN_DONE_KEY];
        for (i, key) in keys.iter().enumerate() {
            assert_ne!(*key, crate::manager::defaults_lease::LEASE_KEY);
            assert_ne!(*key, b"Bd", "the first boot note");
            assert!(!keys[i + 1..].contains(key), "{key:?} used twice");
        }
    }

    /// Only the values shipped before move (100 a day; no end or 30
    /// days); an administrator's own stay, and so do the other bans.
    #[test]
    fn only_old_shipped_auth_bans_move() {
        let default = Security::default();
        assert_eq!(default.auth_ban_period, Some(auth_ban_period()));
        assert_eq!(default.auth_ban_rate, Some(auth_ban_rate()));
        for old in [None, Some(old_new_install_auth_ban_period())] {
            let mut security = Security {
                auth_ban_rate: Some(old_auth_ban_rate()),
                auth_ban_period: old,
                loiter_ban_period: Some(old_new_install_auth_ban_period()),
                ..Default::default()
            };
            assert_eq!(update_auth_ban(&mut security).len(), 2);
            assert_eq!(security.auth_ban_rate, Some(auth_ban_rate()));
            assert_eq!(security.auth_ban_period, Some(auth_ban_period()));
            assert_eq!(
                security.loiter_ban_period,
                Some(old_new_install_auth_ban_period()),
                "the other bans stay"
            );
        }
        let own_rate = Rate {
            count: 50,
            period: Duration::from_millis(24 * 60 * 60 * 1000),
        };
        for own in [
            Duration::from_millis(5 * 60 * 1000),
            Duration::from_millis(7 * 24 * 60 * 60 * 1000),
        ] {
            let mut security = Security {
                auth_ban_rate: Some(own_rate.clone()),
                auth_ban_period: Some(own),
                ..Default::default()
            };
            assert!(update_auth_ban(&mut security).is_empty());
            assert_eq!(security.auth_ban_period, Some(own));
            assert_eq!(security.auth_ban_rate, Some(own_rate.clone()));
        }
    }

    #[test]
    fn the_new_defaults() {
        let jmap = Jmap::default();
        assert_eq!(jmap.max_concurrent_requests, None);
        assert_eq!(jmap.max_concurrent_uploads, None);
        assert_eq!(Email::default().max_attachment_size, ATTACHMENT_SIZE);
        assert_eq!(MtaStageData::default().max_messages.else_, SESSION_MESSAGES);
        assert!(MtaStageData::default().max_messages.match_.is_empty());
    }

    /// Only a field still at its old shipped value moves; the
    /// administrator's values and every other setting stay (the live
    /// server's JMAP settings: 4, 4 and an upload size of 120 MB).
    #[test]
    fn only_old_shipped_values_move() {
        let mut jmap = Jmap {
            max_concurrent_requests: Some(4),
            max_concurrent_uploads: Some(4),
            max_upload_size: 120_000_000,
            ..Default::default()
        };
        assert_eq!(drop_old_jmap_concurrency(&mut jmap).len(), 2);
        assert_eq!(jmap.max_concurrent_requests, None);
        assert_eq!(jmap.max_concurrent_uploads, None);
        assert_eq!(jmap.max_upload_size, 120_000_000);
        for own in [Some(8), Some(1)] {
            let mut jmap = Jmap {
                max_concurrent_requests: own,
                max_concurrent_uploads: Some(4),
                ..Default::default()
            };
            assert_eq!(drop_old_jmap_concurrency(&mut jmap).len(), 1);
            assert_eq!(jmap.max_concurrent_requests, own);
        }

        let mut email = Email {
            max_attachment_size: OLD_ATTACHMENT_SIZE,
            max_message_size: 1234,
            ..Default::default()
        };
        assert!(lower_old_attachment_size(&mut email));
        assert_eq!(email.max_attachment_size, ATTACHMENT_SIZE);
        assert_eq!(email.max_message_size, 1234);
        let mut own = Email {
            max_attachment_size: 30_000_000,
            ..Default::default()
        };
        assert!(!lower_old_attachment_size(&mut own));
        assert_eq!(own.max_attachment_size, 30_000_000);

        let mut data = MtaStageData::default();
        data.max_messages.else_ = OLD_SESSION_MESSAGES.to_string();
        data.max_received_headers.else_ = "70".to_string();
        assert!(raise_old_session_messages(&mut data));
        assert_eq!(data.max_messages.else_, SESSION_MESSAGES);
        assert_eq!(data.max_received_headers.else_, "70");
        let mut own = MtaStageData::default();
        own.max_messages.else_ = "25".to_string();
        assert!(!raise_old_session_messages(&mut own));
        // The shipped 10 with a condition of the administrator's stays
        let mut conditional = MtaStageData::default();
        conditional.max_messages.else_ = OLD_SESSION_MESSAGES.to_string();
        conditional.max_messages.match_ =
            registry::types::list::List::from_iter([registry::schema::structs::ExpressionMatch {
                if_: "local_port == 25".to_string(),
                then: "50".to_string(),
            }]);
        assert!(!raise_old_session_messages(&mut conditional));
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
