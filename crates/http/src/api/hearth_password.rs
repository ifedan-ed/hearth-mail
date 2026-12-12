/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth reading one account's own password, as stored, so the password
//! people already use keeps working once Hearth checks mail passwords
//! (docs/integration.md, "Keeping account passwords"; Hearth's
//! docs/mail-integration.md).
//!
//! `POST /api/hearth/account-password` with Hearth's provisioning key and
//! `{"account": "<address>", "externalId": "hearth:<instance>:<id>"}`.
//! The answer names the stored hash's format and, for Argon2id only, the
//! hash string itself. Hearth stores it as one ordinary Mail app password
//! of the matching person and checks it with the same algorithm; it never
//! learns the password.
//!
//! What it never does:
//!
//! - Answer for an account Hearth did not provision or link: the account's
//!   `externalId` must be the exact mark asked for. Groups, aliases and
//!   unknown addresses get the same refusal.
//! - Hand out anything but the account's own password: app passwords and
//!   API keys stay here (the ones Hearth's provisioning made are Hearth's
//!   to make again; they are not people's passwords).
//! - Hand out a secret in a format Hearth was not asked to check (bcrypt,
//!   sha-crypt, LDAP schemes, plaintext...): such an answer says
//!   "unsupported" and carries no secret, so a weak or readable secret
//!   never travels. The same for a password with a second factor, an
//!   address restriction or an expiry already passed, which Hearth's app
//!   passwords could not keep.
//! - Change anything: the account and its credentials are only read.
//! - Log the hash: the answer goes out as a binary body (the HTTP trace
//!   prints "[binary data]" for those), the audit record and the log name
//!   the format only, and [`Export`]'s `Debug` hides the hash.
//! - Answer from outside the private network, or on a server without the
//!   channel to Hearth: there the path is unknown (404). Through a
//!   trusted reverse proxy, the caller is the client its header names
//!   ([`from_private_network`]).

use crate::{auth::authenticate::Authenticator, client_ip};
use common::Server;
use directory::core::secret::is_password_hash;
use hearth_mail_features::audit::{Action, Outcome, Record, Target};
use http_proto::{HttpRequest, HttpResponse, HttpSessionData};
use hyper::{Method, StatusCode};
use registry::{
    schema::{
        enums::Permission,
        structs::{Account, Credential},
    },
    types::datetime::UTCDateTime,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::net::IpAddr;
use store::write::now;
use types::id::Id;

/// What a request may weigh: an address and a mark, with room to spare.
const MAX_BODY: usize = 4096;

/// The one hash format Hearth checks (owner's decision, 2026-12-05; the
/// read-only census of the live server found Argon2id only).
const ARGON2ID_PREFIX: &str = "$argon2id$";

/// What Hearth names: one account and the mark it gave that account.
#[derive(Debug, Deserialize)]
struct ExportRequest {
    /// The mailbox's own address (its account name), never an alias.
    account: String,
    /// The Hearth person, `hearth:<instance>:<id>`, as Hearth's
    /// provisioning or reconcile stored it on the account.
    #[serde(rename = "externalId")]
    external_id: String,
}

/// Reads a request body: a JSON object with both fields, not empty. A
/// JSON array in the fields' order is not taken (serde would accept it
/// for a struct): the shape is the documented object only.
fn parse_request(body: &[u8]) -> Option<ExportRequest> {
    if body.len() > MAX_BODY {
        return None;
    }
    let value = serde_json::from_slice::<Value>(body).ok()?;
    if !value.is_object() {
        return None;
    }
    serde_json::from_value::<ExportRequest>(value)
        .ok()
        .filter(|asked| !asked.account.trim().is_empty() && !asked.external_id.is_empty())
}

/// Why an account's password is not handed out: said in the log and the
/// audit record, never in the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    NoAccount,
    NotAPerson,
    NotOwnAddress,
    NotHearths,
    OtherPerson,
}

impl Refusal {
    fn reason(self) -> &'static str {
        match self {
            Refusal::NoAccount => "no account has this address",
            Refusal::NotAPerson => "the address is a group's",
            Refusal::NotOwnAddress => "the address is an alias, not the account's own name",
            Refusal::NotHearths => "the account carries no Hearth mark (externalId)",
            Refusal::OtherPerson => "the account carries another Hearth mark",
        }
    }
}

/// What is known of the account the address leads to, for [`judge`].
struct Found<'x> {
    name: &'x str,
    is_person: bool,
    external_id: Option<&'x str>,
}

/// Decides whether the account may be read, from what was asked and what
/// the account is. Kept apart from the lookups so every refusal is tested
/// without a server.
fn judge(asked: &ExportRequest, found: Option<Found<'_>>) -> Result<(), Refusal> {
    let found = found.ok_or(Refusal::NoAccount)?;
    if !found.is_person {
        return Err(Refusal::NotAPerson);
    }
    if !found.name.eq_ignore_ascii_case(asked.account.trim()) {
        return Err(Refusal::NotOwnAddress);
    }
    // Only what Hearth itself wrote counts: a mark set by another
    // directory (SCIM, say) is not Hearth's
    let Some(external_id) = found.external_id.filter(|id| id.starts_with("hearth:")) else {
        return Err(Refusal::NotHearths);
    };
    // The exact string: Hearth builds marks in one place, so any
    // difference (an old `hearth:<id>` mark, another instance) is
    // another person as far as this server can tell
    if external_id != asked.external_id {
        return Err(Refusal::OtherPerson);
    }
    Ok(())
}

/// Why a password that exists is not handed out. Named in the answer
/// (`reason`) so Hearth can list the account for its administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unsupported {
    /// Not an Argon2id hash: another algorithm, or plain text.
    Format,
    /// The password needs a one-time code as well, which an app password
    /// could not ask for.
    SecondFactor,
    /// The password is only good from some addresses.
    AllowedIps,
    /// The password has expired and must be changed first.
    Expired,
    /// More than one account password: which one people use is unknown.
    Several,
}

impl Unsupported {
    fn as_str(self) -> &'static str {
        match self {
            Unsupported::Format => "format",
            Unsupported::SecondFactor => "second_factor",
            Unsupported::AllowedIps => "allowed_ips",
            Unsupported::Expired => "expired",
            Unsupported::Several => "several",
        }
    }
}

/// What the account's own password is, for the answer.
#[derive(Clone, PartialEq, Eq)]
enum Export<'x> {
    /// An Argon2id hash Hearth can check, with the password's expiry if
    /// it has one still to come (Hearth keeps the same end).
    Argon2id {
        hash: &'x str,
        expires_at: Option<UTCDateTime>,
    },
    Unsupported(Unsupported),
    /// No account password at all (signs in with app passwords, passkeys
    /// or an outside directory only).
    None,
}

/// Never prints the hash, so an `{:?}` in a log line or a failed test
/// can't leak it.
impl std::fmt::Debug for Export<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Export::Argon2id { expires_at, .. } => f
                .debug_struct("Argon2id")
                .field("hash", &"[hidden]")
                .field("expires_at", expires_at)
                .finish(),
            Export::Unsupported(why) => f.debug_tuple("Unsupported").field(why).finish(),
            Export::None => f.write_str("None"),
        }
    }
}

impl Export<'_> {
    /// The answer's `format`.
    fn format(&self) -> &'static str {
        match self {
            Export::Argon2id { .. } => "argon2id",
            Export::Unsupported(_) => "unsupported",
            Export::None => "none",
        }
    }

    /// The answer's body. The hash appears only for Argon2id; `reason`
    /// only when unsupported.
    fn to_json(&self, account: &str) -> Value {
        let mut answer = Map::new();
        answer.insert("account".into(), json!(account));
        answer.insert("format".into(), json!(self.format()));
        match self {
            Export::Argon2id { hash, expires_at } => {
                answer.insert("hash".into(), json!(hash));
                if let Some(expires_at) = expires_at {
                    answer.insert("expiresAt".into(), json!(expires_at.to_string()));
                }
            }
            Export::Unsupported(why) => {
                answer.insert("reason".into(), json!(why.as_str()));
            }
            Export::None => {}
        }
        Value::Object(answer)
    }
}

/// Whether `secret` is a complete Argon2id hash in PHC form (with its
/// parameters, salt and hash), the form this server's own `hash_secret`
/// writes. Anything else, a `{ARGON2ID}` LDAP prefix included, is not
/// handed out: Hearth checks exactly one form.
fn is_argon2id(secret: &str) -> bool {
    secret.starts_with(ARGON2ID_PREFIX) && is_password_hash(secret)
}

/// Picks the account's own password among its credentials and says what
/// can be handed out. App passwords and API keys are never looked at.
/// `now`: seconds since the epoch, for the expiry.
fn classify<'x>(credentials: impl IntoIterator<Item = &'x Credential>, now: i64) -> Export<'x> {
    let mut passwords = credentials
        .into_iter()
        .filter_map(|credential| match credential {
            Credential::Password(password) => Some(password),
            Credential::AppPassword(_) | Credential::ApiKey(_) => None,
        });
    let Some(password) = passwords.next() else {
        return Export::None;
    };
    if passwords.next().is_some() {
        return Export::Unsupported(Unsupported::Several);
    }
    if password.secret.is_empty() {
        return Export::None;
    }
    // The format first: a plaintext or weak secret is "unsupported" for
    // that reason whatever else holds
    if !is_argon2id(&password.secret) {
        return Export::Unsupported(Unsupported::Format);
    }
    if password.otp_auth.is_some() {
        return Export::Unsupported(Unsupported::SecondFactor);
    }
    if !password.allowed_ips.is_empty() {
        return Export::Unsupported(Unsupported::AllowedIps);
    }
    if password
        .expires_at
        .is_some_and(|expires_at| expires_at.timestamp() <= now)
    {
        return Export::Unsupported(Unsupported::Expired);
    }
    Export::Argon2id {
        hash: &password.secret,
        expires_at: password.expires_at,
    }
}

/// Whether the caller is on a private network (loopback, RFC 1918, unique
/// local, link local...): Hearth calls from beside this server, never from
/// the internet.
fn is_private(ip: &IpAddr) -> bool {
    !utils::public_ip::is_global_ip(ip)
}

/// Whether the request comes from the private network, for Hearth's own
/// endpoints (this export, `end-sign-ins`). The caller is the address the
/// listener settled on, except that a connection from a trusted proxy
/// carrying the proxy's forwarding header (`client_ip::forwarded_client`,
/// RFC 7239 or X-Forwarded-For, read only from the trusted proxies) is
/// the client it names, even when the listener does not read the header
/// for its limits (`use_forwarded` off). Behind a reverse proxy every
/// connection comes from the proxy's own private address, so without this
/// the whole internet would look private here (2026-12-12). Reading the
/// header can only take a request off the private network: whoever
/// writes it on the private network is there already.
pub(super) fn from_private_network(
    server: &Server,
    req: &HttpRequest,
    session: &HttpSessionData,
) -> bool {
    let http = &server.core.network.http;
    let caller = if http.use_forwarded {
        // Already the forwarded client (http::request)
        session.remote_ip
    } else {
        client_ip::forwarded_client(
            session.remote_ip,
            req.headers(),
            &http.trusted_proxies,
            http.forwarded_header,
        )
        .unwrap_or(session.remote_ip)
    };
    is_private(&caller)
}

/// A JSON answer that is never cached and never printed in the HTTP trace
/// (a binary body is logged as "[binary data]"): the export's answer
/// carries a hash.
fn sealed(status: StatusCode, body: &Value) -> HttpResponse {
    HttpResponse::new(status)
        .with_content_type("application/json; charset=utf-8")
        .with_no_store()
        .with_binary_body(serde_json::to_vec(body).unwrap_or_default())
}

pub(super) fn error(status: StatusCode, code: &str) -> HttpResponse {
    sealed(status, &json!({ "error": code }))
}

/// Answers `POST /api/hearth/account-password` (the module says what and
/// why). `body` is what the management API already read (at most 1 MiB).
pub async fn handle(
    server: &Server,
    req: &HttpRequest,
    session: &HttpSessionData,
    body: Option<Vec<u8>>,
) -> trc::Result<HttpResponse> {
    // Outside the private network, or without the channel to Hearth, the
    // path is as unknown as any other: Hearth checking mail passwords
    // needs the channel, so without it there is nothing to export for
    if server.core.hearth.is_none() || !from_private_network(server, req, session) {
        trc::event!(
            Security(trc::SecurityEvent::Unauthorized),
            RemoteIp = session.remote_ip,
            SpanId = session.session_id,
            Reason = if server.core.hearth.is_none() {
                "Account password export asked without the channel to Hearth"
            } else {
                "Account password export asked from outside the private network"
            },
        );
        return Ok(error(StatusCode::NOT_FOUND, "not_found"));
    }
    if req.method() != Method::POST {
        return Ok(error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"));
    }

    // Hearth's provisioning key: a server-wide administrator's (no
    // tenant) that may change this account anyway. Reading the hash gives
    // no power the key doesn't already have (it could set a new password),
    // and a tenant administrator's key never reads across tenants
    let access_token = match Box::pin(server.authenticate_headers(req, session)).await {
        Ok((_in_flight, access_token)) => access_token,
        Err(err) if matches!(err.event_type(), trc::EventType::Auth(_)) => {
            trc::error!(err.span_id(session.session_id));
            return Ok(error(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        // A rate limit or a store failure keeps its own answer
        Err(err) => return Err(err),
    };
    if access_token.tenant_id().is_some()
        || !access_token.has_permission(Permission::SysAccountGet)
        || !access_token.has_permission(Permission::SysAccountUpdate)
    {
        trc::event!(
            Security(trc::SecurityEvent::Unauthorized),
            AccountId = access_token.account_id(),
            RemoteIp = session.remote_ip,
            SpanId = session.session_id,
            Reason = "Account password export asked with a key that may not change accounts",
        );
        return Ok(error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }

    let Some(asked) = body.as_deref().and_then(parse_request) else {
        return Ok(error(StatusCode::BAD_REQUEST, "bad_request"));
    };

    // The account the address leads to: its own name only (resolving
    // sub-addresses or a catch-all would read a password nobody named)
    let account_id = server
        .account_id_from_email(&asked.account.trim().to_lowercase(), false)
        .await?;
    let cached = match account_id {
        Some(id) => server.try_account(id).await?,
        None => None,
    };
    // The registry entry holds the mark and the credentials; read only
    // for a person (a group has neither to ask about)
    let registered = match (account_id, &cached) {
        (Some(id), Some(account)) if account.is_user_account() => {
            server.registry().object::<Account>(Id::from(id)).await?
        }
        _ => None,
    };
    let user = match &registered {
        Some(Account::User(user)) => Some(user),
        _ => None,
    };
    let found = cached.as_ref().map(|account| Found {
        name: account.name(),
        is_person: account.is_user_account(),
        external_id: user.and_then(|user| user.external_id.as_deref()),
    });

    let actor = server.audit_actor(&access_token).await;
    let target = Target {
        kind: "account".into(),
        id: account_id.map(|id| Id::from(id).to_string()),
        name: Some(asked.account.trim().to_lowercase()),
        account_id,
        tenant_id: None,
    };
    let details = format!("Account password for Hearth, mark {}", asked.external_id);

    if let Err(refusal) = judge(&asked, found) {
        // Recorded, not required: a refusal hands nothing out
        server
            .audit_note(Record {
                at: now() * 1000,
                actor,
                via: access_token.origin().cloned(),
                remote_ip: Some(session.remote_ip),
                action: Action::Export,
                target,
                changes: vec![],
                details: Some(details),
                reason: None,
                outcome: Outcome::refused("forbidden", Some(refusal.reason().to_string())),
            })
            .await;
        return Ok(error(StatusCode::FORBIDDEN, "refused"));
    }
    // judge() found a person, so these are there
    let (Some(account), Some(user)) = (cached, user) else {
        return Ok(error(StatusCode::FORBIDDEN, "refused"));
    };

    let export = classify(user.credentials.values(), now() as i64);
    // Recorded before anything leaves, and required: an export the audit
    // log can't hold is not made (AU-3). The record names the format,
    // never the hash
    let record = Record {
        at: now() * 1000,
        actor,
        via: access_token.origin().cloned(),
        remote_ip: Some(session.remote_ip),
        action: Action::Export,
        target,
        changes: vec![],
        details: Some(format!("{details}: {}", export.format())),
        reason: Some("Hearth checks this account's mail passwords".into()),
        outcome: Outcome::success(),
    };
    if server.audit_append(&record).await.is_err() {
        return Ok(error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"));
    }

    Ok(sealed(
        StatusCode::OK,
        &export.to_json(&account.name().to_lowercase()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry::{
        schema::structs::{CredentialPermissions, PasswordCredential, SecondaryCredential},
        types::{ipmask::IpAddrOrMask, map::Map as RegistryMap},
    };
    use std::str::FromStr;

    const ANN: &str = "ann@example.org";
    const MARK: &str = "hearth:inst-1:7";
    /// An Argon2id hash in the form `hash_secret` writes (PHC, with salt
    /// and hash); its password is "password".
    const ARGON2ID: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$mDhZcMAVUVvgfMr0eJk7wCd8ElEXeGo3ndeq6EHGCyU";
    const BCRYPT: &str = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";
    const SHA512_CRYPT: &str = "$6$rounds=5000$saltsalt$pDc8UF2X1dcUnrS6hO/wbvr3u3d5vFGXvyGwW0B9yFEtmA/jHyVtSb7yuxhMvRUgXQuuhgZgqlcJmyfnU6.4n/";

    fn asked(account: &str, external_id: &str) -> ExportRequest {
        ExportRequest {
            account: account.into(),
            external_id: external_id.into(),
        }
    }

    fn ann(external_id: Option<&'static str>) -> Found<'static> {
        Found {
            name: ANN,
            is_person: true,
            external_id,
        }
    }

    fn password(secret: &str) -> PasswordCredential {
        PasswordCredential {
            credential_id: Id::new(1),
            secret: secret.into(),
            otp_auth: None,
            expires_at: None,
            allowed_ips: RegistryMap::new(vec![]),
        }
    }

    fn app_password(secret: &str) -> Credential {
        Credential::AppPassword(SecondaryCredential {
            credential_id: Id::new(2),
            description: "Hearth".into(),
            secret: secret.into(),
            created_at: UTCDateTime::from_timestamp(0),
            expires_at: None,
            permissions: CredentialPermissions::Inherit,
            allowed_ips: RegistryMap::new(vec![]),
        })
    }

    #[test]
    fn hearths_own_person_is_read() {
        assert_eq!(judge(&asked(ANN, MARK), Some(ann(Some(MARK)))), Ok(()));
        // The address in any case, with stray spaces, is the same name
        assert_eq!(
            judge(&asked(" Ann@Example.org ", MARK), Some(ann(Some(MARK)))),
            Ok(())
        );
    }

    #[test]
    fn every_other_account_is_refused() {
        let cases = [
            (asked(ANN, MARK), None, Refusal::NoAccount),
            (
                asked(ANN, MARK),
                Some(Found {
                    is_person: false,
                    ..ann(Some(MARK))
                }),
                Refusal::NotAPerson,
            ),
            (
                asked("a.archer@example.org", MARK),
                Some(ann(Some(MARK))),
                Refusal::NotOwnAddress,
            ),
            // No mark, or another directory's
            (asked(ANN, MARK), Some(ann(None)), Refusal::NotHearths),
            (
                asked(ANN, "scim-7"),
                Some(ann(Some("scim-7"))),
                Refusal::NotHearths,
            ),
            // Hearth's, but not the one asked: another person, another
            // instance, the old two-part form, a prefix of the mark
            (
                asked(ANN, "hearth:inst-1:8"),
                Some(ann(Some(MARK))),
                Refusal::OtherPerson,
            ),
            (
                asked(ANN, "hearth:inst-2:7"),
                Some(ann(Some(MARK))),
                Refusal::OtherPerson,
            ),
            (
                asked(ANN, "hearth:7"),
                Some(ann(Some(MARK))),
                Refusal::OtherPerson,
            ),
            (
                asked(ANN, "hearth:inst-1:70"),
                Some(ann(Some(MARK))),
                Refusal::OtherPerson,
            ),
        ];
        for (asked, found, want) in cases {
            assert_eq!(judge(&asked, found), Err(want), "{asked:?}");
        }
    }

    #[test]
    fn only_an_argon2id_password_is_handed_out() {
        let ok = [Credential::Password(password(ARGON2ID))];
        assert_eq!(
            classify(&ok, 0),
            Export::Argon2id {
                hash: ARGON2ID,
                expires_at: None
            }
        );
        // Other algorithms, other forms of Argon2, a truncated hash, and
        // plain text (stored without a prefix, or as {PLAIN}/{CLEAR})
        for secret in [
            BCRYPT,
            SHA512_CRYPT,
            "$5$saltsalt$Gcm6FsVtF/Qa77ZKD.iwsJlCVPY0XSMgLJL0Hnww/c1",
            "$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$mDhZcMAVUVvgfMr0eJk7wCd8ElEXeGo3ndeq6EHGCyU",
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0",
            "{ARGON2ID}$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$mDhZcMAVUVvgfMr0eJk7wCd8ElEXeGo3ndeq6EHGCyU",
            "{SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=",
            "{PLAIN}hunter2",
            "{CLEAR}hunter2",
            "hunter2",
            "$argon2id$hunter2",
        ] {
            let stored = [Credential::Password(password(secret))];
            assert_eq!(
                classify(&stored, 0),
                Export::Unsupported(Unsupported::Format),
                "{secret}"
            );
        }
    }

    #[test]
    fn app_passwords_and_api_keys_are_never_handed_out() {
        // An account with only an app password (one provisioning made, say)
        // has no account password to hand out, even when its hash is
        // Argon2id
        assert_eq!(classify(&[app_password(ARGON2ID)], 0), Export::None);
        // Beside an account password, only the account password counts,
        // in whichever order they are stored
        let mixed = [
            app_password(ARGON2ID),
            Credential::Password(password(BCRYPT)),
        ];
        assert_eq!(
            classify(&mixed, 0),
            Export::Unsupported(Unsupported::Format)
        );
        let own = "$argon2id$v=19$m=19456,t=2,p=1$b3duc2FsdG93bnNhbHQ$Vt5Re2v5uJ2DTFlNmOJx0e0k8M2u4fJ2a3c5tLqx8yE";
        let mixed = [app_password(ARGON2ID), Credential::Password(password(own))];
        assert_eq!(
            classify(&mixed, 0),
            Export::Argon2id {
                hash: own,
                expires_at: None
            }
        );
        assert_eq!(classify(&[], 0), Export::None);
        assert_eq!(
            classify(&[Credential::Password(password(""))], 0),
            Export::None
        );
    }

    #[test]
    fn restrictions_an_app_password_cant_keep_are_unsupported() {
        let with = |change: fn(&mut PasswordCredential)| {
            let mut stored = password(ARGON2ID);
            change(&mut stored);
            [Credential::Password(stored)]
        };
        let now = 1_000_000;
        assert_eq!(
            classify(&with(|p| p.otp_auth = Some("otpauth://totp/x".into())), now),
            Export::Unsupported(Unsupported::SecondFactor)
        );
        assert_eq!(
            classify(
                &with(|p| p.allowed_ips =
                    RegistryMap::new(vec![IpAddrOrMask::from_str("10.0.0.2").unwrap()])),
                now
            ),
            Export::Unsupported(Unsupported::AllowedIps)
        );
        assert_eq!(
            classify(
                &with(|p| p.expires_at = Some(UTCDateTime::from_timestamp(999_999))),
                now
            ),
            Export::Unsupported(Unsupported::Expired)
        );
        // An expiry still to come travels with the hash
        assert_eq!(
            classify(
                &with(|p| p.expires_at = Some(UTCDateTime::from_timestamp(2_000_000))),
                now
            ),
            Export::Argon2id {
                hash: ARGON2ID,
                expires_at: Some(UTCDateTime::from_timestamp(2_000_000))
            }
        );
        // A plaintext password with a second factor is unsupported for its
        // format: the format is judged first
        assert_eq!(
            classify(
                &with(|p| {
                    p.secret = "hunter2".into();
                    p.otp_auth = Some("otpauth://totp/x".into());
                }),
                now
            ),
            Export::Unsupported(Unsupported::Format)
        );
        let two = [
            Credential::Password(password(ARGON2ID)),
            Credential::Password(password(ARGON2ID)),
        ];
        assert_eq!(
            classify(&two, now),
            Export::Unsupported(Unsupported::Several)
        );
    }

    #[test]
    fn the_answer_carries_the_hash_for_argon2id_only() {
        let answer = Export::Argon2id {
            hash: ARGON2ID,
            expires_at: None,
        }
        .to_json(ANN);
        assert_eq!(
            answer,
            json!({"account": ANN, "format": "argon2id", "hash": ARGON2ID})
        );
        assert_eq!(
            Export::Unsupported(Unsupported::Format).to_json(ANN),
            json!({"account": ANN, "format": "unsupported", "reason": "format"})
        );
        assert_eq!(
            Export::None.to_json(ANN),
            json!({"account": ANN, "format": "none"})
        );
        // Debug never shows it
        let shown = format!(
            "{:?}",
            Export::Argon2id {
                hash: ARGON2ID,
                expires_at: None
            }
        );
        assert!(!shown.contains("argon2id$"), "{shown}");
    }

    #[test]
    fn only_private_callers() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.18.0.4",
            "192.168.1.9",
            "::1",
            "fd00::5",
        ] {
            assert!(is_private(&ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "2a01:4f8::1", "1.1.1.1"] {
            assert!(!is_private(&ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn the_request_needs_both_fields() {
        for body in [
            r#"{"account":"ann@example.org"}"#,
            r#"{"externalId":"hearth:inst-1:7"}"#,
            r#"["ann@example.org","hearth:inst-1:7"]"#,
            "not json",
        ] {
            assert!(parse_request(body.as_bytes()).is_none(), "{body}");
        }
        for body in [
            r#"{"account":" ","externalId":"hearth:inst-1:7"}"#,
            r#"{"account":"ann@example.org","externalId":""}"#,
        ] {
            assert!(parse_request(body.as_bytes()).is_none(), "{body}");
        }
        let long = format!(
            r#"{{"account":"ann@example.org","externalId":"{}"}}"#,
            "x".repeat(MAX_BODY)
        );
        assert!(parse_request(long.as_bytes()).is_none());
        let asked =
            parse_request(br#"{"account":"ann@example.org","externalId":"hearth:inst-1:7"}"#)
                .unwrap();
        assert_eq!(
            (asked.account.as_str(), asked.external_id.as_str()),
            ("ann@example.org", MARK)
        );
    }
}
