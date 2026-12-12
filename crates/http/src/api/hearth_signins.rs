/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth saying that a mailbox's app-password sign-ins ended, so they
//! end here at once (docs/integration.md, section 6; Hearth's
//! docs/mail-integration.md).
//!
//! `POST /api/hearth/end-sign-ins` with Hearth's provisioning key and
//! `{"account": "<address>"}`, answered 204 whether or not the address is
//! an account here (nothing to end is no fault). Hearth calls it when one
//! of the owner's app passwords is revoked, or the owner is disabled or
//! deleted.
//!
//! What it does, here and on every node:
//!
//! - The yeses Hearth gave for the account are forgotten, and its cached
//!   tokens and HTTP sign-ins (JMAP, ActiveSync) dropped: every next
//!   sign-in, and every next HTTP request, asks Hearth again
//!   (`CacheInvalidation::AccessToken`, which `forget_hearth_sign_ins`
//!   follows).
//! - Its push sessions end (IMAP IDLE, ActiveSync Ping, JMAP event
//!   streams), so a mail program that sits connected signs in again and
//!   is refused if its password is gone. The account's other programs
//!   sign in again with their own passwords, one question to Hearth each.
//!
//! Nothing is stored or changed in the account, and no secret travels.
//! As the account-password export, it is answered only from the private
//! network (a trusted reverse proxy's caller counts, not the proxy:
//! `hearth_password::from_private_network`) and only with the channel to
//! Hearth; elsewhere the path is unknown (404).

use super::hearth_password::{error, from_private_network};
use crate::auth::authenticate::Authenticator;
use common::{Server, ipc::CacheInvalidation};
use http_proto::{HttpRequest, HttpResponse, HttpSessionData};
use hyper::{Method, StatusCode};
use registry::schema::enums::Permission;
use serde::Deserialize;

/// What a request may weigh: one address, with room to spare.
const MAX_BODY: usize = 1024;

/// What Hearth names: the mailbox by its own address.
#[derive(Debug, Deserialize)]
struct EndRequest {
    account: String,
}

/// Reads a request body: a JSON object with a non-empty `account`.
fn parse_request(body: &[u8]) -> Option<String> {
    if body.len() > MAX_BODY {
        return None;
    }
    let value = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    if !value.is_object() {
        return None;
    }
    serde_json::from_value::<EndRequest>(value)
        .ok()
        .map(|asked| asked.account.trim().to_lowercase())
        .filter(|account| !account.is_empty())
}

/// Answers `POST /api/hearth/end-sign-ins` (the module says what and why).
pub async fn handle(
    server: &Server,
    req: &HttpRequest,
    session: &HttpSessionData,
    body: Option<Vec<u8>>,
) -> trc::Result<HttpResponse> {
    if server.core.hearth.is_none() || !from_private_network(server, req, session) {
        trc::event!(
            Security(trc::SecurityEvent::Unauthorized),
            RemoteIp = session.remote_ip,
            SpanId = session.session_id,
            Reason = "Hearth's end of sign-ins asked without the channel or from outside the private network",
        );
        return Ok(error(StatusCode::NOT_FOUND, "not_found"));
    }
    if req.method() != Method::POST {
        return Ok(error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"));
    }
    // Hearth's provisioning key: a server-wide administrator's that may
    // change accounts (it could lock this one outright)
    let access_token = match Box::pin(server.authenticate_headers(req, session)).await {
        Ok((_in_flight, access_token)) => access_token,
        Err(err) if matches!(err.event_type(), trc::EventType::Auth(_)) => {
            trc::error!(err.span_id(session.session_id));
            return Ok(error(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        Err(err) => return Err(err),
    };
    if access_token.tenant_id().is_some()
        || !access_token.has_permission(Permission::SysAccountUpdate)
    {
        trc::event!(
            Security(trc::SecurityEvent::Unauthorized),
            AccountId = access_token.account_id(),
            RemoteIp = session.remote_ip,
            SpanId = session.session_id,
            Reason = "Hearth's end of sign-ins asked with a key that may not change accounts",
        );
        return Ok(error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let Some(account) = body.as_deref().and_then(parse_request) else {
        return Ok(error(StatusCode::BAD_REQUEST, "bad_request"));
    };

    // The address itself, never a sub-address or a catch-all: Hearth names
    // the mailbox by its own address
    if let Some(account_id) = server.account_id_from_email(&account, false).await? {
        server
            .invalidate_caches(CacheInvalidation::AccessToken(account_id).into())
            .await?;
        server.end_push_sessions(account_id).await;
    }
    Ok(HttpResponse::new(StatusCode::NO_CONTENT).with_no_store())
}

#[cfg(test)]
mod tests {
    use super::parse_request;

    #[test]
    fn only_an_object_with_an_address_is_taken() {
        assert_eq!(
            parse_request(br#"{"account":" Ann@Example.com "}"#).as_deref(),
            Some("ann@example.com")
        );
        for refused in [
            &br#"{"account":""}"#[..],
            br#"{"account":"  "}"#,
            br#"{}"#,
            br#"["ann@example.com"]"#,
            br#"{"account":7}"#,
            b"not json",
        ] {
            assert_eq!(parse_request(refused), None, "{refused:?}");
        }
        let long = format!(r#"{{"account":"{}@example.com"}}"#, "a".repeat(2000));
        assert_eq!(parse_request(long.as_bytes()), None);
    }
}
