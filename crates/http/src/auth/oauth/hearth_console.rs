/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The admin console's authorization request when Hearth signs it in
//! (`HEARTH_MAIL_CONSOLE_SIGNIN=hearth`; the settings and the assertion's
//! check: common::auth::oauth::hearth_console).
//!
//! `GET /login` for a request that is the console's:
//!
//! - with no assertion, the browser is sent to Hearth with the request;
//! - with an assertion, it is checked (signature, issuer, audience, times,
//!   the request's PKCE challenge), its one-use id is claimed, the account
//!   it names must exist and be an admin, and the ordinary code is issued
//!   and the browser sent back to the console with it. A refusal is logged
//!   and answered with a plain 403: the password page is never the way
//!   out.
//!
//! The console's own sign-in is refused in this mode (auth.rs asks
//! `own_sign_in_refused`), and the token endpoint gives the console no
//! refresh token (token.rs): a console session lasts one access token,
//! then asks Hearth again, so it cannot outlive the admin's Hearth session
//! by more than that.
//!
//! Every other request to `/login`, and all of them with
//! `HEARTH_MAIL_CONSOLE_SIGNIN=own`, get the login page as before.

use super::auth::{check_code_request, issue_code};
use common::{
    KV_HEARTH_CONSOLE, Server,
    audit::is_admin,
    auth::{
        AccessToken,
        oauth::hearth_console::{
            ASSERTION_PARAM, ConsoleAssertion, ConsoleSignIn, HEARTH_SIGN_IN_PATH, HearthConsole,
            Refusal, SKEW,
        },
    },
};
use hearth_mail_features::audit::{Action, Outcome, Record, Target};
use http_proto::{HttpRequest, HttpResponse, HttpSessionData, form_urlencoded};
use hyper::StatusCode;
use registry::schema::enums::Permission;
use std::sync::Arc;
use store::{dispatch::lookup::KeyValue, write::now};
use types::id::Id;

/// Whether this server's own sign-in (password or passkey on the login
/// page, or a refresh token) is refused for a client: Hearth signs the
/// console in and nothing else does. `redirect_uri` is "" where the
/// request has none.
pub(crate) fn own_sign_in_refused(server: &Server, client_id: &str, redirect_uri: &str) -> bool {
    server
        .core
        .oauth
        .console_sign_in
        .refuses_own(client_id, redirect_uri)
}

/// What the browser is told when Hearth's sign-in did not go through.
fn refused() -> HttpResponse {
    HttpResponse::new(StatusCode::FORBIDDEN)
        .with_content_type("text/plain; charset=utf-8")
        .with_text_body(
            "The sign-in through Hearth was refused. Open the console from Hearth again.",
        )
        .with_no_cache()
}

/// Answers `GET /login` for the console's authorization request when
/// Hearth signs the console in; `None` serves the login page as usual.
pub async fn authorize(
    server: &Server,
    req: &HttpRequest,
    session: &HttpSessionData,
) -> trc::Result<Option<HttpResponse>> {
    let console = match &server.core.oauth.console_sign_in {
        ConsoleSignIn::Own => return Ok(None),
        ConsoleSignIn::Hearth(console) => Some(console.clone()),
        ConsoleSignIn::Closed => None,
    };
    let query = Query::parse(req.uri().query().unwrap_or_default());
    if !own_sign_in_refused(
        server,
        query.get("client_id").unwrap_or_default(),
        query.get("redirect_uri").unwrap_or_default(),
    ) {
        return Ok(None);
    }
    // Closed: the settings stopped reading; nobody signs the console in
    let Some(console) = console else {
        return Ok(Some(refused()));
    };

    let Some(assertion) = query.get(ASSERTION_PARAM) else {
        // To Hearth, with the request as it came
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(query.0.iter())
            .finish();
        return Ok(Some(
            HttpResponse::redirect(format!("{}{HEARTH_SIGN_IN_PATH}?{query}", console.hearth))
                .with_no_cache(),
        ));
    };

    match sign_in(server, session, &console, assertion, &query).await {
        Ok(location) => Ok(Some(HttpResponse::redirect(location).with_no_cache())),
        Err(reason) => {
            trc::event!(
                Auth(trc::AuthEvent::Failed),
                SpanId = session.session_id,
                RemoteIp = session.remote_ip,
                Details = "The admin console's sign-in through Hearth was refused",
                Reason = reason,
            );
            Ok(Some(refused()))
        }
    }
}

/// Checks the assertion and issues the code; answers where the browser
/// goes, or why not.
async fn sign_in(
    server: &Server,
    session: &HttpSessionData,
    console: &Arc<HearthConsole>,
    token: &str,
    query: &Query,
) -> Result<String, String> {
    let challenge = query.get("code_challenge").unwrap_or_default();
    let now = now();
    let assertion = console
        .verify(token, challenge, now)
        .map_err(|refusal| refusal.as_str().to_string())?;

    // The same checks as the login page's sign-in, before anything is
    // spent
    let request = check_code_request(
        server,
        query.get("client_id").unwrap_or_default().to_string(),
        query.get("redirect_uri").map(str::to_string),
        query.get("scope").map(str::to_string),
        query.get("code_challenge").map(str::to_string),
        query.get("code_challenge_method").map(str::to_string),
        Vec::new(),
    )
    .await
    .map_err(|err| format!("the request: {err}"))?;

    claim_once(server, &assertion, now)
        .await
        .map_err(|err| format!("the one-use id: {err}"))?
        .then_some(())
        .ok_or_else(|| Refusal::Replayed.as_str().to_string())?;

    let token = admin_account(server, session, &assertion)
        .await
        .map_err(|refusal| refusal.as_str().to_string())?;
    let account_id = token.account_id();
    let code = issue_code(
        server,
        request,
        account_id,
        query.get("nonce").map(str::to_string),
    )
    .await
    .map_err(|err| format!("the code: {err}"))?;

    // Each sign-in is in the log and the audit log, with the Hearth admin
    // who made it and the assertion's id, which Hearth's audit log names
    // too
    let details = format!(
        "Admin console through Hearth: {} (Hearth account {}), assertion {}",
        assertion.name, assertion.subject, assertion.id
    );
    trc::event!(
        Auth(trc::AuthEvent::Success),
        AccountName = assertion.account.clone(),
        AccountId = account_id,
        SpanId = session.session_id,
        RemoteIp = session.remote_ip,
        Details = details.clone(),
    );
    let actor = server.audit_actor(&token).await;
    server
        .audit_note(Record {
            at: now * 1000,
            target: Target {
                kind: "account".into(),
                id: Some(Id::from(account_id).to_string()),
                name: Some(actor.name.clone()),
                account_id: Some(account_id),
                tenant_id: token.tenant_id(),
            },
            actor,
            via: None,
            remote_ip: Some(session.remote_ip),
            action: Action::SignIn,
            changes: vec![],
            details: Some(details),
            reason: None,
            outcome: Outcome::success(),
        })
        .await;

    let redirect_uri = query.get("redirect_uri").unwrap_or_default();
    let mut answer = form_urlencoded::Serializer::new(String::new());
    answer.append_pair("code", &code);
    if let Some(state) = query.get("state") {
        answer.append_pair("state", state);
    }
    answer.append_pair("iss", &server.core.network.http.url_https);
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    Ok(format!("{redirect_uri}{separator}{}", answer.finish()))
}

/// The authorization request's query, in its order.
struct Query(Vec<(String, String)>);

impl Query {
    fn parse(raw: &str) -> Self {
        Query(
            form_urlencoded::parse(raw.as_bytes())
                .into_owned()
                .collect(),
        )
    }

    /// The first value of a parameter.
    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Claims the assertion's one-use id: true only for the first claim.
///
/// The id is counted in the server's in-memory store (the configured one:
/// the data store, Redis or a shard of them), whose increment is atomic
/// in every kind, so two requests with one assertion cannot both win, on
/// one node or several. The count expires shortly after the assertion
/// does, so the store holds each id only as long as it could be replayed.
/// A restart keeps them where the store is persistent; with an in-memory
/// store a restart could forget an id, but only within its 60 seconds.
async fn claim_once(server: &Server, assertion: &ConsoleAssertion, now: u64) -> trc::Result<bool> {
    let ttl = assertion
        .expires_at
        .saturating_add(SKEW + 1)
        .saturating_sub(now)
        .max(1);
    server
        .in_memory_store()
        .counter_incr(
            KeyValue::with_prefix(KV_HEARTH_CONSOLE, assertion.id.as_bytes(), 1).expires(ttl),
            true,
        )
        .await
        .map(|claims| claims == 1)
}

/// The account the assertion names, which must exist, be allowed to sign
/// in, not be locked, and be an admin.
async fn admin_account(
    server: &Server,
    session: &HttpSessionData,
    assertion: &ConsoleAssertion,
) -> Result<AccessToken, Refusal> {
    let account_id = server
        .account_id_from_email(&assertion.account, false)
        .await
        .ok()
        .flatten()
        .ok_or(Refusal::UnknownAccount)?;
    let token = server
        .access_token(account_id)
        .await
        .and_then(|inner| AccessToken::new(inner, session.remote_ip))
        .map_err(|_| Refusal::UnknownAccount)?;
    if token.is_locked() || !token.has_permission(Permission::Authenticate) || !is_admin(&token) {
        return Err(Refusal::NotAdmin);
    }
    Ok(token)
}
