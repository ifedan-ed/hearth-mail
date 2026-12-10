/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Test builds only (the `test_mode` feature; never in a release build):
//! a stand-in for Hearth's answer to a mail program's sign-in, for test
//! servers that have no channel to Hearth.
//!
//! Every mailbox sign-in is checked by Hearth (auth::hearth), and the
//! repository's integration suites sign their accounts in with the
//! passwords they gave them. Live Hearth answers for such a password the
//! way this does: it imported the account's stored password hash
//! (`POST /api/hearth/account-password`) and checks the typed password
//! against it. So the suites keep their accounts and passwords, and the
//! sign-in goes through the same session rules (auth::hearth,
//! `hearth_session`) as a live one. The suites that test the channel
//! itself (hearth_auth) give the server a real channel to a stand-in
//! Hearth over HTTP, which takes precedence; [`set_enabled`] turns this
//! off for the checks of a server without any channel.

use super::auth::Verdict;
use crate::{Server, auth::authentication::Username};
use directory::core::secret::verify_secret_hash;
use registry::schema::structs;
use std::sync::atomic::{AtomicBool, Ordering};
use store::write::now;

static ENABLED: AtomicBool = AtomicBool::new(true);

/// Whether a test server without a channel answers from stored hashes.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Turns the stand-in on or off for the whole test process.
pub fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Relaxed);
}

/// Hearth's answer for `login` and `secret`: valid for the account the
/// login is an address of when `secret` matches its stored password,
/// refused otherwise.
pub(crate) async fn verdict(
    server: &Server,
    login: &Username,
    secret: &str,
) -> trc::Result<Verdict> {
    let Some(account_id) = server.account_id_from_email(login.address(), false).await? else {
        return Ok(Verdict::Refused);
    };
    let Some(account) = server
        .registry()
        .object::<structs::Account>(account_id.into())
        .await?
        .and_then(|account| account.into_user())
    else {
        return Ok(Verdict::Refused);
    };
    let Some(credential) = account.password_credential() else {
        return Ok(Verdict::Refused);
    };
    if !verify_secret_hash(&credential.secret, secret.as_bytes()).await? {
        return Ok(Verdict::Refused);
    }
    Ok(Verdict::Valid {
        account: server.account(account_id).await?.name.to_string(),
        until: now() + 300,
    })
}
