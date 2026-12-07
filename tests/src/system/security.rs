/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{
    system::authentication::{validate_password_with_ip, validate_token_with_ip},
    utils::{
        http::HttpRequest, imap::ImapConnection, registry::UnwrapRegistryId, server::TestServer,
    },
};
use common::{auth::lockout::SignInGuard, ipc::RegistryChange};
use jmap_client::{
    client::{Client, Credentials},
    mailbox::{self},
};
use registry::{
    schema::{
        enums::BlockReason,
        prelude::{ObjectType, Property},
        structs::{Action, AllowedIp, BlockedIp, Http, Jmap},
    },
    types::ipmask::IpAddrOrMask,
};
use serde_json::json;
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use store::{registry::write::RegistryWrite, write::now};
use types::id::Id;

pub async fn test(test: &mut TestServer) {
    println!("Running Security tests...");

    let admin = test.account("admin@example.org");

    // Set security settings
    admin
        .registry_update_setting(
            Http {
                use_x_forwarded: true,
                ..Default::default()
            },
            &[Property::UseXForwarded],
        )
        .await;
    admin
        .registry_update_setting(
            Jmap {
                max_concurrent_uploads: Some(4),
                max_concurrent_requests: Some(8),
                max_upload_size: 5000000,
                ..Default::default()
            },
            &[
                Property::MaxConcurrentUploads,
                Property::MaxConcurrentRequests,
                Property::MaxUploadSize,
            ],
        )
        .await;
    admin.reload_settings().await;

    // Create a test user
    let user = test
        .create_user_account(
            "admin@example.org",
            "user@example.org",
            "this is a very strong password",
            &[],
            "user@example.org",
        )
        .await;
    let user_id = user.id();

    // Incorrect passwords should be rejected with a 401 error
    assert!(matches!(
        Client::new()
            .credentials(Credentials::basic("user@example.org", "abcde"))
            .accept_invalid_certs(true) .follow_redirects(["127.0.0.1"])
            .connect("https://127.0.0.1:8899")
            .await,
        Err(jmap_client::Error::Problem(err)) if err.status() == Some(401)));

    // Wait until the beginning of the 5 seconds bucket
    const LIMIT: u64 = 5;
    let now = now();
    let range_start = now / LIMIT;
    let range_end = (range_start * LIMIT) + LIMIT;
    tokio::time::sleep(Duration::from_secs(range_end - now)).await;

    // Make sure that the IP address is not blocked before the test
    assert_eq!(
        admin
            .registry_query_ids(
                ObjectType::BlockedIp,
                Vec::<(&str, &str)>::new(),
                Vec::<&str>::new()
            )
            .await,
        Vec::<Id>::new()
    );

    // Hearth Mail: smart lockout (common::auth::lockout). One phone with an
    // old password, however often it tries, never shuts out the other
    // accounts behind its address: its own account waits, nobody else.
    for _ in 0..105 {
        validate_password_with_ip("unknown@example.org", "wrong password", "127.0.0.1", false)
            .await;
    }
    validate_password_with_ip(
        "user@example.org",
        "this is a very strong password",
        "127.0.0.1",
        true,
    )
    .await;
    assert_eq!(
        admin
            .registry_query_ids(
                ObjectType::BlockedIp,
                Vec::<(&str, &str)>::new(),
                Vec::<&str>::new()
            )
            .await,
        Vec::<Id>::new(),
        "one account's wrong passwords blocked the address"
    );
    // The account itself waits (the 4th wrong password from an address it
    // never signed in from starts it), and is told to try later
    let (status, retry_after) =
        sign_in_status("unknown@example.org", "wrong password", "127.0.0.1").await;
    assert_eq!(status, 503, "the waiting account is told to try later");
    assert!(retry_after.is_some_and(|wait| wait > 0), "{retry_after:?}");

    // Valid sign-ins are never held back
    for _ in 0..110 {
        validate_password_with_ip(
            "user@example.org",
            "this is a very strong password",
            "127.0.0.1",
            true,
        )
        .await;
    }

    // The waits grow: 1, 2, 4 minutes after the 4th, 5th and 6th wrong
    // password of a stranger
    let guard = SignInGuard::begin(
        &test.server,
        "grows@example.org",
        "10.0.0.9".parse().unwrap(),
    )
    .await
    .unwrap();
    let mut waits = Vec::new();
    for _ in 0..6 {
        guard.failed(&test.server).await.unwrap();
        waits.push(
            guard
                .check_wait(&test.server)
                .await
                .err()
                .and_then(|err| err.value(trc::Key::Expires).and_then(|v| v.to_uint()))
                .unwrap_or(0),
        );
    }
    assert_eq!(&waits[..3], &[0, 0, 0], "{waits:?}");
    for (wait, minutes) in waits[3..].iter().zip([1u64, 2, 4]) {
        assert!(
            (minutes * 60 - 2..=minutes * 60).contains(wait),
            "{waits:?}"
        );
    }

    // A known device gets in while its account waits for strangers:
    // user@example.org signed in from 127.0.0.1 above, and a stranger at
    // 10.0.0.5 makes it wait. Signed in directly: over HTTP a right password
    // already seen is answered from the sign-in cache
    // (the wait starts at the 4th wrong password of a stranger in a day;
    // the account may have had some already)
    let mut waiting = false;
    for _ in 0..5 {
        let err = direct_sign_in(test, "user@example.org", "an old password", "10.0.0.5")
            .await
            .unwrap_err();
        if err.matches(trc::EventType::Auth(trc::AuthEvent::SignInWait)) {
            waiting = true;
            break;
        }
        assert!(
            err.matches(trc::EventType::Auth(trc::AuthEvent::Failed)),
            "{err:?}"
        );
    }
    assert!(waiting, "four wrong passwords from a stranger start a wait");
    let err = direct_sign_in(
        test,
        "user@example.org",
        "this is a very strong password",
        "10.0.0.5",
    )
    .await
    .unwrap_err();
    assert!(
        err.matches(trc::EventType::Auth(trc::AuthEvent::SignInWait)),
        "the stranger waits, even with the password: {err:?}"
    );
    direct_sign_in(
        test,
        "user@example.org",
        "this is a very strong password",
        "127.0.0.1",
    )
    .await
    .expect("the known device gets in during the wait");

    // The blocks below are checked with an account of its own: a stranger at
    // 10.0.0.5 just made user@example.org wait for strangers
    test.create_user_account(
        "admin@example.org",
        "spare@example.org",
        "other has a strong password too",
        &[],
        "spare@example.org",
    )
    .await;

    // Spraying blocks the address: more than 20 different accounts with a
    // wrong password from it within the hour. A blocked client is turned
    // away over IMAP too.
    spray("127.0.0.1", "first").await;
    let blocked_id = test
        .server
        .registry()
        .primary_key(
            ObjectType::BlockedIp.into(),
            Property::Address,
            IpAddrOrMask::from_ip(Ipv4Addr::LOCALHOST.into()).to_index_key(),
        )
        .await
        .unwrap()
        .expect("spraying blocks the address");
    let blocked_ip = test
        .server
        .registry()
        .object::<BlockedIp>(blocked_id.id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(blocked_ip.reason, BlockReason::AuthFailure);
    assert!(
        blocked_ip.expires_at.is_some_and(|at| {
            let left = at.timestamp() - store::write::now() as i64;
            (3500..=3600).contains(&left)
        }),
        "the shipped block ends after an hour: {:?}",
        blocked_ip.expires_at
    );
    ImapConnection::connect(b"_y ")
        .await
        .assert_disconnect()
        .await;

    // Lift ban
    test.server
        .registry()
        .write(RegistryWrite::delete(blocked_id))
        .await
        .unwrap()
        .unwrap_id(trc::location!());
    test.server
        .reload_registry(RegistryChange::Delete(blocked_id))
        .await
        .unwrap();

    // A shorter block, to see it end
    admin
        .registry_update_object(
            ObjectType::Security,
            Id::singleton(),
            // Hearth Mail: five seconds, not one: the checks below make more
            // requests before the block is tested, and under load a
            // one-second block ended first
            json!({
                Property::AuthBanPeriod: registry::types::duration::Duration::from_millis(5000)
            }),
        )
        .await;
    admin.reload_settings().await;

    spray("10.0.0.2", "second").await;
    validate_password_with_ip(
        "spare@example.org",
        "other has a strong password too",
        "10.0.0.2",
        false,
    )
    .await;
    let blocked_ids = admin
        .registry_query_ids(
            ObjectType::BlockedIp,
            [(Property::Address, "10.0.0.2")],
            Vec::<&str>::new(),
        )
        .await;
    assert_eq!(blocked_ids.len(), 1);
    let blocked_ip = admin.registry_get::<BlockedIp>(blocked_ids[0]).await;
    assert_eq!(blocked_ip.reason, BlockReason::AuthFailure);
    assert!(blocked_ip.expires_at.is_some());

    // After the block the address is let in again
    tokio::time::sleep(Duration::from_secs(6)).await;
    validate_password_with_ip(
        "spare@example.org",
        "other has a strong password too",
        "10.0.0.2",
        true,
    )
    .await;

    // Hearth Mail: an address that sprays again after its block ran out is
    // blocked again, although the expired block is still remembered and its
    // record not yet cleaned up
    spray("10.0.0.2", "third").await;
    validate_password_with_ip(
        "spare@example.org",
        "other has a strong password too",
        "10.0.0.2",
        false,
    )
    .await;
    let blocked_ids = admin
        .registry_query_ids(
            ObjectType::BlockedIp,
            [(Property::Address, "10.0.0.2")],
            Vec::<&str>::new(),
        )
        .await;
    assert_eq!(blocked_ids.len(), 1);
    assert!(
        admin
            .registry_get::<BlockedIp>(blocked_ids[0])
            .await
            .expires_at
            .is_some_and(|at| at.timestamp() > store::write::now() as i64),
        "the second block's record runs from the second block"
    );
    tokio::time::sleep(Duration::from_secs(6)).await;
    validate_password_with_ip(
        "spare@example.org",
        "other has a strong password too",
        "10.0.0.2",
        true,
    )
    .await;

    // Hearth Mail: personal-data catalog, D2: the daily clean-up removes the
    // expired block's record, without waiting for settings to reload
    test.server.purge_expired_blocked_ips().await.unwrap();
    assert_eq!(
        admin
            .registry_query_ids(
                ObjectType::BlockedIp,
                [(Property::Address, "10.0.0.2")],
                Vec::<&str>::new(),
            )
            .await,
        Vec::<Id>::new(),
        "the expired block's record is gone"
    );

    // Hearth Mail: refused tokens never count toward the block, as failed
    // passkeys don't: a token can't be guessed, and a client whose tokens
    // of removed or revoked mailboxes are refused (Hearth among them) must
    // not block its address
    // (well-formed API keys of a real account whose credentials don't
    // exist: refused as a wrong secret is, `auth.failed`)
    for n in 0..25 {
        let key = common::auth::credential::ApiKey::new(user_id.document_id(), 9000 + n).build();
        validate_token_with_ip(&key, "10.0.0.7", false).await;
    }
    assert_eq!(
        admin
            .registry_query_ids(
                ObjectType::BlockedIp,
                [(Property::Address, "10.0.0.7")],
                Vec::<&str>::new(),
            )
            .await,
        Vec::<Id>::new(),
        "refused tokens blocked the address"
    );

    // Hearth Mail: an allowed address (where a deployment puts Hearth's
    // own) is never blocked, by 25 unknown logins either; the waits of the
    // accounts it signs in to still apply
    let allowed = admin
        .registry_create_object(AllowedIp {
            address: IpAddrOrMask::from_ip("10.0.0.8".parse().unwrap()),
            reason: Some("Hearth".into()),
            ..Default::default()
        })
        .await;
    admin.reload_settings().await;
    for n in 0..25 {
        validate_password_with_ip(
            &format!("removed-{n}@example.org"),
            "wrong password",
            "10.0.0.8",
            false,
        )
        .await;
    }
    assert_eq!(
        admin
            .registry_query_ids(
                ObjectType::BlockedIp,
                [(Property::Address, "10.0.0.8")],
                Vec::<&str>::new(),
            )
            .await,
        Vec::<Id>::new(),
        "an allowed address was blocked"
    );
    for _ in 0..4 {
        validate_password_with_ip("removed-0@example.org", "wrong password", "10.0.0.8", false)
            .await;
    }
    let (status, _) = sign_in_status("removed-0@example.org", "wrong password", "10.0.0.8").await;
    assert_eq!(
        status, 503,
        "the account's wait applies to an allowed address"
    );
    admin
        .registry_destroy(ObjectType::AllowedIp, [allowed])
        .await;
    admin.reload_settings().await;

    // Hearth Mail: behind a proxy the client is the last hop the proxies didn't
    // add. A blocked client can't pick another address by putting it first.
    spray("203.0.113.7", "fourth").await;
    validate_password_with_ip(
        "spare@example.org",
        "other has a strong password too",
        "198.51.100.1, 203.0.113.7",
        false,
    )
    .await;
    let blocked_id = test
        .server
        .registry()
        .primary_key(
            ObjectType::BlockedIp.into(),
            Property::Address,
            IpAddrOrMask::from_ip(Ipv4Addr::new(203, 0, 113, 7).into()).to_index_key(),
        )
        .await
        .unwrap()
        .expect("the block is on the address the proxy saw");
    test.server
        .registry()
        .write(RegistryWrite::delete(blocked_id))
        .await
        .unwrap()
        .unwrap_id(trc::location!());
    test.server
        .reload_registry(RegistryChange::Delete(blocked_id))
        .await
        .unwrap();

    // Hearth Mail: personal-data catalog, D1: how long rotated log files are kept.
    // Unset keeps every file; a value is days; zero is refused; null goes back
    let using = &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"];
    let account = admin.id_string().to_string();
    let log_get = || {
        admin.jmap_request(
            using,
            json!([["hearth-mail:LogSettings/get", {"accountId": account, "ids": null}, "0"]]),
        )
    };
    let log_set = |keep: serde_json::Value| {
        admin.jmap_request(
            using,
            json!([["hearth-mail:LogSettings/set", {"accountId": account,
                "update": {"singleton": {"keepForDays": keep}}}, "0"]]),
        )
    };
    let got = log_get().await;
    assert_eq!(
        got.0.pointer("/methodResponses/0/1/list/0/keepForDays"),
        Some(&serde_json::Value::Null),
        "a server that never set it keeps every file: {}",
        got.0
    );
    let set = log_set(json!(14)).await;
    assert!(
        set.0
            .pointer("/methodResponses/0/1/updated/singleton")
            .is_some(),
        "{}",
        set.0
    );
    let got = log_get().await;
    assert_eq!(
        got.0.pointer("/methodResponses/0/1/list/0/keepForDays"),
        Some(&json!(14))
    );
    let refused = log_set(json!(0)).await;
    assert_eq!(
        refused
            .0
            .pointer("/methodResponses/0/1/notUpdated/singleton/type"),
        Some(&json!("invalidProperties")),
        "{}",
        refused.0
    );
    log_set(serde_json::Value::Null).await;
    let got = log_get().await;
    assert_eq!(
        got.0.pointer("/methodResponses/0/1/list/0/keepForDays"),
        Some(&serde_json::Value::Null)
    );
    // Each change is in the audit log, before and after
    let query = admin
        .jmap_request(
            using,
            json!([["hearth-mail:AuditEvent/query", {"accountId": account,
                "filter": {"targetKind": "hearth-mail:LogSettings"}}, "0"]]),
        )
        .await;
    assert!(
        query
            .0
            .pointer("/methodResponses/0/1/ids")
            .and_then(|ids| ids.as_array())
            .is_some_and(|ids| ids.len() >= 2),
        "log settings changes aren't recorded: {}",
        query.0
    );

    // Make sure the IP remains unblocked after reload
    admin.registry_create_object(Action::ReloadBlockedIps).await;
    validate_password_with_ip(
        "spare@example.org",
        "other has a strong password too",
        "10.0.0.2",
        true,
    )
    .await;

    // Login with the correct credentials
    let client = Client::new()
        .credentials(Credentials::basic(
            "user@example.org",
            "this is a very strong password",
        ))
        .accept_invalid_certs(true)
        .follow_redirects(["127.0.0.1"])
        .connect("https://127.0.0.1:8899")
        .await
        .unwrap();
    assert_eq!(client.session().username(), "user@example.org");
    assert_eq!(
        client
            .session()
            .account(&user_id.to_string())
            .unwrap()
            .name(),
        "user@example.org"
    );
    assert!(
        client
            .session()
            .account(&user_id.to_string())
            .unwrap()
            .is_personal()
    );

    // Uploads up to 5000000 bytes should be allowed
    assert_eq!(
        client
            .upload(None, vec![b'A'; 5000000], None)
            .await
            .unwrap()
            .size(),
        5000000
    );
    assert!(
        client
            .upload(None, vec![b'A'; 5000001], None)
            .await
            .is_err()
    );

    // Concurrent requests check
    let client = Arc::new(client);
    let raw_http =
        HttpRequest::with_credentials(8899, "user@example.org", "this is a very strong password");
    for _ in 0..8 {
        let client_ = client.clone();
        tokio::spawn(async move {
            let _ = client_
                .mailbox_query(
                    mailbox::query::Filter::name("__sleep").into(),
                    [mailbox::query::Comparator::name()].into(),
                )
                .await;
        });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let body = serde_json::to_vec(&json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [
            ["Mailbox/query", {
                "accountId": user_id.to_string(),
                "filter": { "name": "__sleep" }
            }, "c1"]
        ]
    }))
    .unwrap();
    let resp = raw_http
        .send_full(
            hyper::Method::POST,
            "/jmap/",
            Some(body),
            Some("application/json"),
        )
        .await;
    assert_eq!(
        resp.status.as_u16(),
        400,
        "concurrent-requests body: {}",
        resp.body
    );
    let policy = resp
        .rate_limit_policy()
        .unwrap_or_else(|| panic!("missing RateLimit-Policy header on {:?}", resp.headers));
    assert!(
        policy.contains("\"concurrent-requests\"") && policy.contains("q=8"),
        "RateLimit-Policy = {policy}"
    );
    assert!(
        policy.contains(r#"qu="concurrent-requests""#),
        "RateLimit-Policy = {policy}"
    );
    let state = resp
        .rate_limit()
        .unwrap_or_else(|| panic!("missing RateLimit header on {:?}", resp.headers));
    assert!(
        state.contains("\"concurrent-requests\"") && state.contains("r=0"),
        "RateLimit = {state}"
    );

    // Wait for sleep to be done
    tokio::time::sleep(Duration::from_millis(1000)).await;

    // Concurrent upload test
    for _ in 0..4 {
        let client_ = client.clone();
        tokio::spawn(async move {
            client_.upload(None, b"sleep".to_vec(), None).await.unwrap();
        });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let resp = raw_http
        .send_full(
            hyper::Method::POST,
            &format!("/jmap/upload/{user_id}"),
            Some(b"sleep".to_vec()),
            Some("application/octet-stream"),
        )
        .await;
    assert_eq!(
        resp.status.as_u16(),
        400,
        "concurrent-uploads body: {}",
        resp.body
    );
    let policy = resp
        .rate_limit_policy()
        .unwrap_or_else(|| panic!("missing RateLimit-Policy header on {:?}", resp.headers));
    assert!(
        policy.contains("\"concurrent-uploads\"") && policy.contains("q=4"),
        "RateLimit-Policy = {policy}"
    );
    let state = resp
        .rate_limit()
        .unwrap_or_else(|| panic!("missing RateLimit header on {:?}", resp.headers));
    assert!(
        state.contains("\"concurrent-uploads\"") && state.contains("r=0"),
        "RateLimit = {state}"
    );

    // Wait for sleep to be done before continuing
    tokio::time::sleep(Duration::from_millis(1000)).await;

    // Disable X-Forwarded-For processing
    admin
        .registry_update_setting(
            Http {
                use_x_forwarded: false,
                ..Default::default()
            },
            &[Property::UseXForwarded],
        )
        .await;
    admin.reload_settings().await;

    // Destroy account
    admin.destroy_account(user).await;

    test.cleanup().await;
}

/// Hearth Mail: wrong passwords for up to 21 different accounts from one
/// address, one more than the shipped spraying threshold, until the
/// address is turned away (accounts it tried before count too); `run`
/// keeps each call's accounts apart from the others'.
async fn spray(ip: &str, run: &str) {
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    for n in 0..21 {
        let Ok(response) = client
            .get("https://127.0.0.1:8899/.well-known/jmap")
            .basic_auth(
                format!("spray-{run}-{n}@example.org"),
                Some("wrong password"),
            )
            .header("X-Forwarded-For", ip)
            .send()
            .await
        else {
            // The client's own address is blocked: the connection is closed
            return;
        };
        assert!(!response.status().is_success());
    }
}

/// Hearth Mail: a sign-in's status and its Retry-After, in seconds.
async fn sign_in_status(username: &str, password: &str, ip: &str) -> (u16, Option<u64>) {
    let response = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
        .get("https://127.0.0.1:8899/.well-known/jmap")
        .basic_auth(username, Some(password))
        .header("X-Forwarded-For", ip)
        .send()
        .await
        .unwrap();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    (response.status().as_u16(), retry_after)
}

/// Hearth Mail: a sign-in as the server's own pages make it, from `ip`.
async fn direct_sign_in(
    test: &TestServer,
    username: &str,
    password: &str,
    ip: &str,
) -> trc::Result<common::auth::AccessToken> {
    test.server
        .authenticate(&common::auth::AuthRequest::from_credentials(
            directory::Credentials::Basic {
                username: username.into(),
                secret: password.into(),
                mfa_token: None,
            },
            0,
            ip.parse().unwrap(),
        ))
        .await
}
