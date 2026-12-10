/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{
    system::authentication::validate_password_with_ip,
    utils::{http::HttpRequest, server::TestServer},
};
use jmap_client::{
    client::{Client, Credentials},
    mailbox::{self},
};
use registry::{
    schema::{
        prelude::{ObjectType, Property},
        structs::{Action, Http, Jmap},
    },
};
use serde_json::json;
use std::{sync::Arc, time::Duration};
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

    // Hearth Mail: every mailbox signs in through Hearth (here the test
    // build's stand-in), which counts wrong passwords itself: many wrong
    // ones for one account, and wrong ones for many accounts from one
    // address, hold nobody back here and block no address
    for _ in 0..8 {
        assert_eq!(
            sign_in_status("user@example.org", "wrong password", "10.0.0.5")
                .await
                .0,
            401
        );
    }
    spray("10.0.0.6", "first").await;
    for ip in ["10.0.0.5", "10.0.0.6"] {
        assert_eq!(
            sign_in_status("user@example.org", "this is a very strong password", ip)
                .await
                .0,
            200,
            "{ip}"
        );
    }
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
    test.create_user_account(
        "admin@example.org",
        "spare@example.org",
        "other has a strong password too",
        &[],
        "spare@example.org",
    )
    .await;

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
