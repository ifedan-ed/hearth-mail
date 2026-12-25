/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{
    system::authentication::validate_password_with_ip,
    utils::{http::HttpRequest, registry::UnwrapRegistryId, server::TestServer},
};
use common::ipc::RegistryChange;
use jmap_client::{
    client::{Client, Credentials},
    mailbox::{self},
};
use registry::{
    schema::{
        enums::BlockReason,
        prelude::{ObjectType, Property},
        structs::{Action, BlockedIp, Http, Jmap},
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

/// Hearth Mail: HTTP-JMAP-PREAUTH-2. A page on any other site can make its
/// visitors' browsers fetch a scan-ban path, with `<img src=".../x.php">`
/// say. The browser marks such a request `Sec-Fetch-Site: cross-site` or
/// `same-site`: it gets the 404 and its address isn't banned. A request
/// without the header, as a scanner sends it, is still banned.
///
/// Runs alone: `cargo test -p tests scan_ban_tests -- --ignored`.
#[ignore]
#[tokio::test(flavor = "multi_thread")]
pub async fn scan_ban_tests() {
    let test = crate::utils::server::TestServerBuilder::new("scan_ban_tests")
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    println!("Running scan ban tests...");

    let localhost: std::net::IpAddr = Ipv4Addr::LOCALHOST.into();
    let ban = || async {
        test.server
            .registry()
            .primary_key(
                ObjectType::BlockedIp.into(),
                Property::Address,
                IpAddrOrMask::from_ip(localhost).to_index_key(),
            )
            .await
            .unwrap()
    };
    assert!(ban().await.is_none(), "not banned before the test");

    // `/x.php` is answered with a redirect to `/x.php/`, which the browser
    // follows with the same Sec-Fetch-Site
    for site in ["cross-site", "same-site", "CROSS-SITE"] {
        for path in ["/x.php", "/wp-admin/setup-config.php"] {
            let status = get_scan_path(path, Some(site))
                .await
                .unwrap_or_else(|err| panic!("{site} {path}: {err}"));
            assert_eq!(status, 404, "{site} {path}");
            assert!(
                ban().await.is_none() && !test.server.is_ip_blocked(localhost),
                "a {site} request for {path} banned its address"
            );
        }
    }

    // The browser's own navigations and fetches from this origin, and
    // requests that say nothing, are banned as before
    for site in [Some("same-origin"), Some("none"), None] {
        let status = get_scan_path("/x.php", site)
            .await
            .unwrap_or_else(|err| panic!("{site:?}: {err}"));
        assert_eq!(status, 404, "{site:?}");
        let blocked_id = ban()
            .await
            .unwrap_or_else(|| panic!("a {site:?} scan request should ban its address"));
        let blocked_ip = test
            .server
            .registry()
            .object::<BlockedIp>(blocked_id.id())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blocked_ip.reason, BlockReason::PortScanning, "{site:?}");
        assert!(test.server.is_ip_blocked(localhost), "{site:?}");
        assert!(
            get_scan_path("/", None).await.is_err(),
            "{site:?}: the banned address is turned away"
        );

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
        assert!(!test.server.is_ip_blocked(localhost), "{site:?}: lifted");
    }

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// Hearth Mail: a request too large to parse, a URI over the server's limit or a
/// head over its buffer, gets its 414 or 431 and counts nothing toward the
/// scan ban. A page on any site can make its visitors' browsers send one,
/// with an `<img src>` URL of 100 KB. Requests that don't parse for any
/// other reason still count.
///
/// Runs alone: `cargo test -p tests parse_error_ban_tests -- --ignored`.
#[ignore]
#[tokio::test(flavor = "multi_thread")]
pub async fn parse_error_ban_tests() {
    let test = crate::utils::server::TestServerBuilder::new("parse_error_ban_tests")
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    println!("Running parse error ban tests...");
    let localhost: std::net::IpAddr = Ipv4Addr::LOCALHOST.into();

    // More than the default scan ban rate, 30 a day
    let uri_too_long = format!(
        "GET /{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "a".repeat(70_000)
    );
    for n in 0..35 {
        let status = send_raw(uri_too_long.as_bytes())
            .await
            .unwrap_or_else(|| panic!("URI too long #{n}: turned away"));
        assert_eq!(status, Some(414), "URI too long #{n}");
        assert!(
            !test.server.is_ip_blocked(localhost),
            "URI too long #{n} banned its address"
        );
    }
    let head_too_large = format!(
        "GET / HTTP/1.1\r\nHost: localhost\r\nX-Padding: {}\r\n\r\n",
        "a".repeat(500_000)
    );
    for n in 0..5 {
        // The server may close before it read everything, so the 431 can
        // be lost; the address must not be banned either way
        send_raw(head_too_large.as_bytes())
            .await
            .unwrap_or_else(|| panic!("head too large #{n}: turned away"));
        assert!(
            !test.server.is_ip_blocked(localhost),
            "head too large #{n} banned its address"
        );
    }

    // A head that isn't HTTP still counts
    let mut banned = false;
    for _ in 0..35 {
        if send_raw(b"\x01\x02 not http\r\n\r\n").await.is_none()
            || test.server.is_ip_blocked(localhost)
        {
            banned = true;
            break;
        }
    }
    assert!(banned, "malformed requests no longer count toward the ban");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// Sends `request` on a new TLS connection to the HTTP listener: None when
/// the connection was turned away, else the response status if one came
async fn send_raw(request: &[u8]) -> Option<Option<u16>> {
    use tokio::io::AsyncWriteExt;
    let mut stream = crate::utils::http::raw_https_connect().await.ok()?;
    let _ = stream.write_all(request).await;
    let _ = stream.flush().await;
    Some(crate::utils::http::read_http_status(&mut stream, Duration::from_secs(5)).await)
}

/// Hearth Mail: one IPv6 host holds a whole /64 and can use any address in it,
/// so failures are counted and bans set per /64; IPv4 addresses stay one by
/// one. A network banned while the server runs is enforced at once, not at
/// the next reload.
///
/// Runs alone: `cargo test -p tests ipv6_ban_tests -- --ignored`.
#[ignore]
#[tokio::test(flavor = "multi_thread")]
pub async fn ipv6_ban_tests() {
    let mut test = crate::utils::server::TestServerBuilder::new("ipv6_ban_tests")
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    println!("Running IPv6 ban tests...");
    let admin = test.create_admin_account("admin@example.com").await;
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
            registry::schema::structs::Security {
                scan_ban_rate: Some(registry::schema::structs::Rate {
                    count: 3,
                    period: registry::types::duration::Duration::from_millis(86_400_000),
                }),
                ..Default::default()
            },
            &[Property::ScanBanRate],
        )
        .await;
    admin.reload_settings().await;
    test.reload_core();
    let ip = |ip: &str| ip.parse::<std::net::IpAddr>().unwrap();
    let mut failures = Vec::new();

    // A network ban that reaches this node while it runs, as an admin's new
    // ban or a peer's broadcast does, on a node with no network bans yet
    let network = "2001:db8:5::/48".parse::<IpAddrOrMask>().unwrap();
    assert!(!test.server.is_ip_blocked(ip("2001:db8:5:1::1")));
    let id = test
        .server
        .registry()
        .write(RegistryWrite::insert(
            &registry::schema::prelude::Object::from(BlockedIp {
                address: network,
                created_at: registry::types::datetime::UTCDateTime::from_timestamp(now() as i64),
                expires_at: None,
                reason: BlockReason::Manual,
            }),
        ))
        .await
        .unwrap()
        .unwrap_id(trc::location!());
    test.server
        .reload_registry(RegistryChange::Insert(ObjectType::BlockedIp.id(id)))
        .await
        .unwrap();
    if !test.server.is_ip_blocked(ip("2001:db8:5:1::1")) {
        failures.push("a network banned at runtime isn't enforced until a reload");
    }
    assert!(!test.server.is_ip_blocked(ip("2001:db8:6::1")));

    // Failures from four addresses of one /64 add up
    for host in ["::10", "::11", "::12", "::13"] {
        test.server
            .is_scanner_fail2banned(ip(&format!("2001:db8:1:2{host}")))
            .await
            .unwrap();
    }
    let prefix = "2001:db8:1:2::/64".parse::<IpAddrOrMask>().unwrap();
    let blocked_id = test
        .server
        .registry()
        .primary_key(
            ObjectType::BlockedIp.into(),
            Property::Address,
            prefix.to_index_key(),
        )
        .await
        .unwrap();
    if !test.server.is_ip_blocked(ip("2001:db8:1:2:ffff::1")) || blocked_id.is_none() {
        failures.push("failures from one /64 don't ban the /64");
    }
    assert!(failures.is_empty(), "{failures:?}");
    let blocked_ip = test
        .server
        .registry()
        .object::<BlockedIp>(blocked_id.unwrap().id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(blocked_ip.reason, BlockReason::PortScanning);
    assert!(!test.server.is_ip_blocked(ip("2001:db8:1:3::10")));
    // An address of the /64 that never failed is turned away
    validate_password_with_ip(
        "admin@example.com",
        admin.secret(),
        "2001:db8:1:2::99",
        false,
    )
    .await;

    // IPv4 addresses are counted one by one; an IPv4-mapped address is the
    // IPv4 address
    for address in ["10.0.0.1", "10.0.0.1", "10.0.0.1", "10.0.0.2"] {
        test.server
            .is_scanner_fail2banned(ip(address))
            .await
            .unwrap();
    }
    assert!(!test.server.is_ip_blocked(ip("10.0.0.1")));
    assert!(!test.server.is_ip_blocked(ip("10.0.0.2")));
    test.server
        .is_scanner_fail2banned(ip("::ffff:10.0.0.1"))
        .await
        .unwrap();
    assert!(test.server.is_ip_blocked(ip("10.0.0.1")));
    assert!(test.server.is_ip_blocked(ip("::ffff:10.0.0.1")));
    assert!(!test.server.is_ip_blocked(ip("10.0.0.2")));

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// GETs `path` on a new connection, with `Sec-Fetch-Site: site` when given,
/// following redirects; the final status, or an error when the server
/// turned the connection away
async fn get_scan_path(path: &str, site: Option<&str>) -> Result<u16, String> {
    let mut request = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .danger_accept_invalid_certs(true)
        .pool_max_idle_per_host(0)
        .build()
        .unwrap()
        .get(format!("https://127.0.0.1:8899{path}"));
    if let Some(site) = site {
        request = request.header("Sec-Fetch-Site", site);
    }
    let response = request.send().await.map_err(|err| err.to_string())?;
    match response.status().as_u16() {
        // Hearth Mail: a banned address is turned away when it connects, or with
        // a 403 on a connection it already had
        403 => Err("forbidden".to_string()),
        status => Ok(status),
    }
}

// Hearth Mail: #640 R-F173: the daily clean-up forgets the expired bans held in
// memory too, not just their records; a long scan left one entry per
// address ever banned until a restart
#[tokio::test(flavor = "multi_thread")]
pub async fn ip_ban_purge_test() {
    let test = crate::utils::server::TestServerBuilder::new("ip_ban_purge_test")
        .await
        .build()
        .await;
    let server = test.server.clone();
    let ended = std::net::IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
    let lasting = std::net::IpAddr::from(Ipv4Addr::new(192, 0, 2, 2));
    for (ip, seconds) in [(ended, 1), (lasting, 3600)] {
        server.inner.data.blocked_ips.write().insert(
            registry::types::ipmask::IpAddrOrMask::from_ip(ip),
            store::write::now() + seconds,
        );
    }
    assert!(server.is_ip_blocked(ended) && server.is_ip_blocked(lasting));
    tokio::time::sleep(Duration::from_secs(2)).await;

    server.purge_expired_blocked_ips().await.unwrap();
    let held = server
        .inner
        .data
        .blocked_ips
        .read()
        .blocked_ip_addresses
        .iter()
        .map(|entry| entry.ip)
        .collect::<Vec<_>>();
    assert_eq!(held, vec![lasting], "only the ban still running is held");
    assert!(server.is_ip_blocked(lasting));

    if test.is_reset() {
        test.temp_dir.delete();
    }
}
