/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! No limit that refuses ordinary use ships (docs/decisions.md,
//! 2026-12-05): a new store has no inbound throttle, many sessions from one
//! address are all accepted on port 25 and on submission, a store from an
//! earlier version loses exactly what that version shipped and nothing an
//! administrator made, a throttle an administrator makes still works and
//! says so with 421, and a full listener answers each protocol's "try
//! again later" instead of closing without a word. No per-account cap on
//! JMAP requests in progress ships, and a store's old shipped values (4
//! requests and uploads, 50 MB attachments, 10 messages per SMTP session)
//! move once to this version's.

use crate::utils::server::{TestServer, TestServerBuilder};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use common::manager::{defaults::BootstrapDefaults, shipped_limits::DONE_KEY};
use registry::{
    schema::{
        enums::{MtaInboundThrottleKey, NetworkListenerProtocol},
        prelude::{Object, ObjectType, SocketAddr},
        structs::{
            Email, Http, Jmap, MtaInboundThrottle, MtaStageData, NetworkListener, Rate, Security,
            Tracer,
        },
    },
    types::{EnumImpl, duration::Duration as RegistryDuration, map::Map},
};
use rustls_pki_types::ServerName;
use std::{
    str::FromStr,
    time::{Duration, Instant},
};
use store::{
    SUBSPACE_HEARTH_MAIL,
    registry::{
        bootstrap::Bootstrap,
        write::{RegistryWrite, RegistryWriteResult},
    },
    write::{AnyClass, BatchBuilder, RegistryClass, ValueClass},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use types::id::Id;
use utils::tls::build_tls_connector;

/// Sessions opened at once from one address, on each SMTP port: four times
/// the old shipped throttle's five a second.
const SESSIONS: usize = 20;

#[tokio::test]
async fn no_shipped_session_limits() {
    let (smtp, submission) = (19625, 19687);
    let mut test = TestServerBuilder::new("smtp_no_shipped_limits")
        .await
        .with_http_listener(19062)
        .await
        .with_listener(NetworkListenerProtocol::Smtp, "smtp", smtp, false)
        .await
        .with_listener(
            NetworkListenerProtocol::Smtp,
            "submission",
            submission,
            false,
        )
        .await
        .disable_services()
        .build()
        .await;

    // A new store has no inbound throttle, no per-address HTTP limit
    // without a sign-in and no ban for refused recipients; the failed
    // sign-in ban stays
    assert_eq!(throttles(&test).await, Vec::<String>::new());
    let network = &test.server.core.network;
    assert_eq!(network.http.rate_anonymous, None);
    assert_eq!(network.security.rcpt_fail_rate, None);
    assert!(network.security.auth_fail_rate.is_some());

    // Many sessions at once from one address are all accepted, on port 25
    // and on submission
    for port in [smtp, submission] {
        let started = Instant::now();
        let sessions = futures::future::join_all((0..SESSIONS).map(|_| ehlo_quit(port))).await;
        let refused: Vec<_> = sessions.iter().filter(|s| s.is_err()).collect();
        assert!(
            refused.is_empty(),
            "port {port}: {} of {SESSIONS} sessions refused: {refused:?}",
            refused.len()
        );
        println!(
            "port {port}: {SESSIONS} sessions from one address accepted in {} ms",
            started.elapsed().as_millis()
        );
    }

    // A throttle an administrator makes still works, and the session it
    // refuses is told so before the connection closes
    let admin = test.account("admin");
    admin
        .registry_create_object(MtaInboundThrottle {
            description: "Two a second".into(),
            enable: true,
            key: Map::new(vec![MtaInboundThrottleKey::RemoteIp]),
            rate: Rate {
                count: 2,
                period: 1000u64.into(),
            },
            ..Default::default()
        })
        .await;
    admin.reload_settings().await;
    test.reload_core();
    for port in [smtp, submission] {
        at_window_start().await;
        let mut greetings = Vec::new();
        for _ in 0..3 {
            let (_, greeting) = first_line(port).await;
            greetings.push(greeting);
        }
        assert!(greetings[0].starts_with("220 "), "{greetings:?}");
        assert!(greetings[1].starts_with("220 "), "{greetings:?}");
        assert!(
            greetings[2].starts_with("421 4.7.0 ") && greetings[2].contains("try again later"),
            "port {port}: {greetings:?}"
        );
    }
}

#[tokio::test]
async fn old_shipped_limits_removed_once() {
    // A store an earlier version set up: its two shipped throttles and its
    // two singleton limits, beside a throttle an administrator made and
    // one of the shipped ones an administrator changed
    let [ip, sender] = old_shipped_throttles();
    let office = MtaInboundThrottle {
        description: "Office throttle".into(),
        rate: Rate {
            count: 50,
            period: RegistryDuration::from_millis(1000),
        },
        ..ip.clone()
    };
    let mut changed = ip.clone();
    changed.rate.count = 10;
    let mut builder = TestServerBuilder::new("smtp_old_shipped_limits")
        .await
        .with_http_listener(19063)
        .await
        .disable_services();
    for throttle in [ip.clone(), sender, office.clone(), changed.clone()] {
        builder = builder.with_object(throttle).await;
    }
    let test = builder
        .with_object(Security {
            abuse_ban_rate: Some(Rate {
                count: 35,
                period: RegistryDuration::from_millis(24 * 60 * 60 * 1000),
            }),
            ..Default::default()
        })
        .await
        .with_object(Http {
            rate_limit_anonymous: Some(Rate {
                count: 100,
                period: RegistryDuration::from_millis(60 * 1000),
            }),
            ..Default::default()
        })
        .await
        .build()
        .await;

    // The first start of this version took out what was shipped, only that
    let mut left = throttles(&test).await;
    left.sort();
    assert_eq!(
        left,
        vec![
            "Office throttle 50/1000ms".to_string(),
            "Sender IP throttle 10/1000ms".to_string()
        ]
    );
    let registry = test.server.registry();
    let security = registry
        .object::<Security>(Id::singleton())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(security.abuse_ban_rate, None);
    assert!(security.auth_ban_rate.is_some(), "the sign-in ban stays");
    let http = registry
        .object::<Http>(Id::singleton())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(http.rate_limit_anonymous, None);
    assert!(http.rate_limit_authenticated.is_some());
    assert_eq!(test.server.core.network.http.rate_anonymous, None);
    assert_eq!(test.server.core.network.security.rcpt_fail_rate, None);

    // Once only: a throttle an administrator makes later with the very
    // values once shipped is theirs and stays through the next start
    let made = registry
        .write(RegistryWrite::insert(&ip.into()))
        .await
        .unwrap();
    assert!(matches!(made, RegistryWriteResult::Success(_)), "{made}");
    let mut bp = Bootstrap::new_uninitialized(registry.clone());
    bp.insert_safe_defaults().await;
    assert!(bp.errors.is_empty(), "{:?}", bp.errors);
    assert_eq!(throttles(&test).await.len(), 3);
}

/// The removal can fail (a stored setting the registry no longer accepts
/// back, a delete it refuses). That failure is reported and every default
/// after it is still written: before, it ended the defaults there, on every
/// start, so a new install would have had no roles, listeners or log.
#[tokio::test]
async fn a_failed_removal_holds_up_no_other_default() {
    let test = TestServerBuilder::new("smtp_failed_limit_removal")
        .await
        .with_http_listener(19065)
        .await
        .disable_services()
        .build()
        .await;
    let registry = test.server.registry();

    // An earlier version's HTTP settings: the shipped anonymous limit
    // beside a value the registry refuses when the step writes them back
    // (a rate of 0 is below its minimum), stored as an old version could
    // have, past today's checks
    let http = Object::from(Http {
        rate_limit_anonymous: Some(Rate {
            count: 100,
            period: RegistryDuration::from_millis(60 * 1000),
        }),
        rate_limit_authenticated: Some(Rate {
            count: 0,
            period: RegistryDuration::from_millis(60 * 1000),
        }),
        ..Default::default()
    });
    let mut batch = BatchBuilder::new();
    batch
        .set(
            ValueClass::Registry(RegistryClass::Item {
                object_id: ObjectType::Http.to_id(),
                item_id: Id::singleton().id(),
            }),
            http.inner.to_pickled_vec(),
        )
        // The step has not run on this store yet
        .clear(ValueClass::Any(AnyClass {
            subspace: SUBSPACE_HEARTH_MAIL,
            key: DONE_KEY.to_vec(),
        }));
    test.server.store().write(batch.build_all()).await.unwrap();

    // A default written after the step: the log, made when there is none
    for tracer in registry.list::<Tracer>().await.unwrap() {
        let removed = registry
            .write(RegistryWrite::delete(tracer.id))
            .await
            .unwrap();
        assert!(
            matches!(removed, RegistryWriteResult::Success(_)),
            "{removed}"
        );
    }
    assert_eq!(registry.count_object(ObjectType::Tracer).await.unwrap(), 0);

    let mut bp = Bootstrap::new_uninitialized(registry.clone());
    bp.insert_safe_defaults().await;
    assert_eq!(bp.errors.len(), 1, "the removal's failure: {:?}", bp.errors);
    assert_eq!(
        registry.count_object(ObjectType::Tracer).await.unwrap(),
        1,
        "the defaults after the failed step were written"
    );
}

#[tokio::test]
async fn full_listener_answers_try_later() {
    let listeners = [
        (NetworkListenerProtocol::Smtp, 19626, "421 4.3.2 "),
        (NetworkListenerProtocol::Imap, 19643, "* BYE "),
        (NetworkListenerProtocol::Pop3, 19610, "-ERR "),
        (
            NetworkListenerProtocol::ManageSieve,
            19690,
            "BYE (TRYLATER) ",
        ),
        (NetworkListenerProtocol::Http, 19680, "HTTP/1.1 503 "),
    ];
    let mut builder = TestServerBuilder::new("smtp_full_listener")
        .await
        .with_http_listener(19064)
        .await
        .disable_services();
    for (protocol, port, _) in listeners {
        builder = builder
            .with_object(NetworkListener {
                name: format!("one-{port}"),
                bind: Map::new(vec![
                    SocketAddr::from_str(&format!("0.0.0.0:{port}")).unwrap(),
                ]),
                protocol,
                use_tls: false,
                max_connections: Some(1),
                ..Default::default()
            })
            .await;
    }
    let _test = builder.build().await;

    for (protocol, port, answer) in listeners {
        // The one connection the listener takes; for HTTP, which says
        // nothing first, a moment for it to be accepted
        let first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_, refused) = first_line(port).await;
        assert!(
            refused.starts_with(answer),
            "{protocol:?} on {port}: {refused:?}"
        );
        // HTTP's first line is the status; the rest say it in words
        assert!(
            protocol == NetworkListenerProtocol::Http || refused.contains("try again later"),
            "{protocol:?} on {port}: {refused:?}"
        );
        drop(first);
    }
}

/// A store from an earlier version: its JMAP settings hold the old
/// shipped 4 requests at a time beside an administrator's own 8 uploads
/// and upload size (as the live server's: 120 MB), its email settings the
/// old 50 MB attachments, its SMTP DATA settings the old 10 messages per
/// session. Only the old shipped values move, once.
#[tokio::test]
async fn old_shipped_defaults_moved_once() {
    let test = TestServerBuilder::new("old_shipped_defaults")
        .await
        .with_http_listener(19066)
        .await
        .disable_services()
        .with_object(Jmap {
            max_concurrent_requests: Some(4),
            max_concurrent_uploads: Some(8),
            max_upload_size: 120_000_000,
            ..Default::default()
        })
        .await
        .with_object(Email {
            max_attachment_size: 50_000_000,
            ..Default::default()
        })
        .await
        .with_object({
            let mut data = MtaStageData::default();
            data.max_messages.else_ = "10".to_string();
            data
        })
        .await
        .build()
        .await;
    let registry = test.server.registry();
    let jmap = registry
        .object::<Jmap>(Id::singleton())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(jmap.max_concurrent_requests, None);
    assert_eq!(jmap.max_concurrent_uploads, Some(8), "the administrator's");
    assert_eq!(jmap.max_upload_size, 120_000_000, "kept as stored");
    assert_eq!(test.server.core.jmap.request_max_concurrent, None);
    let email = registry
        .object::<Email>(Id::singleton())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(email.max_attachment_size, 20_000_000);
    let data = registry
        .object::<MtaStageData>(Id::singleton())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data.max_messages.else_, "100");

    // Once only: an administrator who sets 4 later keeps it
    let lowered = Jmap {
        max_concurrent_requests: Some(4),
        ..jmap
    };
    let written = registry
        .write(RegistryWrite::insert(&lowered.into()))
        .await
        .unwrap();
    assert!(
        matches!(written, RegistryWriteResult::Success(_)),
        "{written}"
    );
    let mut bp = Bootstrap::new_uninitialized(registry.clone());
    bp.insert_safe_defaults().await;
    assert!(bp.errors.is_empty(), "{:?}", bp.errors);
    let jmap = registry
        .object::<Jmap>(Id::singleton())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(jmap.max_concurrent_requests, Some(4));
}

/// A store from an earlier version whose failed sign-in ban is as shipped
/// (100 wrong passwords a day; no end): the ban becomes the lockout's block
/// for spraying (more than 20 accounts an hour, for an hour), once.
#[tokio::test]
async fn old_auth_ban_moved_once() {
    let test = TestServerBuilder::new("old_auth_ban")
        .await
        .with_http_listener(19068)
        .await
        .disable_services()
        .with_object(Security {
            auth_ban_rate: Some(Rate {
                count: 100,
                period: RegistryDuration::from_millis(24 * 60 * 60 * 1000),
            }),
            auth_ban_period: None,
            ..Default::default()
        })
        .await
        .build()
        .await;
    let registry = test.server.registry();
    let security = registry
        .object::<Security>(Id::singleton())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        security.auth_ban_rate,
        Some(Rate {
            count: 20,
            period: RegistryDuration::from_millis(60 * 60 * 1000),
        })
    );
    assert_eq!(
        security.auth_ban_period,
        Some(RegistryDuration::from_millis(60 * 60 * 1000))
    );

    // Once only: an administrator who sets no end later keeps it
    let forever = Security {
        auth_ban_period: None,
        ..security
    };
    let written = registry
        .write(RegistryWrite::insert(&forever.into()))
        .await
        .unwrap();
    assert!(
        matches!(written, RegistryWriteResult::Success(_)),
        "{written}"
    );
    let mut bp = Bootstrap::new_uninitialized(registry.clone());
    bp.insert_safe_defaults().await;
    assert!(bp.errors.is_empty(), "{:?}", bp.errors);
    let security = registry
        .object::<Security>(Id::singleton())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(security.auth_ban_period, None);
}

/// Requests one account has open at once: a phone, a mail program, web
/// mail and Hearth share the account.
const JMAP_AT_ONCE: usize = 50;

/// Fifty JMAP requests of one ordinary account, all open at the same
/// time, are all answered. A request would hold an account's slot from the
/// moment its headers are read; each body follows a second later, so all
/// fifty are open together. With the old cap of 4, the fifth and later were
/// refused ("limit").
#[tokio::test]
async fn fifty_jmap_requests_at_once() {
    let port = 19067;
    let test = TestServerBuilder::new("jmap_fifty_at_once")
        .await
        .with_http_listener(port)
        .await
        .disable_services()
        .build()
        .await;
    let (name, secret) = ("jane@example.org", "jane's own secret, long enough");
    test.create_user_account("admin", name, secret, &[], "Jane")
        .await;
    let auth = BASE64.encode(format!("{name}:{secret}"));

    let answers = futures::future::join_all((0..JMAP_AT_ONCE).map(|n| {
        let auth = auth.clone();
        async move {
            let body = format!(
                r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{{"n":{n}}},"0"]]}}"#
            );
            let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut tls = build_tls_connector(true)
                .unwrap()
                .connect(
                    ServerName::try_from("mail.example.org").unwrap().to_owned(),
                    tcp,
                )
                .await
                .unwrap();
            let head = format!(
                "POST /jmap/ HTTP/1.1\r\nHost: mail.example.org\r\nAuthorization: Basic {auth}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(head.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            // A refused request is answered before its body; the write may
            // then fail, and the answer says why
            let _ = tls.write_all(body.as_bytes()).await;
            let mut answer = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(30), tls.read_to_end(&mut answer)).await;
            String::from_utf8_lossy(&answer).into_owned()
        }
    }))
    .await;

    let refused: Vec<_> = answers
        .iter()
        .filter(|a| !a.starts_with("HTTP/1.1 200 ") || a.contains("error:limit"))
        .map(|a| a.lines().next().unwrap_or("(no answer)").to_string())
        .collect();
    assert!(
        refused.is_empty(),
        "{} of {JMAP_AT_ONCE} refused: {refused:?}",
        refused.len()
    );
}

/// The two throttles earlier versions created on a new store, as written.
fn old_shipped_throttles() -> [MtaInboundThrottle; 2] {
    [
        MtaInboundThrottle {
            description: "Sender IP throttle".into(),
            enable: true,
            key: Map::new(vec![MtaInboundThrottleKey::RemoteIp]),
            rate: Rate {
                count: 5,
                period: RegistryDuration::from_millis(1000),
            },
            ..Default::default()
        },
        MtaInboundThrottle {
            description: "Sender address to recipient throttle".into(),
            enable: true,
            key: Map::new(vec![
                MtaInboundThrottleKey::SenderDomain,
                MtaInboundThrottleKey::Rcpt,
            ]),
            rate: Rate {
                count: 25,
                period: RegistryDuration::from_millis(60 * 60 * 1000),
            },
            ..Default::default()
        },
    ]
}

/// The stored inbound throttles, as "name count/period".
async fn throttles(test: &TestServer) -> Vec<String> {
    test.server
        .registry()
        .list::<MtaInboundThrottle>()
        .await
        .unwrap()
        .into_iter()
        .map(|t| {
            format!(
                "{} {}/{}ms",
                t.object.description,
                t.object.rate.count,
                t.object.rate.period.into_inner().as_millis()
            )
        })
        .collect()
}

/// Connects and reads the server's first line.
async fn first_line(port: u16) -> (BufReader<TcpStream>, String) {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line)).await;
    (reader, line)
}

/// One whole SMTP session: greeting, EHLO, QUIT. The error is what went
/// wrong, with the server's last words.
async fn ehlo_quit(port: u16) -> Result<(), String> {
    let (mut reader, greeting) = first_line(port).await;
    if !greeting.starts_with("220 ") {
        return Err(format!("greeting {greeting:?}"));
    }
    reader
        .get_mut()
        .write_all(b"EHLO client.example.org\r\n")
        .await
        .map_err(|e| e.to_string())?;
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| e.to_string())?;
        if line.starts_with("250 ") {
            break;
        }
        if !line.starts_with("250-") {
            return Err(format!("EHLO {line:?}"));
        }
    }
    reader
        .get_mut()
        .write_all(b"QUIT\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    if line.starts_with("221 ") {
        Ok(())
    } else {
        Err(format!("QUIT {line:?}"))
    }
}

/// Waits until just after a whole second: the limiter counts in windows
/// aligned to the clock's seconds (see throttle.rs).
async fn at_window_start() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let into_second = Duration::from_nanos(u64::from(now.subsec_nanos()));
    tokio::time::sleep(Duration::from_secs(1) - into_second + Duration::from_millis(20)).await;
}
