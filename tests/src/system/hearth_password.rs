/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth reading an account's own password hash
//! (`POST /api/hearth/account-password`, docs/integration.md, "Keeping
//! account passwords"), against a throwaway server.
//!
//! What is shown, in order:
//!
//! - without the channel to Hearth the path is unknown (404);
//! - with it: no key, a person's own password, or a wrong key is 401;
//! - Hearth's provisioning key reads the Argon2id hash this server's own
//!   `hash_secret` made, and it checks with the person's password;
//! - an app password (named "Hearth", as provisioning makes them) is never
//!   handed out: beside the account password only that one is read, and an
//!   account with app passwords only answers "none";
//! - a bcrypt hash and a plaintext secret are "unsupported", with no
//!   secret in the answer;
//! - a wrong, missing, old-form or other instance's mark, a group, an
//!   alias and an unknown address get the one refusal (403);
//! - nothing about the accounts changed;
//! - every call is in the audit log, without the hash;
//! - no trace event of the calls (every event type, at every level,
//!   captured from the collector) holds any hash or secret;
//! - a caller outside the private network is answered 404.

use crate::utils::{
    jmap::JmapUtils,
    server::{TestServer, TestServerBuilder},
};
use common::hearth::{HearthChannel, settings::HearthSettings};
use directory::core::secret::{hash_secret, verify_secret_hash};
use registry::{
    schema::{
        enums::PasswordHashAlgorithm,
        prelude::{Object, ObjectType, Property},
        structs::{self, Account, Credential, Http},
    },
    types::id::ObjectId,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use trc::{
    Collector, Level,
    ipc::subscriber::{EventBatch, SubscriberBuilder},
};
use types::id::Id;

const KEY: &str = "a-key-for-the-channel-of-forty-characters";
const ADMIN: &str = "admin@example.com";
const ANN: &str = "ann@example.com";
const ANN_PASSWORD: &str = "ann's own password, kept";
const BOB: &str = "bob@example.com";
const BOB_PASSWORD: &str = "bob's bcrypt password";
const CLEO: &str = "cleo@example.com";
const CLEO_PLAIN: &str = "cleo plain secret stored as is";
const DORA: &str = "dora@example.com";
const EVE: &str = "eve@example.com";
const TEAM: &str = "team@example.com";
const INSTANCE: &str = "hearth:6f1c2a";
const PATH: &str = "/api/hearth/account-password";

fn mark(person: u32) -> String {
    format!("{INSTANCE}:{person}")
}

/// Gives the server its channel to Hearth (never called here: the export
/// only needs it configured). A settings reload builds the configuration
/// anew from the environment, which has no channel in a test, so this is
/// called again after one.
fn install(test: &mut TestServer, on: bool) {
    let mut core = (*test.server.inner.shared_core.load_full()).clone();
    core.hearth = on.then(|| {
        Arc::new(
            HearthChannel::new(HearthSettings {
                base: "http://127.0.0.1:9".parse().unwrap(),
                key: KEY.into(),
            })
            .unwrap(),
        )
    });
    test.server.inner.shared_core.store(Arc::new(core));
    test.reload_core();
}

/// One call as Hearth makes it. `auth`: the Authorization header, if any;
/// `forwarded`: an X-Forwarded-For address.
async fn ask(auth: Option<&str>, body: Value, forwarded: Option<&str>) -> (StatusCode, Value) {
    let mut request = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
        .request(Method::POST, format!("https://127.0.0.1:8899{PATH}"))
        .header("content-type", "application/json")
        .body(body.to_string());
    if let Some(auth) = auth {
        request = request.header("authorization", auth);
    }
    if let Some(forwarded) = forwarded {
        request = request.header("x-forwarded-for", forwarded);
    }
    let response = request.send().await.expect("HTTP request failed");
    let status = response.status();
    let cache = response
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let text = response.text().await.unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    if status == StatusCode::OK {
        assert!(cache.contains("no-store"), "{cache}");
    }
    (status, body)
}

fn export(account: &str, external_id: &str) -> Value {
    json!({"account": account, "externalId": external_id})
}

/// The account as stored in the registry (credentials and all).
async fn stored(test: &TestServer, id: Id) -> Account {
    test.server
        .registry()
        .object::<Account>(id)
        .await
        .unwrap()
        .expect("account")
}

/// Rewrites an account's credentials straight in the registry, as a store
/// carried over from an older server holds them (the API would hash a
/// plaintext password before saving it).
async fn rewrite_credentials(test: &TestServer, id: Id, change: impl FnOnce(&mut Vec<Credential>)) {
    let old = test
        .server
        .registry()
        .get(ObjectId::new(ObjectType::Account, id))
        .await
        .unwrap()
        .expect("account");
    let Account::User(mut user) = Account::from(old.clone()) else {
        panic!("not a person");
    };
    let mut credentials = user.credentials.values().cloned().collect::<Vec<_>>();
    change(&mut credentials);
    user.credentials = credentials.into();
    let new: Object = Account::User(user).into();
    test.server
        .registry()
        .write(store::registry::write::RegistryWrite::update(
            id, &new, &old,
        ))
        .await
        .unwrap();
}

async fn server(name: &str) -> TestServer {
    TestServerBuilder::new(name)
        .await
        .with_default_listeners()
        .await
        .build()
        .await
}

/// Everything the subscriber has been sent so far, each event as its
/// `Debug` text (type, keys and values).
fn drain(events: &mut tokio::sync::mpsc::Receiver<EventBatch>) -> Vec<String> {
    let mut seen = Vec::new();
    while let Ok(batch) = events.try_recv() {
        seen.extend(batch.iter().map(|event| format!("{event:?}")));
    }
    seen
}

#[tokio::test(flavor = "multi_thread")]
pub async fn hearth_password_tests() {
    let mut test = server("hearth_password_tests").await;
    println!("Running Hearth account password export tests...");

    let admin = test.create_admin_account(ADMIN).await;
    test.insert_account(admin);
    let admin = test.account(ADMIN);

    // Ann: a password saved through the API, hashed by this server's own
    // hash_secret with its default algorithm (Argon2id), and an alias
    let ann = admin
        .create_user_account(
            ANN,
            ANN_PASSWORD,
            "Ann Archer",
            &["a.archer@example.com"],
            vec![],
        )
        .await;
    // Bob: a bcrypt hash, also made by hash_secret, stored as given
    let bcrypt = hash_secret(PasswordHashAlgorithm::Bcrypt, BOB_PASSWORD.into())
        .await
        .unwrap();
    assert!(bcrypt.starts_with("$2"), "{bcrypt}");
    let bob = admin
        .create_user_account(
            BOB,
            Box::leak(bcrypt.clone().into_boxed_str()),
            "Bob Baker",
            &[],
            vec![],
        )
        .await;
    // Cleo: plain text after the rewrite below; Dora: Argon2id, no mark;
    // Eve: app passwords only after the rewrite below
    let cleo = admin
        .create_user_account(CLEO, "cleo's first password", "Cleo Clark", &[], vec![])
        .await;
    let dora = admin
        .create_user_account(DORA, "dora's password here", "Dora Dale", &[], vec![])
        .await;
    let eve = admin
        .create_user_account(EVE, "eve's password for now", "Eve Ell", &[], vec![])
        .await;
    let team = admin.create_group_account(TEAM, "Team", &[]).await;

    // The marks Hearth's provisioning sets
    for (id, person) in [
        (ann.id(), 1),
        (bob.id(), 2),
        (cleo.id(), 3),
        (eve.id(), 5),
        (team.id(), 9),
    ] {
        admin
            .registry_update_object(ObjectType::Account, id, json!({"externalId": mark(person)}))
            .await;
    }

    // App passwords named "Hearth", as Hearth's provisioning made them
    // before every sign-in went through Hearth, still stored on Ann's and
    // Eve's accounts; their secrets are kept for the log check
    let mut app_secrets = Vec::new();
    for (person, number) in [(&ann, 7u64), (&eve, 8)] {
        let secret = format!("old-hearth-app-password-{number}");
        let hash = hash_secret(PasswordHashAlgorithm::Argon2id, secret.clone().into_bytes())
            .await
            .unwrap();
        rewrite_credentials(&test, person.id(), |credentials| {
            credentials.push(Credential::AppPassword(structs::SecondaryCredential {
                credential_id: Id::new(number),
                description: "Hearth".into(),
                secret: hash,
                ..Default::default()
            }));
        })
        .await;
        app_secrets.push(secret);
    }
    // The hashes those app passwords are stored as
    let app_hashes = [ann.id(), eve.id()];
    let mut app_hashes_stored = Vec::new();
    for id in app_hashes {
        let Account::User(user) = stored(&test, id).await else {
            panic!("not a person")
        };
        app_hashes_stored.extend(user.credentials.values().filter_map(|c| match c {
            Credential::AppPassword(app) => Some(app.secret.clone()),
            _ => None,
        }));
    }
    assert_eq!(app_hashes_stored.len(), 2);

    // Cleo's password as plain text, Eve's account password gone
    rewrite_credentials(&test, cleo.id(), |credentials| {
        for credential in credentials.iter_mut() {
            if let Credential::Password(password) = credential {
                password.secret = CLEO_PLAIN.into();
            }
        }
    })
    .await;
    rewrite_credentials(&test, eve.id(), |credentials| {
        credentials.retain(|c| !matches!(c, Credential::Password(_)));
    })
    .await;

    // Hearth's provisioning key: an API key of a server administrator
    let api_key = admin
        .registry_create([structs::ApiKey {
            description: "Hearth provisioning".into(),
            ..Default::default()
        }])
        .await
        .created(0)
        .text_field("secret")
        .to_string();
    let key = format!("Bearer {api_key}");
    let key = Some(key.as_str());
    let ids = [
        ann.id(),
        bob.id(),
        cleo.id(),
        dora.id(),
        eve.id(),
        team.id(),
    ];
    let mut before = Vec::new();
    for id in ids {
        before.push(stored(&test, id).await);
    }
    let Account::User(ann_stored) = &before[0] else {
        panic!("not a person")
    };
    let ann_hash = ann_stored
        .credentials
        .values()
        .find_map(|c| match c {
            Credential::Password(p) => Some(p.secret.clone()),
            _ => None,
        })
        .unwrap();
    assert!(ann_hash.starts_with("$argon2id$"), "{ann_hash}");

    // Every event from here on, at every level (Error and below), kept for the last check
    // (from here: the setup above sent passwords in request bodies, which
    // the HTTP trace prints)
    let subscriber_id = "hearth-password-everything".to_string();
    let subscriber = SubscriberBuilder::new(subscriber_id.clone())
        .with_default_interests(Level::Error)
        .with_lossy(false);
    Collector::add_interests(subscriber_id.clone(), subscriber.interests.clone());
    let (_, mut events) = subscriber.register();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !Collector::get_subscribers().contains(&subscriber_id) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("subscriber was not registered");

    // 1. Without the channel to Hearth the path is unknown, key or not
    install(&mut test, false);
    let (status, body) = ask(key, export(ANN, &mark(1)), None).await;
    assert_eq!(
        (status, &body),
        (StatusCode::NOT_FOUND, &json!({"error": "not_found"}))
    );

    // 2. With it: no key, a person's own password, a wrong key
    install(&mut test, true);
    let basic_ann = format!(
        "Basic {}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("{ANN}:{ANN_PASSWORD}")
        )
    );
    for auth in [
        None,
        Some(basic_ann.as_str()),
        Some("Bearer api_not-a-key"),
        Some(KEY),
    ] {
        let (status, body) = ask(auth, export(ANN, &mark(1)), None).await;
        assert_eq!(
            (status, &body),
            (StatusCode::UNAUTHORIZED, &json!({"error": "unauthorized"})),
            "{auth:?}"
        );
    }

    // 3. Ann: her Argon2id hash, the one hash_secret made, which checks
    // with her password; never her "Hearth" app password
    let (status, body) = ask(key, export(ANN, &mark(1)), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({"account": ANN, "format": "argon2id", "hash": ann_hash})
    );
    assert!(
        verify_secret_hash(&ann_hash, ANN_PASSWORD.as_bytes())
            .await
            .unwrap()
    );
    assert!(
        !verify_secret_hash(&ann_hash, b"another password")
            .await
            .unwrap()
    );
    // The address in another case is the same account
    let (status, again) = ask(key, export("Ann@Example.com", &mark(1)), None).await;
    assert_eq!((status, &again), (StatusCode::OK, &body));

    // 4. Unsupported: bcrypt and plain text, with no secret
    for (account, person) in [(BOB, 2), (CLEO, 3)] {
        let (status, body) = ask(key, export(account, &mark(person)), None).await;
        assert_eq!(
            (status, &body),
            (
                StatusCode::OK,
                &json!({"account": account, "format": "unsupported", "reason": "format"})
            ),
            "{account}"
        );
    }

    // 5. Eve: app passwords only, so nothing to hand out
    let (status, body) = ask(key, export(EVE, &mark(5)), None).await;
    assert_eq!(
        (status, &body),
        (StatusCode::OK, &json!({"account": EVE, "format": "none"}))
    );

    // 6. Refused, one answer for each: wrong person, another instance, the
    // old two-part mark, a prefix, no mark at all, a group, an alias, an
    // unknown address
    for (account, asked) in [
        (ANN, mark(2)),
        (ANN, "hearth:other:1".to_string()),
        (ANN, "hearth:1".to_string()),
        (ANN, INSTANCE.to_string()),
        (DORA, mark(4)),
        (TEAM, mark(9)),
        ("a.archer@example.com", mark(1)),
        ("nobody@example.com", mark(1)),
    ] {
        let (status, body) = ask(key, export(account, &asked), None).await;
        assert_eq!(
            (status, &body),
            (StatusCode::FORBIDDEN, &json!({"error": "refused"})),
            "{account} {asked}"
        );
    }
    // A request without a mark, or not JSON
    for raw in [
        json!({"account": ANN}),
        json!("ann"),
        json!({"account": ANN, "externalId": ""}),
    ] {
        let (status, _) = ask(key, raw.clone(), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{raw}");
    }

    // 7. Nothing changed on any account
    for (id, was) in ids.into_iter().zip(&before) {
        assert_eq!(&stored(&test, id).await, was, "{id}");
    }

    // 8. A caller outside the private network. Behind a reverse proxy
    // whose header the listener was not told to read for its limits
    // (use_x_forwarded off, as here), the proxy's own private address must
    // not let the internet in: the trusted proxy's header still names the
    // caller for this check (2026-12-12; it answered 200 before)
    let (status, body) = ask(key, export(ANN, &mark(1)), Some("8.8.8.8")).await;
    assert_eq!(
        (status, &body),
        (StatusCode::NOT_FOUND, &json!({"error": "not_found"}))
    );
    // The listener believes X-Forwarded-For once told to, and an outside
    // address gets 404
    test.account(ADMIN)
        .registry_update_setting(
            Http {
                use_x_forwarded: true,
                ..Default::default()
            },
            &[Property::UseXForwarded],
        )
        .await;
    install(&mut test, true);
    let (status, body) = ask(key, export(ANN, &mark(1)), Some("8.8.8.8")).await;
    assert_eq!(
        (status, &body),
        (StatusCode::NOT_FOUND, &json!({"error": "not_found"}))
    );
    let (status, _) = ask(key, export(ANN, &mark(1)), Some("10.0.0.7")).await;
    assert_eq!(status, StatusCode::OK);

    // 9. The audit log has the exports, by format; the log has no hash
    tokio::time::sleep(Duration::from_millis(500)).await;
    Collector::remove_subscriber(subscriber_id);
    let seen = drain(&mut events);
    assert!(seen.len() > 50, "the capture caught {} events", seen.len());
    // The audit log, read as an auditor reads it: every call that passed
    // the key, with the mark and the format (never the hash)
    let admin = test.account(ADMIN);
    let response = admin
        .jmap_request(
            &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"],
            json!([
                ["hearth-mail:AuditEvent/query", {
                    "accountId": admin.id_string(), "filter": {"action": "export"}, "limit": 100
                }, "q"],
                ["hearth-mail:AuditEvent/get", {
                    "accountId": admin.id_string(),
                    "#ids": {"resultOf": "q", "name": "hearth-mail:AuditEvent/query", "path": "/ids"}
                }, "g"]
            ]),
        )
        .await;
    let records = response
        .0
        .pointer("/methodResponses/1/1/list")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| panic!("audit query failed: {}", response.0));
    let said = |text: &str| {
        records
            .iter()
            .filter(|record| record.to_string().contains(text))
            .count()
    };
    // Ann three times (twice here, once through 10.0.0.7), Bob and Cleo,
    // Eve, eight refusals
    assert_eq!(records.len(), 14, "{records:#?}");
    assert_eq!(said(": argon2id"), 3, "{records:#?}");
    assert_eq!(said(": unsupported"), 2, "{records:#?}");
    assert_eq!(said(": none"), 1, "{records:#?}");
    assert_eq!(
        said("the account carries another Hearth mark"),
        4,
        "{records:#?}"
    );
    let exports = records.len();
    let mut secrets = vec![
        ann_hash.clone(),
        bcrypt.clone(),
        CLEO_PLAIN.to_string(),
        ANN_PASSWORD.to_string(),
        BOB_PASSWORD.to_string(),
    ];
    secrets.extend(app_secrets);
    secrets.extend(app_hashes_stored);
    // The hash's own salt and digest, in case a line cut it up
    secrets.extend(
        ann_hash
            .rsplit('$')
            .take(2)
            .map(str::to_string)
            .collect::<Vec<_>>(),
    );
    for secret in &secrets {
        if let Some(event) = seen.iter().find(|event| event.contains(secret.as_str())) {
            panic!("a secret is in the log: {event}");
        }
        assert_eq!(said(secret), 0, "a secret is in the audit log");
    }
    // Requests are in the trace, their bodies and answers in no output
    assert!(
        seen.iter().any(|event| event.contains("RequestUrl")),
        "no request in the HTTP trace: {seen:#?}"
    );
    assert!(
        !seen
            .iter()
            .any(|event| event.contains("ResponseBody") || event.contains("RequestBody")),
        "an HTTP body in the trace"
    );
    println!(
        "{} events captured, {exports} export records, no secret in any",
        seen.len()
    );
}
