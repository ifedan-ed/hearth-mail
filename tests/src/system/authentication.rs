/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified for Hearth Mail.
 */

use crate::utils::{jmap::JmapUtils, server::TestServer};
use common::auth::credential::{ApiKey, AppPassword};
// Hearth Mail: mail sign-ins here are answered by the test build's stand-in
// for Hearth, from the stored password hash (common::hearth::stand_in)
use jmap_proto::error::set::SetErrorType;
use registry::{
    schema::{
        enums::StorageQuota,
        prelude::{ObjectType, Property},
        structs::{
            self, Account, Credential, Http, PasswordCredential, SecondaryCredential, UserAccount,
        },
    },
    types::{EnumImpl, datetime::UTCDateTime, ipmask::IpAddrOrMask, list::List, map::Map},
};
use serde_json::json;
use std::str::FromStr;

use types::id::Id;

pub async fn test(test: &TestServer) {
    println!("Running Authentication tests...");

    let admin = test.account("admin@example.org");
    let domain_id = admin.find_or_create_domain("example.org").await;

    // Enable X-Forwarded-For processing to test IP-based access restrictions
    admin
        .registry_update_setting(
            Http {
                use_x_forwarded: true,
                ..Default::default()
            },
            &[Property::UseXForwarded],
        )
        .await;
    admin.reload_settings().await;

    // Weak passwords should be rejected
    admin
        .registry_create_object_expect_err(Account::User(UserAccount {
            name: "user".to_string(),
            domain_id,
            credentials: List::from_iter([Credential::Password(PasswordCredential {
                secret: "12345".to_string(),
                ..Default::default()
            })]),
            ..Default::default()
        }))
        .await
        .assert_type(SetErrorType::InvalidProperties)
        .assert_description_contains("Password must be at least 8 characters long.");
    admin
        .registry_create_object_expect_err(Account::User(UserAccount {
            name: "user".to_string(),
            domain_id,
            credentials: List::from_iter([Credential::Password(PasswordCredential {
                secret: "12345678".to_string(),
                ..Default::default()
            })]),
            ..Default::default()
        }))
        .await
        .assert_type(SetErrorType::InvalidProperties)
        .assert_description_contains(concat!(
            "Password is too weak. This is a top-10 common password. ",
            "Add another word or two. Uncommon words are better."
        ));

    // Adding secondary credentials should not be allowed
    admin
        .registry_create_object_expect_err(Account::User(UserAccount {
            name: "user".to_string(),
            domain_id,
            credentials: List::from_iter([Credential::AppPassword(SecondaryCredential {
                description: "Test app password".to_string(),
                ..Default::default()
            })]),
            ..Default::default()
        }))
        .await
        .assert_type(SetErrorType::InvalidProperties)
        .assert_description_contains("Secondary credentials cannot be set directly");
    admin
        .registry_create_object_expect_err(Account::User(UserAccount {
            name: "user".to_string(),
            domain_id,
            credentials: List::from_iter([Credential::ApiKey(SecondaryCredential {
                description: "Test API key".to_string(),
                ..Default::default()
            })]),
            ..Default::default()
        }))
        .await
        .assert_type(SetErrorType::InvalidProperties)
        .assert_description_contains("Secondary credentials cannot be set directly");

    // Creating a user with a valid password should succeed
    let user_id = admin
        .registry_create_object(Account::User(UserAccount {
            name: "user".to_string(),
            domain_id,
            credentials: List::from_iter([Credential::Password(PasswordCredential {
                secret: "this is a very strong password".to_string(),
                ..Default::default()
            })]),
            ..Default::default()
        }))
        .await;
    validate_password("user@example.org", "this is a very strong password", true).await;
    validate_password("user@example.org", "wrong password", false).await;

    // Change password as admin
    admin
        .registry_update_object_expect_err(
            ObjectType::Account,
            user_id,
            json!({
                "credentials/0/secret": "12345"
            }),
        )
        .await
        .assert_type(SetErrorType::InvalidProperties)
        .assert_description_contains("Password must be at least 8 characters long.");
    admin
        .registry_update_object(
            ObjectType::Account,
            user_id,
            json!({
                "credentials/0/secret": "very strong password indeed"
            }),
        )
        .await;
    validate_password("user@example.org", "this is a very strong password", false).await;
    validate_password("user@example.org", "very strong password indeed", true).await;

    // Hearth Mail: an app password made on this server before every
    // sign-in went through Hearth signs nothing in, whatever its secret
    let app_password = AppPassword::new(7);
    let hash = directory::core::secret::hash_secret(
        registry::schema::enums::PasswordHashAlgorithm::Argon2id,
        app_password.secret.to_vec(),
    )
    .await
    .unwrap();
    add_stored_credential(
        test,
        user_id,
        Credential::AppPassword(SecondaryCredential {
            credential_id: Id::new(7),
            description: "From before".to_string(),
            secret: hash,
            ..Default::default()
        }),
    )
    .await;
    validate_password("user@example.org", &app_password.build(), false).await;
    validate_password("user@example.org", "very strong password indeed", true).await;

    let user = crate::utils::account::Account::new(
        "user@example.org",
        "very strong password indeed",
        &[],
        "User",
        user_id,
    );
    admin
        .registry_update_object(
            ObjectType::Account,
            user_id,
            json!({
                Property::Quotas: {
                    StorageQuota::MaxApiKeys.as_str(): 2,
                 }
            }),
        )
        .await;

    // Create an IP-restricted API key and verify it works
    let response = user
        .registry_create([structs::ApiKey {
            allowed_ips: Map::new(vec![IpAddrOrMask::from_str("10.0.0.2").unwrap()]),
            description: "My API key".to_string(),
            ..Default::default()
        }])
        .await;
    let api_key = response.created(0);
    let api_key_id = api_key.object_id();
    let api_key_secret = api_key.text_field("secret").to_string();
    let _ = ApiKey::parse(&api_key_secret).unwrap();
    validate_token_with_ip(&api_key_secret, "10.0.0.2", true).await;
    validate_token_with_ip(&api_key_secret, "10.0.0.3", false).await;

    // Creating more API keys should fail due to quota (the test harness's
    // own key for this account is the other one)
    user.registry_create_object_expect_err(structs::ApiKey {
        description: "Another API key".to_string(),
        ..Default::default()
    })
    .await
    .assert_type(SetErrorType::OverQuota)
    .assert_description_contains("You have exceeded your quota of 2 API keys.");

    // Hearth Mail: an API key administers and opens no mail
    let mail = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
        .post("https://127.0.0.1:8899/jmap")
        .bearer_auth(&api_key_secret)
        .header("X-Forwarded-For", "10.0.0.2")
        .body(
            json!({
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                "methodCalls": [["Mailbox/get", {"accountId": user.id_string()}, "0"]]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(mail.contains("forbidden"), "{mail}");

    // Set the key's expiration in the past and verify it is rejected
    user.registry_update_object(
        ObjectType::ApiKey,
        api_key_id,
        json!({
            Property::ExpiresAt: UTCDateTime::now()
        }),
    )
    .await;
    validate_token_with_ip(&api_key_secret, "10.0.0.2", false).await;

    // Destroy the API key, then verify it no longer works
    let response = user
        .registry_destroy(ObjectType::ApiKey, [api_key_id])
        .await;
    assert_eq!(
        vec![api_key_id],
        response.destroyed_ids().collect::<Vec<_>>()
    );
    validate_token_with_ip(&api_key_secret, "10.0.0.2", false).await;
    validate_password("user@example.org", "very strong password indeed", true).await;

    // Clean up
    assert_eq!(
        admin
            .registry_destroy(ObjectType::Account, [user_id])
            .await
            .destroyed_ids()
            .collect::<Vec<_>>(),
        vec![user_id]
    );
    validate_password("user@example.org", "very strong password indeed", false).await;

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

    test.cleanup().await;
}

/// Hearth Mail: a credential written straight into the stored account, as
/// one made before a change would be (the registry refuses to make it).
async fn add_stored_credential(test: &TestServer, id: Id, credential: Credential) {
    use registry::{schema::prelude::Object, types::id::ObjectId};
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
    user.credentials.push(credential);
    let new: Object = Account::User(user).into();
    test.server
        .registry()
        .write(store::registry::write::RegistryWrite::update(
            id, &new, &old,
        ))
        .await
        .unwrap();
}

pub async fn validate_password(username: &str, password: &str, is_valid: bool) {
    validate_password_with_ip(username, password, "127.0.0.1", is_valid).await;
}

pub async fn validate_password_with_ip(
    username: &str,
    password: &str,
    remote_ip: &str,
    is_valid: bool,
) {
    let response = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
        .get("https://127.0.0.1:8899/.well-known/jmap")
        .basic_auth(username, Some(password))
        .header("X-Forwarded-For", remote_ip)
        .send()
        .await
        .unwrap();

    let status = response.status();
    if status.is_success() != is_valid {
        let text = response
            .text()
            .await
            .unwrap_or_else(|_| "Unknown error".to_string());

        panic!(
            "Expected password to be {}. Server responded with status {}: {}",
            if is_valid { "valid" } else { "invalid" },
            status,
            text
        );
    }
}

pub async fn validate_token_with_ip(token: &str, remote_ip: &str, is_valid: bool) {
    let response = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
        .get("https://127.0.0.1:8899/.well-known/jmap")
        .bearer_auth(token)
        .header("X-Forwarded-For", remote_ip)
        .send()
        .await
        .unwrap();

    let status = response.status();
    if status.is_success() != is_valid {
        let text = response
            .text()
            .await
            .unwrap_or_else(|_| "Unknown error".to_string());

        panic!(
            "Expected token to be {}. Server responded with status {}: {}",
            if is_valid { "valid" } else { "invalid" },
            status,
            text
        );
    }
}
