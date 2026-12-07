/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Who signs the admin console in (README, "The admin console's
//! sign-in"), against a throwaway server.
//!
//! `own` (nothing set): the console's password sign-in works, its token
//! comes with a refresh token, and an assertion is ignored.
//!
//! `hearth`: the console's authorization request goes to Hearth; a good
//! assertion is a code and then a token for the admin account it names,
//! once, with no refresh token; every bad one is a 403; the console's own
//! password sign-in is refused and a refresh token from before renews
//! nothing; other clients are untouched. When the settings stop reading
//! (the key file gone), the console's sign-in is closed, not handed back
//! to the password page.
//!
//! The assertions are signed here as Hearth signs them (EdDSA, the same
//! claims); Hearth's own repository proves it signs them so
//! (internal/mailconsole) and, with a build of this server, end to end
//! (TestMailConsoleRealServer, web/e2e/mail-console.spec.ts).

use crate::utils::{
    http::HttpRequest,
    server::{TestServer, TestServerBuilder},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::ipc::RegistryChange;
use registry::schema::prelude::ObjectType;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};

pub(crate) const ISSUER: &str = "https://hearth.example.org";
const CONSOLE: &str = "https://console.example.org";
const CALLBACK: &str = "https://console.example.org/oauth/callback";
const APP_REDIRECT: &str = "com.example.app:/cb";
const ADMIN: &str = "admin@example.com";
const ADMIN_SECRET: &str = "these_pretzels_are_making_me_thirsty";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// A signing key as Hearth holds one.
pub(crate) struct Signer(Ed25519KeyPair);

impl Signer {
    pub(crate) fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Signer(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap())
    }

    /// The public key as `openssl pkey -pubout` writes it.
    pub(crate) fn public_pem(&self) -> String {
        let mut der = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        der.extend_from_slice(self.0.public_key().as_ref());
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
    }

    /// A compact JWS (EdDSA) of the claims.
    pub(crate) fn sign(&self, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self.0.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Claims as Hearth makes them, each test changing what it needs.
pub(crate) fn claims(jti: &str) -> Value {
    let now = now();
    json!({
        "iss": ISSUER, "aud": [CONSOLE], "sub": "7", "name": "ada", "acct": ADMIN,
        "jti": jti, "iat": now, "exp": now + 60, "pkce": PKCE_CHALLENGE
    })
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// What `GET /login` answered: the status and where it sends the browser.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) location: String,
}

pub(crate) async fn authorize(client_id: &str, redirect: &str, extra: &[(&str, &str)]) -> Answer {
    let mut query = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("state", "st-1"),
        ("prompt", "login"),
    ];
    query.extend_from_slice(extra);
    let url = reqwest::Url::parse_with_params("https://127.0.0.1:8899/login", &query).unwrap();
    let response = http().get(url).send().await.unwrap();
    Answer {
        status: response.status().as_u16(),
        location: response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string(),
    }
}

/// The login page's own sign-in with a password.
async fn password_sign_in(client_id: &str, redirect: &str) -> Value {
    HttpRequest::new()
        .post::<Value>(
            "/api/auth",
            &json!({
                "type": "authCode", "accountName": ADMIN, "accountSecret": ADMIN_SECRET,
                "clientId": client_id, "redirectUri": redirect,
                "codeChallenge": PKCE_CHALLENGE, "codeChallengeMethod": "S256"
            }),
        )
        .await
        .unwrap()
}

/// Exchanges a code as the console does: the token endpoint's answer.
pub(crate) async fn exchange(client_id: &str, code: &str) -> Value {
    http()
        .post("https://127.0.0.1:8899/auth/token")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", client_id),
            ("redirect_uri", CALLBACK),
            ("code_verifier", PKCE_VERIFIER),
        ])
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()
}

/// The account an access token is for.
async fn account_of(token: &Value) -> String {
    let access = token["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no token: {token}"));
    let session = http()
        .get("https://127.0.0.1:8899/jmap/session")
        .bearer_auth(access)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    session["username"].as_str().unwrap_or_default().to_string()
}

/// Renews with a refresh token as the console does: the status and answer.
async fn refresh(client_id: &str, refresh_token: &str) -> (u16, Value) {
    let response = http()
        .post("https://127.0.0.1:8899/auth/token")
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ])
        .send()
        .await
        .unwrap();
    (
        response.status().as_u16(),
        response.json::<Value>().await.unwrap(),
    )
}

/// Sets (or, with None, removes) the settings and builds the running
/// settings again, as a restart with them would.
pub(crate) async fn settings(test: &TestServer, values: &[(&str, Option<&str>)]) {
    for (name, value) in values {
        // SAFETY: the integration suite runs one test at a time
        // (--test-threads=1), and only this test reads these
        unsafe {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
    let result = Box::pin(
        test.server
            .reload_registry(RegistryChange::Reload(ObjectType::OidcProvider)),
    )
    .await
    .unwrap();
    assert!(result.replaced_core, "{:?}", result.errors);
}

pub(crate) const MODE: &str = "HEARTH_MAIL_CONSOLE_SIGNIN";
pub(crate) const ADMIN_URL: &str = "HEARTH_MAIL_ADMIN_URL";
pub(crate) const HEARTH_URL: &str = "HEARTH_MAIL_CONSOLE_HEARTH_URL";
pub(crate) const KEY_FILE: &str = "HEARTH_MAIL_CONSOLE_HEARTH_KEY_FILE";
/// The console's client as the server registers it for its address.
const CONSOLE_CLIENT: &str = "hearth-mail-admin";

#[tokio::test(flavor = "multi_thread")]
pub async fn console_signin_tests() {
    let mut test = TestServerBuilder::new("console_signin_tests")
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    let admin = test.create_admin_account(ADMIN).await;
    test.insert_account(admin);
    test.account(ADMIN)
        .create_user_account(
            "plain@example.com",
            "plain-secret-4410",
            "Plain",
            &[],
            vec![],
        )
        .await;

    // The console's client, registered for its address as a start with
    // HEARTH_MAIL_ADMIN_URL registers it (hearth-mail:FrontEnds does the same while
    // the server runs), and a phone app's
    let set = test
        .account(ADMIN)
        .jmap_request(
            &["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"],
            json!([["hearth-mail:FrontEnds/set", {
                "accountId": test.account(ADMIN).id_string(),
                "update": {"singleton": {"adminUrl": CONSOLE}}
            }, "0"]]),
        )
        .await;
    assert!(
        set.0.pointer("/methodResponses/0/1/updated").is_some(),
        "{}",
        set.0
    );
    let console = CONSOLE_CLIENT;
    let app = {
        let client = HttpRequest::with_credentials(8899, ADMIN, ADMIN_SECRET)
            .post::<Value>("/auth/register", &json!({"redirect_uris": [APP_REDIRECT]}))
            .await
            .unwrap();
        client["client_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{client}"))
            .to_string()
    };

    let hearth = Signer::new();
    let key_file = format!("{}/hearth-console.pub", test.tmp_dir());
    std::fs::write(&key_file, hearth.public_pem()).unwrap();

    // Own: the console's password sign-in works and its token renews, and
    // an assertion, even a good one, is ignored (the login page)
    println!("Running the console's own sign-in...");
    let response = password_sign_in(console, CALLBACK).await;
    assert_eq!(response["type"], "authenticated", "{response}");
    let own_token = exchange(console, response["client_code"].as_str().unwrap()).await;
    assert_eq!(account_of(&own_token).await, ADMIN);
    let own_refresh = own_token["refresh_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no refresh token: {own_token}"))
        .to_string();
    let (status, renewed) = refresh(console, &own_refresh).await;
    assert_eq!(status, 200, "{renewed}");
    let good = hearth.sign(&claims("standalone-0000000001"));
    let answer = authorize(console, CALLBACK, &[("hearth_assertion", &good)]).await;
    assert_eq!((answer.status, answer.location.as_str()), (200, ""));

    // Hearth
    println!("Running the console's sign-in through Hearth...");
    settings(
        &test,
        &[
            (MODE, Some("hearth")),
            (ADMIN_URL, Some(CONSOLE)),
            (HEARTH_URL, Some(ISSUER)),
            (KEY_FILE, Some(&key_file)),
        ],
    )
    .await;

    // No assertion: to Hearth, with the request
    let answer = authorize(console, CALLBACK, &[]).await;
    assert_eq!(answer.status, 302);
    assert!(
        answer
            .location
            .starts_with(&format!("{ISSUER}/api/v1/admin/mail-console/sign-in?")),
        "{}",
        answer.location
    );
    for part in [
        "client_id=hearth-mail-admin",
        "code_challenge=E9Melhoa",
        "state=st-1",
        "redirect_uri=https%3A%2F%2Fconsole",
    ] {
        assert!(
            answer.location.contains(part),
            "{part}: {}",
            answer.location
        );
    }
    // Never both: the console's password sign-in is refused, no parameter
    // brings the password page back, and the refresh token from before
    // renews nothing
    let response = password_sign_in(console, CALLBACK).await;
    assert_eq!(response["type"], "failure", "{response}");
    assert_eq!(
        authorize(console, CALLBACK, &[("login", "password")])
            .await
            .status,
        302
    );
    let (status, answer) = refresh(console, &own_refresh).await;
    assert_eq!(
        (status, answer["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    // Other clients are not the console's business
    assert_eq!(authorize(&app, APP_REDIRECT, &[]).await.status, 200);
    let response = password_sign_in(&app, APP_REDIRECT).await;
    assert_eq!(response["type"], "authenticated", "{response}");

    // A good assertion: a code for the admin account, then a token with
    // no refresh token
    let good = hearth.sign(&claims("accepted-000000000001"));
    let answer = authorize(console, CALLBACK, &[("hearth_assertion", &good)]).await;
    assert_eq!(answer.status, 302, "{}", answer.location);
    let back = reqwest::Url::parse(&answer.location).unwrap();
    assert_eq!(
        format!(
            "{}://{}{}",
            back.scheme(),
            back.host_str().unwrap(),
            back.path()
        ),
        CALLBACK
    );
    let pairs: std::collections::HashMap<_, _> = back.query_pairs().into_owned().collect();
    assert_eq!(pairs.get("state").map(String::as_str), Some("st-1"));
    assert!(pairs.contains_key("iss"), "{}", answer.location);
    let token = exchange(console, &pairs["code"]).await;
    assert_eq!(account_of(&token).await, ADMIN);
    assert!(
        token.get("refresh_token").is_none_or(Value::is_null),
        "{token}"
    );

    // Once only
    let answer = authorize(console, CALLBACK, &[("hearth_assertion", &good)]).await;
    assert_eq!(
        (answer.status, answer.location.as_str()),
        (403, ""),
        "replayed"
    );

    // Everything else is refused, plainly: never the login page
    let other = Signer::new();
    let now = now();
    let refused: Vec<(&str, String)> = vec![
        ("expired", hearth.sign(&json!({
            "iss": ISSUER, "aud": [CONSOLE], "sub": "7", "name": "ada", "acct": ADMIN,
            "jti": "expired-0000000000001", "iat": now - 120, "exp": now - 60, "pkce": PKCE_CHALLENGE
        }))),
        ("wrong audience", hearth.sign(&with(claims("audience-00000000001"), "aud", json!(["https://mail.example.org"])))),
        ("wrong issuer", hearth.sign(&with(claims("issuer-0000000000001"), "iss", json!("https://evil.example")))),
        ("bad signature", other.sign(&claims("signature-0000000001"))),
        ("another request", hearth.sign(&with(claims("request-000000000001"), "pkce", json!("x".repeat(43))))),
        ("a plain account", hearth.sign(&with(claims("plain-00000000000001"), "acct", json!("plain@example.com")))),
        ("no such account", hearth.sign(&with(claims("nobody-0000000000001"), "acct", json!("nobody@example.com")))),
        ("too long a life", hearth.sign(&with(claims("lifetime-00000000001"), "exp", json!(now + 3600)))),
        ("garbage", "a.b.c".to_string()),
    ];
    for (name, assertion) in &refused {
        let answer = authorize(console, CALLBACK, &[("hearth_assertion", assertion)]).await;
        assert_eq!(
            (answer.status, answer.location.as_str()),
            (403, ""),
            "{name}"
        );
    }
    // An assertion on another client's request is ignored
    let answer = authorize(
        &app,
        APP_REDIRECT,
        &[(
            "hearth_assertion",
            &hearth.sign(&claims("app-0000000000000001")),
        )],
    )
    .await;
    assert_eq!((answer.status, answer.location.as_str()), (200, ""));

    // The settings stop reading (the key file gone): closed for the
    // console, not the password page; other clients as before
    println!("Running the console's sign-in closed...");
    std::fs::remove_file(&key_file).unwrap();
    settings(&test, &[]).await;
    let good = hearth.sign(&claims("closed-00000000000001"));
    for extra in [vec![], vec![("hearth_assertion", good.as_str())]] {
        let answer = authorize(console, CALLBACK, &extra).await;
        assert_eq!((answer.status, answer.location.as_str()), (403, ""));
    }
    let response = password_sign_in(console, CALLBACK).await;
    assert_eq!(response["type"], "failure", "{response}");
    assert_eq!(authorize(&app, APP_REDIRECT, &[]).await.status, 200);

    // Back to own for whatever runs next in this process
    settings(
        &test,
        &[MODE, ADMIN_URL, HEARTH_URL, KEY_FILE].map(|name| (name, None)),
    )
    .await;
    let response = password_sign_in(console, CALLBACK).await;
    assert_eq!(response["type"], "authenticated", "{response}");

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

pub(crate) fn with(mut claims: Value, name: &str, value: Value) -> Value {
    claims[name] = value;
    claims
}
