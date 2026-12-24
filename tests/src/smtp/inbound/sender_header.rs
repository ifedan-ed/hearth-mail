/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

//! The From header of a signed-in sender's message: its own addresses and
//! those of other mail services, never somebody else's on this server.

use crate::{smtp::session::TestSession, utils::server::TestServerBuilder};
use registry::{
    schema::structs::{Expression, MtaStageAuth},
    types::list::List,
};

#[tokio::test]
async fn from_header_is_the_senders() {
    let mut test = TestServerBuilder::new("smtp_from_header_test")
        .await
        .with_http_listener(19099)
        .await
        .disable_services()
        .build()
        .await;

    let admin = test.account("admin");
    for (name, secret, aliases) in [
        (
            "john@foobar.org",
            "12345 + extra safety",
            &["johnny@foobar.org"][..],
        ),
        ("jane@foobar.org", "abcde + extra safety", &[]),
    ] {
        admin
            .create_user_account(name, secret, "Test", aliases, vec![])
            .await;
    }
    let expression = |value: &str| Expression {
        match_: List::default(),
        else_: value.into(),
    };
    admin
        .registry_create_object(MtaStageAuth {
            must_match_sender: expression("true"),
            require: expression("false"),
            sasl_mechanisms: expression("[plain, login]"),
            wait_on_fail: expression("100ms"),
            ..Default::default()
        })
        .await;
    admin.reload_settings().await;
    test.reload_core();

    let mut session = test.new_mta_session();
    session.data.remote_ip_str = "10.0.0.1".into();
    session.eval_session_params().await;
    session.stream.tls = true;
    session.ehlo("mx.foobar.org").await;
    session
        .auth_plain("john@foobar.org", "12345 + extra safety", "235")
        .await;

    for (from, code) in [
        ("john@foobar.org", "250"),
        ("\"Jane\" <JOHN@foobar.org>", "250"),
        // An alias, his own address with a tag, an address elsewhere
        ("johnny@foobar.org", "250"),
        ("john+lists@foobar.org", "250"),
        ("john@another.example", "250"),
        // A colleague's, alone or beside his own; an address nobody has
        ("jane@foobar.org", "550 5.7.1"),
        ("john@foobar.org, Jane <Jane@FooBar.org>", "550 5.7.1"),
        ("jane+lists@foobar.org", "550 5.7.1"),
        ("director@foobar.org", "550 5.7.1"),
    ] {
        session
            .send_message(
                "john@foobar.org",
                &["jane@foobar.org"],
                &format!("From: {from}\r\nTo: jane@foobar.org\r\nSubject: Hello\r\n\r\nHello"),
                code,
            )
            .await;
        session.rset().await;
    }
}
