/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The channel to Hearth never goes through a proxy named in the
//! environment: its requests carry the channel's key (and people's
//! passwords when mail programs sign in through Hearth).
//!
//! A test binary of its own, because the proxy settings are environment
//! variables of the whole process: set here, they can't reach the
//! library's other tests.

use common::hearth::{HearthChannel, settings::HearthSettings};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const KEY: &str = "proxy-test-key-0123456789abcdef0123";

/// Listens and counts the connections it gets, answering each request
/// with `body`.
async fn listener(body: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let _ = socket.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    (addr, hits)
}

#[tokio::test]
async fn the_channel_ignores_proxies_from_the_environment() {
    let (hearth, hearth_hits) = listener(r#"{"known":["pat@example.net"]}"#).await;
    // A "proxy" that would answer "not known": a request that went
    // through it would be seen there and get the wrong answer
    let (proxy, proxy_hits) = listener(r#"{"known":[]}"#).await;
    // SAFETY: this binary's only test sets them, before any request
    unsafe {
        for name in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            std::env::set_var(name, &proxy);
        }
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");
    }
    let channel = HearthChannel::new(HearthSettings {
        base: hearth.parse().unwrap(),
        key: KEY.to_string(),
    })
    .unwrap();
    assert!(
        channel
            .is_known_contact(1, "erin@example.org", "pat@example.net")
            .await,
        "the answer must come from Hearth itself"
    );
    assert_eq!(hearth_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "nothing through the proxy"
    );
}
