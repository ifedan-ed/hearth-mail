/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A server that stops while another mail server has a message but hasn't
//! answered yet waits for the answer, and notes it. The process used to end
//! after a second, and the next start sent the message again. And once it is
//! stopping it hands nothing more over: the message waits in the queue.

use crate::{
    smtp::session::TestSession,
    utils::{dns::DnsCache, server::TestServerBuilder},
};
use common::{BuildServer, ipc::QueueEvent};
use mail_auth::{DnssecStatus, MX};
use smtp::queue::manager::Queue;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

/// How long the other server takes to answer a message: longer than the
/// second a stop used to take.
const SLOW_ANSWER: Duration = Duration::from_secs(4);

/// A mail server that answers every message late. Counts the messages it
/// has been sent, and those it has answered.
async fn slow_mail_server(received: Arc<AtomicUsize>, answered: Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:9925").await.unwrap();
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let (received, answered) = (received.clone(), answered.clone());
        tokio::spawn(async move {
            let (rx, mut tx) = stream.into_split();
            let mut lines = BufReader::new(rx).lines();
            let mut in_message = false;
            tx.write_all(b"220 mx.foobar.org ESMTP\r\n").await.unwrap();
            while let Ok(Some(line)) = lines.next_line().await {
                let reply: &[u8] = if in_message {
                    if line != "." {
                        continue;
                    }
                    in_message = false;
                    received.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(SLOW_ANSWER).await;
                    answered.fetch_add(1, Ordering::SeqCst);
                    b"250 2.0.0 Taken\r\n"
                } else if line == "DATA" {
                    in_message = true;
                    b"354 Go ahead\r\n"
                } else if line == "QUIT" {
                    b"221 2.0.0 Bye\r\n"
                } else {
                    b"250 mx.foobar.org\r\n"
                };
                if tx.write_all(reply).await.is_err() {
                    break;
                }
            }
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_stop_waits_for_a_message_being_handed_over() {
    let received = Arc::new(AtomicUsize::new(0));
    let answered = Arc::new(AtomicUsize::new(0));
    let mail_server = tokio::spawn(slow_mail_server(received.clone(), answered.clone()));

    let mut local = TestServerBuilder::new("smtp_stop_queue_local")
        .await
        .with_http_listener(19092)
        .await
        .disable_services()
        // The queue below is the only one: the server's own, which is not
        // stopping, would take the second message
        .capture_queue()
        .build()
        .await;
    let admin = local.account("admin");
    admin.mta_allow_relaying().await;
    admin.mta_disable_spam_filter().await;
    admin.mta_no_auth().await;
    admin.reload_settings().await;
    local.reload_core();

    let (inner, rxs) = local.inner_with_rxs().await;
    let server = inner.build_server();
    server.mx_add(
        "foobar.org",
        vec![MX {
            exchanges: vec!["mx.foobar.org".into()].into_boxed_slice(),
            preference: 10,
        }],
        DnssecStatus::Secure,
        Instant::now() + Duration::from_secs(100),
    );
    server.ipv4_add(
        "mx.foobar.org",
        vec!["127.0.0.1".parse().unwrap()],
        Instant::now() + Duration::from_secs(100),
    );
    let queue_tx = inner.ipc.queue_tx.clone();
    let queue_inner = inner.clone();
    tokio::spawn(async move {
        Queue::new(queue_inner, rxs.queue_rx.unwrap()).start().await;
    });

    let mut session = local.new_mta_session();
    session.data.remote_ip_str = "10.0.0.1".into();
    session.eval_session_params().await;
    session.ehlo("mx.test.org").await;
    session
        .send_message("john@test.org", &["bill@foobar.org"], "test:no_dkim", "250")
        .await;
    queue_tx.send(QueueEvent::Refresh).await.unwrap();

    // The other server has the message, and hasn't said so yet
    let started = Instant::now();
    while received.load(Ordering::SeqCst) == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the message was not sent"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(answered.load(Ordering::SeqCst), 0);
    assert_eq!(local.read_queued_messages().await.len(), 1);

    // The stop waits until the queue knows
    assert_eq!(inner.data.outgoing.finish(Duration::from_secs(20)).await, 0);
    assert_eq!(answered.load(Ordering::SeqCst), 1);
    assert_eq!(
        local.read_queued_messages().await,
        vec![],
        "a delivered message is still queued: the next start sends it again"
    );

    // From here nothing is handed over: a message stays queued as it was
    session
        .send_message("john@test.org", &["jane@foobar.org"], "test:no_dkim", "250")
        .await;
    queue_tx.send(QueueEvent::Refresh).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(received.load(Ordering::SeqCst), 1);
    let queued = local.read_queued_messages().await;
    assert_eq!(queued.len(), 1);
    assert_eq!(
        queued[0].message.recipients[0].status,
        smtp::queue::Status::Scheduled
    );
    mail_server.abort();
}
