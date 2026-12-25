/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail: a client that sends commands and never reads the answers is
//! dropped once an answer has stood still for the session's read timeout,
//! before signing in too, on IMAP, POP3 and ManageSieve.

use crate::utils::server::TestServer;
use registry::schema::{prelude::Property, structs::Imap};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{
        TcpSocket,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
};

/// The sign-in timeout, which is also how long an answer to a client that
/// hasn't signed in may stand still.
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the server may take to fill the socket's buffers and then drop
/// the client: the sign-in timeout, and time to fill them in a
/// debug build.
const DROPPED_WITHIN: Duration = Duration::from_secs(60);

pub async fn test(test: &TestServer) {
    println!("Running write stall tests...");

    let admin = test.account("admin@example.com");
    admin
        .registry_update_setting(
            Imap {
                timeout_anonymous: SIGN_IN_TIMEOUT.into(),
                ..Default::default()
            },
            &[Property::TimeoutAnonymous],
        )
        .await;
    admin.reload_settings().await;

    for (protocol, port, command, is_answer) in [
        (
            "IMAP",
            9991,
            "a CAPABILITY\r\n",
            (|line: &str| line.starts_with("a OK")) as fn(&str) -> bool,
        ),
        ("POP3", 4111, "CAPA\r\n", |line: &str| line == "."),
        ("ManageSieve", 4191, "CAPABILITY\r\n", |line: &str| {
            line.starts_with("OK")
        }),
    ] {
        // Commands whose answers are three times what the server's socket may
        // hold, whatever this machine is tuned to: fewer would all fit, and
        // the server would have nothing left to wait for
        let answer = answer_size(port, command, is_answer).await;
        let commands = 3 * largest_send_buffer() / answer + 1;

        // Send every command and read nothing
        let (rx, mut tx) = connect(port).await;
        let mut writer = Some(tokio::spawn(async move {
            tx.write_all(command.repeat(commands).as_bytes())
                .await
                .map(|_| tx)
        }));
        let mut tx = None;

        // The server ends the session with commands still unread, which
        // resets the connection. Nothing is read to find out: reading would
        // let the server go on
        let started = Instant::now();
        loop {
            if let Some(done) = writer.take_if(|writer| writer.is_finished()) {
                match done.await.unwrap() {
                    Ok(open) => tx = Some(open),
                    Err(_) => break,
                }
            }
            if rx.as_ref().take_error().unwrap().is_some() {
                break;
            }
            assert!(
                started.elapsed() < DROPPED_WITHIN,
                "{protocol}: the session still waits for a client that reads nothing, \
                 {commands} commands of {answer} bytes an answer"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            started.elapsed() >= SIGN_IN_TIMEOUT,
            "{protocol}: ended after {:?}, before an answer could have stood still that long",
            started.elapsed()
        );
        println!(
            "{protocol}: dropped after {:?} ({commands} commands, {answer} bytes an answer)",
            started.elapsed()
        );
        drop(tx);
    }

    admin
        .registry_update_setting(Imap::default(), &[Property::TimeoutAnonymous])
        .await;
    admin.reload_settings().await;
}

/// Connects with a small receive buffer, so what isn't read stays with the
/// server.
async fn connect(port: u16) -> (OwnedReadHalf, OwnedWriteHalf) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket
        .connect(format!("127.0.0.1:{port}").parse().unwrap())
        .await
        .unwrap()
        .into_split()
}

/// The bytes one answer to `command` takes.
async fn answer_size(port: u16, command: &str, is_answer: fn(&str) -> bool) -> usize {
    let (rx, mut tx) = connect(port).await;
    let mut lines = BufReader::new(rx).lines();
    // The first answer comes after the greeting, which may look like one
    tx.write_all(command.repeat(3).as_bytes()).await.unwrap();
    let mut sizes = Vec::new();
    let mut size = 0;
    while sizes.len() < 3 {
        let line = lines.next_line().await.unwrap().expect("no answer");
        size += line.len() + 2;
        if is_answer(&line) {
            sizes.push(std::mem::take(&mut size));
        }
    }
    sizes[2]
}

/// The most a TCP socket's send buffer may grow to here.
fn largest_send_buffer() -> usize {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_wmem")
        .ok()
        .and_then(|sizes| sizes.split_whitespace().last()?.parse().ok())
        .unwrap_or(4 * 1024 * 1024)
}
