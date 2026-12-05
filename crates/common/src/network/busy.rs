/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail: what a client is told when a listener is full (its
//! `maxConnections`, 8192 by default, across all addresses). The
//! connection used to be closed with no word, which a mail program shows
//! as a broken connection and a sending server counts as a network fault.
//! Each protocol's own temporary refusal is written first, so the client
//! retries later as its standard says.
//!
//! Only on a listener whose protocol starts in plain text (SMTP and
//! submission with STARTTLS, IMAP, POP3 and ManageSieve before STARTTLS,
//! plain HTTP). On an implicit TLS listener the answer would need a TLS
//! handshake first, which is exactly the work a full server should not
//! take on, so that connection is still closed.

use super::SessionStream;
use crate::config::server::ServerProtocol;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// How long the refusal may take to write; a client that doesn't read is
/// not waited for.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// The protocol's temporary "try again later" greeting.
pub fn busy_reply(protocol: ServerProtocol) -> &'static [u8] {
    match protocol {
        // RFC 5321, 3.8: 421 closes the channel; RFC 3463 4.3.2: the
        // system is not accepting network messages for now
        ServerProtocol::Smtp | ServerProtocol::Lmtp => {
            b"421 4.3.2 Too many connections, try again later.\r\n"
        }
        // RFC 9051, 7.1.5: BYE as the greeting refuses the connection
        ServerProtocol::Imap => b"* BYE [UNAVAILABLE] Too many connections, try again later.\r\n",
        // RFC 3206: SYS/TEMP, a temporary system problem
        ServerProtocol::Pop3 => b"-ERR [SYS/TEMP] Too many connections, try again later.\r\n",
        // RFC 5804, 1.3: TRYLATER, retry the connection later
        ServerProtocol::ManageSieve => {
            b"BYE (TRYLATER) \"Too many connections, try again later.\"\r\n"
        }
        // RFC 9110, 15.6.4: 503 with Retry-After
        ServerProtocol::Http => {
            b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        }
    }
}

/// Writes the refusal and closes the connection.
pub async fn refuse_busy<T: SessionStream>(mut stream: T, protocol: ServerProtocol) {
    let _ = tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(busy_reply(protocol)).await?;
        stream.shutdown().await
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each answer is one line of its protocol's temporary refusal.
    #[test]
    fn every_protocol_refuses_with_its_temporary_answer() {
        for (protocol, start) in [
            (ServerProtocol::Smtp, "421 4."),
            (ServerProtocol::Lmtp, "421 4."),
            (ServerProtocol::Imap, "* BYE "),
            (ServerProtocol::Pop3, "-ERR "),
            (ServerProtocol::ManageSieve, "BYE (TRYLATER) "),
            (ServerProtocol::Http, "HTTP/1.1 503 "),
        ] {
            let reply = std::str::from_utf8(busy_reply(protocol)).unwrap();
            assert!(reply.starts_with(start), "{protocol:?}: {reply}");
            assert!(reply.ends_with("\r\n"), "{protocol:?}: {reply}");
        }
        let http = std::str::from_utf8(busy_reply(ServerProtocol::Http)).unwrap();
        assert!(http.contains("\r\nRetry-After: "), "{http}");
    }
}
