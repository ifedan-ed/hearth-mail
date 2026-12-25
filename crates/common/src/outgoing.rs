/*
 * SPDX-FileCopyrightText: 2026 Hearth Mail
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Deliveries and a server that stops.
//!
//! Between handing a message over (to another mail server or to a mailbox)
//! and noting in the queue that it is gone, a delivery must not be cut off:
//! the next start would find the message still queued and send it again.
//! The process used to end one second after it was told to stop, whatever
//! was going on, so a mail server that takes longer to answer got the
//! message twice. A delivery now says when it hands a message over
//! ([`Handover::begin`]), and the stop waits for those
//! ([`Outgoing::finish`]). One that hasn't got that far is not waited for:
//! it hands nothing over any more, and its message stays queued.

use crate::Inner;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;

/// How long a stop waits for handovers. Under the 30 seconds the examples
/// in deploy/ give the server before it is killed.
pub const FINISH_LIMIT: Duration = Duration::from_secs(25);

/// How often the stop looks whether the last handover is noted.
const FINISH_CHECK: Duration = Duration::from_millis(50);

/// The handovers under way on this node, and whether it is stopping.
pub struct Outgoing {
    handovers: AtomicUsize,
    stopping: watch::Sender<bool>,
}

impl Default for Outgoing {
    fn default() -> Self {
        Self {
            handovers: AtomicUsize::new(0),
            stopping: watch::Sender::new(false),
        }
    }
}

impl Outgoing {
    pub fn is_stopping(&self) -> bool {
        *self.stopping.borrow()
    }

    /// Lets no further handover begin and waits for those under way, up to
    /// `limit`. Returns how many are still not done.
    pub async fn finish(&self, limit: Duration) -> usize {
        self.stopping.send_replace(true);
        let _ = tokio::time::timeout(limit, async {
            while self.handovers.load(Ordering::SeqCst) > 0 {
                tokio::time::sleep(FINISH_CHECK).await;
            }
        })
        .await;
        self.handovers.load(Ordering::SeqCst)
    }
}

/// One delivery's part in it: from its first handover until it is dropped,
/// which must be after the queue has the result, a stop waits for it.
pub struct Handover {
    inner: Arc<Inner>,
    has_begun: AtomicBool,
}

impl Handover {
    pub fn new(inner: Arc<Inner>) -> Self {
        Self {
            inner,
            has_begun: AtomicBool::new(false),
        }
    }

    /// Asked before a message is handed over. False when the server is
    /// stopping: then it must not be.
    pub fn begin(&self) -> bool {
        // Counted before looking, and `finish` looks at the count after
        // saying stop: one of the two always sees the other
        if !self.has_begun.swap(true, Ordering::SeqCst) {
            self.inner
                .data
                .outgoing
                .handovers
                .fetch_add(1, Ordering::SeqCst);
        }
        !self.inner.data.outgoing.is_stopping()
    }

    /// Runs `work`, or gives up on it (`None`) once the server is stopping:
    /// for a wait that may be long and hands nothing over.
    pub async fn unless_stopping<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        let mut stopping = self.inner.data.outgoing.stopping.subscribe();
        tokio::select! {
            biased;
            _ = stopping.wait_for(|stopping| *stopping) => None,
            result = work => Some(result),
        }
    }
}

impl Drop for Handover {
    fn drop(&mut self) {
        if *self.has_begun.get_mut() {
            self.inner
                .data
                .outgoing
                .handovers
                .fetch_sub(1, Ordering::SeqCst);
        }
    }
}
