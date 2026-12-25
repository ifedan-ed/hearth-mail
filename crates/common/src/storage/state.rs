/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified for Hearth Mail.
 */

use crate::{
    IPC_CHANNEL_BUFFER, Server,
    auth::AccessToken,
    ipc::{BroadcastEvent, PushEvent, PushNotification},
};
use tokio::sync::mpsc;
use trc::AddContext;
use types::type_state::DataType;
use utils::map::bitmap::Bitmap;

impl Server {
    /// Subscribes to the push events of the token's own account and its
    /// groups.
    ///
    /// Hearth Mail: the token may be older than the account's groups (an
    /// IMAP session keeps the one it signed in with), and a change of
    /// groups ends only the subscriptions that exist when it happens. So the
    /// account's groups are read again after the subscription is queued: a
    /// change that came before that read is seen here, and one that comes
    /// after it ends this subscription in the router, which takes events in
    /// order. When they differ, the subscription is made again with the
    /// groups as they are now. One cached token read per subscription, none
    /// per event.
    pub async fn subscribe_push_manager(
        &self,
        access_token: &AccessToken,
        types: Bitmap<DataType>,
    ) -> trc::Result<mpsc::Receiver<PushNotification>> {
        let mut account_ids: Vec<u32> = access_token.member_ids().collect();
        // Each further round needs the groups to change again in between
        for _ in 0..MAX_SUBSCRIBE_ROUNDS {
            let (tx, rx) = mpsc::channel::<PushNotification>(IPC_CHANNEL_BUFFER);
            self.inner
                .ipc
                .push_tx
                .send(PushEvent::Subscribe {
                    account_ids: account_ids.clone(),
                    types,
                    tx,
                })
                .await
                .map_err(|err| {
                    trc::EventType::Server(trc::ServerEvent::ThreadError)
                        .reason(err)
                        .caused_by(trc::location!())
                })?;

            let current = self
                .access_token(access_token.account_id())
                .await
                .caused_by(trc::location!())?;
            let current_ids: Vec<u32> = [current.account_id]
                .into_iter()
                .chain(current.member_of.iter().copied())
                .collect();
            if same_accounts(&account_ids, &current_ids) {
                return Ok(rx);
            }
            // The stale subscription goes with `rx`: the router drops a
            // subscriber whose receiver is gone at its next purge
            account_ids = current_ids;
        }
        Err(trc::EventType::Server(trc::ServerEvent::ThreadError)
            .reason("The account's groups kept changing while subscribing")
            .caused_by(trc::location!()))
    }

    /// Ends every push subscription `account_id` holds itself (JMAP event
    /// streams and WebSockets, IMAP IDLE, ActiveSync Ping) at once and its
    /// other open sessions (IMAP, POP3, ManageSieve) at their next command
    /// (`auth::session_ends`), on this node and, through `EndSessions`, on
    /// every other, and has its Web Push
    /// subscriptions loaded again (`PushServerUpdate`, every node). Each was
    /// set up with the accounts the person could reach then; an ended stream
    /// makes the client reconnect and subscribe with what it may reach now,
    /// and the reload does the same for Web Push.
    pub async fn end_push_sessions(&self, account_id: u32) {
        self.inner.data.session_ends.end(account_id);
        for event in [
            PushEvent::Revoke { account_id },
            PushEvent::PushServerUpdate {
                account_id,
                broadcast: true,
            },
        ] {
            if self.inner.ipc.push_tx.send(event).await.is_err() {
                trc::event!(
                    Server(trc::ServerEvent::ThreadError),
                    Details = "Error ending push subscriptions.",
                    CausedBy = trc::location!()
                );
            }
        }
        self.cluster_broadcast(BroadcastEvent::EndSessions(account_id))
            .await;
    }

    #[inline(always)]
    pub fn notify_task_queue(&self) {
        self.inner.ipc.task_tx.notify_one();
    }

    pub async fn broadcast_push_notification(&self, notification: PushNotification) -> bool {
        match self
            .inner
            .ipc
            .push_tx
            .clone()
            .send(PushEvent::Publish {
                notification,
                broadcast: true,
            })
            .await
        {
            Ok(_) => true,
            Err(_) => {
                trc::event!(
                    Server(trc::ServerEvent::ThreadError),
                    Details = "Error sending state change.",
                    CausedBy = trc::location!()
                );

                false
            }
        }
    }

    pub async fn cluster_broadcast(&self, event: BroadcastEvent) {
        if let Some(broadcast_tx) = &self.inner.ipc.broadcast_tx.clone()
            && broadcast_tx.send(event).await.is_err()
        {
            trc::event!(
                Server(trc::ServerEvent::ThreadError),
                Details = "Error sending broadcast event.",
                CausedBy = trc::location!()
            );
        }
    }
}

/// How many times a subscription is made again because the account's groups
/// changed while it was being made.
const MAX_SUBSCRIBE_ROUNDS: usize = 3;

/// Whether two lists name the same accounts, the first (the owner) included.
fn same_accounts(a: &[u32], b: &[u32]) -> bool {
    a.len() == b.len() && a.first() == b.first() && a.iter().all(|id| b.contains(id))
}

#[cfg(test)]
mod tests {
    use super::same_accounts;

    #[test]
    fn same_accounts_ignores_group_order_only() {
        assert!(same_accounts(&[1, 2, 3], &[1, 3, 2]));
        assert!(!same_accounts(&[1, 2], &[1]));
        assert!(!same_accounts(&[1, 2], &[1, 3]));
        assert!(!same_accounts(&[2, 1], &[1, 2]));
    }
}
