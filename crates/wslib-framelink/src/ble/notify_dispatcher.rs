//! A peripheral's one notification stream, routed to a channel per
//! characteristic. The caller subscribes to each characteristic itself.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use btleplug::api::{Peripheral as _, ValueNotification};
use btleplug::platform::Peripheral;
use futures_util::{Stream, StreamExt};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinHandle;
use uuid::Uuid;

const SUBSCRIBER_CHANNEL_DEPTH: usize = 16;

/// `None` once the stream has ended, which closes every subscriber's channel.
type Routes = Arc<Mutex<Option<HashMap<Uuid, mpsc::Sender<Vec<u8>>>>>>;

pub(crate) struct NotifyDispatcher {
    routes: Routes,
    handle: JoinHandle<()>,
}

impl NotifyDispatcher {
    /// Adds to `dropped` each notification a subscriber had no room for.
    pub(crate) async fn start(
        peripheral: &Peripheral,
        dropped: Arc<AtomicU64>,
    ) -> Result<Self, btleplug::Error> {
        let stream = peripheral.notifications().await?;
        Ok(Self::from_stream(stream, dropped))
    }

    fn from_stream<S>(mut stream: S, dropped: Arc<AtomicU64>) -> Self
    where
        S: Stream<Item = ValueNotification> + Send + Unpin + 'static,
    {
        let routes: Routes = Arc::new(Mutex::new(Some(HashMap::new())));
        let routes_task = routes.clone();
        let handle = tokio::spawn(async move {
            while let Some(ValueNotification { uuid, value, .. }) = stream.next().await {
                let routes = routes_task.lock().expect("routes lock");
                if let Some(tx) = routes.as_ref().and_then(|routes| routes.get(&uuid))
                    && let Err(TrySendError::Full(_)) = tx.try_send(value)
                {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            *routes_task.lock().expect("routes lock") = None;
        });
        Self { routes, handle }
    }

    /// The characteristic's notifications, ending when the peripheral's do.
    pub(crate) fn subscribe(&self, uuid: Uuid) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel(SUBSCRIBER_CHANNEL_DEPTH);
        if let Some(routes) = &mut *self.routes.lock().expect("routes lock") {
            routes.insert(uuid, tx);
        }
        rx
    }
}

impl Drop for NotifyDispatcher {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::uuid;

    const UUID_A: Uuid = uuid!("00000000-0000-0000-0000-00000000000a");
    const UUID_B: Uuid = uuid!("00000000-0000-0000-0000-00000000000b");

    struct Rig {
        dispatcher: NotifyDispatcher,
        dropped: Arc<AtomicU64>,
        source: mpsc::Sender<ValueNotification>,
    }

    impl Rig {
        fn new() -> Self {
            let (source, rx) = mpsc::channel(8);
            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|n| (n, rx))
            });
            let dropped = Arc::<AtomicU64>::default();
            Self {
                dispatcher: NotifyDispatcher::from_stream(Box::pin(stream), Arc::clone(&dropped)),
                dropped,
                source,
            }
        }

        async fn notify(&self, uuid: Uuid, value: u8) {
            let notification = ValueNotification {
                uuid,
                service_uuid: Uuid::nil(),
                value: vec![value],
            };
            self.source.send(notification).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_notification_reaches_its_own_characteristics_subscriber_alone() {
        let rig = Rig::new();
        let mut sub = rig.dispatcher.subscribe(UUID_A);

        rig.notify(UUID_B, 9).await;
        rig.notify(UUID_A, 1).await;

        assert_eq!(sub.recv().await, Some(vec![1]));
        assert_eq!(rig.dropped.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_full_subscriber_still_learns_that_the_stream_ended_and_its_losses_are_counted() {
        let rig = Rig::new();
        let mut sub = rig.dispatcher.subscribe(UUID_A);
        for value in 0..SUBSCRIBER_CHANNEL_DEPTH as u8 + 2 {
            rig.notify(UUID_A, value).await;
        }
        let Rig {
            dispatcher,
            dropped,
            source,
        } = rig;
        drop(source);
        // Read only once the stream has ended, so that the channel is full.
        while dispatcher.routes.lock().unwrap().is_some() {
            tokio::task::yield_now().await;
        }

        for value in 0..SUBSCRIBER_CHANNEL_DEPTH as u8 {
            assert_eq!(sub.recv().await, Some(vec![value]));
        }
        assert_eq!(sub.recv().await, None);
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn a_subscription_after_the_stream_ended_ends_at_once() {
        let rig = Rig::new();
        let mut before = rig.dispatcher.subscribe(UUID_A);
        drop(rig.source);
        assert_eq!(before.recv().await, None);

        assert_eq!(rig.dispatcher.subscribe(UUID_B).recv().await, None);
    }
}
