use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use rumqttc::{
    AsyncClient, ConnectionError, EventLoop, Incoming, LastWill, MqttOptions, QoS, SubscribeFilter,
};
use serde_json::{Map, Value};
use wslib_backoff::Backoff;

use crate::model::OFFLINE;
use crate::{
    Availability, Bridge, Component, ConnectError, ConnectErrorKind, Device, Endpoint, Id, Kind,
    PublishError, PublishErrorKind, Resolve, State,
};

const KEEP_ALIVE: Duration = Duration::from_secs(30);
const MAX_PACKET: usize = 256 * 1024;
const DEFAULT_QUEUE: usize = 1024;

type Boxed<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Polled = (EventLoop, Result<rumqttc::Event, ConnectionError>);
type Resolved = Result<Endpoint, Box<dyn Error + Send + Sync>>;

/// What the session has to tell its consumer, one per [`Session::next`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// The broker accepted the connection. Nothing published before is assumed to be there:
    /// publish discovery, then availability, then state.
    Connected,
    /// An attempt failed or the connection was lost; the next attempt is `retry_in` away.
    Disconnected {
        error: ConnectError,
        retry_in: Duration,
    },
    /// Home Assistant commanded an entity. Nothing is published in answer.
    Command(Command),
}

/// A command for an entity, named by the ids its discovery was published under.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Command {
    pub device: Id,
    pub entity: Id,
    pub payload: Vec<u8>,
    /// Kept by the broker and delivered again at every connect, not sent by Home Assistant.
    pub retained: bool,
}

impl Command {
    /// `ON` is `true` and `OFF` is `false`.
    pub fn switch(&self) -> Option<bool> {
        match self.payload.as_slice() {
            b"ON" => Some(true),
            b"OFF" => Some(false),
            _ => None,
        }
    }
}

trait ErasedResolve: Send {
    fn resolve(&mut self) -> Boxed<Resolved>;
}

impl<R: Resolve> ErasedResolve for R {
    fn resolve(&mut self) -> Boxed<Resolved> {
        let resolving = Resolve::resolve(self);
        Box::pin(async move { resolving.await.map_err(Into::into) })
    }
}

enum Step {
    Waiting(Boxed<EventLoop>),
    Resolving(Boxed<(EventLoop, Resolved)>),
    Polling(Boxed<Polled>),
}

/// One connection to one broker, polled by the consumer's own task.
///
/// [`next`](Self::next) drives the connection, and reconnects with backoff after a failure,
/// asking the resolver again each time. Each publishing call queues its messages and refuses
/// while there is no connection.
pub struct Session {
    bridge: Bridge,
    client_id: String,
    resolver: Box<dyn ErasedResolve>,
    client: AsyncClient,
    step: Step,
    endpoint: Option<Endpoint>,
    connected: bool,
    commands: HashMap<String, (Id, Id)>,
    shared_state: HashSet<Id>,
    backoff: Backoff,
    #[cfg(feature = "tls")]
    tls: Option<TlsConfig>,
}

#[cfg(feature = "tls")]
type TlsConfig = std::sync::Arc<rustls::ClientConfig>;

/// A [`Session`] being configured.
pub struct SessionBuilder {
    bridge: Bridge,
    client_id: String,
    resolver: Box<dyn ErasedResolve>,
    queue: usize,
    backoff: Backoff,
    #[cfg(feature = "tls")]
    tls: Option<TlsConfig>,
}

impl SessionBuilder {
    /// How many messages may wait to be sent; 1024 by default, and at least 1.
    pub fn queue(mut self, capacity: usize) -> Self {
        self.queue = capacity.max(1);
        self
    }

    /// The wait between attempts; 1 s doubling to 30 s by default.
    pub fn backoff(mut self, backoff: Backoff) -> Self {
        self.backoff = backoff;
        self
    }

    /// The trust a TLS broker is verified with, read again at each handshake.
    #[cfg(feature = "tls")]
    pub fn tls(mut self, outbound: &std::sync::Arc<wslib_tls::Outbound>) -> Self {
        self.tls = Some(TlsConfig::new(outbound.client_config()));
        self
    }

    /// The session, which does nothing until it is first polled.
    pub fn build(self) -> Session {
        let (client, eventloop) =
            AsyncClient::new(MqttOptions::new(&self.client_id, "", 0), self.queue);
        Session {
            bridge: self.bridge,
            client_id: self.client_id,
            resolver: self.resolver,
            client,
            step: Step::Waiting(Box::pin(std::future::ready(eventloop))),
            endpoint: None,
            connected: false,
            commands: HashMap::new(),
            shared_state: HashSet::new(),
            backoff: self.backoff,
            #[cfg(feature = "tls")]
            tls: self.tls,
        }
    }
}

impl Session {
    /// `client_id` is what the broker knows the session by: MQTT 3.1.1 brokers need
    /// accept no more than 23 characters of `[0-9a-zA-Z]`.
    pub fn builder(
        bridge: Bridge,
        client_id: impl Into<String>,
        resolver: impl Resolve,
    ) -> SessionBuilder {
        SessionBuilder {
            bridge,
            client_id: client_id.into(),
            resolver: Box::new(resolver),
            queue: DEFAULT_QUEUE,
            backoff: Backoff::default(),
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// The next event. Cancel-safe: a connect, a lookup or a wait in progress carries on at
    /// the next call.
    pub async fn next(&mut self) -> Event {
        poll_fn(|cx| self.poll_next(cx)).await
    }

    pub fn is_connected(&self) -> bool {
        self.connected
    }

    /// The broker connected to, from its `Event::Connected` until the connection is lost.
    pub fn endpoint(&self) -> Option<&Endpoint> {
        self.endpoint.as_ref().filter(|_| self.connected)
    }

    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Event> {
        loop {
            match &mut self.step {
                Step::Waiting(waiting) => {
                    let eventloop = ready!(waiting.as_mut().poll(cx));
                    let resolving = self.resolver.resolve();
                    self.step =
                        Step::Resolving(Box::pin(async move { (eventloop, resolving.await) }));
                }
                Step::Resolving(resolving) => {
                    let (mut eventloop, resolved) = ready!(resolving.as_mut().poll(cx));
                    match resolved
                        .map_err(ConnectError::resolve)
                        .and_then(|endpoint| Ok((self.options(&endpoint)?, endpoint)))
                    {
                        Ok((options, endpoint)) => {
                            eventloop.mqtt_options = options;
                            self.endpoint = Some(endpoint);
                            self.step = polling(eventloop);
                        }
                        Err(error) => return Poll::Ready(self.retry(eventloop, error)),
                    }
                }
                Step::Polling(polled) => {
                    let (eventloop, outcome) = ready!(polled.as_mut().poll(cx));
                    match outcome {
                        Ok(event) => {
                            self.step = polling(eventloop);
                            if let Some(event) = self.handle(event) {
                                return Poll::Ready(event);
                            }
                        }
                        Err(error) => {
                            self.connected = false;
                            return Poll::Ready(
                                self.retry(eventloop, ConnectError::connection(error)),
                            );
                        }
                    }
                }
            }
        }
    }

    fn retry(&mut self, eventloop: EventLoop, error: ConnectError) -> Event {
        let retry_in = self.backoff.next();
        self.step = Step::Waiting(Box::pin(async move {
            tokio::time::sleep(retry_in).await;
            eventloop
        }));
        Event::Disconnected { error, retry_in }
    }

    fn handle(&mut self, event: rumqttc::Event) -> Option<Event> {
        let rumqttc::Event::Incoming(incoming) = event else {
            return None;
        };
        match incoming {
            Incoming::ConnAck(_) => {
                self.connected = true;
                self.backoff.reset();
                let filters = self
                    .commands
                    .keys()
                    .map(|topic| SubscribeFilter::new(topic.clone(), QoS::AtLeastOnce));
                // Sends are refused while disconnected, so the queue is empty here.
                if !self.commands.is_empty() {
                    let _ = self.client.try_subscribe_many(filters);
                }
                Some(Event::Connected)
            }
            Incoming::Publish(publish) => {
                let (device, entity) = self.commands.get(&publish.topic)?.clone();
                Some(Event::Command(Command {
                    device,
                    entity,
                    payload: publish.payload.to_vec(),
                    retained: publish.retain,
                }))
            }
            _ => None,
        }
    }

    fn options(&self, endpoint: &Endpoint) -> Result<MqttOptions, ConnectError> {
        let mut options = MqttOptions::new(&self.client_id, &endpoint.host, endpoint.port);
        options
            .set_keep_alive(KEEP_ALIVE)
            .set_max_packet_size(MAX_PACKET, MAX_PACKET)
            .set_last_will(LastWill::new(
                self.bridge.topics.bridge_availability(),
                OFFLINE,
                QoS::AtLeastOnce,
                true,
            ));
        if let Some(username) = &endpoint.username {
            let password = endpoint.password.as_ref().map_or("", |p| p.expose());
            options.set_credentials(username, password);
        }
        if endpoint.tls {
            options.set_transport(self.transport()?);
        }
        Ok(options)
    }

    #[cfg(feature = "tls")]
    fn transport(&self) -> Result<rumqttc::Transport, ConnectError> {
        let config = self.tls.clone().ok_or(ConnectErrorKind::TlsUnavailable)?;
        Ok(rumqttc::Transport::tls_with_config(
            rumqttc::TlsConfiguration::Rustls(config),
        ))
    }

    #[cfg(not(feature = "tls"))]
    fn transport(&self) -> Result<rumqttc::Transport, ConnectError> {
        Err(ConnectErrorKind::TlsUnavailable.into())
    }

    fn send(&self, topic: String, payload: impl Into<Vec<u8>>) -> Result<(), PublishError> {
        if !self.connected {
            return Err(PublishError::new(PublishErrorKind::NotConnected, topic));
        }
        self.client
            .try_publish(topic.clone(), QoS::AtLeastOnce, true, payload)
            .map_err(|cause| PublishError::full(topic, cause))
    }

    /// The bridge's availability, which every entity follows; its last will is `Offline`.
    pub fn publish_bridge_availability(
        &self,
        availability: Availability,
    ) -> Result<(), PublishError> {
        self.send(
            self.bridge.topics.bridge_availability(),
            availability.payload(),
        )
    }

    pub fn publish_device_availability(
        &self,
        device: &Id,
        availability: Availability,
    ) -> Result<(), PublishError> {
        self.send(
            self.bridge.topics.device_availability(device),
            availability.payload(),
        )
    }

    /// The discovery config of every entity of `device`, and a subscription to each command
    /// topic not yet subscribed to.
    pub fn publish_discovery(&mut self, device: &Device) -> Result<(), PublishError> {
        if device.shared_state {
            self.shared_state.insert(device.id.clone());
        } else {
            self.shared_state.remove(&device.id);
        }
        for entity in &device.entities {
            let payload = self.bridge.discovery_payload(device, entity).to_string();
            let component = entity.kind.component();
            self.send(
                self.bridge
                    .discovery_topic(&device.id, &entity.id, component),
                payload,
            )?;
            let topic = self.bridge.topics.command(&device.id, &entity.id);
            if matches!(entity.kind, Kind::Light(_)) && !self.commands.contains_key(&topic) {
                self.client
                    .try_subscribe(&topic, QoS::AtLeastOnce)
                    .map_err(|cause| PublishError::full(topic.clone(), cause))?;
                self.commands
                    .insert(topic, (device.id.clone(), entity.id.clone()));
            }
        }
        Ok(())
    }

    /// The state on the entity's own topic.
    pub fn publish_state(
        &self,
        device: &Id,
        entity: &Id,
        state: impl Into<State>,
    ) -> Result<(), PublishError> {
        let topic = self.bridge.topics.entity_state(device, entity);
        match state.into().payload() {
            Some(payload) => self.send(topic, payload),
            None => Err(PublishError::new(PublishErrorKind::NotFinite, topic)),
        }
    }

    /// The JSON state of a [`Device::shared_state`] device. An entity without a state or with
    /// a non-finite number is left out, and nothing is sent when none is left.
    pub fn publish_device_state<'a>(
        &self,
        device: &Id,
        states: impl IntoIterator<Item = (&'a Id, Option<State>)>,
    ) -> Result<(), PublishError> {
        let values: Map<String, Value> = states
            .into_iter()
            .filter_map(|(entity, state)| Some((entity.to_string(), state?.json()?)))
            .collect();
        if values.is_empty() {
            return Ok(());
        }
        self.send(
            self.bridge.topics.device_state(device),
            Value::Object(values).to_string(),
        )
    }

    /// Removes the entity from Home Assistant and stops its commands. Its retained state is
    /// emptied too, unless this session last published its device's discovery with a shared
    /// state.
    pub fn remove_entity(
        &mut self,
        device: &Id,
        entity: &Id,
        component: Component,
    ) -> Result<(), PublishError> {
        self.send(self.bridge.discovery_topic(device, entity, component), "")?;
        if !self.shared_state.contains(device) {
            self.send(self.bridge.topics.entity_state(device, entity), "")?;
        }
        self.forget_command(device, entity)
    }

    /// Removes every entity of the device from Home Assistant, and every retained message the
    /// device has on the broker: discovery, state and availability.
    pub fn remove_device(&mut self, device: &Device) -> Result<(), PublishError> {
        let id = &device.id;
        for entity in &device.entities {
            let component = entity.kind.component();
            self.send(self.bridge.discovery_topic(id, &entity.id, component), "")?;
        }
        if device.shared_state {
            self.send(self.bridge.topics.device_state(id), "")?;
        } else {
            for entity in &device.entities {
                self.send(self.bridge.topics.entity_state(id, &entity.id), "")?;
            }
        }
        self.send(self.bridge.topics.device_availability(id), "")?;
        self.shared_state.remove(id);
        for entity in &device.entities {
            self.forget_command(id, &entity.id)?;
        }
        Ok(())
    }

    /// Clears the bridge's retained availability.
    pub fn clear_bridge(&self) -> Result<(), PublishError> {
        self.send(self.bridge.topics.bridge_availability(), "")
    }

    fn forget_command(&mut self, device: &Id, entity: &Id) -> Result<(), PublishError> {
        let topic = self.bridge.topics.command(device, entity);
        if self.commands.remove(&topic).is_some() {
            self.client
                .try_unsubscribe(topic.clone())
                .map_err(|cause| PublishError::full(topic, cause))?;
        }
        Ok(())
    }

    /// Disconnects cleanly, so the broker sends no last will, after what was queued before.
    /// Returns when the broker closes the connection, at once when there is none; bound it
    /// with a timeout.
    pub async fn close(self) {
        let Step::Polling(polled) = self.step else {
            return;
        };
        if !self.connected {
            return;
        }
        let mut queued = self.client.try_disconnect().is_ok();
        let (mut eventloop, outcome) = polled.await;
        if outcome.is_err() {
            return;
        }
        while eventloop.poll().await.is_ok() {
            if !queued {
                queued = self.client.try_disconnect().is_ok();
            }
        }
    }
}

fn polling(mut eventloop: EventLoop) -> Step {
    Step::Polling(Box::pin(async move {
        let outcome = eventloop.poll().await;
        (eventloop, outcome)
    }))
}
