//! ICDF client for SystemUI's `icdf.IcdfNotificationManager` (ColorOS 15).
//!
//! ColorOS 15 has no `Oplus_HeySynergy_…SyncNotification` DataBus topic. The
//! phone instead registers an ICDF `ServiceJobProvider` for the
//! `icdf.IcdfNotificationManager` OAF profile (channel 104), and the PC
//! subscribes by calling the server-streaming RPCs:
//!
//! ```text
//! /IcdfNotificationManager/icdfAddNotification    Empty -> stream<IcdfNotification>
//! /IcdfNotificationManager/icdfDeleteNotification Empty -> stream<StringValue>
//! /IcdfNotificationManager/icdfError              Empty -> stream<Int32Value>
//! /IcdfNotificationManager/icdfNotifyAlive        Empty -> Int32Value
//! /IcdfNotificationManager/icdfNotificationClicked StringValue -> Empty
//! /IcdfNotificationManager/icdfReplyMessage       ReplyMsg -> Empty
//! ```
//!
//! The RPCs run on the ICDF command mux provided by [`crate::icdf`]. This module
//! owns no socket: the panta session feeds decrypted `ICDF` payloads into
//! [`NotificationRoute::start_client`] and writes the returned frames back.
//!
//! Like the clipboard channel, the PC must publish the RPC method table
//! (`0x0f` on stream 0) before the first call. The phone's
//! `IcdNotificationManagerImpl` keeps each subscription's `StreamObserver`
//! alive, so a stream ends only when the phone or the link goes away.

use std::collections::HashMap;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::proto::{self, RemoteNotification};
use crate::icdf::{
    ICDF_CMD_DATA, ICDF_CMD_HALF_CLOSE, ICDF_CMD_HEAD, ICDF_CMD_PEER_CLOSE, ICDF_CMD_PEER_DATA,
    ICDF_CMD_PEER_HEAD, ICDF_CMD_PEER_TRAILER, ICDF_RPC_METHOD_CONFIG, IcdfDecoder,
    MAX_ICDF_MESSAGE_SIZE, OafError, encode_icdf_payload, icdf_data_body, icdf_data_payload,
    icdf_head_body, split_response_messages,
};

/// OAF profile advertised by SystemUI's notification provider.
pub const NOTIFICATION_SERVICE_PROFILE: &str = "icdf.IcdfNotificationManager";
/// ICDF channel allocated by the provider's `accessoryservices.xml`.
pub const NOTIFICATION_CHANNEL: u16 = 104;

/// Server-streaming subscription that pushes new and updated notifications.
pub const ADD_NOTIFICATION_PATH: &str = "IcdfNotificationManager/icdfAddNotification";
/// Server-streaming subscription that pushes deletes (the notification key).
pub const DELETE_NOTIFICATION_PATH: &str = "IcdfNotificationManager/icdfDeleteNotification";
/// Server-streaming subscription that pushes error codes.
pub const NOTIFICATION_ERROR_PATH: &str = "IcdfNotificationManager/icdfError";
/// Unary keep-alive the PC sends while it wants notifications.
pub const NOTIFY_ALIVE_PATH: &str = "IcdfNotificationManager/icdfNotifyAlive";
/// Unary click report for a notification the user activated on the desktop.
pub const NOTIFICATION_CLICKED_PATH: &str = "IcdfNotificationManager/icdfNotificationClicked";
/// Unary quick-reply report.
pub const REPLY_MESSAGE_PATH: &str = "IcdfNotificationManager/icdfReplyMessage";

/// gRPC `MethodType` ordinals used by the ICDF method table.
const RPC_TYPE_UNARY: u16 = 0;
/// Streaming methods. The official Windows client publishes `type 1` for every
/// method — streaming ones and unary ones alike (Windows capture, 00:09:36:
/// `cfg rpc method … type 1, channelId 104, encrypt true`) — so this field is a
/// transport hint rather than a gRPC `MethodType`. ColorOS 15 accepts 0 and 2
/// here as well, but matching the reference client keeps the table comparable.
const RPC_TYPE_SERVER_STREAMING: u16 = 1;

/// Fixed stream ids for the subscriptions so the response router stays simple.
const ADD_STREAM: u16 = 1;
const DELETE_STREAM: u16 = 3;
const ERROR_STREAM: u16 = 5;
/// First stream id used for unary calls (odd and increasing).
const FIRST_UNARY_STREAM: u16 = 101;

/// The PC asks the phone to keep the notification pump running at this interval.
/// The official client sends `icdfNotifyAlive` as a heartbeat; a phone that
/// never sees it may drop the subscriber when the OAF session idles.
const NOTIFY_ALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
/// Grace period before the first ICDF frame. The provider builds its
/// `GrpcServerTransport` right after the create-service confirm, and frames sent
/// in the same burst are dropped, so the route waits like the clipboard client.
const STARTUP_GRACE: std::time::Duration = std::time::Duration::from_millis(1200);
/// How long one subscription may wait for its response head before the route
/// reports it as established anyway (the phone may keep quiet until the first
/// notification).
const SUBSCRIPTION_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// Events emitted by the notification route to the panta owner.
#[derive(Debug, Clone)]
pub enum NotificationEvent {
    /// The method table and subscriptions were sent.
    Ready { session_id: u16 },
    /// A new or updated notification arrived.
    Add {
        session_id: u16,
        notification: Box<RemoteNotification>,
    },
    /// The phone removed the notification identified by `key`.
    Delete { session_id: u16, key: String },
    /// The route stopped and its panta session can be released.
    Closed { session_id: u16 },
}

/// Commands the panta session can send to the notification route.
#[derive(Debug, Clone)]
pub enum NotificationCommand {
    /// Report that the user activated the desktop notification.
    Click(String),
    /// Send a quick reply for `key` with the reply text and action id.
    Reply {
        key: String,
        text: String,
        action_id: i32,
    },
}

/// Which subscription a stream id belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subscription {
    Add,
    Delete,
    Error,
}

/// Entry point for one notification OAF session.
pub struct NotificationRoute;

impl NotificationRoute {
    /// Runs the notification client until the peer closes the route.
    pub async fn start_client(
        inbound: mpsc::Receiver<Vec<u8>>,
        outbound: mpsc::Sender<crate::icdf::GrpcOutput>,
        commands: mpsc::Receiver<NotificationCommand>,
        events: mpsc::Sender<NotificationEvent>,
        session_id: u16,
    ) {
        let result = run_client(inbound, outbound, commands, events.clone(), session_id).await;
        if let Err(error) = result {
            warn!("notification[{session_id}] stopped: {error}");
        }
        let _ = events.send(NotificationEvent::Closed { session_id }).await;
    }
}

/// Body of the `0x0f` RPC method table: `count u32`, then per method
/// `len u32`, method name, `rpcType u16`, `channel u16`, `flags u32`, `reserved u32`.
fn rpc_method_config_body() -> Vec<u8> {
    const METHODS: [(&str, u16); 11] = [
        (ADD_NOTIFICATION_PATH, RPC_TYPE_SERVER_STREAMING),
        (DELETE_NOTIFICATION_PATH, RPC_TYPE_SERVER_STREAMING),
        (NOTIFICATION_ERROR_PATH, RPC_TYPE_SERVER_STREAMING),
        (
            "IcdfNotificationManager/icdfUpdateRankingMap",
            RPC_TYPE_SERVER_STREAMING,
        ),
        (NOTIFY_ALIVE_PATH, RPC_TYPE_UNARY),
        (NOTIFICATION_CLICKED_PATH, RPC_TYPE_UNARY),
        (REPLY_MESSAGE_PATH, RPC_TYPE_UNARY),
        ("IcdfNotificationManager/icdfActionClicked", RPC_TYPE_UNARY),
        ("IcdfNotificationManager/icdfConsumerDelete", RPC_TYPE_UNARY),
        (
            "IcdfNotificationManager/icdfConsumerDeleteAll",
            RPC_TYPE_UNARY,
        ),
        (
            "IcdfNotificationManager/icdfHeadsUpUnpinned",
            RPC_TYPE_UNARY,
        ),
    ];
    let mut body = Vec::with_capacity(64 + METHODS.iter().map(|(m, _)| m.len()).sum::<usize>());
    body.extend_from_slice(&(METHODS.len() as u32).to_be_bytes());
    for (method, rpc_type) in METHODS {
        body.extend_from_slice(&(method.len() as u32).to_be_bytes());
        body.extend_from_slice(method.as_bytes());
        body.extend_from_slice(&rpc_type.to_be_bytes());
        body.extend_from_slice(&NOTIFICATION_CHANNEL.to_be_bytes());
        // Encrypt flag (2), matching the provider's own `accessoryservices.xml`
        // entry (`encrypt true`). `OPLUS_NOTIFICATION_RPC_FLAGS` overrides it for
        // experiments; the supported value on ColorOS 15 is 2.
        let flags: u32 = match std::env::var("OPLUS_NOTIFICATION_RPC_FLAGS") {
            Ok(value) => value.parse().unwrap_or(2),
            Err(_) => 2,
        };
        body.extend_from_slice(&flags.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
    }
    body
}

/// One request stream the route has open, so a `data` frame can be decoded
/// against the RPC that produced it.
#[derive(Clone, Copy)]
enum Stream {
    Subscription(Subscription),
    /// `icdfNotifyAlive` and the control RPCs: the reply only needs a log line.
    Unary,
}

struct Router {
    streams: HashMap<u16, Stream>,
    outbound: mpsc::Sender<crate::icdf::GrpcOutput>,
    events: mpsc::Sender<NotificationEvent>,
    session_id: u16,
    next_stream: u16,
}

impl Router {
    async fn write(&self, stream_id: u16, command: u8, body: &[u8]) -> Result<(), OafError> {
        let bytes = encode_icdf_payload(stream_id, command, body);
        self.outbound
            .send(crate::icdf::GrpcOutput {
                session_id: self.session_id,
                bytes,
            })
            .await
            .map_err(|_| OafError::ChannelClosed)
    }

    /// Opens one unary or streaming request: head, one message, half-close.
    async fn open(&mut self, request: &[u8], path: &str, kind: Stream) -> Result<u16, OafError> {
        // gRPC stream ids are odd and increasing; wrapping keeps them positive.
        let stream = self.next_stream;
        self.next_stream = self.next_stream.wrapping_add(2).max(FIRST_UNARY_STREAM);
        let head = icdf_head_body(path, &[], "");
        self.write(stream, ICDF_CMD_HEAD, &head).await?;
        let data = icdf_data_body(0, request);
        self.write(stream, ICDF_CMD_DATA, &data).await?;
        self.write(stream, ICDF_CMD_HALF_CLOSE, &[]).await?;
        self.streams.insert(stream, kind);
        debug!(
            "notification[{}] ICDF {path} stream={stream} sent",
            self.session_id
        );
        Ok(stream)
    }

    /// Handles one decoded ICDF frame from the phone.
    async fn handle(&mut self, stream_id: u16, command: u8, body: &[u8]) -> Result<(), OafError> {
        match command {
            ICDF_CMD_PEER_HEAD => Ok(()),
            ICDF_CMD_PEER_DATA => {
                let Some(payload) = icdf_data_payload(body) else {
                    warn!(
                        "notification[{}] ICDF data body too short on stream={stream_id}",
                        self.session_id
                    );
                    return Ok(());
                };
                let Some(kind) = self.streams.get(&stream_id).copied() else {
                    debug!(
                        "notification[{}] data on unknown stream={stream_id} ({}B)",
                        self.session_id,
                        payload.len()
                    );
                    return Ok(());
                };
                let messages = split_response_messages(payload)?;
                for message in messages {
                    self.dispatch(kind, &message).await?;
                }
                Ok(())
            }
            ICDF_CMD_PEER_TRAILER => {
                debug!(
                    "notification[{}] stream={stream_id} trailers ({}B)",
                    self.session_id,
                    body.len()
                );
                Ok(())
            }
            ICDF_CMD_PEER_CLOSE => {
                if let Some(kind) = self.streams.remove(&stream_id)
                    && let Stream::Subscription(subscription) = kind
                {
                    warn!(
                        "notification[{}] subscription {:?} closed by the phone",
                        self.session_id, subscription
                    );
                }
                Ok(())
            }
            other => {
                debug!(
                    "notification[{}] ignoring ICDF command {other:#04x} on stream={stream_id}",
                    self.session_id
                );
                Ok(())
            }
        }
    }

    async fn dispatch(&self, kind: Stream, message: &[u8]) -> Result<(), OafError> {
        if message.is_empty() {
            return Ok(());
        }
        match kind {
            Stream::Subscription(Subscription::Add) => {
                match proto::decode_notification(message) {
                    Ok(Some(notification)) if notification.has_content() => {
                        info!(
                            "notification[{}] [{}] {} | {}",
                            self.session_id,
                            notification.display_label(),
                            notification.title,
                            notification.content
                        );
                        self.events
                            .send(NotificationEvent::Add {
                                session_id: self.session_id,
                                notification: Box::new(notification),
                            })
                            .await
                            .map_err(|_| OafError::ChannelClosed)?;
                    }
                    Ok(Some(notification)) => debug!(
                        "notification[{}] ignoring contentless {}",
                        self.session_id, notification.key
                    ),
                    Ok(None) => debug!(
                        "notification[{}] ignoring notification without a key",
                        self.session_id
                    ),
                    Err(error) => warn!(
                        "notification[{}] cannot decode IcdfNotification: {error}",
                        self.session_id
                    ),
                }
                Ok(())
            }
            Stream::Subscription(Subscription::Delete) => {
                match proto::decode_string_value(message) {
                    Ok(Some(key)) => {
                        debug!("notification[{}] delete {key}", self.session_id);
                        self.events
                            .send(NotificationEvent::Delete {
                                session_id: self.session_id,
                                key,
                            })
                            .await
                            .map_err(|_| OafError::ChannelClosed)?;
                    }
                    Ok(None) => {}
                    Err(error) => warn!(
                        "notification[{}] cannot decode delete key: {error}",
                        self.session_id
                    ),
                }
                Ok(())
            }
            Stream::Subscription(Subscription::Error) => {
                match proto::decode_int32_value(message) {
                    Ok(Some(code)) => {
                        warn!(
                            "notification[{}] phone reported error {code}",
                            self.session_id
                        )
                    }
                    Ok(None) => {}
                    Err(error) => warn!(
                        "notification[{}] cannot decode error code: {error}",
                        self.session_id
                    ),
                }
                Ok(())
            }
            Stream::Unary => {
                debug!(
                    "notification[{}] unary reply ({}B)",
                    self.session_id,
                    message.len()
                );
                Ok(())
            }
        }
    }
}

/// Runs the notification client until the peer closes the route.
async fn run_client(
    mut inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::Sender<crate::icdf::GrpcOutput>,
    mut commands: mpsc::Receiver<NotificationCommand>,
    events: mpsc::Sender<NotificationEvent>,
    session_id: u16,
) -> Result<(), OafError> {
    tokio::time::sleep(STARTUP_GRACE).await;
    let config = encode_icdf_payload(0, ICDF_RPC_METHOD_CONFIG, &rpc_method_config_body());
    outbound
        .send(crate::icdf::GrpcOutput {
            session_id,
            bytes: config,
        })
        .await
        .map_err(|_| OafError::ChannelClosed)?;

    let mut router = Router {
        streams: HashMap::new(),
        outbound: outbound.clone(),
        events: events.clone(),
        session_id,
        next_stream: FIRST_UNARY_STREAM,
    };
    // The subscriptions reuse fixed ids so the router can tag responses.
    for (stream, path, subscription) in [
        (ADD_STREAM, ADD_NOTIFICATION_PATH, Subscription::Add),
        (
            DELETE_STREAM,
            DELETE_NOTIFICATION_PATH,
            Subscription::Delete,
        ),
        (ERROR_STREAM, NOTIFICATION_ERROR_PATH, Subscription::Error),
    ] {
        let head = icdf_head_body(path, &[], "");
        router.write(stream, ICDF_CMD_HEAD, &head).await?;
        let data = icdf_data_body(0, &proto::empty_message());
        router.write(stream, ICDF_CMD_DATA, &data).await?;
        router.write(stream, ICDF_CMD_HALF_CLOSE, &[]).await?;
        router
            .streams
            .insert(stream, Stream::Subscription(subscription));
        info!("notification[{session_id}] subscribed to {path} stream={stream}");
    }
    // Give the provider a moment to accept the streams before the heartbeat
    // arrives, mirroring the official client's startup order.
    tokio::time::sleep(SUBSCRIPTION_SETTLE).await;
    events
        .send(NotificationEvent::Ready { session_id })
        .await
        .map_err(|_| OafError::ChannelClosed)?;

    let mut decoder = IcdfDecoder::new();
    let mut heartbeat = tokio::time::interval(NOTIFY_ALIVE_INTERVAL);
    // The first tick fires immediately; skip it so the subscriptions settle
    // before the first keep-alive.
    heartbeat.tick().await;

    loop {
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else {
                    return Err(OafError::ChannelClosed);
                };
                let (request, path) = match command {
                    NotificationCommand::Click(key) => {
                        (proto::string_value(&key), NOTIFICATION_CLICKED_PATH)
                    }
                    NotificationCommand::Reply { key, text, action_id } => (
                        proto::reply_msg(&key, &text, action_id),
                        REPLY_MESSAGE_PATH,
                    ),
                };
                if request.len() > MAX_ICDF_MESSAGE_SIZE {
                    warn!(
                        "notification[{session_id}] {path} payload too large for one OAF frame \
                         ({}B > {MAX_ICDF_MESSAGE_SIZE}B), dropping",
                        request.len()
                    );
                    continue;
                }
                router.open(&request, path, Stream::Unary).await?;
            }
            chunk = inbound.recv() => {
                let Some(chunk) = chunk else {
                    return Err(OafError::ChannelClosed);
                };
                let frames = match decoder.push(&chunk) {
                    Ok(frames) => frames,
                    Err(error) => {
                        warn!("notification[{session_id}] ICDF decode failed: {error}");
                        return Err(error);
                    }
                };
                for frame in frames {
                    router.handle(frame.stream_id, frame.frame_type, &frame.body).await?;
                }
            }
            _ = heartbeat.tick() => {
                router
                    .open(&proto::empty_message(), NOTIFY_ALIVE_PATH, Stream::Unary)
                    .await?;
                debug!("notification[{session_id}] icdfNotifyAlive sent");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_table_lists_every_rpc_once() {
        let body = rpc_method_config_body();
        let count = u32::from_be_bytes(body[0..4].try_into().unwrap()) as usize;
        assert_eq!(count, 11);
        let text = String::from_utf8_lossy(&body);
        for path in [
            ADD_NOTIFICATION_PATH,
            DELETE_NOTIFICATION_PATH,
            NOTIFICATION_ERROR_PATH,
            NOTIFY_ALIVE_PATH,
            NOTIFICATION_CLICKED_PATH,
            REPLY_MESSAGE_PATH,
        ] {
            assert_eq!(text.matches(path).count(), 1, "{path}");
        }
    }

    #[test]
    fn subscription_stream_ids_are_odd_and_unique() {
        let ids = [ADD_STREAM, DELETE_STREAM, ERROR_STREAM, FIRST_UNARY_STREAM];
        assert!(ids.iter().all(|id| id % 2 == 1));
        let mut sorted = ids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len());
    }

    #[test]
    fn add_subscription_request_is_an_empty_message() {
        assert!(proto::empty_message().is_empty());
    }

    /// Builds the protobuf a ColorOS 15 phone streams for one notification.
    fn encoded_notification() -> Vec<u8> {
        fn varint(value: u64) -> Vec<u8> {
            let mut out = Vec::new();
            crate::icdf::encode_varint(value, &mut out);
            out
        }
        fn field(number: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = varint(u64::from(number << 3 | 2));
            out.extend_from_slice(&varint(payload.len() as u64));
            out.extend_from_slice(payload);
            out
        }
        let string_value = |text: &str| {
            let mut out = vec![0x0a];
            out.extend_from_slice(&varint(text.len() as u64));
            out.extend_from_slice(text.as_bytes());
            out
        };
        let header = [
            field(1, &string_value("抖音")),
            field(3, &{
                let mut when = vec![0x08];
                when.extend_from_slice(&varint(1_795_944_486_031));
                when
            }),
        ]
        .concat();
        let contracted = [
            field(1, &string_value("浩辰")),
            field(2, &string_value("3条未读私信")),
        ]
        .concat();
        [
            field(1, &string_value("com.ss.android.ugc.aweme")),
            field(
                4,
                &string_value("0|com.ss.android.ugc.aweme|537|null|10304"),
            ),
            field(5, &header),
            field(6, &contracted),
        ]
        .concat()
    }

    fn router() -> (
        Router,
        mpsc::Receiver<crate::icdf::GrpcOutput>,
        mpsc::Receiver<NotificationEvent>,
    ) {
        let (outbound_tx, outbound_rx) = mpsc::channel(8);
        let (events_tx, events_rx) = mpsc::channel(8);
        let mut router = Router {
            streams: std::collections::HashMap::new(),
            outbound: outbound_tx,
            events: events_tx,
            session_id: 7,
            next_stream: FIRST_UNARY_STREAM,
        };
        router
            .streams
            .insert(ADD_STREAM, Stream::Subscription(Subscription::Add));
        router
            .streams
            .insert(DELETE_STREAM, Stream::Subscription(Subscription::Delete));
        (router, outbound_rx, events_rx)
    }

    #[tokio::test]
    async fn add_stream_yields_a_decoded_notification() {
        let (mut router, _outbound, mut events) = router();
        let body = icdf_data_body(0, &encoded_notification());
        router
            .handle(ADD_STREAM, ICDF_CMD_PEER_DATA, &body)
            .await
            .unwrap();
        match events.try_recv().expect("one event") {
            NotificationEvent::Add { notification, .. } => {
                assert_eq!(
                    notification.key,
                    "0|com.ss.android.ugc.aweme|537|null|10304"
                );
                assert_eq!(notification.title, "浩辰");
                assert_eq!(notification.content, "3条未读私信");
                assert_eq!(notification.display_label(), "抖音");
                assert_eq!(notification.when_ms, 1_795_944_486_031);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn delete_stream_yields_the_key() {
        let (mut router, _outbound, mut events) = router();
        let mut value = vec![0x0a, 4];
        value.extend_from_slice(b"0|xy");
        let body = icdf_data_body(0, &value);
        router
            .handle(DELETE_STREAM, ICDF_CMD_PEER_DATA, &body)
            .await
            .unwrap();
        match events.try_recv().expect("one event") {
            NotificationEvent::Delete { key, .. } => assert_eq!(key, "0|xy"),
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn unary_replies_do_not_emit_notifications() {
        let (mut router, _outbound, mut events) = router();
        router.streams.insert(101, Stream::Unary);
        let body = icdf_data_body(0, &encoded_notification());
        router.handle(101, ICDF_CMD_PEER_DATA, &body).await.unwrap();
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn peer_close_stops_routing_the_subscription() {
        let (mut router, _outbound, _events) = router();
        router
            .handle(ADD_STREAM, ICDF_CMD_PEER_CLOSE, &[])
            .await
            .unwrap();
        assert!(!router.streams.contains_key(&ADD_STREAM));
    }

    #[test]
    fn unary_stream_ids_advance_by_two() {
        // Mirrors the `Router::open` update so a wrapped id cannot collide with
        // the fixed subscription ids.
        let mut next = FIRST_UNARY_STREAM;
        for _ in 0..4 {
            assert!(![ADD_STREAM, DELETE_STREAM, ERROR_STREAM].contains(&next));
            next = next.wrapping_add(2).max(FIRST_UNARY_STREAM);
        }
        assert_eq!(next, FIRST_UNARY_STREAM + 8);
    }
}
