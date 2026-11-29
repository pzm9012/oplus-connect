//! ICDF command framing shared by the ColorOS 15 gRPC-over-OAF channels.
//!
//! Both the clipboard service (`app:clipboardservice`) and the notification
//! manager (`icdf.IcdfNotificationManager`) use the same custom mux instead of
//! HTTP/2. `grpcchannel/inner/a.d` multiplexes ICDF commands on top of the OAF
//! byte stream:
//!
//! ```text
//! "ICDF" | BE32 size(3 + body) | BE16 streamId | u8 command | body
//! ```
//!
//! `size + 8` is the total length of one frame. Frames may be split across OAF
//! payloads or coalesced, so [`IcdfDecoder`] reassembles them as a byte stream.
//! The `head` body is method plus metadata plus authority, each a BE32 length
//! followed by bytes; the `data` body is `BE32 seqNo`, `BE32 length`, payload.
//! gRPC messages inside `data` are bare protobufs, with a five-byte gRPC prefix
//! tolerated for firmware variants that add it.
//!
//! The module owns no sockets and no session state: callers frame the returned
//! bytes for the authenticated panta session.

use std::error::Error as StdError;
use std::fmt;

/// Magic prefix of every ICDF frame.
pub const ICDF_MAGIC: &[u8; 4] = b"ICDF";
/// Fixed ICDF header size: magic, size, stream id, command.
pub const ICDF_HEADER_SIZE: usize = 11;
/// Command published on stream 0 that announces the RPC method table.
pub const ICDF_RPC_METHOD_CONFIG: u8 = 0x0f;
/// Largest ICDF body accepted from the peer (one gRPC message plus framing).
pub const MAX_ICDF_BODY_SIZE: usize = 4 * 1024 * 1024;
/// Five-byte gRPC message prefix: compression flag plus BE32 length.
pub const GRPC_PREFIX_SIZE: usize = 5;
/// Maximum size of one protobuf/gRPC message (1 MiB).
pub const MAX_GRPC_MESSAGE_SIZE: usize = 1024 * 1024;
/// Largest protobuf message that still fits one OAF frame.
///
/// Panta prefixes every OAF frame with a `u16` length, so the frame is
/// `2` (transport header) + `1` (type byte) + `11` (ICDF header) + `8` (ICDF
/// data body) + payload bytes. Anything larger cannot be framed and would be
/// dropped by the writer, so callers refuse it before the peer waits forever.
pub const MAX_ICDF_MESSAGE_SIZE: usize = u16::MAX as usize - (2 + 1 + 11 + 8);

/// An encoded ICDF byte string destined for one panta session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcOutput {
    /// Panta session selected by the service registration.
    pub session_id: u16,
    /// Complete `ICDF` frames, without the outer OAF transport/GCM header.
    pub bytes: Vec<u8>,
}

/// Errors produced by the ICDF, protobuf, and gRPC codecs.
#[derive(Debug)]
pub enum OafError {
    /// An ICDF frame did not begin with `ICDF`.
    InvalidMagic,
    /// An ICDF size field was too small or too large.
    InvalidLength(&'static str),
    /// A text payload was not valid UTF-8.
    InvalidUtf8,
    /// A protobuf payload was malformed.
    InvalidProtobuf(&'static str),
    /// A gRPC message prefix was malformed or compressed.
    InvalidGrpcPrefix(&'static str),
    /// A gRPC message exceeded [`MAX_GRPC_MESSAGE_SIZE`].
    MessageTooLarge(usize),
    /// One RPC exceeded the message-count limit.
    TooManyMessages(usize),
    /// A channel closed or a gRPC message ended midway through a frame.
    Truncated,
    /// A route channel closed.
    ChannelClosed,
}

impl fmt::Display for OafError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => formatter.write_str("invalid ICDF magic"),
            Self::InvalidLength(reason) => write!(formatter, "invalid ICDF length: {reason}"),
            Self::InvalidUtf8 => formatter.write_str("payload is not valid UTF-8"),
            Self::InvalidProtobuf(reason) => {
                write!(formatter, "invalid protobuf payload: {reason}")
            }
            Self::InvalidGrpcPrefix(reason) => write!(formatter, "invalid gRPC prefix: {reason}"),
            Self::MessageTooLarge(size) => {
                write!(formatter, "gRPC message is too large ({size} bytes)")
            }
            Self::TooManyMessages(count) => {
                write!(formatter, "RPC has too many messages ({count})")
            }
            Self::Truncated => formatter.write_str("truncated framed message"),
            Self::ChannelClosed => formatter.write_str("route channel closed"),
        }
    }
}

impl StdError for OafError {}
/// One complete ICDF frame: `ICDF`, size, stream id, command, body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcdfFrame {
    /// Stream id copied from the 16-bit ICDF metadata.
    pub stream_id: u16,
    /// ICDF command (`0x0f` method config, `0x07` head, `0x08` data, …).
    pub frame_type: u8,
    /// Command body, whose layout depends on [`Self::frame_type`].
    pub body: Vec<u8>,
}

/// Incrementally decodes a byte stream containing zero or more ICDF frames.
///
/// The pending buffer is capped at one maximum-sized ICDF frame. A malformed
/// frame poisons the decoder so later chunks cannot be misinterpreted.
#[derive(Debug, Default)]
pub struct IcdfDecoder {
    pending: Vec<u8>,
    failed: bool,
}

impl IcdfDecoder {
    /// Creates an empty decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes a transport chunk and returns every completed ICDF frame.
    pub fn push(&mut self, mut chunk: &[u8]) -> Result<Vec<IcdfFrame>, OafError> {
        if self.failed {
            return Err(OafError::InvalidMagic);
        }

        let mut frames = Vec::new();
        loop {
            while self.pending.len() < ICDF_HEADER_SIZE && !chunk.is_empty() {
                let count = (ICDF_HEADER_SIZE - self.pending.len()).min(chunk.len());
                self.pending.extend_from_slice(&chunk[..count]);
                chunk = &chunk[count..];
            }
            if self.pending.len() < ICDF_HEADER_SIZE {
                break;
            }

            if &self.pending[..4] != ICDF_MAGIC {
                return Err(self.fail(OafError::InvalidMagic));
            }
            let size = u32::from_be_bytes(self.pending[4..8].try_into().unwrap()) as usize;
            if size < 3 {
                return Err(self.fail(OafError::InvalidLength("size is smaller than 3")));
            }
            let payload_size = size - 3;
            if payload_size > MAX_ICDF_BODY_SIZE {
                return Err(self.fail(OafError::InvalidLength("body exceeds ICDF limit")));
            }
            let total_size = ICDF_HEADER_SIZE + payload_size;
            while self.pending.len() < total_size && !chunk.is_empty() {
                let count = (total_size - self.pending.len()).min(chunk.len());
                self.pending.extend_from_slice(&chunk[..count]);
                chunk = &chunk[count..];
            }
            if self.pending.len() < total_size {
                break;
            }

            let encoded: Vec<u8> = self.pending.drain(..total_size).collect();
            frames.push(IcdfFrame {
                stream_id: u16::from_be_bytes(encoded[8..10].try_into().unwrap()),
                frame_type: encoded[10],
                body: encoded[11..].to_vec(),
            });
        }
        Ok(frames)
    }

    /// Verifies that no partial ICDF frame remains.
    pub fn finish(&mut self) -> Result<(), OafError> {
        if self.failed {
            return Err(OafError::InvalidMagic);
        }
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(OafError::Truncated)
        }
    }

    fn fail(&mut self, error: OafError) -> OafError {
        self.failed = true;
        self.pending.clear();
        error
    }
}

pub(crate) fn encode_icdf_payload(stream_id: u16, frame_type: u8, payload: &[u8]) -> Vec<u8> {
    let size = u32::try_from(payload.len() + 3).expect("ICDF payload limit fits in u32");
    let mut encoded = Vec::with_capacity(ICDF_HEADER_SIZE + payload.len());
    encoded.extend_from_slice(ICDF_MAGIC);
    encoded.extend_from_slice(&size.to_be_bytes());
    encoded.extend_from_slice(&stream_id.to_be_bytes());
    encoded.push(frame_type);
    encoded.extend_from_slice(payload);
    encoded
}

pub(crate) fn read_varint(input: &[u8]) -> Result<(u64, &[u8]), OafError> {
    let mut value = 0u64;
    for (index, byte) in input.iter().copied().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            if index == 9 && byte > 1 {
                return Err(OafError::InvalidProtobuf("varint overflow"));
            }
            return Ok((value, &input[index + 1..]));
        }
    }
    Err(OafError::InvalidProtobuf("invalid varint"))
}

pub(crate) fn encode_varint(mut value: u64, output: &mut Vec<u8>) {
    while value >= 0x80 {
        output.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

pub(crate) fn skip_protobuf_field(input: &[u8], wire_type: u8) -> Result<&[u8], OafError> {
    match wire_type {
        0 => {
            let (_, remaining) = read_varint(input)?;
            Ok(remaining)
        }
        1 => {
            if input.len() < 8 {
                Err(OafError::InvalidProtobuf("truncated fixed64"))
            } else {
                Ok(&input[8..])
            }
        }
        2 => {
            let (length, remaining) = read_varint(input)?;
            let length = usize::try_from(length)
                .map_err(|_| OafError::InvalidProtobuf("field length overflow"))?;
            if length > remaining.len() {
                Err(OafError::InvalidProtobuf(
                    "truncated length-delimited field",
                ))
            } else {
                Ok(&remaining[length..])
            }
        }
        5 => {
            if input.len() < 4 {
                Err(OafError::InvalidProtobuf("truncated fixed32"))
            } else {
                Ok(&input[4..])
            }
        }
        _ => Err(OafError::InvalidProtobuf("unsupported wire type")),
    }
}
/// Incrementally decodes uncompressed gRPC messages from DATA command bodies.
#[derive(Debug, Default)]
pub struct GrpcMessageDecoder {
    pending: Vec<u8>,
    failed: bool,
}

impl GrpcMessageDecoder {
    /// Creates an empty gRPC message decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes a DATA chunk and returns all complete message payloads.
    pub fn push(&mut self, mut chunk: &[u8]) -> Result<Vec<Vec<u8>>, OafError> {
        if self.failed {
            return Err(OafError::InvalidGrpcPrefix("decoder is poisoned"));
        }

        let mut messages = Vec::new();
        loop {
            while self.pending.len() < GRPC_PREFIX_SIZE && !chunk.is_empty() {
                let count = (GRPC_PREFIX_SIZE - self.pending.len()).min(chunk.len());
                self.pending.extend_from_slice(&chunk[..count]);
                chunk = &chunk[count..];
            }
            if self.pending.len() < GRPC_PREFIX_SIZE {
                break;
            }
            if self.pending[0] != 0 {
                return Err(self.fail(OafError::InvalidGrpcPrefix(
                    "compressed messages are unsupported",
                )));
            }
            let size = u32::from_be_bytes(self.pending[1..5].try_into().unwrap()) as usize;
            if size > MAX_GRPC_MESSAGE_SIZE {
                return Err(self.fail(OafError::MessageTooLarge(size)));
            }
            let total_size = GRPC_PREFIX_SIZE + size;
            while self.pending.len() < total_size && !chunk.is_empty() {
                let count = (total_size - self.pending.len()).min(chunk.len());
                self.pending.extend_from_slice(&chunk[..count]);
                chunk = &chunk[count..];
            }
            if self.pending.len() < total_size {
                break;
            }
            messages.push(
                self.pending
                    .drain(..total_size)
                    .skip(GRPC_PREFIX_SIZE)
                    .collect(),
            );
        }
        Ok(messages)
    }

    /// Verifies that no partial gRPC message remains.
    pub fn finish(&mut self) -> Result<Vec<Vec<u8>>, OafError> {
        if self.failed {
            return Err(OafError::InvalidGrpcPrefix("decoder is poisoned"));
        }
        if self.pending.is_empty() {
            Ok(Vec::new())
        } else {
            Err(OafError::Truncated)
        }
    }

    fn fail(&mut self, error: OafError) -> OafError {
        self.failed = true;
        self.pending.clear();
        error
    }
}

/// Client → server: request head (opens the stream).
pub const ICDF_CMD_HEAD: u8 = 0x07;
/// Client → server: request body chunk (`BE32 seqNo`, `BE32 length`, bytes).
pub const ICDF_CMD_DATA: u8 = 0x08;
/// Client → server: half-close, the request side is done.
pub const ICDF_CMD_HALF_CLOSE: u8 = 0x09;
/// Client → server: abandon the stream; it will never be half-closed.
pub const ICDF_CMD_CANCEL: u8 = 0x0a;
/// Server → client: response head.
pub const ICDF_CMD_PEER_HEAD: u8 = 0x01;
/// Server → client: response body chunk, laid out like [`ICDF_CMD_DATA`].
pub const ICDF_CMD_PEER_DATA: u8 = 0x02;
/// Server → client: response trailers (also the observed end of a response).
pub const ICDF_CMD_PEER_TRAILER: u8 = 0x03;
/// Server → client: stream finished.
pub const ICDF_CMD_PEER_CLOSE: u8 = 0x04;

/// BE32 length prefix used by the ICDF head body fields.
pub(crate) fn icdf_length_prefixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

/// `head` body: method name, metadata pairs, authority — each length-prefixed.
pub(crate) fn icdf_head_body(
    method: &str,
    metadata: &[(Vec<u8>, Vec<u8>)],
    authority: &str,
) -> Vec<u8> {
    let mut body = icdf_length_prefixed(method.as_bytes());
    body.extend_from_slice(&(metadata.len() as u32).to_be_bytes());
    for (name, value) in metadata {
        body.extend_from_slice(&icdf_length_prefixed(name));
        body.extend_from_slice(&icdf_length_prefixed(value));
    }
    body.extend_from_slice(&icdf_length_prefixed(authority.as_bytes()));
    body
}

/// `data` body: `seqNo`, payload length, payload.
pub(crate) fn icdf_data_body(seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + payload.len());
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    body.extend_from_slice(payload);
    body
}

/// Splits a peer `data` body into its payload, mirroring [`icdf_data_body`].
pub(crate) fn icdf_data_payload(body: &[u8]) -> Option<&[u8]> {
    if body.len() < 8 {
        return None;
    }
    let length = u32::from_be_bytes(body[4..8].try_into().ok()?) as usize;
    body.get(8..8usize.checked_add(length)?)
}

/// Splits one ICDF DATA payload into gRPC messages.
///
/// The phone sends bare protobuf messages (the ICDF frame already carries the
/// length). A gRPC five-byte prefix is tolerated for firmware variants that add
/// it.
pub(crate) fn split_response_messages(payload: &[u8]) -> Result<Vec<Vec<u8>>, OafError> {
    // A bare protobuf message can never start with tag `0x00` (field number 0
    // is illegal), so a leading zero means five-byte-prefixed messages. The
    // decoder walks every frame instead of trusting the first length, which
    // also splits several messages concatenated in one payload.
    if payload.len() < GRPC_PREFIX_SIZE || payload[0] != 0 {
        return Ok(vec![payload.to_vec()]);
    }
    let mut decoder = GrpcMessageDecoder::new();
    let mut messages = decoder.push(payload)?;
    messages.extend(decoder.finish()?);
    Ok(messages)
}

/// Extracts the method name from a `head` body: BE32 length plus bytes.
pub(crate) fn icdf_head_method(body: &[u8]) -> Option<String> {
    if body.len() < 4 {
        return None;
    }
    let length = u32::from_be_bytes(body[0..4].try_into().ok()?) as usize;
    let name = body.get(4..4usize.checked_add(length)?)?;
    String::from_utf8(name.to_vec()).ok()
}

/// `head` body with key/value metadata pairs and an empty authority.
pub(crate) fn icdf_head_pairs(pairs: &[(&str, &str)]) -> Vec<u8> {
    icdf_head_body(
        "",
        &pairs
            .iter()
            .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect::<Vec<_>>(),
        "",
    )
}
