//! Protobuf codec for ColorOS 15's `icdf.IcdfNotificationManager`.
//!
//! The schema was recovered from SystemUI's generated
//! `IcdfNotificationManagerOuterClass` (protobuf-lite, so the field numbers live
//! in the generated `RawMessageInfo` tables instead of a descriptor file):
//!
//! ```protobuf
//! message IcdfNotification {
//!   StringValue pkgName = 1;
//!   BoolValue   pinned = 2;
//!   BoolValue   onGoing = 3;
//!   StringValue key = 4;
//!   HeaderView  headerView = 5;
//!   ContractedChild contractedChild = 6;
//!   ExpandedChild expandedChild = 7;
//!   GroupState  groupState = 8;
//!   BoolValue   isCustomContent = 9;
//!   BoolValue   isVerification = 10;
//! }
//! message HeaderView {
//!   StringValue label = 1;
//!   BoolValue   showWhen = 2;
//!   Int64Value  when = 3;
//!   BytesValue  smallIcon = 4;
//!   StringValue headerTextSecondary = 5;
//!   StringValue headerText = 6;
//! }
//! message ContractedChild {
//!   StringValue contractedTitle = 1;
//!   StringValue contractedContent = 2;
//!   BytesValue  largeIcon = 3;
//!   ProgressState progress = 4;
//! }
//! message ReplyMsg {
//!   StringValue notificationKey = 1;
//!   StringValue replyText = 2;
//!   Int32Value  actionId = 3;
//! }
//! message IcdfAction {
//!   StringValue notificationKey = 1;
//!   Int32Value  actionId = 2;
//!   StringValue label = 3;
//!   BytesValue  icon = 4;
//!   BoolValue   smartReply = 5;
//! }
//! ```
//!
//! `google.protobuf.*Value` wrappers carry their payload in field 1, so a
//! wrapper decodes to its inner scalar and an absent wrapper is simply a missing
//! field.

use crate::icdf::{OafError, encode_varint, read_varint};

/// One notification snapshot decoded from an `IcdfNotification` message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteNotification {
    /// Android `StatusBarNotification` key (`0|pkg|id|tag|uid`); updates and
    /// deletes are matched on it.
    pub key: String,
    /// Package that posted the notification.
    pub package: String,
    /// Application label shown by the notification shade.
    pub label: String,
    /// Collapsed-child title.
    pub title: String,
    /// Collapsed-child body.
    pub content: String,
    /// `HeaderView.when` in milliseconds since the Unix epoch, `0` when absent.
    pub when_ms: i64,
    /// The notification is pinned.
    pub pinned: bool,
    /// The notification is ongoing (foreground service, call, …).
    pub on_going: bool,
    /// Raw small-icon bytes (PNG on current firmware).
    pub icon: Option<Vec<u8>>,
}

impl RemoteNotification {
    /// Human-readable label for the desktop notification: the app label, then
    /// the package name when the phone did not send one.
    pub fn display_label(&self) -> &str {
        if self.label.is_empty() {
            &self.package
        } else {
            &self.label
        }
    }

    /// Whether the snapshot carries anything a desktop notification can show.
    pub fn has_content(&self) -> bool {
        !self.title.is_empty() || !self.content.is_empty()
    }
}

/// A decoded protobuf field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value<'a> {
    /// Varint payload (bool, int32, int64, enum).
    Varint(u64),
    /// Length-delimited payload (string, bytes, embedded message).
    Bytes(&'a [u8]),
    /// Fixed 64-bit payload, skipped by this codec.
    Fixed64,
    /// Fixed 32-bit payload, skipped by this codec.
    Fixed32,
}

/// Iterates the fields of one protobuf message, skipping unknown wire types
/// after validating their framing so a truncated message is an error rather
/// than a silent partial decode.
struct Fields<'a> {
    input: &'a [u8],
}

impl<'a> Fields<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    fn next(&mut self) -> Result<Option<(u32, Value<'a>)>, OafError> {
        if self.input.is_empty() {
            return Ok(None);
        }
        let (tag, remaining) = read_varint(self.input)?;
        let wire_type = (tag & 7) as u8;
        let number = (tag >> 3) as u32;
        if number == 0 {
            return Err(OafError::InvalidProtobuf("zero field number"));
        }
        let (value, rest) = match wire_type {
            0 => {
                let (value, rest) = read_varint(remaining)?;
                (Value::Varint(value), rest)
            }
            2 => {
                let (length, rest) = read_varint(remaining)?;
                let length = usize::try_from(length)
                    .map_err(|_| OafError::InvalidProtobuf("field length overflow"))?;
                if length > rest.len() {
                    return Err(OafError::InvalidProtobuf(
                        "truncated length-delimited field",
                    ));
                }
                (Value::Bytes(&rest[..length]), &rest[length..])
            }
            1 => {
                if remaining.len() < 8 {
                    return Err(OafError::InvalidProtobuf("truncated fixed64"));
                }
                (Value::Fixed64, &remaining[8..])
            }
            5 => {
                if remaining.len() < 4 {
                    return Err(OafError::InvalidProtobuf("truncated fixed32"));
                }
                (Value::Fixed32, &remaining[4..])
            }
            other => {
                return Err(OafError::InvalidProtobuf(match other {
                    3 => "group fields are unsupported",
                    4 => "group end is unsupported",
                    _ => "unsupported wire type",
                }));
            }
        };
        self.input = rest;
        Ok(Some((number, value)))
    }
}

/// Decodes one `google.protobuf.StringValue`.
fn wrapped_string(bytes: &[u8]) -> Result<Option<String>, OafError> {
    let mut fields = Fields::new(bytes);
    while let Some((number, value)) = fields.next()? {
        if number == 1
            && let Value::Bytes(text) = value
        {
            return String::from_utf8(text.to_vec())
                .map(Some)
                .map_err(|_| OafError::InvalidUtf8);
        }
    }
    Ok(None)
}

/// Decodes one `google.protobuf.BytesValue`.
fn wrapped_bytes(bytes: &[u8]) -> Result<Option<&[u8]>, OafError> {
    let mut fields = Fields::new(bytes);
    while let Some((number, value)) = fields.next()? {
        if number == 1
            && let Value::Bytes(payload) = value
        {
            return Ok(Some(payload));
        }
    }
    Ok(None)
}

/// Decodes one `google.protobuf.BoolValue`.
fn wrapped_bool(bytes: &[u8]) -> Result<Option<bool>, OafError> {
    Ok(wrapped_varint(bytes)?.map(|value| value != 0))
}

/// Decodes the varint payload of `google.protobuf.Int32Value`/`Int64Value`.
fn wrapped_varint(bytes: &[u8]) -> Result<Option<u64>, OafError> {
    let mut fields = Fields::new(bytes);
    while let Some((number, value)) = fields.next()? {
        if number == 1
            && let Value::Varint(payload) = value
        {
            return Ok(Some(payload));
        }
    }
    Ok(None)
}

/// Decodes one `IcdfNotification` into a [`RemoteNotification`].
///
/// Unknown fields are skipped so newer firmware can add fields without breaking
/// the channel. A missing `key` makes the message unusable and yields `None`.
pub fn decode_notification(bytes: &[u8]) -> Result<Option<RemoteNotification>, OafError> {
    let mut notification = RemoteNotification::default();
    let mut fields = Fields::new(bytes);
    while let Some((number, value)) = fields.next()? {
        let Value::Bytes(payload) = value else {
            continue;
        };
        match number {
            1 => {
                if let Some(package) = wrapped_string(payload)? {
                    notification.package = package;
                }
            }
            2 => {
                if let Some(pinned) = wrapped_bool(payload)? {
                    notification.pinned = pinned;
                }
            }
            3 => {
                if let Some(on_going) = wrapped_bool(payload)? {
                    notification.on_going = on_going;
                }
            }
            4 => {
                if let Some(key) = wrapped_string(payload)? {
                    notification.key = key;
                }
            }
            5 => decode_header_view(payload, &mut notification)?,
            6 => decode_contracted_child(payload, &mut notification)?,
            // `expandedChild` (7) and `groupState` (8) carry rich styles that a
            // desktop toast cannot render; the contracted child is enough.
            9 | 10 => {}
            _ => {}
        }
    }
    Ok((!notification.key.is_empty()).then_some(notification))
}

/// Decodes `HeaderView` into `label`, `when_ms` and the small icon.
fn decode_header_view(bytes: &[u8], notification: &mut RemoteNotification) -> Result<(), OafError> {
    let mut fields = Fields::new(bytes);
    while let Some((number, value)) = fields.next()? {
        let Value::Bytes(payload) = value else {
            continue;
        };
        match number {
            1 => {
                if let Some(label) = wrapped_string(payload)? {
                    notification.label = label;
                }
            }
            3 => {
                if let Some(when) = wrapped_varint(payload)? {
                    notification.when_ms = when as i64;
                }
            }
            4 => {
                if let Some(icon) = wrapped_bytes(payload)? {
                    notification.icon = Some(icon.to_vec());
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Decodes `ContractedChild` into the collapsed title/body and the large icon.
fn decode_contracted_child(
    bytes: &[u8],
    notification: &mut RemoteNotification,
) -> Result<(), OafError> {
    let mut fields = Fields::new(bytes);
    while let Some((number, value)) = fields.next()? {
        let Value::Bytes(payload) = value else {
            continue;
        };
        match number {
            1 => {
                if let Some(title) = wrapped_string(payload)? {
                    notification.title = title;
                }
            }
            2 => {
                if let Some(content) = wrapped_string(payload)? {
                    notification.content = content;
                }
            }
            3 => {
                // Fall back to the large icon when the phone sent no small one.
                if notification.icon.is_none()
                    && let Some(icon) = wrapped_bytes(payload)?
                    && !icon.is_empty()
                {
                    notification.icon = Some(icon.to_vec());
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Decodes the `StringValue` streamed by `icdfDeleteNotification`.
pub fn decode_string_value(bytes: &[u8]) -> Result<Option<String>, OafError> {
    wrapped_string(bytes)
}

/// Decodes the `Int32Value` streamed by `icdfError`.
pub fn decode_int32_value(bytes: &[u8]) -> Result<Option<i32>, OafError> {
    Ok(wrapped_varint(bytes)?.map(|value| value as i32))
}

/// Encodes an empty protobuf message (`google.protobuf.Empty`).
pub fn empty_message() -> Vec<u8> {
    Vec::new()
}

/// Encodes a `StringValue`.
pub fn string_value(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 10 + text.len());
    if !text.is_empty() {
        out.push(0x0a);
        encode_varint(text.len() as u64, &mut out);
        out.extend_from_slice(text.as_bytes());
    }
    out
}

/// Encodes an `Int32Value`.
pub fn int32_value(value: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(11);
    if value != 0 {
        out.push(0x08);
        encode_varint(value as u64, &mut out);
    }
    out
}

/// Length-prefixed embedded message field.
fn embed(field: u8, message: &[u8], out: &mut Vec<u8>) {
    out.push(field);
    encode_varint(message.len() as u64, out);
    out.extend_from_slice(message);
}

/// Encodes a `ReplyMsg` used by the `icdfReplyMessage` RPC.
pub fn reply_msg(notification_key: &str, text: &str, action_id: i32) -> Vec<u8> {
    let mut out = Vec::new();
    let key = string_value(notification_key);
    if !key.is_empty() {
        embed(0x0a, &key, &mut out);
    }
    let reply = string_value(text);
    if !reply.is_empty() {
        embed(0x12, &reply, &mut out);
    }
    if action_id != 0 {
        embed(0x1a, &int32_value(action_id), &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icdf::encode_varint as varint;

    fn message_field(number: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        varint(u64::from(number << 3 | 2), &mut out);
        varint(payload.len() as u64, &mut out);
        out.extend_from_slice(payload);
        out
    }

    fn wrapped_text(text: &str) -> Vec<u8> {
        message_field(1, text.as_bytes())
    }

    #[test]
    fn decodes_official_notification_shape() {
        let mut header = [message_field(1, &wrapped_text("抖音"))].concat();
        // when = 1795944486031 (Int64Value)
        let mut when = vec![0x08];
        varint(1_795_944_486_031, &mut when);
        header.extend_from_slice(&message_field(3, &when));

        let contracted = [
            message_field(1, &wrapped_text("浩辰")),
            message_field(2, &wrapped_text("3条未读私信")),
        ]
        .concat();

        let notification = [
            message_field(1, &wrapped_text("com.ss.android.ugc.aweme")),
            message_field(
                4,
                &wrapped_text("0|com.ss.android.ugc.aweme|537|null|10304"),
            ),
            message_field(5, &header),
            message_field(6, &contracted),
        ]
        .concat();

        let decoded = decode_notification(&notification).unwrap().unwrap();
        assert_eq!(decoded.package, "com.ss.android.ugc.aweme");
        assert_eq!(decoded.key, "0|com.ss.android.ugc.aweme|537|null|10304");
        assert_eq!(decoded.label, "抖音");
        assert_eq!(decoded.title, "浩辰");
        assert_eq!(decoded.content, "3条未读私信");
        assert_eq!(decoded.when_ms, 1_795_944_486_031);
        assert!(decoded.has_content());
    }

    #[test]
    fn notification_without_key_is_rejected() {
        let notification = message_field(1, &wrapped_text("com.example"));
        assert_eq!(decode_notification(&notification).unwrap(), None);
    }

    #[test]
    fn reply_message_matches_field_order() {
        let encoded = reply_msg("key", "hello", 7);
        // notificationKey, replyText, actionId — in that order.
        assert_eq!(encoded[0], 0x0a);
        assert_eq!(encoded[encoded.len() - 4], 0x1a);
    }

    #[test]
    fn truncated_message_is_an_error() {
        let mut truncated = message_field(1, &wrapped_text("x"));
        truncated.pop();
        assert!(decode_notification(&truncated).is_err());
    }

    #[test]
    fn decodes_delete_and_error_streams() {
        assert_eq!(
            decode_string_value(&wrapped_text("0|pkg|1|null|100")).unwrap(),
            Some("0|pkg|1|null|100".to_string())
        );
        assert_eq!(decode_int32_value(&int32_value(3)).unwrap(), Some(3));
    }
}
