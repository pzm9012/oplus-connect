//! ONet accessory channel (`com.heytap.accessory` / HeyTap Accessory Framework).
//!
//! The official Windows client carries notifications over the *accessory*
//! transport (Wi-Fi Direct TCP `46888`, Bluetooth RFCOMM ch11), not over the
//! panta SCP channel. This module implements the parts of that channel that
//! are recoverable from a capture; see `docs/onet-accessory-channel.md` for the
//! frame-level evidence and for what is still missing (accessory discovery and
//! the UKey2 accessory authentication).
//!
//! On the wire every message is a length-prefixed OAF body:
//!
//! ```text
//! u16 length (big endian, body bytes, excludes the length itself)
//! body: u16 message type + payload
//! ```
//!
//! The message types observed in the reference capture:
//!
//! | type | direction | meaning |
//! |---|---|---|
//! | `0x0100` | PC → phone | endpoint info request (`OAFP_M…`) |
//! | `0x0200` | phone → PC | endpoint info reply (`OAFP_B…`) |
//! | `0x1002` / `0x1101` / `0x1202` | both | accessory authentication / channel setup |
//! | `0x0004` | both | OAF session (create/accept), same layout as `panta` |
//! | `0x0008` | both | OAF service negotiation, same layout as `panta` |
//! | `0x0af4` | both | DBS business session (JSON payloads) |
//!
//! Everything from `0x0004` on reuses the panta OAF message bodies verbatim;
//! only the transport below them differs.

pub mod proto;

/// Default TCP port the phone dials for the accessory data channel.
pub const ONET_DATA_PORT: u16 = 46888;

/// Endpoint-info request (`OAFP_M…`, PC → phone).
pub const ONET_HELLO_REQUEST: u16 = 0x0100;
/// Endpoint-info reply (`OAFP_B…`, phone → PC).
pub const ONET_HELLO_REPLY: u16 = 0x0200;

/// Accessory authentication / channel setup messages.
pub const ONET_AUTH_CHALLENGE: u16 = 0x1002;
pub const ONET_AUTH_RESPONSE: u16 = 0x1101;
pub const ONET_AUTH_RESULT: u16 = 0x1202;

/// OAF session management (create service, confirm, cancel).
pub const ONET_SESSION: u16 = 0x0004;
/// OAF service advertisement / registration / bind.
pub const ONET_SERVICE: u16 = 0x0008;
/// DBS business session (the JSON `mPayLoad` envelopes).
pub const ONET_BUSINESS: u16 = 0x0af4;

/// Reads one length-prefixed ONet message from `reader`.
pub async fn read_message<R>(reader: &mut R) -> std::io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut length = [0u8; 2];
    reader.read_exact(&mut length).await?;
    let size = u16::from_be_bytes(length) as usize;
    if size == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "empty ONet message",
        ));
    }
    let mut body = vec![0u8; size];
    reader.read_exact(&mut body).await?;
    Ok(body)
}

/// Writes one length-prefixed ONet message.
pub async fn write_message<W>(writer: &mut W, body: &[u8]) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let size = u16::try_from(body.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "ONet message too large")
    })?;
    writer.write_all(&size.to_be_bytes()).await?;
    writer.write_all(body).await?;
    writer.flush().await
}

/// Message type of an ONet body. Bodies shorter than two bytes have no type.
pub fn message_type(body: &[u8]) -> Option<u16> {
    body.get(0..2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Endpoint-info reply captured at 2026-11-30 00:09:31 (phone → PC).
    const HELLO_REPLY: &str = "02000a4f4146505f42333245414631313346384633423637394645\
        374434373832383342323333200802fff5060\
        650485631313007044f50504f0814e6b4bae6b88ae79a842052656e6f31302050726f\
        0a080c7f0d010edab5b6ff36e0317f";

    /// Service advertisement captured at 00:09:31 (PC → phone).
    const SERVICE_LIST: &str = "00080102000000000a73797374656d3a73747265616d7472616e\
        736665723b73797374656d3a66696c657472616e736665723b6170703a756e6974652e\
        6f706c75732e6f6e65743b696364662e496364664e6f74696669636174696f6e4d616e\
        616765723b6170703a636c6970626f617264736572766963653b6170703a66696c6573\
        6572766963653b6170703a696e707574736572766963653b6170703a696e666f736572\
        766963653b696364662e736572766963652e617564696f3b64666d2e73657276696365\
        313b";

    fn hex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..cleaned.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&cleaned[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn hello_reply_parses_endpoint_info() {
        let body = hex(HELLO_REPLY);
        assert_eq!(message_type(&body), Some(ONET_HELLO_REPLY));
        let info = proto::EndpointInfo::parse(&body).expect("endpoint info");
        assert!(info.peer_id.starts_with("OAFP_B"));
        assert_eq!(info.tag(proto::TAG_MODEL), Some(b"PHV110".as_slice()));
        assert_eq!(info.tag(proto::TAG_BRAND), Some(b"OPPO".as_slice()));
        let name = info.tag(proto::TAG_NAME).expect("friendly name");
        assert_eq!(String::from_utf8_lossy(name), "洺渊的 Reno10 Pro");
    }

    #[test]
    fn service_list_lists_all_profiles() {
        let body = hex(SERVICE_LIST);
        assert_eq!(message_type(&body), Some(ONET_SERVICE));
        let list = proto::ServiceList::parse(&body).expect("service list");
        assert_eq!(list.profiles.len(), 10);
        assert!(
            list.profiles
                .iter()
                .any(|profile| profile == "icdf.IcdfNotificationManager")
        );
        assert!(
            list.profiles
                .iter()
                .any(|profile| profile == "app:clipboardservice")
        );
    }

    #[test]
    fn message_reader_round_trips_a_framed_message() {
        let body = hex(HELLO_REPLY);
        let mut framed = (body.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&body);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let mut reader = &framed[..];
            let read = read_message(&mut reader).await.unwrap();
            assert_eq!(read, body);
        });
    }
}
