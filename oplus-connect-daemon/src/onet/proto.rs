//! ONet accessory-channel message bodies.
//!
//! Only the messages that are unambiguous from the reference capture are
//! modelled here; everything else is preserved as raw bytes so a future
//! session can be replayed or compared byte for byte.

/// Endpoint-info tags observed in the `OAFP_…` hello payloads.
///
/// The phone (and the official client) put the model, brand and friendly name
/// into a trailing TLV block; a few fixed fields precede it and a short
/// trailer follows, so the parser looks for the longest valid TLV chain
/// instead of assuming a fixed offset.
pub const TAG_MODEL: u8 = 0x06;
pub const TAG_BRAND: u8 = 0x07;
pub const TAG_NAME: u8 = 0x08;
pub const TAG_EXTRA: u8 = 0x0a;

/// Parsed `OAFP_…` endpoint information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointInfo {
    /// The `OAFP_<X><32 hex>` peer id.
    pub peer_id: String,
    /// The remaining bytes after the peer id, in wire order.
    pub tail: Vec<u8>,
    /// The TLV fields found in `tail`.
    pub fields: Vec<(u8, Vec<u8>)>,
}

impl EndpointInfo {
    /// Parses an endpoint-info body (`0x0100` or `0x0200`).
    pub fn parse(body: &[u8]) -> Option<Self> {
        let start = body.windows(5).position(|window| window == b"OAFP_")?;
        // The peer id is an ASCII run (`OAFP_` + 30 hex characters); stop at
        // the first non-printable byte, which is where the endpoint-info
        // fields start.
        let end = body[start..]
            .iter()
            .position(|byte| !(0x21..=0x7e).contains(byte))
            .map(|offset| start + offset)
            .unwrap_or(body.len());
        if end - start > 48 {
            return None;
        }
        let peer_id = String::from_utf8(body[start..end].to_vec()).ok()?;
        let tail = body.get(end..)?.to_vec();
        let fields = longest_tlv_chain(&tail);
        Some(Self {
            peer_id,
            tail,
            fields,
        })
    }

    /// The value of `tag`, if the trailing TLV block carries it.
    pub fn tag(&self, tag: u8) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(field_tag, _)| *field_tag == tag)
            .map(|(_, value)| value.as_slice())
    }
}

/// Returns the longest run of `(tag, len, value)` records that consumes whole
/// bytes. The hello payloads carry a short non-TLV prefix and trailer, so the
/// chain is located by scanning instead of assuming a fixed layout.
fn longest_tlv_chain(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut best: Vec<(u8, Vec<u8>)> = Vec::new();
    for start in 0..bytes.len() {
        let mut fields = Vec::new();
        let mut offset = start;
        while offset + 2 <= bytes.len() {
            let tag = bytes[offset];
            let length = bytes[offset + 1] as usize;
            if !(1..=TAG_EXTRA).contains(&tag) || offset + 2 + length > bytes.len() {
                break;
            }
            fields.push((tag, bytes[offset + 2..offset + 2 + length].to_vec()));
            offset += 2 + length;
        }
        // The hello carries a few fixed fields before the TLV block; a scan
        // starting one byte early can produce a short binary "field" that
        // shadows the real one (tag 8 with two bytes). Require the chain's
        // first value to be printable text.
        let printable_first = fields
            .first()
            .is_some_and(|(_, value)| std::str::from_utf8(value).is_ok());
        if fields.len() > best.len() && printable_first {
            best = fields;
        }
    }
    best
}

/// Builds the PC endpoint-info request (`0x0100`) in the exact shape the
/// official client used: a fixed 30-byte field block, the model/brand/name
/// TLVs and the two-byte trailer.
pub fn encode_hello_request(peer_id: &str, name: &str, vendor: &str, product: &str) -> Vec<u8> {
    // Fixed block captured from `OAFP_M…` (2026-11-30 00:09:31).
    const FIXED: [u8; 37] = [
        0x20, 0x0d, 0x01, 0x00, 0x02, 0x00, 0x00, 0x03, 0x03, 0xfe, 0x04, 0x27, 0x10, 0x02, 0xff,
        0xfb, 0x05, 0x00, 0x0a, 0x0b, 0x02, 0x0d, 0x01, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x08, 0x00, 0x07, 0x00, 0x06, 0x00,
    ];
    let mut body = vec![0x01, 0x00, 0x02];
    body.extend_from_slice(peer_id.as_bytes());
    body.extend_from_slice(&FIXED[..31]);
    body.extend_from_slice(&[0x08, name.len() as u8]);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&[0x07, vendor.len() as u8]);
    body.extend_from_slice(vendor.as_bytes());
    body.extend_from_slice(&[0x06, product.len() as u8]);
    body.extend_from_slice(product.as_bytes());
    body.extend_from_slice(&[0x0a, 0x06, 0x0c, 0x0a]);
    body
}

/// The service list / registration message (`0x0008`), whose layout matches the
/// panta OAF message bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceList {
    /// `0x01` advertisement, `0x02` registration, `0x03` bind.
    pub sub_type: u8,
    /// The profile names carried by the message.
    pub profiles: Vec<String>,
}

impl ServiceList {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() < 10 || body[0..2] != [0x00, 0x08] {
            return None;
        }
        let sub_type = body[2];
        let count = *body.get(8)? as usize;
        if count > 32 {
            return None;
        }
        let text = String::from_utf8_lossy(&body[9..]).to_string();
        let profiles = text
            .split(';')
            .filter(|profile| !profile.is_empty() && profile.chars().all(|c| c.is_ascii_graphic()))
            .map(str::to_string)
            .take(count)
            .collect::<Vec<_>>();
        if profiles.len() != count {
            return None;
        }
        Some(Self { sub_type, profiles })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..cleaned.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&cleaned[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn parses_the_phone_hello() {
        let body = hex(concat!(
            "02000a4f4146505f42333245414631313346384633423637394645374434373832383342323333",
            "200802fff5060650485631313007044f50504f0814e6b4bae6b88ae79a842052656e6f313020",
            "50726f0a080c7f0d010edab5b6ff36e0317f"
        ));
        let info = EndpointInfo::parse(&body).unwrap();
        assert_eq!(info.peer_id, "OAFP_B32EAF113F8F3B679FE7D478283B233");
        assert_eq!(info.tag(TAG_MODEL), Some(b"PHV110".as_slice()));
        assert_eq!(info.tag(TAG_BRAND), Some(b"OPPO".as_slice()));
        assert_eq!(
            String::from_utf8_lossy(info.tag(TAG_NAME).unwrap()),
            "洺渊的 Reno10 Pro"
        );
    }

    #[test]
    fn parses_the_pc_hello() {
        let body = hex(concat!(
            "0100024f4146505f4d3030303030303030303030304631394346363143323036324144323933",
            "38200d01000200000303fe04271002fffb05000a0b020d010e000000000000080b505a4d3930",
            "31322d573131070b6d616e7566612d74657374060c70726f647563742d746573740a060c0a"
        ));
        let info = EndpointInfo::parse(&body).unwrap();
        assert_eq!(info.peer_id, "OAFP_M000000000000F19CF61C2062AD2938");
        assert_eq!(info.tag(TAG_NAME), Some(b"PZM9012-W11".as_slice()));
        assert_eq!(info.tag(TAG_BRAND), Some(b"manufa-test".as_slice()));
        assert_eq!(info.tag(TAG_MODEL), Some(b"product-test".as_slice()));
    }

    #[test]
    fn encodes_the_pc_hello_in_the_captured_shape() {
        let body = encode_hello_request(
            "OAFP_M000000000000F19CF61C2062AD2938",
            "PZM9012-W11",
            "manufa-test",
            "product-test",
        );
        assert_eq!(body[0..3], [0x01, 0x00, 0x02]);
        let info = EndpointInfo::parse(&body).unwrap();
        assert_eq!(info.peer_id, "OAFP_M000000000000F19CF61C2062AD2938");
        assert_eq!(info.tag(TAG_NAME), Some(b"PZM9012-W11".as_slice()));
        assert_eq!(info.tag(TAG_BRAND), Some(b"manufa-test".as_slice()));
        assert_eq!(info.tag(TAG_MODEL), Some(b"product-test".as_slice()));
    }

    #[test]
    fn parses_the_service_advertisement() {
        let body = hex(concat!(
            "00080102000000000a73797374656d3a73747265616d7472616e736665723b73797374656d",
            "3a66696c657472616e736665723b6170703a756e6974652e6f706c75732e6f6e65743b6963",
            "64662e496364664e6f74696669636174696f6e4d616e616765723b6170703a636c6970626f",
            "617264736572766963653b6170703a66696c65736572766963653b6170703a696e70757473",
            "6572766963653b6170703a696e666f736572766963653b696364662e736572766963652e61",
            "7564696f3b64666d2e73657276696365313b"
        ));
        let list = ServiceList::parse(&body).unwrap();
        assert_eq!(list.sub_type, 0x01);
        assert_eq!(list.profiles.len(), 10);
        assert_eq!(list.profiles[0], "system:streamtransfer");
        assert!(
            list.profiles
                .contains(&"icdf.IcdfNotificationManager".to_string())
        );
    }

    #[test]
    fn rejects_truncated_bodies() {
        assert!(EndpointInfo::parse(&[0x00]).is_none());
        assert!(ServiceList::parse(&[0x00, 0x08]).is_none());
    }
}
