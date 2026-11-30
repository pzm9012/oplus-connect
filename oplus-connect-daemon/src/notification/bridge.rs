//! Windows 客户端桥接。
//!
//! ColorOS 15 的配件通道要求手机先通过 BLE OOB 完成证书 attestation，Linux
//! 侧复刻成本高；因此在 Windows 上跑官方客户端负责 BLE/P2P/TLS 与 attestation，
//! 由一个轻量助手把 `C:\Logs\ServiceLog.log` 里的 `AddNotificationback` JSON
//! 通过 TCP 转发给本进程，再转成桌面通知。
//!
//! 桥接协议是换行分隔的 JSON，每行一条：
//!
//! ```json
//! {"op":"add","key":"abc","label":"微信","title":"张三","content":"你好","icon_b64":null}
//! {"op":"remove","key":"abc"}
//! ```
//!
//! 信封字段之外的内容原样转给桌面通知后端；`icon_b64` 可选（官方日志只有图标
//! 长度，没有图标字节，所以通常为 null）。

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::panta;

const MAX_LINE_BYTES: usize = 256 * 1024;
const BRIDGE_PREFIX: &str = "bridge:";

#[derive(Debug, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "lowercase")]
enum BridgeMessage {
    Add {
        key: String,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        content: Option<String>,
        #[serde(default, rename = "icon_b64")]
        icon_base64: Option<String>,
    },
    Remove {
        key: String,
    },
}

impl BridgeMessage {
    fn parse(line: &str) -> Option<Self> {
        serde_json::from_str::<Self>(line.trim()).ok()
    }

    fn notification_key(&self) -> String {
        let key = match self {
            Self::Add { key, .. } | Self::Remove { key } => key,
        };
        format!("{BRIDGE_PREFIX}{key}")
    }
}

fn dispatch(message: BridgeMessage) {
    let notification_key = message.notification_key();
    match message {
        BridgeMessage::Add {
            label,
            title,
            content,
            icon_base64,
            ..
        } => {
            let label = label.unwrap_or_else(|| "手机通知".to_owned());
            let title = title.unwrap_or_default();
            let content = content.unwrap_or_default();
            panta::show_desktop_notification(
                &notification_key,
                &label,
                &title,
                &content,
                icon_base64.as_deref(),
            );
            debug!("bridge notification {notification_key}: {title} / {content}");
        }
        BridgeMessage::Remove { .. } => {
            panta::close_desktop_notification(&notification_key);
        }
    }
}

async fn serve_connection(
    mut peer: tokio::net::TcpStream,
    address: std::net::SocketAddr,
) -> std::io::Result<()> {
    info!("bridge client connected: {address}");
    let (reader, _writer) = peer.split();
    let mut lines = BufReader::new(reader);
    let mut line = String::new();
    loop {
        line.clear();
        let read = lines.read_line(&mut line).await?;
        if read == 0 {
            break;
        }
        if line.len() > MAX_LINE_BYTES {
            warn!("bridge line from {address} exceeds {MAX_LINE_BYTES} bytes, dropped");
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match BridgeMessage::parse(trimmed) {
            Some(message) => dispatch(message),
            None => warn!("bridge message from {address} could not be parsed: {trimmed}"),
        }
    }
    info!("bridge client disconnected: {address}");
    Ok(())
}

/// 接受 Windows 助手的连接，直到监听器被关闭。
pub async fn serve(listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, address)) => {
                if let Err(error) = serve_connection(stream, address).await {
                    warn!("bridge connection {address} failed: {error}");
                }
            }
            Err(error) => warn!("bridge accept failed: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_add_message() {
        let line = r#"{"op":"add","key":"k1","label":"微信","title":"张三","content":"你好","icon_b64":null}"#;
        let message = BridgeMessage::parse(line).expect("parse");
        assert_eq!(
            message,
            BridgeMessage::Add {
                key: "k1".to_owned(),
                label: Some("微信".to_owned()),
                title: Some("张三".to_owned()),
                content: Some("你好".to_owned()),
                icon_base64: None,
            }
        );
        assert_eq!(message.notification_key(), "bridge:k1");
    }

    #[test]
    fn parses_remove_and_minimal_add() {
        assert_eq!(
            BridgeMessage::parse(r#"{"op":"remove","key":"k9"}"#),
            Some(BridgeMessage::Remove {
                key: "k9".to_owned()
            })
        );
        assert_eq!(
            BridgeMessage::parse(r#"{"op":"add","key":"k2"}"#),
            Some(BridgeMessage::Add {
                key: "k2".to_owned(),
                label: None,
                title: None,
                content: None,
                icon_base64: None,
            })
        );
    }

    #[test]
    fn rejects_unknown_shapes() {
        assert!(BridgeMessage::parse("not json").is_none());
        assert!(BridgeMessage::parse(r#"{"op":"nope","key":"x"}"#).is_none());
    }
}
