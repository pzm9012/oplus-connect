# Windows 客户端通知桥接

ColorOS 15 的配件通道（`com.heytap.accessory` / ONet）要求手机先通过 **BLE OOB** 完成
证书 attestation，PC 端才能用 TLS 建立配件通道。Linux 侧复刻这条链路还缺 BLE GATT
协议与 attestation 报文格式（见 [onet-accessory-channel.md](onet-accessory-channel.md)）。

桥接方案绕开这一层：让 **Windows 官方「OPPO 互联 / PC Connect」客户端** 负责
BLE/P2P/TLS 与 attestation，Linux 侧只接收它已经解密的通知。

## 架构

```
手机 ──BLE/P2P/TLS──> Windows 官方客户端
                          │ 写 C:\Logs\ServiceLog.log
                          │   AddNotificationback: {"PkgName":…,"Key":…,"ContractedContent":…}
                          ▼
                windows/notification-bridge.ps1   （tail 日志、抽 JSON）
                          │ TCP 47600，每行一个 JSON
                          ▼
        oplus-connect-daemon  notification::bridge
                          │
                          ▼
                桌面通知（notify-rust / D-Bus）
```

## Windows 侧

1. 确认官方客户端能正常连上手机（跨屏互联已配对、通知同步已打开）。
2. 以 PowerShell 运行：

```powershell
# Linux 机器的局域网地址
.\windows\notification-bridge.ps1 -LinuxHost 192.168.1.171 -Port 47600
```

脚本会 tail `C:\Logs\ServiceLog.log`，把形如
`{"PkgName":"com.tencent.mm","Key":"…","ContractedContent":"…"}` 的行抽出来转发。
断线会自动重连。

> 若日志路径不同，用 `-LogPath` 指定；客户端日志里没有标题字段时，`title` 回退为包名。

## Linux 侧

启动守护进程时设置监听地址（默认关闭）：

```fish
set -x OPLUS_BRIDGE_LISTEN 0.0.0.0:47600
./oplus-connect-daemon
```

systemd 用户单元里同样加一行 `Environment=OPLUS_BRIDGE_LISTEN=0.0.0.0:47600`。

## 桥接协议

换行分隔 JSON，每行一条：

```json
{"op":"add","key":"abc","label":"微信","title":"张三","content":"你好","icon_b64":null}
{"op":"remove","key":"abc"}
```

- `key` 是通知唯一键，桌面通知的 tag 为 `bridge:<key>`；
- `label`/`title`/`content` 缺省时分别回退为 `手机通知`/空/空；
- `icon_b64` 可选：官方日志只带图标长度（`SmallIconImageLen`），没有图标字节，通常为 null。

## 限制

- 只能同步日志里已经打印的通知（官方客户端当前会把 JSON 头写进 ServiceLog）；
- 通知的点击、回复、删除等回传动作不支持，仅做单向展示；
- Windows 与 Linux 需在同一局域网；Windows 防火墙需放行出站到 47600（一般默认允许）。
