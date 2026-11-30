# ONet 配件通道（HeyTap Accessory Framework）实现记录

本文记录 2026-11-30 对官方 Windows 客户端「跨屏互联」的 ONet 配件通道所做的
逆向、已在仓库实现的协议层，以及仍然缺失的部分。

> 证据来源：`C:\oplus-capture\captures\20261129-2353`（Wi-Fi Direct 抓包、
> `adb logcat`、客户端 `C:\Logs\ServiceLog.log`），手机 OPPO Reno10 Pro
>（PHV110，ColorOS 15 `PHV110_15.0.0.1351(CN01)`），客户端 `PC Connect.exe`
> 14.0.6.190。

## 1. 这条通道是什么

ColorOS 的跨屏互联有两条独立链路：

| 链路 | 用途 | 本项目状态 |
|---|---|---|
| panta（SCP 10150/10152/10155 + OAF 会话） | 剪贴板、ICDF 通知（批量）、DBS | 已实现 |
| **ONet 配件通道**（`com.heytap.accessory` / AF SDK） | 官方客户端的通知、DBS、投屏信令 | **本文** |

官方客户端把通知放在 ONet 上：Wi-Fi Direct 时是手机拨 `PC:46888`（P2P GO
`192.168.137.1`），蓝牙时是手机拨 `RFCOMM ch11` + BLE GATT。panta 通道上的
ICDF 通知只能拿到批量推送，增量推送（`onViewBound`）依赖 ONet 连接（见
`oplus-connect-protocol.md` 的同名小节）。

## 2. 帧格式

每条消息（TCP 流上）是长度前缀 + OAF 体：

```text
u16 长度（大端，指 body 字节数，不含自身）
body: u16 消息类型 + payload
```

抓包中出现的类型：

| 类型 | 方向 | 含义 |
|---|---|---|
| `0x0100` | PC → 手机 | 端点信息请求（`OAFP_M…`） |
| `0x0200` | 手机 → PC | 端点信息应答（`OAFP_B…`） |
| `0x1002` / `0x1101` / `0x1202` | 双向 | 配件认证 / 通道参数 |
| `0x0004` | 双向 | OAF 会话（创建/接受），与 panta 同构 |
| `0x0008` | 双向 | OAF 服务协商（列表/注册/bind），与 panta 同构 |
| `0x0af4` | 双向 | DBS 业务会话（`mPayLoad` JSON） |

`0x0004` 之后的 OAF 体与 panta 通道**逐字节相同**，只是承载在 ONet 上；
例如服务列表消息 `00 08 01 02 00 00 00 00 0a "system:streamtransfer;…"` 两者一致。

## 3. 握手与通道建立（抓包时间线）

```text
PC   → 手机   0x0100  OAFP_M0000…2938  + 端点信息（名字/厂商/型号 TLV）
手机 → PC     0x0200  OAFP_B32EAF…B233 + 端点信息（PHV110 / OPPO / 洺渊的 Reno10 Pro）
手机 → PC     0x1002  配件认证挑战（含 KSC alias 0x0E63、MAC 50D83BD6E082 等）
PC   → 手机   0x1101  认证响应（PC id "02816398" + 12 字节令牌）
手机 → PC     0x1202  认证结果
手机 → PC     0x0008  服务列表（streaming;filetransfer;…）
PC   → 手机   0x0008  服务列表（10 个 profile，含 icdf.IcdfNotificationManager）
手机 → PC     0x0008  注册（服务名 + agent + capabilities）
PC   → 手机   0x0004  建会话（app:unite.oplus.onet 等）
手机 → PC     0x0af4  DBS 业务会话（topic sync / account match 等 JSON）
…
PC   → 手机   0x000f ICDF 方法表（明文）
PC   → 手机   0x04…   密封的 ICDF 调用帧（[transport][0x04][u64 seq][u64 seed][cipher]）
手机 → PC     0x04…   密封的通知推送（响应头 + 每条通知 450–550B）
```

端点信息（`OAFP_` 之后）是“固定字段块 + TLV + 尾部”：

- TLV：`0x06` 型号（手机上是 `PHV110`）、`0x07` 厂商、`0x08` 友好名、
  `0x0a` 二进制块；
- 手机侧实现类 `sh.d`（`EndpointInfoParams`）的字段表确认了这些项：
  `mApduSize / mClMode / mCompressionBit / mDevCategory / mErrorCode /
  mFriendlyName / mVendorId / mMaxSessions / mMessageType / mNegotiableParams /
  mPeerId / mProductId / mProtocolVersion / mPeerAuthVersion /
  mServiceProfileCount / mSlTimeout / mSsduSize / mStatus / mTlMode /
  mTlWindowSize / mNegotiableConnectionMode / mWifiAddress / mInsecureFlag`。

## 4. 认证与加密

- 配件框架使用 **UKey2**（`accessory.apk` 内可见
  `com.google.security.securegcm.Ukey2HandshakeCipher`、`HandshakeCipher`、
  `AuthenticationToken`），与 panta 的 SCP/UKey2 同源但**密钥来源不同**：
  手机侧日志显示连接请求带 `kscAlias=*(8)0E63`，密钥由配件配对（扫码 /
  蓝牙配对）产生，不是 panta 的 KSC。
- 通道上的 ICDF 调用帧是密封的：`[transport][0x04][u64 seq][u64 seed][cipher]`
  （两个 u64，panta 方向是 `[transport][u16 delivery][0x04][u64 seed][cipher]`，
  两者不能混用——把 panta 的封法套到 ONet 上会被手机拒绝）。
- 手机侧状态机（日志）：`ACCESSORY_STATE_CONNECTING_AUTH_IN_PROGRESS` →
  `CONNECTING_PD_IN_PROGRESS` → `CONNECTED`，`PTC.CONN.TransportProxyImpl`
  的 `OPEN_CONNECTION` 请求里能看到 `uidType`/`insecureFlag`/`kscAlias`。

## 5. 仓库内已实现

- [`oplus-connect-daemon/src/onet/mod.rs`](../oplus-connect-daemon/src/onet/mod.rs)：
  - 长度前缀帧的读写（`read_message` / `write_message`）；
  - 消息类型常量（`0x0100/0x0200/0x1002/0x1101/0x1202/0x0004/0x0008/0x0af4`）；
  - `message_type()`。
- [`oplus-connect-daemon/src/onet/proto.rs`](../oplus-connect-daemon/src/onet/proto.rs)：
  - `EndpointInfo`：`OAFP_M…`/`OAFP_B…` 解析（peer id + TLV 链，标签 0x06/0x07/0x08/0x0a）；
  - `encode_hello_request()`：按抓包形状生成 PC 端点信息；
  - `ServiceList`：`0x0008` 服务列表/注册解析；
  - 8 个单测，全部用抓包字节作向量。
- 验证：`cargo test onet` 8/8 通过。

## 6. 缺口与路线

要真正和手机建立 ONet 通道，还缺三块，按依赖顺序：

1. **发现与 P2P 组网**：官方客户端创建 Wi-Fi Direct GO（或 BLE 广播），手机经
   `OAFP2pManager` 加入。Linux 侧需要 `wpa_supplicant` 的 P2P GO 能力，或复刻
   扫码配对（客户端 H5 参数 `pc-assistant-cn.allawnfs.com/h5/index.html?param=…`）。
2. **配件认证**：UKey2 交换 + 配件配对密钥（`kscAlias`）。需要拿到配对流程
   （扫码内容 / 蓝牙配对）里派生的密钥；手机侧 `accessory.apk` 有 UKey2 实现，
   客户端侧在 `pantaConnSDKDll.dll` / `ClientSdkCPP.dll`（原生，需反汇编）。
3. **通道加密**：ONet 的密封帧（两个 u64 头）与业务密钥绑定，需确认密钥派生
   输入（seq/seed 与 kscAlias 的关系）。

现实评估：完整复刻 AF SDK 是数周量级的工作。若目标是尽快在 Linux 上拿到通知，
更短的路径是**Windows 桥接**：在 Windows 上跑官方客户端（它已能完整收到通知），
写一个小助手把 `CS_API_icdfAddNotification` 回调或 `C:\Logs\ServiceLog.log` 的
`AddNotificationback` 转发到局域网上的 Linux daemon。本项目已具备 Linux 侧的通知
显示与 ICDF 解析，缺的只是把 Windows 侧的数据接过来。

## 7. 复现命令

```bash
# 解析抓包（需要 pcapng 与 VLAN 处理）
python3 workspace/analysis/win-capture/pcapng.py <pcapng> 46888 | head -40

# 协议层单测
cargo test --release --manifest-path oplus-connect-daemon/Cargo.toml onet
```
