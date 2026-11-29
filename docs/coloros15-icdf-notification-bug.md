# ColorOS 15 ICDF 通知同步缺陷（Reno10 Pro / PHV110）

## 摘要

ColorOS 15 的 SystemUI 通过 ICDF gRPC 服务 `icdf.IcdfNotificationManager`
（OAF profile 同名，channel 104）向 PC 推送通知。PC 侧可以完成 profile 通告、
会话创建、方法表发布和 `icdfAddNotification` 订阅（手机日志均确认），但**手机
从不发送任何通知 payload**：SystemUI 在构建 `IcdfNotification` 时对每条通知都抛

```text
java.lang.IllegalArgumentException: Software rendering doesn't support hardware bitmaps
    at android.graphics.BaseCanvas.drawBitmap(BaseCanvas.java:201)
    at android.graphics.drawable.BitmapDrawable.draw(BitmapDrawable.java:561)
    at com.oplus.systemui.statusbar.notification.icdf.IcdfBuilder.drawable2Bitmap(IcdfBuilder.kt:436)
    at com.oplus.systemui.statusbar.notification.icdf.IcdfBuilder.drawable2Bytes(IcdfBuilder.kt:420)
    at com.oplus.systemui.statusbar.notification.icdf.IcdfBuilder.createBytesValue(IcdfBuilder.kt:394)
    at com.oplus.systemui.statusbar.notification.icdf.IcdfBuilder.createHeaderView(IcdfBuilder.kt:300)
    at com.oplus.systemui.statusbar.notification.icdf.IcdfBuilder.createIcdfNotification(IcdfBuilder.kt:46)
    at com.oplus.systemui.statusbar.notification.icdf.IcdfNotificationHelper.onAddNotification(IcdfNotificationHelper.kt:83)
    at com.oplus.systemui.statusbar.notification.icdf.IcdfNotificationHelper.onAddNotification(IcdfNotificationHelper.kt:70)
    at com.oplus.systemui.statusbar.notification.icdf.SynergyCallBackHelper$syncNotifications$1.run(SynergyCallBackHelper.kt:206)
```

bind 路径（通知面板显示时）同样命中：

```text
    at ...IcdfNotificationHelper.onAddNotification(IcdfNotificationHelper.kt:83)
    at ...SynergyCallBackHelper$onViewBound$1.run(SynergyCallBackHelper.kt:163)
```

## 复现环境

| 项 | 值 |
|---|---|
| 手机 | OPPO Reno10 Pro（PHV110），`PHV110_15.0.0.1351(CN01)`，ColorOS 15 |
| PC | oplus-connect daemon（Linux），OAF + ICDF，profile `icdf.IcdfNotificationManager` |
| 入参 | `create_service_request` → `[transport][01 00 00]` → `0x0f` 方法表 → `icdfAddNotification`(Empty) 等三条 server-streaming 订阅 |
| 结果 | 手机日志 `ServerStream create streamId 1/3/5`、`writeHeaders`、`PC_Synergy-->onConnectCanceled`（断开时）；PC 侧 0 条 Add/Delete |

## SystemUI 侧根因（字节码）

`IcdfBuilder.drawable2Bitmap(Drawable)` 的 smali 显示它用软件位图承载图标：

```text
Drawable.getIntrinsicWidth()/getIntrinsicHeight()
Bitmap.createBitmap(w, h, ARGB_8888)      # 软件位图
new Canvas(bitmap)                        # 软件 Canvas
Drawable.setBounds(0, 0, w, h)
Drawable.draw(canvas)                     # 若 Drawable 内含 hardware Bitmap → IllegalArgumentException
```

而 SystemUI 的通知图标来源（ColorOS 的图标缓存/`Icons`）给出的是
`Bitmap.Config.HARDWARE` 的 BitmapDrawable，于是 `Canvas.drawBitmap` 直接抛异常。
异常在 `syncNotifications$1.run` 的循环里被逐条捕获，循环继续，所以一个 batch
里可以连续看到多条相同异常，但**没有任何一条构建成功**。

## 已排除的因素

- 不是图标类型：系统计时器、OPPO 互传、天气、抖音、多邻国（`Icon(typ=BITMAP)`）
  以及 SystemUI 自己的通知全部失败。
- 不是应用状态：重启整机、开机 4 分钟内连接、清空通知、禁用/恢复应用后行为一致。
- 不是 PC 帧格式：明文与 DBS 业务封装（AES-128-GCM）两种 OAF 载荷、rpc 方法表
  `flags` 0/2 都试过；订阅本身在两种情况下都被接受，异常与载荷格式无关。
- 不是时序：订阅后立即触发通知（bind 路径）与批量同步（`syncNotifications`）都命中
  同一异常。

## 影响与建议

- 在 `IcdfBuilder` 修复前，ColorOS 15 的 ICDF 通知通道无法向任何 PC 送出内容；
  该缺陷与客户端实现无关，官方 Windows 客户端理论上也会命中（建议用官方客户端
  在同一台/同固件设备上复测确认）。
- 建议修复：在 `drawable2Bitmap` 中把硬件 Bitmap 复制为软件位图
  （例如 `bitmap.copy(Bitmap.Config.ARGB_8888, false)`），或在取图标时请求
  软件配置；同时给 `createHeaderView` 增加图标为空/不可绘制的降级路径。

## 相关提交

- `3726ef6` feat(notification): ColorOS 15 ICDF 通知通道实现
- `8a74073` test(notification): ICDF 路由单测
- `1fc39fe` docs(notification): 真机证据与阻塞结论
