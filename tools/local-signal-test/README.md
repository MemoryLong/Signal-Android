# Signal-Android 自建 Signal-Server 客户端联调设计

本文档只负责 **Android 客户端侧**：`playStagingDebug` 构建、staging 地址与信任配置、`libsignal` 域名与根证书补丁、真机安装和客户端验收排查。

服务端设计分为三份：网络入口（DNS/DDNS、portproxy、防火墙、IPv6）见 `D:\Signal-Server\deploy\DESIGN-network.md`；
Signal 服务端架构与协议/能力缺口见 `D:\Signal-Server\deploy\DESIGN-signal-architecture.md`；
自部署配置、TLS/PKCS12 与部署运维见 `D:\Signal-Server\deploy\DESIGN-selfhost-deployment.md`。本文档只声明客户端依赖的服务端交付契约，不重复服务端实现设计。

**不要用于生产构建，也不要提交任何二进制文件、证书、私钥或 `.env`。**

---

## 1. 目标与边界

### 1.1 目标

| 编号 | 目标 | 优先级 |
|---|---|---|
| G1 | 真机完成注册、PIN、联系人发现、Storage/Sticker、预密钥同步与消息收发 | P0 |
| G2 | 保留原生 gRPC + h2 RFC 8441 Extended CONNECT，不降级为旧版 REST-over-WebSocket | P0 |
| G3 | 仅影响 staging 构建，生产配置不变 | P0 |

### 1.2 客户端范围

- 客户端只使用公网域名：不写服务器 IP，不使用 hosts 覆盖、`adb reverse` 或明文 HTTP；也不回退到 Signal 官方域名或官方静态 IP。
- 客户端负责地址配置、系统 CA 额外信任、`libsignal` 补丁 AAR、依赖校验与客户端验收。
- 服务端 DNS、证书签发/续签、L4 转发、端口发布、防火墙及公网安全配置不在本文档修改范围内。

### 1.3 客户端依赖的服务端交付契约

由服务端三份设计文档落实并验收（Phase 6 本地兼容服务待实施；网络见 `DESIGN-network.md`，协议见 `DESIGN-signal-architecture.md`，证书/部署见 `DESIGN-selfhost-deployment.md`）：

- `grpc.signal.memorylong.com`：精确 AAAA（DNS only），`443` 端口全程 L4/TCP 透传至 signal-server 终止 TLS；证书 SAN 包含该域名，证书链锚定本地 `MemoryLong Local Root CA`（与第 3 节内嵌根证书槽位补丁一致）；支持 TLS 1.3、ALPN `h2`、RFC 8441 Extended CONNECT（`:method CONNECT`、`:protocol websocket`、`:path /v1/websocket/`）。
- `signal.memorylong.com`：继续提供 HTTPS REST、伴生入口与本地非 enclave 兼容服务；客户端 PIN 走 `/v1/local-svr2/{mrEnclave}`（原始 `SVR2.proto` WebSocket），联系人发现走 `/v1/local-directory/lookup` HTTP API，Storage/Sticker/附件走官方 Storage API、Silo CDN 与 tus 入口（详见 `DESIGN-selfhost-deployment.md` 3.3）。本地兼容服务明确放弃 SGX/DCAP、Intel 认证与远程证明，仅限本地联调，不用于生产。
- 中间不得经过 Cloudflare 橙云、nginx `grpc_pass` 或任何终止 HTTP/2 的 L7 代理，否则 `:protocol` 伪头会丢失。

---

## 2. 客户端侧联调改动

以下改动仅针对 staging 构建配置，生产配置未改动。除标注“Phase 6 待实施/待验证”的客户端改造外，其余为当前工作区已落地的改动：

- `app/build.gradle.kts`
  - staging 的 `SIGNAL_URL`、`STORAGE_URL`、`SIGNAL_CDN*`、`SIGNAL_CDSI_URL`、`SIGNAL_SVR2_URL` 指向 `https://signal.memorylong.com`（CDN 路径为 `/signal-cdn`）。
  - staging 设置 `BuildConfig.USE_SELF_HOSTED_SERVER=true`（其它变体为 `false`），供 DNS、传输配置与信任库判断是否启用本地测试覆盖。
  - zkgroup / generic / backup 公共参数与自建 Signal-Server 配置匹配。
  - captcha 页面改为立即回跳 `noop` captcha token 的 `data:` 页面。
  - `LIBSIGNAL_NET_ENV` 保持 `STAGING`。
- `SignalServiceNetworkAccess.kt`
  - 当 `USE_SELF_HOSTED_SERVER` 为 true 时，使用系统 DNS + `1.1.1.1` 回退解析域名，禁用 Signal 官方静态 IP 回退，并固定使用非审查直连配置。
- `SignalServiceTrustStore.java`、`TrustStore.java`、`BlacklistingTrustManager.java`
  - 仅当 `USE_SELF_HOSTED_SERVER` 为 true 时，在原有 bundled BKS 信任库之外额外信任 Android 系统 CA 证书库，用于校验 `signal.memorylong.com` 现有 Cloudflare 公网证书（REST、本地 SVR2/目录服务与 Storage/CDN/tus 路径）；原生 gRPC 的信任由第 3 节 `libsignal` 根证书补丁负责。
  - 其它构建保持默认行为，只信任 bundled BKS。
- `app/src/main/java/org/thoughtcrime/securesms/gcm/FcmUtil.java`
  - 无 Google Play 服务的本地真机可能卡在 `FirebaseMessaging.getToken()`；检测到 Play 服务缺失（`PlayServicesUtil.PlayServicesStatus.MISSING`）时直接返回空 token，不再等待 FCM。该改动当前仍在工作区，重新构建 arm64 APK 后生效。
- `settings.gradle.kts`
  - 当构建任务名包含 `PlayStaging` 且本地补丁 AAR 存在时，优先从项目内 `tools/local-signal-test/patched-m2` 解析 `org.signal:libsignal-android:0.109.2`。
  - 其它构建（生产变体）仍从标准仓库解析原始 AAR。
- `gradle/verification-metadata.xml`
  - 在原始依赖校验哈希之外，通过 `<also-trust>` 额外信任项目内补丁 AAR 和补丁 `.module` 的 SHA-256；不关闭依赖校验。
- （Phase 6 待实施）`lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/svr/Svr2Socket.kt`
  - `makeRequest()` 改为连接 `wss://signal.memorylong.com/v1/local-svr2/{mrEnclave}`（仍使用 `/v2/svr/auth` 凭证）；WebSocket 打开后直接发送 `clientRequest.encode().toByteString()`，收到二进制帧后直接按 `Svr2Response.ADAPTER.decode(...)` 解析并关闭连接。
  - 删除对 `Svr2Client`、Noise 握手与 attestation 异常的依赖；`mrEnclave` 仅作为本地路径标识，不再用于校验。
  - 保留 `SecureValueRecoveryV2.kt` 中 PIN 加密与 MasterKey 恢复逻辑，PIN 仍由客户端加密后再发送。
- （Phase 6 待实施）`lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/cds/CdsiV2Service.java`、`lib/network/src/main/java/org/signal/network/api/CdsApi.kt`
  - 不再调用原生 `Network.cdsiLookup`；沿用 `/v2/directory/auth` 获取用户名/密码后，以 OkHttp（由网络配置/系统 CA 信任库注入）向 `https://signal.memorylong.com/v1/local-directory/lookup` 发送 JSON 查询（服务端协议见部署设计 3.3.3）。
  - 将 `CdsiV2Service.Request` 的 `previousE164s`/`newE164s`/`serviceIds`/`token` 序列化到本地请求，解析 `results` 的 `e164 → {aci,pni}` 与响应 token，填充现有 `CdsiV2Service.Response` 并调用 `tokenSaver`；`ContactDiscoveryRefreshV2.kt` 保持不变。
- （Phase 6 待验证）Storage / CDN 客户端协议
  - staging 路径已配置为 `STORAGE_URL=https://signal.memorylong.com`、`SIGNAL_CDN_URL/CDN2/CDN3=https://signal.memorylong.com/signal-cdn`、`SIGNAL_SVR2_URL=https://signal.memorylong.com`；`StorageServiceApi.kt` / `PushServiceSocket.java` 继续使用官方 `/v1/storage/*` 与 `/ping` 路径，无需改为私有接口（服务端路由见部署设计 3.3.4）。
  - 客户端需确认附件/Sticker 上传使用 signal-server 返回的公网 CDN 地址与 `tus` 上传地址，且上传大小上限与服务端配置一致；Storage 相关请求继续走系统 CA 信任链。

客户端使用原生 gRPC 路径，不使用旧版 REST-over-WebSocket 传输，也没有降级开关。

---

## 3. 原生 `libsignal` 补丁

`org.signal:libsignal-android:0.109.2` 的 `libsignal_jni.so` 与 `libsignal_jni_testing.so` 内嵌了 staging 域名和 Signal 根证书，且没有可通过 Java API 或远端配置覆盖的入口：

- `grpc.chat.staging.signal.org` → `grpc.signal.memorylong.com`
- `cdsi.staging.signal.org` → `signal.memorylong.com`
- `svr2.staging.signal.org` → `signal.memorylong.com`
- `svrb.staging.signal.org` → `signal.memorylong.com`
- 内嵌 Signal RSA 根证书槽位（1503 字节）→ MemoryLong Local Root CA DER（889 字节）
- 内嵌 Signal ML-DSA-87 根证书槽位（7641 字节）→ MemoryLong Local Root CA DER（889 字节）

> AAR 还内嵌 Ed25519 根槽位（494 字节），无法容纳 889 字节的本地根；该槽位不参与本地 CA 链验证，保留原值不影响本地连接，但仅限本地测试构建使用。

> 说明：本地部署按 `DESIGN-selfhost-deployment.md` 3.3 放弃 SGX/DCAP、Intel 证明与 `MRENCLAVE` 校验。Phase 6 客户端改造完成后，`CdsiV2Service`/`Svr2Socket` 将不再调用原生 `cdsi.*`/`svr2.*` 证明路径；AAR 中的 `cdsi/svr2` 域名映射仅作防回退保留，不参与本地验收。原生 libsignal 的 gRPC 域名映射与本地根证书槽位仍按本节保留，用于 `grpc.signal.memorylong.com` 信任。
>
> 历史排障记录：原生 CDSI 经 Cloudflare 会报 `X509 error code: 20`，原生 CDSI/SVR2 强制 SGX attestation 与 `MRENCLAVE`；改走本地兼容服务后不再是阻塞项。

Rust 字符串切片和证书切片的长度存放在 `.data.rel.ro` 中，脚本会同时解析 Android APS2 压缩重定位以及标准 `SHT_RELA`/`SHT_REL` 重定位（32/64 位 ELF），找到所有指向被替换对象的引用并同步更新长度字段。脚本处理所有 ABI 的两个 `.so`，且每次都从原始 AAR 备份重新生成，可重复执行。

### 3.1 前置文件（项目内本机目录，不提交）

统一放在 `tools/local-signal-test/inputs/`，不使用项目外或临时目录：

- `tools/local-signal-test/inputs/libsignal-android-0.109.2.orig.aar`：原始 AAR 备份
- `tools/local-signal-test/inputs/signal.cer`：原始 RSA 根证书（1503 字节）
- `tools/local-signal-test/inputs/signal-mldsa-87.cer`：原始 ML-DSA-87 根证书（7641 字节）
- `tools/local-signal-test/inputs/memorylong-root-ca.der`：MemoryLong Local Root CA DER（889 字节），由 `D:\Signal-Server\deploy\tls\memorylong-root-ca.der` 复制，不提交

原始 AAR 的 sha256：

```
7530b95a46c3f47ecee1e5024fe08b235cd58759478b95ddd14a33dba3f1eb68
```

### 3.2 应用补丁

在项目根目录执行：

```bash
python -I tools/local-signal-test/patch-libsignal-root.py
```

默认输出到项目内：

```
tools/local-signal-test/patched-m2/org/signal/libsignal-android/0.109.2/libsignal-android-0.109.2.aar
```

构建前必须确认该 AAR 存在，否则 `settings.gradle.kts` 不会替换依赖，APK 仍会访问官方 staging 域名。

如更换了目标域名或重新生成 AAR，还需要同步：

1. 同目录下 `libsignal-android-0.109.2.module` 中两个 variant 的 `size`、`sha512`、`sha256`、`sha1`、`md5`；
2. `gradle/verification-metadata.xml` 中该 AAR 与 `.module` 的 `<also-trust>` SHA-256。

### 3.3 构建

项目补丁仅对任务名包含 `PlayStaging` 的构建任务生效，Android Studio 直接点击 Run（会调用 `:Signal-Android:assemblePlayStagingDebug`）也会使用补丁 AAR：

```bash
# arm64-v8a 真机（Honor，主验收目标）
JAVA_HOME="D:/Program Files/Android/Android Studio/jbr" \
  ./gradlew :Signal-Android:assemblePlayStagingDebug \
  -Pandroid.injected.build.abi=arm64-v8a
```

```bash
# x86_64 模拟器（界面调试）
JAVA_HOME="D:/Program Files/Android/Android Studio/jbr" \
  ./gradlew :Signal-Android:assemblePlayStagingDebug \
  -Pandroid.injected.build.abi=x86_64
```

Windows 上也可用 `gradlew.bat`。真机直接访问公网域名，无需 hosts 或 `adb reverse`。

---

## 4. 客户端验收与排查

### 4.1 验收步骤

前置条件：服务端按 `D:\Signal-Server\deploy\` 下三份设计文档（`DESIGN-network.md`、`DESIGN-signal-architecture.md`、`DESIGN-selfhost-deployment.md`）完成公网入口与证书交付。

1. Honor 真机关闭 Wi-Fi，使用 4G/5G 移动数据，确认设备有公网 IPv6。
2. 确认 APK 使用 patched libsignal AAR 构建并安装。
3. 检查日志确认使用 `grpc.signal.memorylong.com` 和 gRPC/HTTP2，成功建立 `/v1/websocket/`，没有回退到官方域名或旧版传输。
4. 完成以下流程：
   - 手机号注册与验证码
   - PIN 创建、重启后恢复、错误 PIN 剩余次数验证
   - 账号属性同步
   - 手机号联系人发现与按手机号添加成员
   - 预密钥同步与双端消息收发
   - Storage manifest 同步、Sticker 与附件上传下载
5. 重启光猫/宿主机后验证服务与客户端状态在合理时间内恢复。

2026-12-20 历史验证结果（降级模式，Honor 真机 Android/31，APK 使用 patched libsignal 0.109.2）：

- 已通过 `grpc.signal.memorylong.com` 完成注册、验证码、资料上传与账号属性同步；服务端日志记录 `CONNECT /v1/websocket/ HTTP/2.0 200` 与每 30s keepalive。
- 当时 PIN 创建因本地服务缺少 SVR2 enclave 失败，使用 **Disable PIN** 跳过后完成注册；`/v1/storage/manifest*`、`/v1/storage?...` 与 sticker 清单返回 404，属当时本地服务未实现。该历史结果不满足当前全功能目标。
- 真机切蜂窝数据期间，服务端日志观察到中国移动 IPv6 REST 请求（源 `2409:895b:...`）与 gRPC WebSocket keepalive，公网 IPv6 入口链路可用。
- 单手机可用 **Note to Self（中文界面“备忘录”）** 做本地发送/显示冒烟验证；但当前单设备实现会跳过主发送（仅多设备时发送 sync，见 `IndividualSendJobV2.sendPrimaryMessage`），消息不经过服务端，不能替代服务端收发验收。双账号 PreKey 会话与服务端投递仍需第二台真机/第二个账号。

当前待补做：服务端 Phase 6 本地兼容服务落地后，按上述 1–5 步完成 PIN、联系人发现、Storage/Sticker、双端消息与关闭 Wi-Fi 移动数据全流程验收。

### 4.2 排查要点

- 仅看到 Chrome 的 `ERR_CERT_AUTHORITY_INVALID` 只能说明流量到达了某个 TLS 终止点，不能证明证书、ALPN、Extended CONNECT 或服务端路由正确；以客户端日志和实际业务请求为准。
- 连接失败先按 `D:\Signal-Server\deploy\DESIGN-selfhost-deployment.md` Phase 0、5.1、6.2 与 `DESIGN-network.md` 7.2 确认公网 IPv6、TLS/ALPN、证书 SAN 与 Extended CONNECT，再回到客户端核对 patched AAR 是否生效。
- PIN 失败时确认请求走 `/v1/local-svr2/{mrEnclave}` 原始 protobuf，且日志中不再出现 `Svr2Client`/SGX attestation/`EnclaveNotFound`；联系人发现失败时确认调用 `/v1/local-directory/lookup`，且没有回退到原生 `Network.cdsiLookup` / `expected mrenclave`。
- Storage/Sticker 失败时核对 `STORAGE_URL`、`SIGNAL_CDN_URL`、`tus` 地址与服务端 3.3.4 路由一致；确认 `/v1/storage/auth` 仍由 signal-server 返回。
- 确认日志中没有出现官方 staging 域名（`grpc.chat.staging.signal.org`、`cdsi.staging.signal.org` 等）。

---

## 5. 客户端侧缺口

| 编号 | 事项 | 当前状态 / 处理要求 |
|---|---|---|
| GAP-A1 | 模拟器 IPv4/代理路径 gRPC 不可用 | 2026-12-20 实测 Pixel_10 Android 16（x86_64 Play Store 镜像）：模拟器无全局 IPv6，仅 IPv4；经宿主机代理/fake-IP 路径时 REST 注册可成功，但 libsignal gRPC WebSocket 返回 `HTTP error: 400 Bad Request`，signal-server 未收到该模拟器的 `CONNECT /v1/websocket/`，资料上传也未完成。模拟器仅用于界面调试，不能作为第二设备参与消息验收；按 §1.2 不引入 hosts/adb reverse 等测试旁路。 |
| GAP-A2 | 完整业务流程回归 | 2026-12-20 历史降级模式已验证：真机注册、验证码、资料上传、账号属性、gRPC WebSocket（CONNECT 200 + keepalive）与伴生入口 REST；当时 PIN 使用 Disable PIN 跳过、Storage/sticker 404 属未实现。当前目标按服务端 Phase 6 落地本地非 enclave 兼容服务后，补做 PIN、联系人发现、Storage/Sticker、双端消息、PreKey 会话与移动数据完整闭环。 |
| GAP-A3 | 单机验收限制与无 GMS FCM 跳过处理 | 单手机可用 Note to Self（中文界面“备忘录”）验证本地消息显示，但单设备路径不经过服务端（`IndividualSendJobV2.sendPrimaryMessage` 对 self 跳过主发送，仅多设备时发 sync），无法验证双账号会话与服务端投递；无 GMS 真机需要 `FcmUtil` 在 Play 服务缺失时跳过 `getToken()`，当前工作区已修改但尚未打入 arm64 APK（后台 Gradle 构建因 daemon 停止失败）。 |
| GAP-A4 | 联系人发现改走本地目录服务（待实施） | 历史原生 CDSI 因 `X509 error code: 20` 与强制 SGX/`MRENCLAVE` 无法使用；已决定按服务端 3.3.3 与本文 §2 改走 `/v1/local-directory/lookup`，不再要求 SGX/DCAP 或 Intel 认证。验收：按手机号搜索/添加成员成功、未注册号码无结果。上游证明原理见 `DESIGN-signal-architecture.md` 7。 |
| GAP-A5 | SVR2/PIN 改走本地非 enclave 服务（待实施） | 历史 `Svr2Socket` 连 `/v1/{mrEnclave}` 返回 404 并映射 `EnclaveNotFound`，只能 Disable PIN。已决定按服务端 3.3.2 与本文 §2 改走 `/v1/local-svr2/{mrEnclave}`，保留客户端 PIN 加密。验收：创建 PIN、重启恢复、错误 PIN 剩余次数；Disable PIN 仅作回退不作验收目标。 |
| GAP-A6 | Storage / Sticker / 附件适配验证（待实施） | 历史 Storage/sticker 返回 404 属服务端未实现。按服务端 3.3.4 部署 `storage-service` + Bigtable emulator + Silo + `tusd` 后，客户端保持官方 `/v1/storage/*`、`/ping` 与 `/signal-cdn` 路径。验收：manifest 读写/版本、Sticker、附件上传下载与 `tus` 上传；确认 `STORAGE_URL`、`SIGNAL_CDN_URL*` 与返回的上传地址一致。 |
