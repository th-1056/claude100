<p align="center">
  <img src="docs/icon.png" width="200" alt="ClaudeEnvCheck Icon" />
</p>

<h1 align="center">ClaudeEnvCheck</h1>

<p align="center">
  <b>零 Root 可用 · 纯本地运行 · Jetpack Compose Material Design 3</b><br />
  面向普通用户与玩机用户的 Android 环境暴露面与风控信号自查工具
</p>

<p align="center">
  <a href="https://github.com/th-1056/claude-env-check/releases/latest"><img src="https://img.shields.io/badge/Release-v2.0.0-1A56DB?style=flat-square" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Android-8.0%20~%2016-047857?style=flat-square" alt="Android 8.0-16" />
  <img src="https://img.shields.io/badge/UI-Jetpack%20Compose%20M3-6366F1?style=flat-square" alt="Jetpack Compose Material 3" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-475569?style=flat-square" alt="MIT License" /></a>
</p>

---

项目 1:1 映射自对 `com.anthropic.claude`（Android `v1.261211.51` / `v1.261218.19`）与 Sift SDK 的静态逆向结果，把普通 App **无需敏感弹窗权限**就能读到的设备、网络、区域、完整性与真机画像全部可视化展示出来，方便用户自查环境暴露面与多维度一致性。

> **镜像与下载**：[GitHub Releases](https://github.com/th-1056/claude-env-check/releases/latest) · [Forgejo 镜像](https://git.th1056.me/th1056/claude-env-check)

---

## 核心特性

### 1. 全维度探针覆盖（5 大分组、27 项检查）
- **网络、代理与 DNS 泄露（6 项）**
  - `TRANSPORT_VPN` / `NET_CAPABILITY_NOT_VPN` 与传输带宽；
  - 虚拟网卡枚举（`tun0` / `tailscale0` / `wg0` 等）；
  - 国内运营商/公共 IPv4 & IPv6 DNS 泄露、私有 DNS、Fake-IP（`198.18.*`）、Tailscale 网段与全球单播 IPv6；
  - 系统 HTTP / SOCKS / PAC 代理；
  - 本机 `127.0.0.1` 共 22 个常见代理、ADB、Frida 端口探测；
  - 国行 Wi-Fi WAPI（`WifiManager.isWapiSupported()`）与 Wi-Fi 物理层参数。
- **地区、运营商与一致性（5 项）**
  - SIM / 驻网国家码与 MCC+MNC、运营商名、漫游、TAC 码、eSIM 与基带版本；
  - 精确复现 `v1.261218.19` 的**韩国合规免检门控判定**（`NetworkCountryIso == "kr"` 或 `NetworkOperator` 以 `450` 开头）；
  - 系统语言、时区、24 小时制、拼写检查与开机运行时长；
  - 已启用中文/国产输入法暴露检测；
  - **Java API vs `getprop` 跨源一致性比对**（定位伪装穿帮或国行区域属性）。
- **Root、调试与硬件密钥证明（6 项）**
  - **100% 离线 `AndroidKeyStore` 硬件证明 ASN.1 DER 解析**（OID `1.3.6.1.4.1.11129.2.1.17`）：直接展示 Bootloader 锁定状态（`deviceLocked`）、Verified Boot、StrongBox/TEE 安全级别、证书根签发者与过期日期；
  - 10 条 `su` / `Superuser.apk` 与 2 条 `qemu-props` 路径、`mount` 可疑挂载；
  - 经 Android 11+ `<queries>` 精准探测的 Sift 17 个经典 Root/Hook 包与常见现代 Root/代理包；
  - USB/无线 ADB 调试、开发者选项、`Debug.isDebuggerConnected()` 与内核版本串；
  - `getprop` 安全属性与 `service list` 行数；
  - 应用安装来源、签名摘要、系统特性与 APEX 模块计数。
- **真机特征与使用痕迹（7 项）**
  - Build 全套指纹、分区指纹与 `/proc/cpuinfo`；
  - 后台离屏 `EGL14 + GLES20` 着色器渲染与 `glReadPixels` 像素指纹（识别软件渲染/模拟器）；
  - Widevine DRM（L1/L3、HDCP、持久设备 ID 可获取性）与 `MediaCodecList` 编解码器数量；
  - 振动马达共振频率/Q 值、传感器、相机、麦克风、蓝牙 LE、USB 与热余量；
  - 屏幕物理分辨率、刷新率、挖孔、物理圆角与 HDR；
  - 壁纸 ID、闹钟、剪贴板元数据（仅 MIME 与时间戳，不读明文）、锁屏保护、工作资料与开机流量；
  - 无障碍服务列表、Monkey 与 TestHarness 标志。
- **出口 IP 双栈一致性（3 项，默认关闭、手动按需联网）**
  - 启动扫描零外部网络请求；点击按钮后查询域名路由出口与 IPv4/IPv6 双栈出口，精准抓出“IPv4 走海外、IPv6 裸连回国内”的分流泄露，并与本机 SIM / 时区做交叉核验。

### 2. 官方 Jetpack Compose Material 3 界面
- **3 Tab 底部导航**：
  - **概览**：动画环形通过率仪表盘 + 4 格统计指标 + 出口 IP 快捷入口 + 聚焦「待关注项」列表；
  - **全量项**：`SecondaryScrollableTabRow` 分组切换全部 27 项探针，带异常圆点提示与 Material Rounded 语义图标；
  - **报告**：实时预览脱敏后的 Markdown / JSON 报告、自动脱敏开关、系统分享与全文复制、Material You 壁纸动态取色开关与隐私声明。
- **Material 3 `ModalBottomSheet` 详情抽屉**：点击任意检测项弹出底部抽屉，展示对齐的实测参数键值表、关注原因与排查建议。

---

## 权限与隐私声明

- **零统计埋点、零后台常驻、零运行时敏感权限弹窗**（不申请定位、通讯录、电话、存储权限）。
- `INTERNET`：Android 内核（`AID_INET`）规定连本机回环 `127.0.0.1` 创建 `Socket` 也必须声明该权限；本工具严格仅将其用于 `127.0.0.1` 本地端口探测，以及你**手动点击按钮后**向 Cloudflare / ip.sb 查询出口 IP。
- `ACCESS_NETWORK_STATE` / `ACCESS_WIFI_STATE`：读取当前网络、VPN 标志、DNS 与 WAPI 能力。
- `<queries>`：Android 11+ 显式包可见性声明，精准检查 Sift 监控包名，不申请高危的 `QUERY_ALL_PACKAGES`。
- 剪贴板仅检查 `ClipDescription` 的 MIME 类型与时间戳，绝不读取剪贴板明文内容。
- **关于 Play Integrity**：Google Play Integrity 强依赖服务端签发与 Play Console 配额，本工具在本地离线完成硬件层 `AndroidKeyStore` 证明解析；如需核验完整 Play Integrity，请前往 Google Play 商店「设置 → 常规 → 开发者选项 → 检查完整性」。

---

## 构建与测试

标准 Android Gradle 工程（Gradle `8.11.1` / AGP `8.9.1` / Kotlin `2.1.20` / Compose BOM `2025.04.01`），可直接用 Android Studio 打开或命令行构建：

```powershell
# 运行 PC 端纯 Java 核心层单元测试 + Gradle Release 编译与 R8 压缩
pwsh -File .\build.ps1

# 或直接使用 Gradle Wrapper（Linux / macOS / Windows 通用）
./gradlew :app:assembleRelease
```

产物：`build\ClaudeEnvCheck-v2.0.0.apk`（R8 压缩后约 1.37 MB，支持 Android 8.0 – Android 16，`minSdk=26`，`targetSdk=35`）。

---

## License

[MIT](LICENSE)
