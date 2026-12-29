# 海哥网络检测 🛰️

面向 Android 的原生 DNS、网络质量与网速检测工具。结果置顶、自动识别 DNS、跟随系统深浅色，技术数据默认折叠。

## 下载 ⬇️

**[下载 v1.1.0 APK](https://github.com/lishihai949/haige-network-check-android/releases/latest/download/haige-network-check-v1.1.0.apk)** · [SHA-256](docs/SHA256SUMS.txt)

- 系统：Android 6.0+（API 23）
- 包名：`cc.cd.lishihai66.dnscheck`
- 版本：1.1.0（versionCode 2）
- 权限：仅 `INTERNET` 与 `ACCESS_NETWORK_STATE`
- 不需要 Root，不修改 DNS、VPN、代理或系统设置

![界面预览](docs/app-preview.png)

![测速仪表盘](docs/speed-preview.png)

> 截图来自使用模拟数据的 UI 自动化测试，不是用户真实网络结果。

## 三种使用方式 ⚡

| 入口 | 实际检查范围 | 适用场景 |
|---|---|---|
| ⚡ 快速检测 | 2 次 EDNS DNS 出口样本、公网 IPv4/IPv6、系统 DNS 加密状态、2 次 HTTPS 质量测量 | 日常快速确认 DNS 是否混用、当前 IP 与基础状态 |
| 🔬 深度检测 | 6 次 EDNS 样本、公网 IP、三源 IP 风险、Private DNS/VPN、UDP 对照、5 个 DoH 节点、5 次 HTTPS 质量测量 | 全面排查 DNS 分流、回退、风险字段和解析异常 |
| 🚀 网速检测 | 3 次小请求测延迟、20 MB 下载、1 MB 上传，显示实测 Mbps 与动态指针 | 单独估算当前链路速度；不随快速/深度检测自动运行 |

快速模式跳过的项目显示“未检测”，不会用空白结果冒充正常。测速约消耗 21 MB 流量，测速与其他检测互斥，避免互相抢带宽。

## 结果怎么读 😊

- **绿色笑脸 / 对勾**：本次未见异常，不代表永久或绝对安全。
- **红色失望表情 / 叉号**：发现明确异常，例如多个可识别 DNS 服务商混用，或实际出口与 Private DNS 不一致。
- **灰色问号**：权限不足、数据不足或快速模式未检测，不能强行下结论。
- 公网 IPv4 / IPv6 可见是正常现象，**不等于 IP 泄露**。
- 同一 DNS 服务商的多个出口不会被直接误报；负载均衡、回退和合理分流仍需结合配置判断。

## 检测模块 🔍

| 模块 | 实际内容 |
|---|---|
| 🌐 公网 IP | 分别获取 IPv4、IPv6，保留查询失败原因 |
| 🛡️ IP 风险 | proxycheck.io 的 Proxy/VPN/类型与风险原始值，ipwho.is 网络类型，ipapi.is ASN/公司/PTR/Bogon |
| 🧭 DNS 泄露 | 自动识别阿里、DNSPod、Cloudflare、Google、AdGuard、Quad9、OpenDNS 及部分运营商出口，无需选择“预期 DNS” |
| 🔒 DNS 加密 | 读取系统 Private DNS 状态与服务器名；VPN 内 DNS 加密无法确认时明确标灰 |
| 🧪 UDP 对照 | 深度模式向系统 DNS 查询 `whoami.akamai.net`，与 EDNS 结果独立对照 |
| ⚡ DoH 节点 | 深度模式检查阿里、DNSPod、360、Cloudflare、Google 的状态、延迟与 A 记录 |
| 📶 网络质量 | HTTPS + DoH 应用层延迟、抖动与成功率，不冒充 ICMP Ping |
| 🚀 网速 | 按实际传输字节和耗时计算下载/上传 Mbps，显示中位小请求延迟与动态时速表 |
| 🔎 域名查询 | 手动查询 A / AAAA |
| 📤 报告 | 复制、系统分享和折叠 JSON；标明本次检测模式与范围 |

完整方法与限制见 [检测依据](docs/DETECTION-METHODS.md)。

## 安装 📲

1. 从 Release 下载 APK，核对同版本 SHA-256。
2. 用系统文件管理器打开，按提示仅允许当前来源安装未知应用。
3. 打开「海哥网络检测」，直接选择 **快速检测** 或 **深度检测**，无需 DNS 设置。
4. 需要测速时再单独点击 **开始测速**；蜂窝流量用户请先确认约 21 MB 的消耗。

自签名 APK 可能出现未知来源或 Play Protect 提示。不要关闭安全功能，只从本仓库下载。详见 [安装与排障](docs/INSTALL.md)。

## 隐私 🔐

没有自有服务器、账号、广告或分析 SDK，不常驻后台。检测会把公网 IP 或固定测试域名交给相应第三方服务；测速请求发送到 `speed.cloudflare.com`。报告只在主动复制或分享时离开页面。详见 [隐私说明](PRIVACY.md)。

## 构建与测试 🛠️

要求：JDK 11、Android SDK Platform 33、Build Tools 33.0.2、Gradle 7.6.4。

```bash
export ANDROID_HOME=/path/to/android-sdk
gradle testDebugUnitTest assembleRelease lintRelease
node tests/ui-smoke.cjs
```

v1.1.0 已验证：9 项单元测试通过、双模式/测速/主题 UI 自动化通过、Lint 0 errors、APK 对齐与 v1/v2/v3 签名通过。模拟 UI 测试和云环境验证不代替安卓真机兼容性验收。

## 版本 🏷️

当前为 v1.1.0，变更记录见 [CHANGELOG.md](CHANGELOG.md)。
