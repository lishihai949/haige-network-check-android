# 海哥网络检测 🛰️

一款面向 Android 的原生深度网络检测工具。苹果风格深色界面、圆角卡片、适量 emoji，重点是把网络结果讲清楚，而不是堆一个没有依据的“纯净度总分”。

## 下载 ⬇️

**[下载最新 APK](https://github.com/lishihai949/haige-network-check-android/releases/latest/download/haige-network-check-v1.0.0.apk)**

- 版本：v1.0.0
- 系统：Android 6.0 及以上（API 23）
- 架构：通用 APK，无 ABI 限定
- 包名：`cc.cd.lishihai66.dnscheck`
- Root：不需要
- 权限：仅 `INTERNET` 与 `ACCESS_NETWORK_STATE`

![界面预览](docs/app-preview.png)

> 上图是 UI 自动化测试截图，使用文档保留地址等模拟数据，不是真实网络检测结果。

## 能检测什么 🔍

| 模块 | 实际检测内容 |
|---|---|
| 🌐 出口 IP | 分别获取公网 IPv4、IPv6；每个接口失败都会保留原因 |
| 🛡️ IP 质量与风险 | proxycheck.io 的 Proxy、VPN、类型与 0–100 风险原始值；ipwho.is 的 ASN 网络类型；ipapi.is 的 ASN、公司、PTR 与 Bogon 字段 |
| 🧭 DNS 泄露 | 3 次随机子域 EDNS 检测，列出实际递归 DNS 出口及归属；可按预期服务商做一致性提示 |
| 🔒 系统 DNS 通道 | 系统 DNS、VPN Transport、Private DNS 状态与服务器名、网络验证状态、认证门户、计费网络 |
| 🧪 UDP 对照 | 向系统 DNS 的 53/UDP 查询 `whoami.akamai.net`，与 EDNS 结果作独立对照 |
| ⚡ DoH 节点 | 阿里 DNS、腾讯 DNSPod、360、Cloudflare、Google 的延迟、状态码和 A 记录 |
| 🧬 解析异常 | 比较多节点答案；识别 NXDOMAIN、私网/保留地址等异常，不把正常 CDN 差异直接说成劫持 |
| 📶 网络质量 | 5 次真实 HTTPS + DoH 请求，计算中位数、平均值、相邻请求抖动、成功率和失败率 |
| 🔎 域名查询 | 额外查询指定域名的 A / AAAA 记录 |
| 📤 报告 | 复制文字报告，或调用 Android 系统分享面板保存；可查看完整 JSON |

完整方法与限制见 [检测依据](docs/DETECTION-METHODS.md)。

## 安装 📲

1. 从本仓库 Release 下载 APK。
2. 用系统浏览器或文件管理器打开，按提示允许该来源安装应用。
3. 安装后打开「海哥网络检测」，选择预期 DNS；不确定就保持「自动观察，不预设」。
4. 保持 Wi‑Fi、蜂窝网络与 VPN 状态不变，点击「开始检测 ✨」。

自签名 APK 未经过应用商店审核，系统可能提示未知来源或 Play Protect 风险。不要关闭安全功能；只从本仓库下载，并核对 Release 中的 SHA-256。详见 [安装与排障](docs/INSTALL.md)。

## 怎么理解结果 🍎

- **没有统一的“IP 纯净度”标准。** App 展示第三方原始字段，不合成主观总分。
- **机房 IP、VPN 标记或较高风险值不等于恶意。** 数据库可能误报，风险值也可能受 IP 类型影响。
- **DNS 归属不一致不自动等于泄露。** 可能是配置未生效、回退、负载均衡或分流。
- **UDP 对照是有意绕过加密 DNS 的传统查询。** 它与 EDNS 结果不同，不代表加密通道自身泄漏。
- **DoH 答案不同不自动等于劫持。** CDN、线路调度、EDNS Client Subnet 都可能造成差异。
- **HTTPS 延迟不是 ICMP Ping。** 它反映当前到特定 DoH 服务的应用层往返，不代表所有网站。

## 隐私与权限 🔐

App 没有自有服务器、账号体系、广告或分析 SDK，不常驻后台，不修改 DNS、VPN、代理或系统设置。检测需要把公网 IP 或固定测试域名发送给相应第三方服务；手动查询的域名会发送给阿里 DoH。报告只在你点击复制或分享时离开当前页面。

详见 [隐私说明](PRIVACY.md)。

## 构建与测试 🛠️

要求：JDK 11、Android SDK Platform 33、Build Tools 33.0.2、Gradle 7.6.4。

```bash
export ANDROID_HOME=/path/to/android-sdk
gradle testDebugUnitTest assembleRelease
```

未签名 Release 位于 `app/build/outputs/apk/release/app-release-unsigned.apk`。发布时需先 `zipalign`，再用自己的签名密钥执行 `apksigner sign`。签名私钥及其密码不会上传到公开仓库。

界面测试需要 Node.js、Playwright 与 Chromium：

```bash
node tests/ui-smoke.cjs
# 也可指定浏览器
CHROMIUM_PATH=/path/to/chromium node tests/ui-smoke.cjs
```

测试覆盖 DNS 压缩响应解析、事务 ID 校验、IPv4/IPv6 校验、异常答案识别，以及 UI 渲染、复制、分享、域名查询和 320/390/768 像素响应式布局。

## 版本 🏷️

当前为 v1.0.0，变更记录见 [CHANGELOG.md](CHANGELOG.md)。
