# 海哥网络检测 v1.0.0 🛰️

首个 Android 原生正式版。

## 下载

- `haige-network-check-v1.0.0.apk`：已签名、已对齐的通用 APK
- `SHA256SUMS.txt`：安装包 SHA-256 校验值

## 支持

- Android 6.0+（API 23）
- 仅联网与读取网络状态两项权限
- 不需要 Root，不修改系统 DNS、VPN 或代理

## 功能

- 公网 IPv4 / IPv6 与三源 IP 归属、网络类型和风险原始字段
- 3 次 EDNS DNS 出口检测与 `whoami.akamai.net` UDP 对照
- 系统 DNS、VPN Transport、Private DNS 和认证门户状态
- 5 个 DoH 节点测速、解析异常识别与结果比对
- 5 次 HTTPS 请求的延迟、抖动和成功率
- A / AAAA 查询、文字报告、系统分享和 JSON 原始报告
- 苹果风格深色界面、圆角卡片、emoji 和克制动效

## 验证

- Debug / Release 编译通过
- 单元测试通过
- Android Lint：0 errors
- UI 自动化测试通过
- APK v1 / v2 / v3 签名验证通过
- 包名：`cc.cd.lishihai66.dnscheck`

## 注意

“IP 纯净度”没有统一标准，本应用不生成主观总分。第三方风险数据可能误报，DNS 或解析结果差异不自动等于泄露或劫持。请阅读仓库中的检测依据和隐私说明。
