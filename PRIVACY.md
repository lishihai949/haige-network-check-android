# 隐私说明 🔐

## App 自身行为

海哥网络检测没有自有服务器、账号系统、广告 SDK、行为分析 SDK 或后台常驻服务。只有用户主动点击检测或查询时才发起网络请求。

App 不申请 Root、无障碍、通讯录、定位、存储、相机、麦克风、短信或 VPN 配置权限，也不会修改系统 DNS、代理、VPN、路由或描述文件。

检测数据保存在当前页面的内存中。App 不提供云端同步；复制和系统分享均由用户主动触发。卸载 App 不会留下账号或云端报告。

## 权限

- `android.permission.INTERNET`：执行 DNS、HTTPS 与 IP 查询。
- `android.permission.ACCESS_NETWORK_STATE`：读取当前网络类型、系统 DNS、VPN Transport、Private DNS、网络验证与认证门户状态。

## 第三方接收的数据

| 服务 | 用途 | 会发送的信息 |
|---|---|---|
| ipify、icanhazip | 获取公网 IPv4 / IPv6 | 你的公网出口 IP 由被访问服务自然可见 |
| proxycheck.io | Proxy、VPN、IP 类型、风险原始值 | 被查询的公网 IP |
| ipwho.is | ASN、运营商、网络类型与粗略归属 | 被查询的公网 IP |
| ipapi.is | ASN、公司、PTR、Bogon 与粗略归属 | 被查询的公网 IP |
| edns.ip-api.com | 随机子域 DNS 出口检测 | DNS 请求、HTTPS 请求及解析出口信息 |
| 阿里 DoH、DNSPod、360、Cloudflare、Google | DoH 测速与 `example.com` A 记录比对 | 固定测试域名的 DNS 查询 |
| 阿里 DoH | 手动 A / AAAA 查询 | 你主动输入的域名 |
| 系统 DNS / Akamai | `whoami.akamai.net` UDP 对照 | 对传统 DNS 服务器发送的固定测试查询 |

这些服务可能按其自身政策记录请求、IP、时间戳或反滥用信息。App 不控制第三方日志，也不把第三方返回结果当作绝对事实。

## 分享报告前注意 ⚠️

报告可能包含公网 IPv4 / IPv6、递归 DNS 出口、系统 DNS、Private DNS 服务器名、ASN、运营商和粗略地区。公开分享前请自行打码或删减。

## 第三方接口可用性

公共服务存在额度、地区可达性和策略调整。接口失败时 App 会显示错误，不会用缓存或编造结果填补。服务条款与额度以各服务商当前公告为准。
