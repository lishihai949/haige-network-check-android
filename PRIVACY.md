# 隐私说明 🔐

## App 自身行为

海哥网络检测没有自有服务器、账号、广告 SDK、行为分析 SDK 或后台常驻服务。只有用户主动点击检测、测速或域名查询时才发起网络请求。

App 不申请 Root、无障碍、通讯录、定位、存储、相机、麦克风、短信或 VPN 配置权限，不修改系统 DNS、代理、VPN、路由或描述文件。检测数据保存在当前页面内存中，复制和系统分享由用户主动触发。

## 权限

- `android.permission.INTERNET`：DNS、HTTPS、IP 查询和用户主动发起的测速。
- `android.permission.ACCESS_NETWORK_STATE`：读取网络类型、系统 DNS、VPN Transport、Private DNS、网络验证与认证门户状态。

## 第三方接收的数据

| 服务 | 用途 | 会发送的信息 |
|---|---|---|
| ipify、icanhazip | 公网 IPv4/IPv6 | 被访问服务自然可见的出口 IP |
| proxycheck.io | 深度模式的 Proxy/VPN/类型与风险字段 | 被查询的公网 IP |
| ipwho.is | 深度模式的 ASN、运营商和网络类型 | 被查询的公网 IP |
| ipapi.is | 深度模式的 ASN、公司、PTR/Bogon | 被查询的公网 IP |
| edns.ip-api.com | 快速/深度 DNS 出口检测 | 随机子域 DNS 请求、HTTPS 请求与出口信息 |
| 阿里 DoH、DNSPod、360、Cloudflare、Google | 深度 DoH 比对及基础 HTTPS 测量 | 固定测试域名的 DNS/HTTPS 请求 |
| 阿里 DoH | 手动 A/AAAA 查询 | 用户主动输入的域名 |
| 系统 DNS / Akamai | 深度 UDP 对照 | 固定 `whoami.akamai.net` 查询 |
| speed.cloudflare.com | 用户主动发起的网速检测 | 约 20 MB 下载、1 MB 上传和延迟请求；服务自然可见出口 IP |

第三方可能按自身政策记录请求、IP、时间戳或反滥用信息。App 不控制第三方日志，也不把返回结果当作绝对事实。

## 测速流量

测速不自动运行。每次约使用 21 MB，另有少量延迟请求和协议开销；失败重试由用户再次手动发起。使用蜂窝网络前请自行确认套餐。

## 分享报告前注意 ⚠️

报告可能包含公网 IPv4/IPv6、递归 DNS 出口、系统 DNS、Private DNS 服务器名、ASN、运营商和粗略地区。公开分享前请打码或删减。测速结果不自动写入 DNS 检测报告。

## 第三方接口可用性

公共服务存在额度、地区可达性和策略调整。接口失败时显示错误，不使用缓存或编造结果填补。服务条款与额度以各服务商当前公告为准。
