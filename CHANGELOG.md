# 更新记录

## v1.0.0 — 2026-12-29

### 新增

- Android 6.0+ 通用深度网络检测 APK。
- 公网 IPv4 / IPv6 检测与备用接口。
- proxycheck.io、ipwho.is、ipapi.is 三源 IP 归属、网络类型和风险原始字段。
- 3 次 EDNS 随机子域 DNS 出口检测与预期服务商一致性提示。
- 系统 DNS、VPN Transport、Private DNS、认证门户和网络验证状态。
- `whoami.akamai.net` UDP DNS 独立对照与原生 DNS 响应解析。
- 5 个公共 DoH 节点测速、异常答案识别与交叉比对。
- 5 次 HTTPS 请求的延迟、中位数、抖动、成功率与失败率。
- A / AAAA 手动查询、文字报告复制、系统分享和 JSON 原始报告。
- 苹果风格深色界面、圆角卡片、emoji 与克制动效。

### 验证

- Gradle Debug / Release 编译。
- DNS 压缩包、事务 ID、IP 格式和异常答案单元测试。
- UI 自动化：扫描、结果渲染、复制、分享、域名查询及 320/390/768 像素布局。
- Release APK 对齐、签名、包名、版本与权限校验。
