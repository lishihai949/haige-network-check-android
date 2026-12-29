# 检测依据与限制 🧭

## 1. 公网 IPv4 / IPv6

App 依次请求 ipify，并以 icanhazip 作为备用。IPv4 与 IPv6 分开验证格式；IPv6 未取得时，只说明未检测到，不直接断言设备或运营商不支持。

## 2. IP 质量、风险与“纯净度”

- **proxycheck.io**：读取 `risk`、`proxy`、`vpn`、`type`、ASN、组织和接口返回的攻击历史字段。
- **ipwho.is**：读取 `connection.type`，用于区分 `hosting`、`isp`、`business`、`education`、`government` 等网络类型。
- **ipapi.is**：读取公司、ASN、PTR、`is_bogon` 与粗略归属。未认证免费响应字段有限，因此不把它描述为完整风险源。

“IP 纯净度”没有统一行业定义。Proxy/VPN 标记、机房类型和风险值是不同维度；App 不把它们加权成自创分数。第三方数据可能过期或误报，接口未返回攻击历史字段也不等于没有攻击记录。

参考文档：

- https://proxycheck.io/api/
- https://ipwhois.io/documentation
- https://ipapi.is/

## 3. DNS 出口与泄露判断

App 对 `edns.ip-api.com` 发起 3 次带随机参数的 HTTPS 请求。重定向中的随机主机名由系统实际解析，EDNS 服务返回其所见的递归 DNS 出口。多次样本用于观察出口漂移。

用户可选择预期 DNS 服务商。App 只根据返回的归属文本做一致性提示；归属过于笼统时会明确写“无法确认”，不会强行判定。

限制：

- 一次检测不能证明所有应用、所有域名或未来流量都不会分流。
- 未启用 VPN 时使用运营商 DNS 或路由器 DNS 是常见配置，不自动等于泄露。
- 开启 VPN 后，DNS 与公网 IP 归属不同也可能由分流策略造成，需要结合 VPN/DoH 配置复核。

## 4. UDP whoami 对照

App 使用自己的 UDP DNS 客户端，向最多两个系统 DNS 服务器的 53 端口查询 `whoami.akamai.net`，并解析 A 记录。解析器支持 DNS 名称压缩指针、事务 ID、RCODE 与记录边界检查。

这是**有意直连传统 DNS 的对照实验**，可能绕过 Private DNS、VPN 的 DNS 通道或 App 内 DoH，因此结果不同不表示加密 DNS 本身泄露。

## 5. DoH 测速与解析异常

对阿里 DNS、腾讯 DNSPod、360、Cloudflare、Google 查询 `example.com` 的 A 记录。记录 HTTP 是否成功、总耗时、DNS Status、答案和节点错误。

- 私网、回环、链路本地、未指定地址等不应作为该公共域名的正常 A 记录，会被标为异常。
- NXDOMAIN 会单独提示。
- 节点答案不完全一致时，只提示可能原因，不直接判为 DNS 劫持。
- 成功节点不足两个时，不做有效交叉结论。

## 6. HTTPS 延迟、抖动和失败率

对阿里 DoH 连续发起 5 次 HTTPS 请求。延迟使用 `System.nanoTime()` 测量；中位数在排序副本上计算，抖动使用原始成功样本的相邻耗时绝对差平均值，失败率按 5 次请求计算。

这些数值是特定时刻、特定目标的应用层测量，不是 ICMP Ping、带宽测速或全网稳定性证明。

## 7. 隐私与网络边界

原生请求不受浏览器 CORS 限制。App 禁止明文 HTTP，不加载第三方网页到 WebView，不授予文件或内容访问权限。所有报告原始字段都可展开查看，接口错误会保留。
