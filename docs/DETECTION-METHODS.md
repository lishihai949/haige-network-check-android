# 检测依据与限制 🧭

## 1. 快速、深度与独立测速

- **快速检测**：2 次 EDNS DNS 出口样本、公网 IPv4/IPv6、系统 DNS 与 Private DNS 状态、2 次 HTTPS 质量测量。跳过第三方 IP 风险、UDP 和完整 DoH 节点。
- **深度检测**：6 次 EDNS 样本、公网 IP、三源 IP 风险、系统通道、UDP 对照、5 个 DoH 节点和 5 次 HTTPS 质量测量。
- **网速检测**：独立手动入口，不属于上述报告；约下载 20 MB、上传 1 MB，另有少量延迟请求。

报告记录 `scanMode` 与 `coverage`。快速模式跳过的项目显示“未检测”，不据此推断正常或异常。

## 2. 公网 IPv4 / IPv6

依次请求 ipify，并以 icanhazip 备用。IPv4/IPv6 分开验证格式；IPv6 未取得只说明本次未确认，不直接断言设备或运营商不支持。公网 IP 对外可见是接入互联网的正常现象，不等于 DNS 泄露。

## 3. IP 质量与风险（深度模式）

- **proxycheck.io**：`risk`、`proxy`、`vpn`、`type`、ASN、组织和接口返回的相关字段。
- **ipwho.is**：`connection.type`、ASN、运营商和粗略归属。
- **ipapi.is**：公司、ASN、PTR、`is_bogon` 等实际返回字段。

“IP 纯净度”没有统一行业定义。代理/VPN、机房类型和风险值是不同维度，App 不合成为主观总分。第三方数据可能误报或过期。

参考：https://proxycheck.io/api/ · https://ipwhois.io/documentation · https://ipapi.is/

## 4. 自动 DNS 出口判断

App 对 `edns.ip-api.com` 发起带随机参数的 HTTPS 请求，由系统实际解析随机主机名，再读取服务返回的递归 DNS 出口。快速为 2 次样本，深度为 6 次样本。

自动识别阿里 DNS、DNSPod、Cloudflare、Google、AdGuard、Quad9、OpenDNS 及部分运营商：

- 同一样本集合指向同一服务商时，显示“未发现 DNS 泄露迹象”。
- 多个不同且可识别的服务商出口，或实际出口与系统 Private DNS 服务商不一致时，显示“疑似 DNS 泄露”。
- 归属过于笼统或样本不足时显示未知，不强行判断。

负载均衡、回退、VPN 分流和代理 App 独立 DNS 都可能造成差异；单次检测不能证明所有应用或未来流量永不分流。

## 5. UDP whoami 对照（深度模式）

向最多两个系统 DNS 的 53/UDP 查询 `whoami.akamai.net`，原生解析 A 记录，支持名称压缩、事务 ID、RCODE 与边界检查。这是有意直连传统 DNS 的对照实验，可能绕过 Private DNS 或 VPN DNS，因此结果不同不表示加密 DNS 自身泄露。

## 6. DoH 节点（深度模式）

对阿里、DNSPod、360、Cloudflare、Google 查询 `example.com` A 记录，记录 HTTPS 状态、耗时、DNS Status 与答案。NXDOMAIN、私网/保留地址会提示异常；CDN、线路调度与 EDNS Client Subnet 也可造成答案差异，不直接判为劫持。

## 7. HTTPS 质量

快速进行 2 次、深度进行 5 次阿里 DoH HTTPS 请求。使用 `System.nanoTime()` 计时，计算中位数、平均值、相邻成功样本抖动和失败率。它是特定目标的应用层测量，不是 ICMP Ping、带宽测速或全网稳定性证明。

## 8. 真实网速与指针

测速请求直接发送到 `https://speed.cloudflare.com`：

1. 通过最多 3 次小下载测量应用层往返，取中位值。
2. 下载约 20,000,000 字节，流式累计实际接收字节，并检查 Content-Length 指示的数据是否完整。
3. 以 POST 上传 1,000,000 字节。
4. 按实际字节和完整请求耗时计算 Mbps；下载超时、数据不完整或请求失败会显示错误，不填假速度。

指针角度由实测 Mbps 映射到 0–1000 Mbps 的非线性刻度，动画只负责平滑显示，不生成测速数据。结果为当前设备到 Cloudflare 节点的单次估算，可能受 Wi‑Fi、VPN、后台任务、CPU 与节点调度影响，不等于运营商签约带宽。

参考：https://speed.cloudflare.com/ · https://github.com/cloudflare/speedtest

## 9. 隐私与网络边界

原生请求不受浏览器 CORS 限制。App 禁止明文 HTTP，不加载第三方网页到 WebView，不授予文件或内容访问权限。原始字段与接口错误保留在折叠详情中。
