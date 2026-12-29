package cc.cd.lishihai66.dnscheck;

import android.app.Activity;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.webkit.WebView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class NetworkDiagnostics {
    private static final int HTTP_TIMEOUT_MS = 7000;
    private static final Pattern IPV4_PATTERN = Pattern.compile("^(?:\\d{1,3}\\.){3}\\d{1,3}$");
    private static final Pattern EDNS_TEXT_PATTERN = Pattern.compile("((?:\\d{1,3}\\.){3}\\d{1,3})\\s*\\(([^)]+)\\)");

    private final Activity activity;
    private final WebView webView;
    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final AtomicBoolean scanning = new AtomicBoolean(false);
    private final AtomicBoolean speedTesting = new AtomicBoolean(false);
    private final SecureRandom random = new SecureRandom();

    public NetworkDiagnostics(Activity activity, WebView webView) {
        this.activity = activity;
        this.webView = webView;
    }

    public void start(String mode) {
        final String scanMode = "deep".equals(mode) ? "deep" : "quick";
        if (speedTesting.get()) {
            progress("busy", "网速检测正在运行，请先等待测速完成");
            return;
        }
        if (!scanning.compareAndSet(false, true)) {
            progress("busy", "上一轮检测仍在运行，请稍候");
            return;
        }
        executor.execute(() -> runScan(scanMode));
    }

    public void shutdown() {
        executor.shutdownNow();
    }

    private void runScan(String mode) {
        final boolean deep = "deep".equals(mode);
        JSONObject report = new JSONObject();
        try {
            report.put("schemaVersion", 2);
            report.put("appVersion", "1.1.0");
            report.put("scanMode", deep ? "deep" : "quick");
            report.put("scanModeLabel", deep ? "深度检测" : "快速检测");
            report.put("generatedAtMs", System.currentTimeMillis());

            progress("system", "读取系统 DNS、VPN 与网络状态…");
            JSONObject system = readSystemNetwork();
            report.put("system", system);

            progress("public-ip", "检测公网 IPv4 / IPv6 出口…");
            JSONObject publicIps = detectPublicIps();
            report.put("publicIps", publicIps);

            if (deep) {
                progress("ip-quality", "交叉查询 IP 归属、网络类型与第三方风险记录…");
                report.put("ipQuality", lookupPublicIps(publicIps));
            } else {
                JSONObject skipped = new JSONObject();
                skipped.put("skipped", true);
                skipped.put("reason", "快速检测不查询第三方 IP 风险；需要全面排查时请使用深度检测");
                report.put("ipQuality", skipped);
            }

            int dnsSamples = deep ? 6 : 2;
            progress("dns-leak", "通过随机子域进行 " + dnsSamples + " 次 DNS 出口检测…");
            JSONObject dnsLeak = detectDnsResolvers(system, deep);
            report.put("dnsLeak", dnsLeak);

            if (deep) {
                progress("dns-udp", "用系统 DNS 做 whoami.akamai.net UDP 对照…");
                report.put("udpWhoami", runUdpWhoami(system));
                progress("doh", "测速并比对 5 个公共 DoH 节点…");
                report.put("doh", runDohChecks());
            }

            int qualitySamples = deep ? 5 : 2;
            progress("quality", "进行 " + qualitySamples + " 次 HTTPS 请求，计算基础网络质量…");
            report.put("httpsQuality", measureHttpsQuality(qualitySamples));
            report.put("coverage", deep ? "DNS 出口、公网 IP、DNS 加密状态、IP 风险、UDP 对照、5 个 DoH 节点、5 次 HTTPS 测量" : "DNS 出口、公网 IP、DNS 加密状态、2 次 HTTPS 测量；未检测第三方 IP 风险、UDP 和 DoH 节点");

            report.put("ok", true);
            progress("done", deep ? "深度检测完成" : "快速检测完成");
        } catch (Exception e) {
            try {
                report.put("ok", false);
                report.put("fatalError", errorText(e));
            } catch (Exception ignored) {
                // Nothing else can be recovered here.
            }
        } finally {
            scanning.set(false);
            callback("onNativeResult", report.toString());
        }
    }

    private JSONObject readSystemNetwork() throws Exception {
        JSONObject out = new JSONObject();
        ConnectivityManager manager = (ConnectivityManager) activity.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (manager == null) {
            out.put("available", false);
            out.put("error", "系统网络服务不可用");
            return out;
        }

        Network network = manager.getActiveNetwork();
        NetworkCapabilities caps = network == null ? null : manager.getNetworkCapabilities(network);
        LinkProperties links = network == null ? null : manager.getLinkProperties(network);
        JSONArray transports = new JSONArray();
        JSONArray dnsServers = new JSONArray();
        Set<String> uniqueDns = new LinkedHashSet<>();

        boolean vpn = false;
        boolean validated = false;
        boolean captive = false;
        boolean metered = true;
        if (caps != null) {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) transports.put("Wi-Fi");
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) transports.put("蜂窝网络");
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) transports.put("以太网");
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                transports.put("VPN 通道");
                vpn = true;
            }
            validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            captive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL);
            metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
        }

        if (links != null) {
            for (InetAddress address : links.getDnsServers()) {
                if (address != null && address.getHostAddress() != null) {
                    uniqueDns.add(address.getHostAddress());
                }
            }
            out.put("interfaceName", valueOrNull(links.getInterfaceName()));
        } else {
            out.put("interfaceName", JSONObject.NULL);
        }
        for (String dns : uniqueDns) dnsServers.put(dns);

        out.put("available", network != null && caps != null);
        out.put("transports", transports);
        out.put("vpnActive", vpn);
        out.put("validated", validated);
        out.put("captivePortal", captive);
        out.put("metered", metered);
        out.put("dnsServers", dnsServers);
        if (Build.VERSION.SDK_INT >= 29) {
            out.put("privateDnsActive", manager.getActiveNetwork() != null && links != null && links.isPrivateDnsActive());
            out.put("privateDnsServer", links == null ? JSONObject.NULL : valueOrNull(links.getPrivateDnsServerName()));
        } else {
            out.put("privateDnsActive", JSONObject.NULL);
            out.put("privateDnsServer", "Android 9 以下不支持系统 Private DNS 状态读取");
        }
        return out;
    }

    private JSONObject detectPublicIps() throws Exception {
        JSONObject out = new JSONObject();
        JSONArray errors = new JSONArray();
        String ipv4 = null;
        String ipv6 = null;

        String[] v4Urls = {
                "https://api.ipify.org/",
                "https://api64.ipify.org/",
                "https://ipv4.icanhazip.com/"
        };
        for (String url : v4Urls) {
            try {
                String candidate = httpGet(url, HTTP_TIMEOUT_MS).trim();
                if (isIpv4(candidate)) {
                    ipv4 = candidate;
                    break;
                }
            } catch (Exception e) {
                errors.put("IPv4 " + url + ": " + errorText(e));
            }
        }

        String[] v6Urls = {
                "https://api6.ipify.org/",
                "https://api64.ipify.org/",
                "https://ipv6.icanhazip.com/"
        };
        for (String url : v6Urls) {
            try {
                String candidate = httpGet(url, HTTP_TIMEOUT_MS).trim();
                if (candidate.contains(":") && isIpv6(candidate)) {
                    ipv6 = candidate;
                    break;
                }
            } catch (Exception e) {
                errors.put("IPv6 " + url + ": " + errorText(e));
            }
        }

        putNullable(out, "ipv4", ipv4);
        putNullable(out, "ipv6", ipv6);
        out.put("errors", errors);
        return out;
    }

    private JSONObject lookupPublicIps(JSONObject publicIps) throws Exception {
        JSONObject out = new JSONObject();
        List<String> ips = new ArrayList<>();
        String v4 = publicIps.optString("ipv4", "");
        String v6 = publicIps.optString("ipv6", "");
        if (isIpv4(v4)) ips.add(v4);
        if (isIpv6(v6)) ips.add(v6);
        if (ips.isEmpty()) {
            out.put("error", "未获得可查询的公网 IP");
            return out;
        }

        List<Callable<JSONObject>> tasks = new ArrayList<>();
        for (String ip : ips) tasks.add(() -> lookupIp(ip));
        List<Future<JSONObject>> futures = executor.invokeAll(tasks, 28, TimeUnit.SECONDS);
        for (Future<JSONObject> future : futures) {
            try {
                if (future.isDone() && !future.isCancelled()) {
                    JSONObject item = future.get();
                    out.put(item.getString("ip"), item);
                } else {
                    out.put("lookupError_" + out.length(), "IP 风险查询超时");
                }
            } catch (Exception e) {
                out.put("lookupError_" + out.length(), errorText(e));
            }
        }
        return out;
    }

    private JSONObject lookupIp(String ip) throws Exception {
        JSONObject out = new JSONObject();
        putNullable(out, "ip", ip);
        out.put("proxycheck", queryProxycheck(ip));
        out.put("ipapi", queryIpapi(ip));
        out.put("ipwhois", queryIpwhois(ip));
        return out;
    }

    private JSONObject queryProxycheck(String ip) {
        JSONObject out = new JSONObject();
        try {
            String url = "https://proxycheck.io/v2/" + ip + "?vpn=3&asn=1&risk=2&port=1&seen=1&days=30&tag=0";
            JSONObject root = new JSONObject(httpGet(url, HTTP_TIMEOUT_MS));
            if (!"ok".equalsIgnoreCase(root.optString("status"))) {
                throw new IllegalStateException(root.optString("message", "接口状态异常"));
            }
            JSONObject data = root.optJSONObject(ip);
            if (data == null) throw new IllegalStateException("响应中没有目标 IP 数据");
            out.put("ok", true);
            out.put("risk", data.has("risk") ? data.optInt("risk") : JSONObject.NULL);
            out.put("proxy", data.optString("proxy", "unknown"));
            out.put("vpn", data.optString("vpn", "unknown"));
            out.put("type", data.optString("type", "unknown"));
            out.put("asn", data.optString("asn", ""));
            out.put("range", data.optString("range", ""));
            out.put("provider", data.optString("provider", ""));
            out.put("organisation", data.optString("organisation", ""));
            out.put("city", data.optString("city", ""));
            out.put("region", data.optString("region", ""));
            out.put("country", data.optString("country", ""));
            if (data.has("attack history")) out.put("attackHistory", data.get("attack history"));
            if (data.has("last_seen_human")) out.put("lastSeen", data.optString("last_seen_human"));
        } catch (Exception e) {
            putError(out, e);
        }
        return out;
    }

    private JSONObject queryIpapi(String ip) {
        JSONObject out = new JSONObject();
        try {
            JSONObject data = new JSONObject(httpGet("https://api.ipapi.is/?q=" + ip, HTTP_TIMEOUT_MS));
            out.put("ok", true);
            out.put("hostname", valueOrNull(data.optString("hostname", null)));
            out.put("isBogon", data.has("is_bogon") ? data.optBoolean("is_bogon") : JSONObject.NULL);
            out.put("company", data.optString("company", ""));
            out.put("asn", data.optString("asn", ""));
            out.put("city", data.optString("city", ""));
            out.put("region", data.optString("region", ""));
            out.put("country", data.optString("country", ""));
        } catch (Exception e) {
            putError(out, e);
        }
        return out;
    }

    private JSONObject queryIpwhois(String ip) {
        JSONObject out = new JSONObject();
        try {
            JSONObject data = new JSONObject(httpGet("https://ipwho.is/" + ip, HTTP_TIMEOUT_MS));
            if (!data.optBoolean("success", false)) {
                throw new IllegalStateException(data.optString("message", "查询失败"));
            }
            JSONObject connection = data.optJSONObject("connection");
            out.put("ok", true);
            out.put("ipType", data.optString("type", ""));
            out.put("city", data.optString("city", ""));
            out.put("region", data.optString("region", ""));
            out.put("country", data.optString("country", ""));
            if (connection != null) {
                out.put("asn", connection.has("asn") ? connection.optLong("asn") : JSONObject.NULL);
                out.put("org", connection.optString("org", ""));
                out.put("isp", connection.optString("isp", ""));
                out.put("domain", connection.optString("domain", ""));
                out.put("networkType", connection.optString("type", "unknown"));
                out.put("rir", connection.optString("rir", ""));
            }
        } catch (Exception e) {
            putError(out, e);
        }
        return out;
    }

    private JSONObject detectDnsResolvers(JSONObject system, boolean deep) throws Exception {
        JSONObject out = new JSONObject();
        final int sampleCount = deep ? 6 : 2;
        List<Callable<JSONObject>> tasks = new ArrayList<>();
        for (int i = 0; i < sampleCount; i++) {
            final int sample = i + 1;
            tasks.add(() -> queryEdnsResolver(sample));
        }
        List<Future<JSONObject>> futures = executor.invokeAll(tasks, deep ? 22 : 12, TimeUnit.SECONDS);
        JSONArray samples = new JSONArray();
        Map<String, String> resolvers = new LinkedHashMap<>();
        for (Future<JSONObject> future : futures) {
            try {
                if (!future.isDone() || future.isCancelled()) continue;
                JSONObject sample = future.get();
                samples.put(sample);
                if (sample.optBoolean("ok")) {
                    resolvers.put(sample.getString("ip"), sample.optString("geo", ""));
                }
            } catch (Exception e) {
                JSONObject failed = new JSONObject();
                failed.put("ok", false);
                failed.put("error", errorText(e));
                samples.put(failed);
            }
        }
        out.put("samples", samples);
        JSONArray resolverArray = new JSONArray();
        for (Map.Entry<String, String> item : resolvers.entrySet()) {
            JSONObject resolver = new JSONObject();
            resolver.put("ip", item.getKey());
            resolver.put("geo", item.getValue());
            resolverArray.put(resolver);
        }
        out.put("resolvers", resolverArray);
        out.put("assessment", assessDns(resolverArray, system));
        out.put("method", "随机子域的 HTTPS 重定向由系统实际解析，EDNS 服务端返回其所见递归 DNS 出口；" + sampleCount + " 次样本用于观察出口是否漂移");
        return out;
    }

    private JSONObject queryEdnsResolver(int sample) throws Exception {
        long started = System.nanoTime();
        String nonce = UUID.randomUUID().toString();
        String body = httpGet("https://edns.ip-api.com/json?_=" + nonce, HTTP_TIMEOUT_MS);
        JSONObject out = new JSONObject();
        out.put("sample", sample);
        String ip = null;
        String geo = "";
        try {
            JSONObject root = new JSONObject(body);
            JSONObject dns = root.optJSONObject("dns");
            if (dns != null) {
                ip = dns.optString("ip", null);
                geo = dns.optString("geo", "");
            }
        } catch (Exception ignored) {
            Matcher matcher = EDNS_TEXT_PATTERN.matcher(body);
            if (matcher.find()) {
                ip = matcher.group(1);
                geo = matcher.group(2);
            }
        }
        if (ip == null || ip.trim().isEmpty()) {
            Matcher matcher = EDNS_TEXT_PATTERN.matcher(body);
            if (matcher.find()) {
                ip = matcher.group(1);
                geo = matcher.group(2);
            }
        }
        if (ip == null || ip.trim().isEmpty()) throw new IllegalStateException("未识别 DNS 出口响应");
        out.put("ok", true);
        out.put("ip", ip);
        out.put("geo", geo);
        out.put("elapsedMs", (System.nanoTime() - started) / 1_000_000L);
        return out;
    }

    static String providerKeyFromText(String value) {
        String text = value == null ? "" : value.toLowerCase(Locale.ROOT);
        if (containsAny(text, "alibaba", "aliyun", "alidns", "阿里")) return "alidns";
        if (containsAny(text, "dnspod", "tencent", "doh.pub", "dot.pub", "dns.pub", "腾讯")) return "dnspod";
        if (containsAny(text, "cloudflare", "one.one.one.one")) return "cloudflare";
        if (text.contains("google")) return "google";
        if (text.contains("adguard")) return "adguard";
        if (text.contains("quad9")) return "quad9";
        if (containsAny(text, "opendns", "cisco umbrella")) return "opendns";
        if (containsAny(text, "china telecom", "中国电信")) return "telecom";
        if (containsAny(text, "china unicom", "中国联通")) return "unicom";
        if (containsAny(text, "china mobile", "中国移动")) return "mobile";
        return "";
    }

    private static String providerLabel(String key) {
        if ("alidns".equals(key)) return "阿里 DNS";
        if ("dnspod".equals(key)) return "腾讯 DNSPod";
        if ("cloudflare".equals(key)) return "Cloudflare";
        if ("google".equals(key)) return "Google DNS";
        if ("adguard".equals(key)) return "AdGuard DNS";
        if ("quad9".equals(key)) return "Quad9";
        if ("opendns".equals(key)) return "OpenDNS";
        if ("telecom".equals(key)) return "中国电信 DNS";
        if ("unicom".equals(key)) return "中国联通 DNS";
        if ("mobile".equals(key)) return "中国移动 DNS";
        return "";
    }

    private static boolean genericGeo(String geo) {
        String value = geo == null ? "" : geo.trim().toLowerCase(Locale.ROOT);
        return value.isEmpty() || value.contains("internet network information center") || value.contains("cnnic");
    }

    private static String joinLabels(Iterable<String> labels) {
        StringBuilder out = new StringBuilder();
        for (String label : labels) {
            if (out.length() > 0) out.append(" / ");
            out.append(label);
        }
        return out.toString();
    }

    static JSONObject assessDns(JSONArray resolvers, JSONObject system) throws Exception {
        JSONObject out = new JSONObject();
        if (resolvers.length() == 0) {
            out.put("status", "unknown");
            out.put("title", "暂时无法判断");
            out.put("provider", "未识别");
            out.put("message", "没有取得 DNS 出口，无法判断是否泄露");
            return out;
        }

        Map<String, String> identities = new LinkedHashMap<>();
        int recognized = 0;
        for (int i = 0; i < resolvers.length(); i++) {
            JSONObject resolver = resolvers.getJSONObject(i);
            String geo = resolver.optString("geo", "").trim();
            String providerKey = providerKeyFromText(geo);
            String key;
            String label;
            if (!providerKey.isEmpty()) {
                key = providerKey;
                label = providerLabel(providerKey);
                recognized++;
            } else if (!genericGeo(geo)) {
                key = "geo:" + geo.toLowerCase(Locale.ROOT);
                label = geo;
            } else {
                key = "ip:" + resolver.optString("ip", "");
                label = "未识别 DNS";
            }
            if (!identities.containsKey(key)) identities.put(key, label);
        }

        if (identities.size() == 1 && identities.containsValue("未识别 DNS")) {
            String key = identities.keySet().iterator().next();
            identities.put(key, "同一 DNS 出口");
        }
        String provider = joinLabels(identities.values());
        String privateProvider = system.optBoolean("privateDnsActive", false)
                ? providerKeyFromText(system.optString("privateDnsServer", ""))
                : "";

        if (!privateProvider.isEmpty() && (identities.size() != 1 || !identities.containsKey(privateProvider))) {
            out.put("status", "bad");
            out.put("title", "疑似 DNS 泄露");
            out.put("message", "实际 DNS 出口与系统 Private DNS 不一致，可能存在回退、分流或泄露");
        } else if (identities.size() == 1) {
            out.put("status", "good");
            out.put("title", "未发现 DNS 泄露迹象");
            out.put("message", "本次多次检测的 DNS 出口一致；不代表证明所有应用永不分流");
        } else if (recognized > 0) {
            out.put("status", "bad");
            out.put("title", "疑似 DNS 泄露");
            out.put("message", "发现多个不同的 DNS 出口，可能存在分流、回退或泄露；负载均衡也可能造成类似结果");
        } else {
            out.put("status", "unknown");
            out.put("title", "发现多个 DNS 出口");
            out.put("message", "出口归属无法完整识别，不能直接判断是否泄露");
        }
        out.put("provider", provider);
        return out;
    }

    private JSONObject runUdpWhoami(JSONObject system) throws Exception {
        JSONObject out = new JSONObject();
        JSONArray configured = system.optJSONArray("dnsServers");
        if (configured == null || configured.length() == 0) {
            out.put("note", "系统未提供 DNS 服务器地址，跳过 UDP 对照");
            out.put("results", new JSONArray());
            return out;
        }
        List<Callable<JSONObject>> tasks = new ArrayList<>();
        final int limit = Math.min(2, configured.length());
        for (int i = 0; i < limit; i++) {
            final String server = configured.optString(i);
            tasks.add(() -> udpWhoami(server));
        }
        List<Future<JSONObject>> futures = executor.invokeAll(tasks, 7, TimeUnit.SECONDS);
        JSONArray results = new JSONArray();
        for (Future<JSONObject> future : futures) {
            try {
                if (future.isDone() && !future.isCancelled()) results.put(future.get());
            } catch (Exception e) {
                JSONObject failed = new JSONObject();
                failed.put("ok", false);
                failed.put("error", errorText(e));
                results.put(failed);
            }
        }
        out.put("results", results);
        out.put("note", "此项由 App 直接向系统 DNS 的 53/UDP 发查询，是有意设置的传统 DNS 对照，可能绕过 Private DNS/VPN；与 EDNS 结果不同不自动等于泄露");
        return out;
    }

    private JSONObject udpWhoami(String server) throws Exception {
        JSONObject out = new JSONObject();
        out.put("server", server);
        long started = System.nanoTime();
        DatagramSocket socket = new DatagramSocket();
        try {
            int id = random.nextInt(65536);
            byte[] query = buildDnsQuery("whoami.akamai.net", id);
            socket.setSoTimeout(4000);
            InetAddress address = InetAddress.getByName(server);
            socket.send(new DatagramPacket(query, query.length, address, 53));
            byte[] buffer = new byte[1500];
            DatagramPacket response = new DatagramPacket(buffer, buffer.length);
            socket.receive(response);
            String resolver = parseFirstARecord(response.getData(), response.getLength(), id);
            out.put("ok", true);
            out.put("resolver", resolver);
            out.put("elapsedMs", (System.nanoTime() - started) / 1_000_000L);
        } catch (Exception e) {
            out.put("ok", false);
            out.put("error", errorText(e));
        } finally {
            socket.close();
        }
        return out;
    }

    private JSONObject runDohChecks() throws Exception {
        JSONObject out = new JSONObject();
        LinkedHashMap<String, String> providers = new LinkedHashMap<>();
        providers.put("阿里 DNS", "https://dns.alidns.com/resolve?name=example.com&type=1");
        providers.put("腾讯 DNSPod", "https://doh.pub/resolve?name=example.com&type=1");
        providers.put("360 DNS", "https://doh.360.cn/resolve?name=example.com&type=1");
        providers.put("Cloudflare", "https://cloudflare-dns.com/dns-query?name=example.com&type=1");
        providers.put("Google", "https://dns.google/resolve?name=example.com&type=1");

        List<Callable<JSONObject>> tasks = new ArrayList<>();
        for (Map.Entry<String, String> provider : providers.entrySet()) {
            tasks.add(() -> queryDohProvider(provider.getKey(), provider.getValue()));
        }
        List<Future<JSONObject>> futures = executor.invokeAll(tasks, 12, TimeUnit.SECONDS);
        JSONArray results = new JSONArray();
        for (Future<JSONObject> future : futures) {
            try {
                if (future.isDone() && !future.isCancelled()) results.put(future.get());
            } catch (Exception e) {
                JSONObject failed = new JSONObject();
                failed.put("ok", false);
                failed.put("error", errorText(e));
                results.put(failed);
            }
        }
        out.put("results", results);

        Set<String> first = null;
        Set<String> common = null;
        boolean allEqual = true;
        boolean suspicious = false;
        int successful = 0;
        for (int i = 0; i < results.length(); i++) {
            JSONObject item = results.getJSONObject(i);
            if (!item.optBoolean("ok") || item.optInt("status", -1) != 0) continue;
            successful++;
            Set<String> ips = new HashSet<>();
            JSONArray answers = item.optJSONArray("ips");
            if (answers != null) {
                for (int j = 0; j < answers.length(); j++) ips.add(answers.optString(j));
            }
            if (first == null) first = new HashSet<>(ips);
            else if (!first.equals(ips)) allEqual = false;
            if (common == null) common = new HashSet<>(ips);
            else common.retainAll(ips);
            if (item.optBoolean("suspicious")) suspicious = true;
        }
        JSONObject comparison = new JSONObject();
        comparison.put("successfulProviders", successful);
        comparison.put("allEqual", allEqual);
        comparison.put("commonIps", stringArray(common == null ? Collections.emptySet() : common));
        if (successful < 2) {
            comparison.put("status", "unknown");
            comparison.put("message", "成功返回的 DoH 节点不足 2 个，无法做有效交叉比对");
        } else if (suspicious) {
            comparison.put("status", "warn");
            comparison.put("message", "存在 NXDOMAIN 或私网/保留地址等异常响应，建议换节点并复核是否被过滤或劫持");
        } else if (!allEqual) {
            comparison.put("status", "info");
            comparison.put("message", "不同节点的答案不完全一致；CDN、线路调度和 EDNS Client Subnet 都可能造成差异，不直接判为劫持");
        } else {
            comparison.put("status", "good");
            comparison.put("message", "成功节点返回一致，本次比对未发现异常；这只是单次测试，不是长期保证");
        }
        out.put("comparison", comparison);
        return out;
    }

    private JSONObject queryDohProvider(String name, String url) throws Exception {
        JSONObject out = new JSONObject();
        out.put("name", name);
        long started = System.nanoTime();
        try {
            JSONObject data = new JSONObject(httpGet(url, HTTP_TIMEOUT_MS));
            long elapsed = (System.nanoTime() - started) / 1_000_000L;
            int status = data.optInt("Status", -1);
            JSONArray answers = data.optJSONArray("Answer");
            JSONArray ips = new JSONArray();
            boolean suspicious = status == 3;
            int count = 0;
            if (answers != null) {
                for (int i = 0; i < answers.length(); i++) {
                    JSONObject answer = answers.optJSONObject(i);
                    if (answer == null || answer.optInt("type") != 1) continue;
                    String ip = answer.optString("data");
                    ips.put(ip);
                    count++;
                    if (isSuspiciousPublicAnswer(ip)) suspicious = true;
                }
            }
            out.put("ok", true);
            out.put("elapsedMs", elapsed);
            out.put("status", status);
            out.put("answerCount", count);
            out.put("ips", ips);
            out.put("suspicious", suspicious);
        } catch (Exception e) {
            out.put("ok", false);
            out.put("elapsedMs", (System.nanoTime() - started) / 1_000_000L);
            out.put("error", errorText(e));
        }
        return out;
    }

    private JSONObject measureHttpsQuality(int sampleCount) throws Exception {
        JSONObject out = new JSONObject();
        List<Long> successful = new ArrayList<>();
        JSONArray attempts = new JSONArray();
        for (int i = 0; i < sampleCount; i++) {
            JSONObject attempt = new JSONObject();
            long started = System.nanoTime();
            try {
                JSONObject response = new JSONObject(httpGet(
                        "https://dns.alidns.com/resolve?name=example.com&type=1&_=" + System.nanoTime(),
                        HTTP_TIMEOUT_MS
                ));
                if (response.optInt("Status", -1) != 0) throw new IllegalStateException("DNS Status=" + response.optInt("Status", -1));
                long elapsed = (System.nanoTime() - started) / 1_000_000L;
                successful.add(elapsed);
                attempt.put("ok", true);
                attempt.put("elapsedMs", elapsed);
            } catch (Exception e) {
                attempt.put("ok", false);
                attempt.put("error", errorText(e));
            }
            attempts.put(attempt);
            if (i < sampleCount - 1) Thread.sleep(150);
        }
        out.put("attempts", attempts);
        out.put("target", "阿里 DoH / example.com A");
        out.put("successCount", successful.size());
        out.put("totalCount", sampleCount);
        out.put("lossPercent", round1((sampleCount - successful.size()) * 100.0 / sampleCount));
        if (successful.isEmpty()) {
            out.put("status", "unknown");
            out.put("message", sampleCount + " 次 HTTPS 请求均未成功，无法计算延迟与抖动");
            return out;
        }
        double jitter = 0;
        if (successful.size() > 1) {
            for (int i = 1; i < successful.size(); i++) jitter += Math.abs(successful.get(i) - successful.get(i - 1));
            jitter /= successful.size() - 1;
        }
        List<Long> sorted = new ArrayList<>(successful);
        Collections.sort(sorted);
        double sum = 0;
        for (long value : sorted) sum += value;
        double median = sorted.size() % 2 == 1
                ? sorted.get(sorted.size() / 2)
                : (sorted.get(sorted.size() / 2 - 1) + sorted.get(sorted.size() / 2)) / 2.0;
        out.put("minMs", sorted.get(0));
        out.put("maxMs", sorted.get(sorted.size() - 1));
        out.put("medianMs", round1(median));
        out.put("averageMs", round1(sum / successful.size()));
        out.put("jitterMs", round1(jitter));
        out.put("status", "measured");
        out.put("message", "这里测量的是 HTTPS + DoH 应用层往返，不是 ICMP Ping，也不代表所有网站的访问速度");
        return out;
    }

    public void startSpeedTest() {
        if (scanning.get()) {
            try {
                JSONObject out = new JSONObject();
                out.put("ok", false);
                out.put("error", "网络检测正在运行，请先等待检测完成");
                callback("onSpeedResult", out.toString());
            } catch (Exception ignored) {
                // Nothing else can be recovered here.
            }
            return;
        }
        if (!speedTesting.compareAndSet(false, true)) return;
        executor.execute(this::runSpeedTest);
    }

    private void runSpeedTest() {
        JSONObject result = new JSONObject();
        List<String> errors = new ArrayList<>();
        try {
            Double latency = measureSpeedLatency();
            JSONObject download;
            JSONObject upload;
            try {
                download = runSpeedDownload(20_000_000);
            } catch (Exception e) {
                download = new JSONObject();
                download.put("ok", false);
                errors.add("下载：" + errorText(e));
            }
            try {
                upload = runSpeedUpload(1_000_000);
            } catch (Exception e) {
                upload = new JSONObject();
                upload.put("ok", false);
                errors.add("上传：" + errorText(e));
            }
            boolean downloadOk = download.optBoolean("ok", false);
            boolean uploadOk = upload.optBoolean("ok", false);
            result.put("ok", downloadOk);
            result.put("partial", downloadOk && (!uploadOk || latency == null));
            result.put("latencyMs", latency == null ? JSONObject.NULL : round1(latency));
            result.put("downloadMbps", downloadOk ? download.getDouble("mbps") : JSONObject.NULL);
            result.put("uploadMbps", uploadOk ? upload.getDouble("mbps") : JSONObject.NULL);
            result.put("bytesDownloaded", download.optLong("bytes", 0));
            result.put("bytesUploaded", upload.optLong("bytes", 0));
            result.put("downloadElapsedMs", download.optLong("elapsedMs", 0));
            result.put("uploadElapsedMs", upload.optLong("elapsedMs", 0));
            result.put("error", joinLabels(errors));
        } catch (Exception e) {
            try {
                result.put("ok", false);
                result.put("error", errorText(e));
            } catch (Exception ignored) {
                // Nothing else can be recovered here.
            }
        } finally {
            speedTesting.set(false);
            callback("onSpeedResult", result.toString());
        }
    }

    private Double measureSpeedLatency() {
        List<Long> samples = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            long started = System.nanoTime();
            try {
                httpGet("https://speed.cloudflare.com/__down?bytes=0&_=" + System.nanoTime(), HTTP_TIMEOUT_MS);
                long elapsed = (System.nanoTime() - started) / 1_000_000L;
                samples.add(elapsed);
                speedProgress("latency", -1, 0, elapsed);
            } catch (Exception ignored) {
                // Use the remaining samples if at least one succeeds.
            }
        }
        if (samples.isEmpty()) return null;
        Collections.sort(samples);
        return (double) samples.get(samples.size() / 2);
    }

    private JSONObject runSpeedDownload(int requestedBytes) throws Exception {
        long started = System.nanoTime();
        long total = 0;
        long lastProgress = 0;
        HttpURLConnection connection = null;
        try {
            URL url = new URL("https://speed.cloudflare.com/__down?bytes=" + requestedBytes + "&_=" + System.nanoTime());
            connection = (HttpURLConnection) url.openConnection();
            connection.setConnectTimeout(10_000);
            connection.setReadTimeout(30_000);
            connection.setUseCaches(false);
            connection.setRequestProperty("Accept-Encoding", "identity");
            int status = connection.getResponseCode();
            if (status < 200 || status >= 300) throw new IllegalStateException("下载端点 HTTP " + status);
            try (InputStream input = connection.getInputStream()) {
                byte[] buffer = new byte[32_768];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    total += count;
                    long elapsedNanos = System.nanoTime() - started;
                    if (elapsedNanos > 120_000_000_000L) throw new IllegalStateException("下载测速超过 120 秒");
                    if (elapsedNanos - lastProgress >= 150_000_000L) {
                        lastProgress = elapsedNanos;
                        speedProgress("download", calculateMbps(total, elapsedNanos), total, -1);
                    }
                }
            }
            String contentLength = connection.getHeaderField("Content-Length");
            if (contentLength != null) {
                try {
                    long expected = Long.parseLong(contentLength);
                    if (expected > 0 && total < expected) throw new IllegalStateException("下载数据不完整");
                } catch (NumberFormatException ignored) {
                    // Actual byte count remains authoritative if the header is malformed.
                }
            }
            if (total <= 0) throw new IllegalStateException("下载端点没有返回数据");
            long elapsedNanos = Math.max(System.nanoTime() - started, 1);
            double mbps = calculateMbps(total, elapsedNanos);
            speedProgress("download", mbps, total, -1);
            JSONObject out = new JSONObject();
            out.put("ok", true);
            out.put("bytes", total);
            out.put("elapsedMs", elapsedNanos / 1_000_000L);
            out.put("mbps", mbps);
            return out;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private JSONObject runSpeedUpload(int uploadBytes) throws Exception {
        speedProgress("upload", -1, 0, -1);
        long started = System.nanoTime();
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL("https://speed.cloudflare.com/__up").openConnection();
            connection.setConnectTimeout(10_000);
            connection.setReadTimeout(30_000);
            connection.setUseCaches(false);
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setFixedLengthStreamingMode(uploadBytes);
            connection.setRequestProperty("Content-Type", "application/octet-stream");
            byte[] payload = new byte[uploadBytes];
            try (OutputStream output = connection.getOutputStream()) {
                int offset = 0;
                while (offset < payload.length) {
                    int count = Math.min(16_384, payload.length - offset);
                    output.write(payload, offset, count);
                    offset += count;
                }
                output.flush();
            }
            int status = connection.getResponseCode();
            if (status < 200 || status >= 300) throw new IllegalStateException("上传端点 HTTP " + status);
            long elapsedNanos = Math.max(System.nanoTime() - started, 1);
            double mbps = calculateMbps(uploadBytes, elapsedNanos);
            speedProgress("upload", mbps, uploadBytes, -1);
            JSONObject out = new JSONObject();
            out.put("ok", true);
            out.put("bytes", uploadBytes);
            out.put("elapsedMs", elapsedNanos / 1_000_000L);
            out.put("mbps", mbps);
            return out;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    static double calculateMbps(long bytes, long elapsedNanos) {
        if (bytes <= 0 || elapsedNanos <= 0) return 0;
        return round1(bytes * 8_000.0 / elapsedNanos);
    }

    private void speedProgress(String stage, double mbps, long bytes, double latencyMs) {
        try {
            JSONObject out = new JSONObject();
            out.put("stage", stage);
            if (mbps >= 0) out.put("mbps", round1(mbps));
            if (bytes >= 0) out.put("bytes", bytes);
            if (latencyMs >= 0) out.put("latencyMs", round1(latencyMs));
            callback("onSpeedProgress", out.toString());
        } catch (Exception ignored) {
            // UI progress is optional; final results remain authoritative.
        }
    }

    public void queryDomain(final String domainInput, final int typeInput) {
        executor.execute(() -> {
            JSONObject out = new JSONObject();
            try {
                String domain = domainInput == null ? "" : domainInput.trim().toLowerCase(Locale.ROOT);
                int type = typeInput == 28 ? 28 : 1;
                if (!domain.matches("^[a-z0-9](?:[a-z0-9._-]{0,251}[a-z0-9])?$")) {
                    throw new IllegalArgumentException("请输入有效的英文域名；中文域名请先转换为 Punycode");
                }
                out.put("domain", domain);
                out.put("type", type);
                long started = System.nanoTime();
                JSONObject data = new JSONObject(httpGet(
                        "https://dns.alidns.com/resolve?name=" + domain + "&type=" + type,
                        HTTP_TIMEOUT_MS
                ));
                out.put("ok", true);
                out.put("status", data.optInt("Status", -1));
                out.put("elapsedMs", (System.nanoTime() - started) / 1_000_000L);
                JSONArray answers = data.optJSONArray("Answer");
                JSONArray values = new JSONArray();
                if (answers != null) {
                    for (int i = 0; i < answers.length(); i++) {
                        JSONObject answer = answers.optJSONObject(i);
                        if (answer != null && answer.optInt("type") == type) values.put(answer.optString("data"));
                    }
                }
                out.put("values", values);
            } catch (Exception e) {
                putError(out, e);
            }
            callback("onQueryResult", out.toString());
        });
    }

    private static String httpGet(String url, int timeoutMs) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
        try {
            connection.setConnectTimeout(timeoutMs);
            connection.setReadTimeout(timeoutMs);
            connection.setRequestMethod("GET");
            connection.setInstanceFollowRedirects(true);
            connection.setUseCaches(false);
            connection.setRequestProperty("User-Agent", "HaigeNetworkCheck/1.0 Android");
            connection.setRequestProperty("Accept", "application/dns-json, application/json, text/plain, */*");
            int code = connection.getResponseCode();
            InputStream stream = code >= 200 && code < 400 ? connection.getInputStream() : connection.getErrorStream();
            String body = stream == null ? "" : readLimited(stream, 1024 * 1024);
            if (code < 200 || code >= 300) {
                throw new IllegalStateException("HTTP " + code + " " + abbreviate(body, 120));
            }
            return body;
        } finally {
            connection.disconnect();
        }
    }

    private static String readLimited(InputStream input, int maxBytes) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int count;
        while ((count = input.read(buffer)) != -1) {
            total += count;
            if (total > maxBytes) throw new IllegalStateException("响应体过大");
            output.write(buffer, 0, count);
        }
        input.close();
        return new String(output.toByteArray(), StandardCharsets.UTF_8);
    }

    private static byte[] buildDnsQuery(String domain, int id) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeU16(out, id);
        writeU16(out, 0x0100);
        writeU16(out, 1);
        writeU16(out, 0);
        writeU16(out, 0);
        writeU16(out, 0);
        for (String label : domain.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            out.write(bytes.length);
            out.write(bytes);
        }
        out.write(0);
        writeU16(out, 1);
        writeU16(out, 1);
        return out.toByteArray();
    }

    private static String parseFirstARecord(byte[] data, int length, int expectedId) throws Exception {
        if (length < 12) throw new IllegalStateException("DNS 响应过短");
        int id = u16(data, 0);
        int flags = u16(data, 2);
        int questions = u16(data, 4);
        int answers = u16(data, 6);
        if (id != expectedId) throw new IllegalStateException("DNS 响应 ID 不匹配");
        if ((flags & 0x000f) != 0) throw new IllegalStateException("DNS RCODE=" + (flags & 0x000f));
        int offset = 12;
        for (int i = 0; i < questions; i++) {
            offset = skipDnsName(data, length, offset);
            if (offset + 4 > length) throw new IllegalStateException("DNS 问题区不完整");
            offset += 4;
        }
        for (int i = 0; i < answers; i++) {
            offset = skipDnsName(data, length, offset);
            if (offset + 10 > length) throw new IllegalStateException("DNS 答案区不完整");
            int type = u16(data, offset);
            int rdLength = u16(data, offset + 8);
            offset += 10;
            if (offset + rdLength > length) throw new IllegalStateException("DNS RDATA 不完整");
            if (type == 1 && rdLength == 4) {
                return (data[offset] & 255) + "." + (data[offset + 1] & 255) + "." +
                        (data[offset + 2] & 255) + "." + (data[offset + 3] & 255);
            }
            offset += rdLength;
        }
        throw new IllegalStateException("whoami 响应中没有 A 记录");
    }

    private static int skipDnsName(byte[] data, int length, int offset) throws Exception {
        while (offset < length) {
            int size = data[offset] & 255;
            if ((size & 0xc0) == 0xc0) {
                if (offset + 2 > length) throw new IllegalStateException("DNS 压缩指针不完整");
                return offset + 2;
            }
            if (size == 0) return offset + 1;
            if (size > 63) throw new IllegalStateException("DNS 标签异常");
            offset += size + 1;
        }
        throw new IllegalStateException("DNS 名称不完整");
    }

    private static void writeU16(ByteArrayOutputStream out, int value) {
        out.write((value >>> 8) & 255);
        out.write(value & 255);
    }

    private static int u16(byte[] data, int offset) {
        return ((data[offset] & 255) << 8) | (data[offset + 1] & 255);
    }

    private static boolean isIpv4(String value) {
        if (value == null || !IPV4_PATTERN.matcher(value).matches()) return false;
        for (String part : value.split("\\.")) {
            try {
                if (Integer.parseInt(part) > 255) return false;
            } catch (Exception e) {
                return false;
            }
        }
        return true;
    }

    private static boolean isIpv6(String value) {
        if (value == null || !value.matches("^[0-9A-Fa-f:.%]+$") || !value.contains(":")) return false;
        try {
            return InetAddress.getByName(value) instanceof java.net.Inet6Address;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isSuspiciousPublicAnswer(String ip) {
        if (ip == null) return true;
        String value = ip.toLowerCase(Locale.ROOT);
        if (value.equals("0.0.0.0") || value.equals("255.255.255.255") || value.equals("::") || value.equals("::1")) return true;
        if (value.startsWith("127.") || value.startsWith("10.") || value.startsWith("192.168.") || value.startsWith("169.254.")) return true;
        if (value.startsWith("fc") || value.startsWith("fd") || value.startsWith("fe80:")) return true;
        if (value.startsWith("172.")) {
            try {
                int second = Integer.parseInt(value.split("\\.")[1]);
                return second >= 16 && second <= 31;
            } catch (Exception ignored) {
                return true;
            }
        }
        return false;
    }

    private static JSONArray stringArray(Iterable<String> values) {
        JSONArray out = new JSONArray();
        for (String value : values) out.put(value);
        return out;
    }

    private static Object valueOrNull(String value) {
        return value == null || value.trim().isEmpty() ? JSONObject.NULL : value;
    }

    private static void putNullable(JSONObject target, String key, String value) {
        try {
            target.put(key, value == null || value.isEmpty() ? JSONObject.NULL : value);
        } catch (Exception ignored) {
            // JSONObject keys used here are non-null constants.
        }
    }

    private static void putError(JSONObject target, Exception error) {
        try {
            target.put("ok", false);
            target.put("error", errorText(error));
        } catch (Exception ignored) {
            // JSONObject keys used here are non-null constants.
        }
    }

    private static String errorText(Throwable error) {
        String message = error.getMessage();
        String text = error.getClass().getSimpleName() + (message == null || message.trim().isEmpty() ? "" : ": " + message);
        return abbreviate(text.replace('\n', ' ').replace('\r', ' '), 180);
    }

    private static String abbreviate(String text, int max) {
        if (text == null) return "";
        return text.length() <= max ? text : text.substring(0, max) + "…";
    }

    private static boolean containsAny(String text, String... needles) {
        for (String needle : needles) if (text.contains(needle)) return true;
        return false;
    }

    private static double round1(double value) {
        return Math.round(value * 10.0) / 10.0;
    }

    private void progress(String stage, String message) {
        try {
            final String script = "window.onNativeProgress&&window.onNativeProgress(" +
                    JSONObject.quote(stage) + "," + JSONObject.quote(message) + ");";
            activity.runOnUiThread(() -> webView.evaluateJavascript(script, null));
        } catch (Exception ignored) {
            // UI progress is optional; the report callback remains authoritative.
        }
    }

    private void callback(String function, String json) {
        try {
            final String script = "window." + function + "&&window." + function + "(" + JSONObject.quote(json) + ");";
            activity.runOnUiThread(() -> webView.evaluateJavascript(script, null));
        } catch (Exception ignored) {
            // Activity may have been destroyed while a scan was finishing.
        }
    }
}
