package com.th1056.claudeenvcheck.probe;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.ProxyInfo;
import android.net.RouteInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import com.th1056.claudeenvcheck.core.ProbeClassifier;
import com.th1056.claudeenvcheck.core.ProbeGroup;
import com.th1056.claudeenvcheck.core.ProbeItem;
import com.th1056.claudeenvcheck.core.RiskLevel;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Probes VPN flags, virtual interfaces, DNS/IP/route leaks, system proxy, and Wi-Fi WAPI capabilities.
 */
public final class NetworkProbe implements EnvProbe {

    @Override
    public List<ProbeItem> run(Context context, ProbeContext shared) {
        List<ProbeItem> items = new ArrayList<>();
        ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);

        items.add(checkVpnCapabilities(cm));
        items.add(checkNetworkInterfaces(cm));
        items.add(checkDnsRoutesAndIps(cm));
        items.add(checkSystemProxy(cm));
        items.add(checkWifiAndWapi(context));

        return items;
    }

    private ProbeItem checkVpnCapabilities(ConnectivityManager cm) {
        if (cm == null) {
            return ProbeItem.of("net_vpn_caps", ProbeGroup.NETWORK, "VPN 标志与网络传输类型",
                    RiskLevel.INFO, "无法获取 ConnectivityManager", "", "", "");
        }
        StringBuilder details = new StringBuilder();
        boolean activeVpn = false;
        boolean anyVpn = false;
        boolean notVpnCap = true;
        List<String> activeTransports = new ArrayList<>();

        try {
            Network active = cm.getActiveNetwork();
            if (active != null) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                if (caps != null) {
                    activeVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                    notVpnCap = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) activeTransports.add("WIFI");
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) activeTransports.add("CELLULAR");
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) activeTransports.add("ETHERNET");
                    if (activeVpn) activeTransports.add("VPN");
                    details.append("ActiveNetwork 传输类型: ").append(activeTransports).append("\n");
                    details.append("hasTransport(TRANSPORT_VPN): ").append(activeVpn).append("\n");
                    details.append("hasCapability(NET_CAPABILITY_NOT_VPN): ").append(notVpnCap).append("\n");
                    details.append("NET_CAPABILITY_VALIDATED: ")
                            .append(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)).append("\n");
                    details.append("估算带宽: 下行 ")
                            .append(caps.getLinkDownstreamBandwidthKbps()).append(" Kbps / 上行 ")
                            .append(caps.getLinkUpstreamBandwidthKbps()).append(" Kbps\n");
                }
            } else {
                details.append("ActiveNetwork: null (当前无活跃网络)\n");
            }

            Network[] all = cm.getAllNetworks();
            int vpnCount = 0;
            for (Network n : all) {
                NetworkCapabilities c = cm.getNetworkCapabilities(n);
                if (c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    anyVpn = true;
                    vpnCount++;
                }
            }
            details.append("系统活跃 Network 总数: ").append(all.length).append("，其中含 VPN 标志: ").append(vpnCount).append("\n");

            if (Build.VERSION.SDK_INT >= 28) {
                try {
                    byte[] hash = cm.getNetworkWatchlistConfigHash();
                    details.append("NetworkWatchlistConfigHash: ")
                            .append(hash == null ? "null" : ("长度 " + hash.length + " 字节")).append("\n");
                } catch (Throwable ignored) {}
            }
        } catch (Throwable t) {
            details.append("检测异常: ").append(t.getMessage()).append("\n");
        }

        RiskLevel level;
        String summary;
        if (activeVpn || !notVpnCap) {
            level = RiskLevel.HIGH;
            summary = "当前活跃网络暴露 TRANSPORT_VPN=true（" + activeTransports + "）";
        } else if (anyVpn) {
            level = RiskLevel.WARN;
            summary = "活跃网络无 VPN 标志，但后台存在其他 VPN Network";
        } else {
            level = RiskLevel.PASS;
            summary = "未检测到系统级 VPN 传输标志（" + activeTransports + "）";
        }

        return ProbeItem.of(
                "net_vpn_caps",
                ProbeGroup.NETWORK,
                "VPN 标志与网络传输类型",
                level,
                summary,
                details.toString(),
                "Claude 冷启动 0.3 秒内与核心探针 VM 都会直接调用 NetworkCapabilities.hasTransport(TRANSPORT_VPN) 和 hasCapability(NET_CAPABILITY_NOT_VPN)，用来识别是否开启 Android VpnService 代理。",
                "普通未 Root 手机开代理 App 必然暴露此标志（属常规现象）；若希望在海外漫游/软路由/透明代理环境下降低特征，可优先使用路由器透明代理或确认代理节点稳定。"
        );
    }

    private ProbeItem checkNetworkInterfaces(ConnectivityManager cm) {
        StringBuilder details = new StringBuilder();
        List<String> vpnIfaces = new ArrayList<>();
        List<String> upIfaces = new ArrayList<>();

        try {
            if (cm != null && cm.getActiveNetwork() != null) {
                LinkProperties lp = cm.getLinkProperties(cm.getActiveNetwork());
                if (lp != null) {
                    String activeIface = lp.getInterfaceName();
                    details.append("Active LinkProperties 接口名: ").append(activeIface).append("\n");
                    if (ProbeClassifier.isVpnInterfaceName(activeIface)) {
                        vpnIfaces.add(activeIface + " (active)");
                    }
                }
            }

            Enumeration<NetworkInterface> en = NetworkInterface.getNetworkInterfaces();
            if (en != null) {
                while (en.hasMoreElements()) {
                    NetworkInterface nif = en.nextElement();
                    String name = nif.getName();
                    boolean up = false;
                    int mtu = -1;
                    try { up = nif.isUp(); } catch (Throwable ignored) {}
                    try { mtu = nif.getMTU(); } catch (Throwable ignored) {}
                    if (!up && !ProbeClassifier.isVpnInterfaceName(name)) continue;

                    List<String> addrs = new ArrayList<>();
                    Enumeration<InetAddress> ia = nif.getInetAddresses();
                    while (ia.hasMoreElements()) {
                        InetAddress addr = ia.nextElement();
                        String host = addr.getHostAddress();
                        if (host != null) {
                            int pct = host.indexOf('%');
                            if (pct > 0) host = host.substring(0, pct);
                            addrs.add(host);
                        }
                    }
                    if (up) upIfaces.add(name);
                    if (ProbeClassifier.isVpnInterfaceName(name)) {
                        vpnIfaces.add(name + (up ? " [UP]" : " [DOWN]"));
                    }
                    details.append(name)
                            .append(" (up=").append(up)
                            .append(", mtu=").append(mtu)
                            .append("): ").append(addrs).append("\n");
                }
            }
        } catch (Throwable t) {
            details.append("枚举网卡异常: ").append(t.getMessage()).append("\n");
        }

        RiskLevel level = vpnIfaces.isEmpty() ? RiskLevel.PASS : RiskLevel.HIGH;
        String summary = vpnIfaces.isEmpty()
                ? "未发现虚拟代理网卡（活跃接口 " + upIfaces.size() + " 个）"
                : "检测到虚拟网卡: " + String.join(", ", vpnIfaces);

        return ProbeItem.of(
                "net_interfaces",
                ProbeGroup.NETWORK,
                "虚拟网卡与网络接口列表",
                level,
                summary,
                details.toString(),
                "Claude 冷启动及 Sift SDK 会枚举 NetworkInterface.getNetworkInterfaces() 与 LinkProperties.getInterfaceName()，tun0/tailscale0/wg0 是最直接的 VPN 与组网指纹。",
                "若同时运行了 Tailscale 等内网组网工具，不需要使用时可暂时关闭；代理工具若以 TUN 模式运行，此处会显示 tun0。"
        );
    }

    private ProbeItem checkDnsRoutesAndIps(ConnectivityManager cm) {
        if (cm == null) {
            return ProbeItem.of("net_dns_routes", ProbeGroup.NETWORK, "DNS、私有 DNS 与本机 IP 泄露",
                    RiskLevel.INFO, "无法获取 ConnectivityManager", "", "", "");
        }
        StringBuilder details = new StringBuilder();
        Set<String> cnDns = new LinkedHashSet<>();
        Set<String> fakeDns = new LinkedHashSet<>();
        Set<String> overseasDns = new LinkedHashSet<>();
        Set<String> fakeIps = new LinkedHashSet<>();
        Set<String> tailscaleIps = new LinkedHashSet<>();
        Set<String> globalIpv6 = new LinkedHashSet<>();
        boolean privateDnsActive = false;
        String privateDnsName = "";
        int routeCount = 0;

        try {
            Network[] networks = cm.getAllNetworks();
            Network active = cm.getActiveNetwork();
            for (Network n : networks) {
                LinkProperties lp = cm.getLinkProperties(n);
                if (lp == null) continue;
                boolean isActive = n.equals(active);
                details.append("[").append(isActive ? "ACTIVE " : "").append(lp.getInterfaceName()).append("]\n");

                if (Build.VERSION.SDK_INT >= 28 && isActive) {
                    privateDnsActive = lp.isPrivateDnsActive();
                    privateDnsName = lp.getPrivateDnsServerName() == null ? "" : lp.getPrivateDnsServerName();
                    details.append("  PrivateDNS: active=").append(privateDnsActive)
                            .append(privateDnsName.isEmpty() ? "" : (" (" + privateDnsName + ")")).append("\n");
                }
                if (Build.VERSION.SDK_INT >= 30 && lp.getNat64Prefix() != null) {
                    details.append("  NAT64Prefix: ").append(lp.getNat64Prefix()).append("\n");
                }
                if (Build.VERSION.SDK_INT >= 30 && lp.getDhcpServerAddress() != null) {
                    details.append("  DHCPServer: ").append(lp.getDhcpServerAddress().getHostAddress()).append("\n");
                }

                List<String> dnsStrs = new ArrayList<>();
                for (InetAddress dns : lp.getDnsServers()) {
                    String host = dns.getHostAddress();
                    if (host == null) continue;
                    ProbeClassifier.DnsCategory dc = ProbeClassifier.classifyDnsAddress(host);
                    dnsStrs.add(host + " [" + dc.label + "]");
                    if (dc == ProbeClassifier.DnsCategory.CHINA_DNS) cnDns.add(host);
                    else if (dc == ProbeClassifier.DnsCategory.FAKE_OR_LOCAL_DNS) fakeDns.add(host);
                    else if (dc == ProbeClassifier.DnsCategory.OVERSEAS_PUBLIC_DNS) overseasDns.add(host);
                }
                details.append("  DNS: ").append(dnsStrs).append("\n");

                List<String> addrStrs = new ArrayList<>();
                for (LinkAddress la : lp.getLinkAddresses()) {
                    InetAddress addr = la.getAddress();
                    if (addr == null || addr.getHostAddress() == null) continue;
                    String host = addr.getHostAddress();
                    ProbeClassifier.IpCategory ic = ProbeClassifier.classifyIpAddress(host);
                    addrStrs.add(host + "/" + la.getPrefixLength() + " [" + ic.label + "]");
                    if (ic == ProbeClassifier.IpCategory.FAKE_IP) fakeIps.add(host);
                    else if (ic == ProbeClassifier.IpCategory.TAILSCALE_CGNAT) tailscaleIps.add(host);
                    else if (ic == ProbeClassifier.IpCategory.GLOBAL_IPV6) globalIpv6.add(host);
                }
                details.append("  LinkAddresses: ").append(addrStrs).append("\n");

                List<RouteInfo> routes = lp.getRoutes();
                routeCount += routes.size();
                details.append("  Routes 数量: ").append(routes.size()).append("\n");
            }
        } catch (Throwable t) {
            details.append("检测异常: ").append(t.getMessage()).append("\n");
        }

        List<String> findings = new ArrayList<>();
        RiskLevel level = RiskLevel.PASS;
        if (!cnDns.isEmpty()) {
            findings.add("中国大陆 DNS 泄露 (" + cnDns.size() + ")");
            level = RiskLevel.HIGH;
        }
        if (!fakeIps.isEmpty() || !fakeDns.isEmpty()) {
            findings.add("代理 Fake-IP/本地 DNS (" + (fakeIps.size() + fakeDns.size()) + ")");
            if (level.severity < RiskLevel.WARN.severity) level = RiskLevel.WARN;
        }
        if (!globalIpv6.isEmpty()) {
            findings.add("存在全球 IPv6 地址 (" + globalIpv6.size() + ")");
            if (level.severity < RiskLevel.WARN.severity) level = RiskLevel.WARN;
        }
        if (!tailscaleIps.isEmpty()) {
            findings.add("Tailscale 网段 100.64.x");
            if (level.severity < RiskLevel.WARN.severity) level = RiskLevel.WARN;
        }

        String summary = findings.isEmpty()
                ? "DNS 与地址分布干净（路由 " + routeCount + " 条，海外公共 DNS " + overseasDns.size() + " 个）"
                : String.join("；", findings);

        return ProbeItem.of(
                "net_dns_routes",
                ProbeGroup.NETWORK,
                "DNS、私有 DNS 与本机 IP 泄露",
                level,
                summary,
                details.toString(),
                "Claude 通过 LinkProperties.getDnsServers() / getLinkAddresses() / getRoutes() 读取全网卡 DNS 与地址。运营商 IPv6 DNS（如 240e:/2409:）和国内公共 DNS 会直接暴露真实所在地；198.18.* 是典型的 Clash Fake-IP 特征。",
                "若看到中国运营商 DNS 或全球 IPv6，请检查代理客户端是否已接管 DNS 和 IPv6，或用下方“手动检测出口 IP”验证 IPv6 是否绕过代理直连国内。"
        );
    }

    private ProbeItem checkSystemProxy(ConnectivityManager cm) {
        StringBuilder details = new StringBuilder();
        boolean hasProxy = false;

        try {
            ProxyInfo defaultProxy = cm != null ? cm.getDefaultProxy() : null;
            if (defaultProxy != null && defaultProxy.getHost() != null && !defaultProxy.getHost().isEmpty()) {
                hasProxy = true;
                details.append("ConnectivityManager.getDefaultProxy(): ")
                        .append(defaultProxy.getHost()).append(":").append(defaultProxy.getPort()).append("\n");
                if (defaultProxy.getPacFileUrl() != null && !defaultProxy.getPacFileUrl().toString().isEmpty()) {
                    details.append("  PAC URL: ").append(defaultProxy.getPacFileUrl()).append("\n");
                }
            } else {
                details.append("ConnectivityManager.getDefaultProxy(): null\n");
            }

            ProxySelector selector = ProxySelector.getDefault();
            List<Proxy> selected = selector != null
                    ? selector.select(URI.create("https://api.anthropic.com"))
                    : Collections.emptyList();
            details.append("ProxySelector.select(api.anthropic.com): ").append(selected).append("\n");
            for (Proxy p : selected) {
                if (p != null && p.type() != Proxy.Type.DIRECT) {
                    hasProxy = true;
                }
            }

            String[] propKeys = {"http.proxyHost", "http.proxyPort", "https.proxyHost", "https.proxyPort", "socksProxyHost"};
            for (String key : propKeys) {
                String val = System.getProperty(key);
                if (val != null && !val.isEmpty()) {
                    hasProxy = true;
                    details.append("System.getProperty(").append(key).append("): ").append(val).append("\n");
                }
            }
        } catch (Throwable t) {
            details.append("代理配置检查异常: ").append(t.getMessage()).append("\n");
        }

        return ProbeItem.of(
                "net_system_proxy",
                ProbeGroup.NETWORK,
                "系统 HTTP / PAC 代理配置",
                hasProxy ? RiskLevel.HIGH : RiskLevel.PASS,
                hasProxy ? "检测到显式系统代理配置" : "未设置显式 HTTP / SOCKS / PAC 系统代理",
                details.toString(),
                "Claude 探针会读取 ConnectivityManager.getDefaultProxy()、ProxySelector 以及 JVM 系统属性中的代理地址，用以识别 Wi-Fi 手动代理和抓包代理。",
                "若在 Wi-Fi 设置里配置了手动 HTTP 代理（或抓包工具如 Reqable/Charles），访问高风控应用前建议关闭。"
        );
    }

    private ProbeItem checkWifiAndWapi(Context context) {
        WifiManager wm = (WifiManager) context.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        if (wm == null) {
            return ProbeItem.of("net_wifi_wapi", ProbeGroup.NETWORK, "Wi-Fi 国行 WAPI 与物理层能力",
                    RiskLevel.INFO, "当前设备无 WifiManager", "", "", "");
        }
        StringBuilder details = new StringBuilder();
        Boolean wapiSupported = null;
        try {
            Method m = WifiManager.class.getMethod("isWapiSupported");
            Object val = m.invoke(wm);
            if (val instanceof Boolean) wapiSupported = (Boolean) val;
        } catch (Throwable t) {
            details.append("isWapiSupported(): 当前 API 不支持或反射受限\n");
        }
        if (wapiSupported != null) {
            details.append("isWapiSupported() [国标 WAPI]: ").append(wapiSupported).append("\n");
        }

        try {
            details.append("Wi-Fi 已启用: ").append(wm.isWifiEnabled()).append("\n");
            details.append("5GHz 支持: ").append(wm.is5GHzBandSupported()).append("\n");
            if (Build.VERSION.SDK_INT >= 30) {
                details.append("6GHz 支持: ").append(wm.is6GHzBandSupported()).append("\n");
                details.append("60GHz 支持: ").append(wm.is60GHzBandSupported()).append("\n");
                details.append("WPA3 SAE 支持: ").append(wm.isWpa3SaeSupported()).append("\n");
                details.append("Sta+Ap 并发: ").append(wm.isStaApConcurrencySupported()).append("\n");
            }
            details.append("P2P 支持: ").append(wm.isP2pSupported()).append("\n");
            details.append("TDLS 支持: ").append(wm.isTdlsSupported()).append("\n");
            if (Build.VERSION.SDK_INT >= 29) {
                details.append("EasyConnect 支持: ").append(wm.isEasyConnectSupported()).append("\n");
            }

            WifiInfo info = wm.getConnectionInfo();
            if (info != null) {
                details.append("连接频段: ").append(info.getFrequency()).append(" MHz\n");
                details.append("协商速率: ").append(info.getLinkSpeed()).append(" Mbps\n");
                details.append("信号强度 RSSI: ").append(info.getRssi()).append(" dBm\n");
                if (Build.VERSION.SDK_INT >= 30) {
                    details.append("Wi-Fi 标准代际: ").append(wifiStandardName(info.getWifiStandard())).append("\n");
                }
                details.append("SSID/BSSID: 本工具不申请定位权限，遵循 Android 隐私限制不读取\n");
            }
        } catch (Throwable t) {
            details.append("读取 Wi-Fi 能力异常: ").append(t.getMessage()).append("\n");
        }

        RiskLevel level;
        String summary;
        if (Boolean.TRUE.equals(wapiSupported)) {
            level = RiskLevel.HIGH;
            summary = "isWapiSupported() = true（强烈国行 ROM 特征）";
        } else if (Boolean.FALSE.equals(wapiSupported)) {
            level = RiskLevel.PASS;
            summary = "isWapiSupported() = false（未暴露国行 WAPI 特征）";
        } else {
            level = RiskLevel.INFO;
            summary = "Android 11 以下或系统未暴露 WAPI 接口";
        }

        return ProbeItem.of(
                "net_wifi_wapi",
                ProbeGroup.NETWORK,
                "Wi-Fi 国行 WAPI 与物理层能力",
                level,
                summary,
                details.toString(),
                "WAPI 是中国国家无线局域网安全标准。Claude 探针调用 WifiManager.isWapiSupported()，几乎只有中国大陆国行系统返回 true，属于高置信度国行 ROM 标识；同时采集频段/RSSI 校验是否为物理真机。",
                "该属性由系统固件决定，普通非 Root 设备无法直接修改；若结合海外网络正常使用，需确保其他高危维度（出口 IP、DNS、SIM/时区）尽量干净一致。"
        );
    }

    private static String wifiStandardName(int std) {
        switch (std) {
            case 1: return "Legacy (802.11a/b/g)";
            case 4: return "Wi-Fi 4 (802.11n)";
            case 5: return "Wi-Fi 5 (802.11ac)";
            case 6: return "Wi-Fi 6 (802.11ax)";
            case 7: return "Wi-Fi 6E / 11ad";
            case 8: return "Wi-Fi 7 (802.11be)";
            default: return "未知 (" + std + ")";
        }
    }
}
