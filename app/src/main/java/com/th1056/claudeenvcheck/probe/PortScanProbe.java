package com.th1056.claudeenvcheck.probe;

import android.content.Context;
import com.th1056.claudeenvcheck.core.ProbeGroup;
import com.th1056.claudeenvcheck.core.ProbeItem;
import com.th1056.claudeenvcheck.core.RiskLevel;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Probes localhost (127.0.0.1) TCP ports commonly used by local proxy clients, ADB, and Frida.
 * Strictly connects to loopback 127.0.0.1 only (never sends traffic to external hosts).
 */
public final class PortScanProbe implements EnvProbe {

    private static final Map<Integer, String> TARGET_PORTS = new LinkedHashMap<>();

    static {
        TARGET_PORTS.put(7890, "Clash / Mihomo 混合/HTTP 端口");
        TARGET_PORTS.put(7891, "Clash / Mihomo SOCKS5 端口");
        TARGET_PORTS.put(7892, "Clash Redir 端口");
        TARGET_PORTS.put(7893, "Clash TProxy 端口");
        TARGET_PORTS.put(7897, "Clash Verge / Party 混合端口");
        TARGET_PORTS.put(9090, "Clash / Mihomo External Controller API");
        TARGET_PORTS.put(1080, "通用 SOCKS5 代理端口");
        TARGET_PORTS.put(1081, "常见本地代理端口");
        TARGET_PORTS.put(1082, "常见本地代理端口");
        TARGET_PORTS.put(10808, "v2rayNG / Xray SOCKS5 端口");
        TARGET_PORTS.put(10809, "v2rayNG / Xray HTTP 端口");
        TARGET_PORTS.put(10810, "sing-box / NekoBox 本地端口");
        TARGET_PORTS.put(2080, "sing-box / Nekoray 混合端口");
        TARGET_PORTS.put(8080, "常见 HTTP 代理 / 抓包端口");
        TARGET_PORTS.put(8888, "Charles / 抓包工具常见端口");
        TARGET_PORTS.put(9000, "Reqable / 本地调试常见端口");
        TARGET_PORTS.put(9050, "Tor / Orbot SOCKS 端口");
        TARGET_PORTS.put(25555, "常见本地代理/隧道端口");
        TARGET_PORTS.put(5555, "ADB 网络调试端口");
        TARGET_PORTS.put(5037, "ADB Server 端口");
        TARGET_PORTS.put(27042, "Frida Server 默认端口");
        TARGET_PORTS.put(27043, "Frida Cluster 默认端口");
    }

    @Override
    public List<ProbeItem> run(Context context, ProbeContext shared) {
        List<String> openPorts = new ArrayList<>();
        List<String> openLabels = new ArrayList<>();
        StringBuilder details = new StringBuilder();
        details.append("探测目标: 127.0.0.1（共 ").append(TARGET_PORTS.size()).append(" 个常见代理/调试/Hook 端口，单端口超时 120ms）\n");

        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<PortResult>> futures = new ArrayList<>();
            for (final Map.Entry<Integer, String> entry : TARGET_PORTS.entrySet()) {
                futures.add(pool.submit(new Callable<PortResult>() {
                    @Override
                    public PortResult call() {
                        boolean open = probeLoopbackPort(entry.getKey());
                        return new PortResult(entry.getKey(), entry.getValue(), open);
                    }
                }));
            }
            for (Future<PortResult> f : futures) {
                try {
                    PortResult r = f.get();
                    if (r.open) {
                        openPorts.add(String.valueOf(r.port));
                        openLabels.add(r.port + " (" + r.desc + ")");
                        details.append("  [开放] 127.0.0.1:").append(r.port).append(" -> ").append(r.desc).append("\n");
                    }
                } catch (Throwable ignored) {}
            }
        } finally {
            pool.shutdownNow();
        }

        if (openPorts.isEmpty()) {
            details.append("全部 ").append(TARGET_PORTS.size()).append(" 个端口均未监听（连接被拒绝或不可达）。\n");
        }

        RiskLevel level = openPorts.isEmpty() ? RiskLevel.PASS : RiskLevel.HIGH;
        String summary = openPorts.isEmpty()
                ? "未发现开放的本地代理 / ADB / Frida 端口"
                : "发现 " + openPorts.size() + " 个开放回环端口: " + String.join(", ", openPorts);

        return Collections.singletonList(ProbeItem.of(
                "net_loopback_ports",
                ProbeGroup.NETWORK,
                "本机代理 / 调试 / Hook 端口探测 (127.0.0.1)",
                level,
                summary,
                details.toString(),
                "Claude 探针 VM 内置 Socket(Proxy.NO_PROXY).connect(127.0.0.1, port, 100)，即使隐藏了系统代理或 VPN 图标，只要代理客户端在 127.0.0.1 开了混合端口（如 7890/10808）或 Frida 开了 27042，依然能被秒查出来。",
                "若无需把代理共享给局域网或命令行工具，可在代理 App 设置中关闭本地 HTTP/SOCKS 混合监听端口（仅保留 TUN 转发），并关闭无线 ADB 5555 与 Frida。"
        ));
    }

    private static boolean probeLoopbackPort(int port) {
        try (Socket socket = new Socket(Proxy.NO_PROXY)) {
            socket.connect(new InetSocketAddress("127.0.0.1", port), 120);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static final class PortResult {
        final int port;
        final String desc;
        final boolean open;

        PortResult(int port, String desc, boolean open) {
            this.port = port;
            this.desc = desc;
            this.open = open;
        }
    }
}
