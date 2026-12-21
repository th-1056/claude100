package com.th1056.claudeenvcheck.probe;

import android.content.Context;
import com.th1056.claudeenvcheck.core.ProbeClassifier;
import com.th1056.claudeenvcheck.core.ProbeGroup;
import com.th1056.claudeenvcheck.core.ProbeItem;
import com.th1056.claudeenvcheck.core.RiskLevel;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Manual-only Exit IP consistency probe.
 * NEVER executed during automatic startup scan; runs only when the user taps the explicit button.
 * Checks domain-routed Cloudflare trace + explicit IPv4 + explicit IPv6 endpoints to detect
 * unsupported-region exits and IPv4/IPv6 split-tunneling leaks.
 */
public final class ExitIpProbe implements EnvProbe {

    private static final int TIMEOUT_MS = 6500;
    private static final Pattern JSON_STR = Pattern.compile("\"([a-zA-Z0-9_]+)\"\\s*:\\s*\"([^\"]*)\"");

    private static final class EndpointResult {
        String ip = "";
        String country = "";
        String orgOrColo = "";
        String source = "";
        String error = "";
        boolean ok = false;
    }

    @Override
    public List<ProbeItem> run(Context context, ProbeContext shared) {
        List<ProbeItem> items = new ArrayList<>();

        EndpointResult domainRes = queryCloudflareTrace("https://www.cloudflare.com/cdn-cgi/trace", "cloudflare.com/cdn-cgi/trace");
        EndpointResult v4Res = queryIpSbOrCloudflare(
                "https://api-ipv4.ip.sb/geoip",
                "https://1.1.1.1/cdn-cgi/trace",
                "IPv4");
        EndpointResult v6Res = queryIpSbOrCloudflare(
                "https://api-ipv6.ip.sb/geoip",
                "https://[2606:4700:4700::1111]/cdn-cgi/trace",
                "IPv6");

        // 1. Domain-routed exit item
        items.add(buildDomainExitItem(domainRes));

        // 2. Dual-stack IPv4 / IPv6 leak item
        items.add(buildDualStackItem(v4Res, v6Res));

        // 3. Cross-consistency item (Exit country vs SIM / Timezone / Claude support list)
        items.add(buildCrossConsistencyItem(domainRes, v4Res, v6Res, shared));

        return items;
    }

    private ProbeItem buildDomainExitItem(EndpointResult r) {
        StringBuilder details = new StringBuilder();
        details.append("探测接口: ").append(r.source).append("\n");
        if (r.ok) {
            details.append("出口 IP: ").append(r.ip).append("\n");
            details.append("归属国家/地区 (loc): ").append(r.country).append("\n");
            details.append("接入节点/组织: ").append(r.orgOrColo).append("\n");
        } else {
            details.append("请求失败: ").append(r.error).append("\n");
        }

        RiskLevel level;
        String summary;
        if (!r.ok) {
            level = RiskLevel.WARN;
            summary = "域名出口探测失败（请检查网络连通性）";
        } else if (ProbeClassifier.isUnsupportedClaudeCountry(r.country)) {
            level = RiskLevel.HIGH;
            summary = "出口位于受限地区 " + r.country + "（IP: " + r.ip + "）";
        } else {
            level = RiskLevel.PASS;
            summary = "域名出口 " + r.country + " · " + r.orgOrColo + "（IP: " + r.ip + "）";
        }

        return ProbeItem.of(
                "exit_ip_domain",
                ProbeGroup.EXIT_IP,
                "域名路由出口（模拟访问外部服务路径）",
                level,
                summary,
                details.toString(),
                "访问海外域名（如 cloudflare.com）会走与 api.anthropic.com 相同的 DNS 与代理域名分流规则，反映你此刻真实暴露给服务端的出口 IP 与国家码。",
                "若显示 CN/HK/MO/RU 等 Claude 不支持地区，请先切换代理节点并确认规则包含 anthropic.com / claude.ai。"
        );
    }

    private ProbeItem buildDualStackItem(EndpointResult v4, EndpointResult v6) {
        StringBuilder details = new StringBuilder();
        details.append("[IPv4 出口]\n");
        if (v4.ok) {
            details.append("  来源: ").append(v4.source).append("\n");
            details.append("  IPv4: ").append(v4.ip).append(" | 国家: ").append(v4.country)
                    .append(" | 组织/节点: ").append(v4.orgOrColo).append("\n");
        } else {
            details.append("  不可达或超时: ").append(v4.error).append("\n");
        }

        details.append("[IPv6 出口]\n");
        if (v6.ok) {
            details.append("  来源: ").append(v6.source).append("\n");
            details.append("  IPv6: ").append(v6.ip).append(" | 国家: ").append(v6.country)
                    .append(" | 组织/节点: ").append(v6.orgOrColo).append("\n");
        } else {
            details.append("  未连通 IPv6 出口（无 IPv6 或代理已拦截 IPv6，属安全状态）: ").append(v6.error).append("\n");
        }

        RiskLevel level;
        String summary;
        boolean v6Unsupported = v6.ok && ProbeClassifier.isUnsupportedClaudeCountry(v6.country);
        boolean v4Unsupported = v4.ok && ProbeClassifier.isUnsupportedClaudeCountry(v4.country);
        boolean mismatch = v4.ok && v6.ok && !v4.country.isEmpty() && !v6.country.isEmpty()
                && !v4.country.equalsIgnoreCase(v6.country);

        if (v6Unsupported && v4.ok && !v4Unsupported) {
            level = RiskLevel.HIGH;
            summary = "高危分流泄露！IPv4=" + v4.country + "，但 IPv6 裸连至受限地区 " + v6.country;
        } else if (v4Unsupported || v6Unsupported) {
            level = RiskLevel.HIGH;
            summary = "检测到受限地区出口（IPv4=" + (v4.ok ? v4.country : "无") + ", IPv6=" + (v6.ok ? v6.country : "无") + "）";
        } else if (mismatch) {
            level = RiskLevel.WARN;
            summary = "IPv4 (" + v4.country + ") 与 IPv6 (" + v6.country + ") 出口国家不一致";
        } else if (v4.ok) {
            level = RiskLevel.PASS;
            summary = "双栈干净：IPv4=" + v4.country + (v6.ok ? ("，IPv6=" + v6.country + "（一致）") : "，无 IPv6 泄露");
        } else {
            level = RiskLevel.WARN;
            summary = "未能获取 IPv4 出口信息";
        }

        return ProbeItem.of(
                "exit_ip_v4_v6",
                ProbeGroup.EXIT_IP,
                "IPv4 / IPv6 双栈分流与泄露核验",
                level,
                summary,
                details.toString(),
                "很多代理节点仅转发 IPv4，导致手机在 5G/校园网下通过运营商 IPv6 裸连回中国大陆。若服务端同时支持双栈（如 Cloudflare/Anthropic），IPv6 泄露会直接击穿代理。",
                "若发现 IPv6 出口位于受限地区或与 IPv4 不一致，请在代理客户端开启“拦截 IPv6 / 禁用 IPv6”或为代理节点启用完整 IPv6 转发。"
        );
    }

    private ProbeItem buildCrossConsistencyItem(
            EndpointResult domain, EndpointResult v4, EndpointResult v6, ProbeContext shared) {
        String effectiveExit = domain.ok && !domain.country.isEmpty()
                ? domain.country
                : (v4.ok ? v4.country : "");

        List<String> notes = new ArrayList<>();
        RiskLevel level = RiskLevel.PASS;

        if (effectiveExit.isEmpty()) {
            level = RiskLevel.WARN;
            notes.add("未能确认有效出口国家");
        } else {
            if (ProbeClassifier.isUnsupportedClaudeCountry(effectiveExit)) {
                level = RiskLevel.HIGH;
                notes.add("当前出口国家 " + effectiveExit + " 不在 Claude 支持列表中");
            }
            if (!shared.simCountryIso.isEmpty() && !effectiveExit.equalsIgnoreCase(shared.simCountryIso)) {
                if (ProbeClassifier.isUnsupportedClaudeCountry(shared.simCountryIso)) {
                    if (level.severity < RiskLevel.WARN.severity) level = RiskLevel.WARN;
                    notes.add("出口为 " + effectiveExit + "，但 SIM 国家为受限地区 " + shared.simCountryIso);
                } else {
                    notes.add("出口为 " + effectiveExit + "，SIM 国家为 " + shared.simCountryIso + "（跨国漫游态）");
                }
            }
            if (ProbeClassifier.isChinaRegionTimezone(shared.timezoneId) && !"CN".equalsIgnoreCase(effectiveExit)) {
                if (level.severity < RiskLevel.WARN.severity) level = RiskLevel.WARN;
                notes.add("出口为 " + effectiveExit + "，但系统时区仍为 " + shared.timezoneId);
            }
        }

        StringBuilder details = new StringBuilder();
        details.append("有效出口国家: ").append(effectiveExit.isEmpty() ? "(未知)" : effectiveExit).append("\n");
        details.append("本机 SIM / 驻网国家: ")
                .append(shared.simCountryIso.isEmpty() ? "(空)" : shared.simCountryIso)
                .append(" / ")
                .append(shared.networkCountryIso.isEmpty() ? "(空)" : shared.networkCountryIso).append("\n");
        details.append("本机时区: ").append(shared.timezoneId.isEmpty() ? "(空)" : shared.timezoneId).append("\n");
        details.append("本机主语言: ").append(shared.primaryLocale.isEmpty() ? "(空)" : shared.primaryLocale).append("\n");
        if (!notes.isEmpty()) {
            details.append("\n综合核验提示:\n");
            for (String n : notes) details.append("  - ").append(n).append("\n");
        }

        String summary = notes.isEmpty()
                ? "出口国家 (" + effectiveExit + ") 与本机地区环境高度自洽"
                : String.join("；", notes);

        return ProbeItem.of(
                "exit_ip_consistency",
                ProbeGroup.EXIT_IP,
                "出口国家 vs 本机环境综合一致性",
                level,
                summary,
                details.toString(),
                "服务端会将客户端上报的 SIM 国家、时区、语言与 TCP 层真实出口 IP 归属国做交叉核对，明显矛盾（如美国 IP + 中国时区 + 中国 SIM）更容易触发额外风控挑战。",
                "保持固定单一支持地区的稳定节点，并将系统时区调整到同属该时区的地区（例如马来西亚/新加坡均对应 UTC+8），有助于减少环境漂移。"
        );
    }

    private static EndpointResult queryIpSbOrCloudflare(String ipSbUrl, String cfTraceUrl, String stackLabel) {
        EndpointResult res = queryIpSb(ipSbUrl, stackLabel + " (ip.sb)");
        if (res.ok) return res;
        EndpointResult fallback = queryCloudflareTrace(cfTraceUrl, stackLabel + " (cloudflare trace)");
        if (fallback.ok) return fallback;
        res.error = res.error + " | 回退失败: " + fallback.error;
        return res;
    }

    private static EndpointResult queryIpSb(String urlStr, String sourceLabel) {
        EndpointResult res = new EndpointResult();
        res.source = sourceLabel;
        try {
            String body = httpGet(urlStr);
            Map<String, String> kv = parseFlatJsonStrings(body);
            String ip = kv.get("ip");
            String cc = kv.get("country_code");
            String isp = kv.get("isp");
            if (isp == null || isp.isEmpty()) isp = kv.get("organization");
            if (ip != null && !ip.isEmpty()) {
                res.ok = true;
                res.ip = ip;
                res.country = cc == null ? "" : cc.toUpperCase(Locale.ROOT);
                res.orgOrColo = isp == null ? "" : isp;
            } else {
                res.error = "返回未包含 ip 字段";
            }
        } catch (Throwable t) {
            res.error = t.getClass().getSimpleName() + ": " + t.getMessage();
        }
        return res;
    }

    private static EndpointResult queryCloudflareTrace(String urlStr, String sourceLabel) {
        EndpointResult res = new EndpointResult();
        res.source = sourceLabel;
        try {
            String body = httpGet(urlStr);
            String ip = "", loc = "", colo = "", warp = "";
            for (String line : body.split("\n")) {
                int eq = line.indexOf('=');
                if (eq <= 0) continue;
                String k = line.substring(0, eq).trim();
                String v = line.substring(eq + 1).trim();
                if ("ip".equals(k)) ip = v;
                else if ("loc".equals(k)) loc = v.toUpperCase(Locale.ROOT);
                else if ("colo".equals(k)) colo = v;
                else if ("warp".equals(k)) warp = v;
            }
            if (!ip.isEmpty()) {
                res.ok = true;
                res.ip = ip;
                res.country = loc;
                res.orgOrColo = "CF-" + colo + (warp.isEmpty() ? "" : (" (warp=" + warp + ")"));
            } else {
                res.error = "trace 输出缺少 ip";
            }
        } catch (Throwable t) {
            res.error = t.getClass().getSimpleName() + ": " + t.getMessage();
        }
        return res;
    }

    private static String httpGet(String urlStr) throws Exception {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlStr);
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("User-Agent", "ClaudeEnvCheck/1.0");
            conn.setRequestProperty("Accept", "application/json, text/plain");
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                throw new IllegalStateException("HTTP " + code);
            }
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line).append('\n');
                }
            }
            return sb.toString();
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static Map<String, String> parseFlatJsonStrings(String json) {
        Map<String, String> map = new LinkedHashMap<>();
        if (json == null) return map;
        Matcher m = JSON_STR.matcher(json);
        while (m.find()) {
            map.put(m.group(1), m.group(2));
        }
        return map;
    }
}
