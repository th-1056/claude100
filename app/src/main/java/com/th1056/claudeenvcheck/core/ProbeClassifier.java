package com.th1056.claudeenvcheck.core;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure Java classification, consistency check, and redaction utilities.
 * Zero Android dependencies so all rules can be unit-tested on PC.
 */
public final class ProbeClassifier {

    private ProbeClassifier() {}

    public static final Set<String> UNSUPPORTED_CLAUDE_COUNTRIES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "AF", "VE", "SD", "SS"
            ))
    );

    private static final String[] VPN_IFACE_PREFIXES = {
            "tun", "tap", "ppp", "utun", "wg", "tailscale", "clash", "mihomo", "singbox", "v2ray", "nekobox"
    };

    private static final String[] CN_IME_KEYWORDS = {
            "sogou", "baidu", "iflytek", "fcitx", "trime", "rime", "qqpinyin",
            "wetype", "miui", "xiaomi", "huawei", "oppo", "vivo", "flyme",
            "inputmethod.pinyin", "touchpal", "kika", "讯飞", "搜狗", "百度", "微信输入法"
    };

    private static final String[] CN_TIMEZONES = {
            "Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin", "Asia/Urumqi",
            "Asia/Kashgar", "PRC", "Asia/Hong_Kong", "Asia/Macau"
    };

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "\\b((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d))\\.((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d))\\.((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d))\\.((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d))\\b"
    );

    private static final Pattern IPV6_PATTERN = Pattern.compile(
            "\\b([0-9a-fA-F]{1,4}:[0-9a-fA-F]{0,4}:[0-9a-fA-F:]{2,})\\b"
    );

    private static final Pattern MAC_PATTERN = Pattern.compile(
            "\\b([0-9a-fA-F]{2}:[0-9a-fA-F]{2}):[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:([0-9a-fA-F]{2})\\b"
    );

    public enum IpCategory {
        LOOPBACK("回环地址"),
        FAKE_IP("代理 Fake-IP (198.18.0.0/15)"),
        TAILSCALE_CGNAT("Tailscale/CGNAT (100.64.0.0/10)"),
        PRIVATE_LAN("局域网私网地址"),
        LINK_LOCAL("链路本地地址"),
        GLOBAL_IPV6("全球单播 IPv6"),
        PUBLIC_IPV4("公网 IPv4"),
        UNKNOWN("其他地址");

        public final String label;

        IpCategory(String label) {
            this.label = label;
        }
    }

    public enum DnsCategory {
        CHINA_DNS("中国大陆运营商/公共 DNS"),
        FAKE_OR_LOCAL_DNS("代理/本机/局域网 DNS"),
        OVERSEAS_PUBLIC_DNS("常见海外公共 DNS"),
        OTHER("其他 DNS");

        public final String label;

        DnsCategory(String label) {
            this.label = label;
        }
    }

    public static boolean isVpnInterfaceName(String name) {
        if (name == null) return false;
        String low = name.toLowerCase(Locale.ROOT).trim();
        for (String prefix : VPN_IFACE_PREFIXES) {
            if (low.startsWith(prefix)) return true;
        }
        return false;
    }

    public static IpCategory classifyIpAddress(String rawIp) {
        if (rawIp == null) return IpCategory.UNKNOWN;
        String ip = rawIp.trim();
        int slash = ip.indexOf('/');
        if (slash >= 0) ip = ip.substring(0, slash);
        int pct = ip.indexOf('%');
        if (pct >= 0) ip = ip.substring(0, pct);
        String low = ip.toLowerCase(Locale.ROOT);

        if (low.contains(":")) {
            if (low.equals("::1") || low.equals("0:0:0:0:0:0:0:1")) return IpCategory.LOOPBACK;
            if (low.startsWith("fe80:") || low.startsWith("fe9") || low.startsWith("fea") || low.startsWith("feb")) {
                return IpCategory.LINK_LOCAL;
            }
            if (low.startsWith("fc") || low.startsWith("fd")) return IpCategory.PRIVATE_LAN;
            if (low.startsWith("2") || low.startsWith("3")) return IpCategory.GLOBAL_IPV6;
            return IpCategory.UNKNOWN;
        }

        String[] parts = low.split("\\.");
        if (parts.length != 4) return IpCategory.UNKNOWN;
        int a, b;
        try {
            a = Integer.parseInt(parts[0]);
            b = Integer.parseInt(parts[1]);
            Integer.parseInt(parts[2]);
            Integer.parseInt(parts[3]);
        } catch (NumberFormatException e) {
            return IpCategory.UNKNOWN;
        }

        if (a == 127) return IpCategory.LOOPBACK;
        if (a == 198 && (b == 18 || b == 19)) return IpCategory.FAKE_IP;
        if (a == 100 && b >= 64 && b <= 127) return IpCategory.TAILSCALE_CGNAT;
        if (a == 169 && b == 254) return IpCategory.LINK_LOCAL;
        if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)) {
            return IpCategory.PRIVATE_LAN;
        }
        return IpCategory.PUBLIC_IPV4;
    }

    public static DnsCategory classifyDnsAddress(String rawIp) {
        if (rawIp == null) return DnsCategory.OTHER;
        String ip = rawIp.trim().toLowerCase(Locale.ROOT);
        int pct = ip.indexOf('%');
        if (pct >= 0) ip = ip.substring(0, pct);

        // Known China public & ISP IPv4/IPv6 DNS prefixes
        if (ip.startsWith("114.114.")
                || ip.startsWith("223.5.")
                || ip.startsWith("223.6.")
                || ip.startsWith("119.29.")
                || ip.startsWith("119.28.")
                || ip.startsWith("180.76.")
                || ip.startsWith("1.2.4.")
                || ip.startsWith("210.2.4.")
                || ip.startsWith("101.226.")
                || ip.startsWith("218.30.")
                || ip.startsWith("202.96.")
                || ip.startsWith("202.106.")
                || ip.startsWith("202.102.")
                || ip.startsWith("211.136.")
                || ip.startsWith("221.179.")
                || ip.startsWith("166.111.")
                || ip.startsWith("240e:")
                || ip.startsWith("2409:")
                || ip.startsWith("2408:")
                || ip.startsWith("2402:f000:")
                || ip.startsWith("2402:4e00:")
                || ip.startsWith("2400:3200:")
                || ip.startsWith("240c:")
                || ip.startsWith("2001:da8:")) {
            return DnsCategory.CHINA_DNS;
        }

        if (ip.equals("1.1.1.1") || ip.equals("1.0.0.1")
                || ip.equals("8.8.8.8") || ip.equals("8.8.4.4")
                || ip.equals("9.9.9.9") || ip.equals("149.112.112.112")
                || ip.equals("208.67.222.222") || ip.equals("208.67.220.220")
                || ip.startsWith("2606:4700:4700:")
                || ip.startsWith("2001:4860:4860:")) {
            return DnsCategory.OVERSEAS_PUBLIC_DNS;
        }

        IpCategory cat = classifyIpAddress(ip);
        if (cat == IpCategory.LOOPBACK || cat == IpCategory.FAKE_IP
                || cat == IpCategory.PRIVATE_LAN || cat == IpCategory.TAILSCALE_CGNAT) {
            return DnsCategory.FAKE_OR_LOCAL_DNS;
        }
        return DnsCategory.OTHER;
    }

    public static boolean isUnsupportedClaudeCountry(String iso) {
        if (iso == null || iso.trim().isEmpty()) return false;
        return UNSUPPORTED_CLAUDE_COUNTRIES.contains(iso.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isChinaCarrier(String simIso, String netIso, String simOp, String netOp, String opName) {
        if ("cn".equalsIgnoreCase(safeTrim(simIso)) || "cn".equalsIgnoreCase(safeTrim(netIso))) return true;
        if ("hk".equalsIgnoreCase(safeTrim(simIso)) || "hk".equalsIgnoreCase(safeTrim(netIso))) return true;
        if ("mo".equalsIgnoreCase(safeTrim(simIso)) || "mo".equalsIgnoreCase(safeTrim(netIso))) return true;
        if (safeTrim(simOp).startsWith("460") || safeTrim(netOp).startsWith("460")) return true;
        if (safeTrim(simOp).startsWith("454") || safeTrim(netOp).startsWith("454")) return true;
        if (safeTrim(simOp).startsWith("455") || safeTrim(netOp).startsWith("455")) return true;
        String lowName = safeTrim(opName).toLowerCase(Locale.ROOT);
        return lowName.contains("china mobile") || lowName.contains("china unicom")
                || lowName.contains("china telecom") || lowName.contains("china broadnet")
                || lowName.contains("cmcc") || lowName.contains("ctnet")
                || lowName.contains("中国移动") || lowName.contains("中国联通")
                || lowName.contains("中国电信") || lowName.contains("中国广电");
    }

    /**
     * Exact condition verified in com.anthropic.claude v1.261218.19 (Lh32/b;):
     * skips core encrypted device_check VM when networkCountryIso == "kr" or networkOperator startsWith "450".
     */
    public static boolean matchesKoreaExemptionGate(String networkCountryIso, String networkOperator) {
        return "kr".equalsIgnoreCase(safeTrim(networkCountryIso))
                || safeTrim(networkOperator).startsWith("450");
    }

    public static boolean isChineseIme(String imeIdOrLabel) {
        if (imeIdOrLabel == null) return false;
        String low = imeIdOrLabel.toLowerCase(Locale.ROOT);
        for (String kw : CN_IME_KEYWORDS) {
            if (low.contains(kw)) return true;
        }
        return false;
    }

    public static boolean isChinaRegionTimezone(String tzId) {
        if (tzId == null) return false;
        for (String cnTz : CN_TIMEZONES) {
            if (cnTz.equalsIgnoreCase(tzId.trim())) return true;
        }
        return false;
    }

    public static String normalizeIso(String raw) {
        String s = safeTrim(raw);
        if (s.contains(",")) {
            String[] parts = s.split(",");
            for (String p : parts) {
                if (!p.trim().isEmpty()) {
                    s = p.trim();
                    break;
                }
            }
        }
        return s.toUpperCase(Locale.ROOT);
    }

    public static String redactSensitiveText(String input) {
        if (input == null || input.isEmpty()) return "";
        String out = input;

        // Redact IPv4 addresses except well-known loopback / DNS / fake-ip markers
        Matcher m4 = IPV4_PATTERN.matcher(out);
        StringBuffer sb4 = new StringBuffer();
        while (m4.find()) {
            String full = m4.group(0);
            String a = m4.group(1);
            String b = m4.group(2);
            if (full.equals("127.0.0.1") || full.equals("0.0.0.0")
                    || full.equals("1.1.1.1") || full.equals("1.0.0.1")
                    || full.equals("8.8.8.8") || full.equals("8.8.4.4")
                    || full.equals("9.9.9.9") || full.startsWith("198.18.")
                    || full.startsWith("114.114.") || full.startsWith("223.5.") || full.startsWith("223.6.")) {
                m4.appendReplacement(sb4, Matcher.quoteReplacement(full));
            } else {
                m4.appendReplacement(sb4, Matcher.quoteReplacement(a + "." + b + ".*.*"));
            }
        }
        m4.appendTail(sb4);
        out = sb4.toString();

        // Redact MAC/BSSID addresses BEFORE IPv6 so 6-octet hex MACs don't match IPv6 regex
        Matcher mMac = MAC_PATTERN.matcher(out);
        out = mMac.replaceAll("$1:**:**:**:$2");

        // Redact global IPv6 suffixes while keeping first two hextets for ISP identification
        Matcher m6 = IPV6_PATTERN.matcher(out);
        StringBuffer sb6 = new StringBuffer();
        while (m6.find()) {
            String full = m6.group(1);
            if (full.equals("::1") || full.toLowerCase(Locale.ROOT).startsWith("fe80::")) {
                m6.appendReplacement(sb6, Matcher.quoteReplacement(full));
            } else {
                String[] segs = full.split(":");
                String prefix = segs.length >= 2 ? (segs[0] + ":" + segs[1] + "::****") : "****";
                m6.appendReplacement(sb6, Matcher.quoteReplacement(prefix));
            }
        }
        m6.appendTail(sb6);
        out = sb6.toString();

        return out;
    }

    public static String safeTrim(String s) {
        return s == null ? "" : s.trim();
    }
}
