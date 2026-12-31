package com.th1056.claude100.core;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Pure Java environment sanitization predicates and line-level filters used by the LSPosed shield.
 * Uses a strict global public DNS allowlist with zero hardcoded regional/campus IP prefixes.
 */
public final class ShieldSanitizer {

    private ShieldSanitizer() {}

    public static final String SPOOF_LAN_IP = "192.168.1.105";
    public static final String SPOOF_LAN_GW = "192.168.1.1";
    // Little-endian int representation returned by WifiInfo.getIpAddress() for 192.168.1.105
    public static final int SPOOF_LAN_IP_INT = (105 << 24) | (1 << 16) | (168 << 8) | 192;
    public static final String SPOOF_WIFI_SSID = "\"Home-WiFi-5G\"";
    public static final String SPOOF_WIFI_BSSID = "02:00:00:00:00:00";

    private static final String[] VPN_IFACE_PREFIXES = new String[] {
            "tun", "tap", "ppp", "wg", "tailscale", "utun", "ipsec", "clash", "sing", "v2ray", "mihomo"
    };

    private static final Set<String> CLEAN_PUBLIC_DNS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "1.1.1.1", "1.0.0.1",
            "8.8.8.8", "8.8.4.4",
            "9.9.9.9", "149.112.112.112",
            "208.67.222.222", "208.67.220.220",
            "94.140.14.14", "94.140.15.15",
            "76.76.2.0", "76.76.10.0"
    )));

    private static final Set<Integer> BLOCKED_LOOPBACK_PORTS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            7890, 7891, 7892, 7893, 7897,
            1080, 1081, 1082, 10808, 10809, 10810,
            2080, 2081, 8080, 8118, 8888, 8889,
            9050, 9090, 9091,
            5555, 5037, 25555,
            27042, 27043, 23946
    )));

    private static final Set<String> PROXY_SYS_PROPS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "http.proxyHost", "http.proxyPort",
            "https.proxyHost", "https.proxyPort",
            "socksProxyHost", "socksProxyPort",
            "http.nonProxyHosts"
    )));

    private static final Set<String> HIDDEN_FILES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/data/local/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/system/app/Superuser.apk",
            "/vendor/bin/qemu-props",
            "/system/bin/qemu-props"
    )));

    private static final Set<String> HIDDEN_PACKAGES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "com.noshufou.android.su",
            "com.noshufou.android.su.elite",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "com.koushikdutta.rommanager",
            "com.dimonvideo.luckypatcher",
            "com.chelpus.lackypatch",
            "com.ramdroid.appquarantine",
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "de.robv.android.xposed.installer",
            "com.saurik.substrate",
            "com.zachspong.temprootremovejb",
            "com.amphoras.hidemyroot",
            "com.formyhm.hideroot",
            "com.topjohnwu.magisk",
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "com.sukisu.ultra",
            "me.bmax.apatch",
            "org.lsposed.manager",
            "io.github.lsposed.manager",
            "org.frknkrc44.hma_oss",
            "com.follow.clash",
            "com.github.kr328.clash",
            "com.github.metacubex.clash.meta",
            "com.v2ray.ang",
            "io.nekohasekai.sfa",
            "com.tailscale.ipn",
            "com.noobexon.xposedfakelocation"
    )));

    private static final String[] CN_IME_KEYWORDS = new String[] {
            "sogou", "baidu", "iflytek", "qqpinyin", "fcitx", "rime", "trime", "miui", "xiaomi", "tencent"
    };

    private static final String[] SENSITIVE_PROP_KEYWORDS = new String[] {
            "adbd", "magisk", "kernelsu", "sukisu", "bakasu", "zygisk", "lsposed", "xposed",
            "tricky", "clash", "tailscale", "v2ray", "mihomo"
    };

    public static boolean isVpnInterfaceName(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        for (String prefix : VPN_IFACE_PREFIXES) {
            if (lower.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    public static String stripZoneId(String host) {
        if (host == null) {
            return "";
        }
        int pct = host.indexOf('%');
        return pct > 0 ? host.substring(0, pct) : host;
    }

    public static boolean isSuspiciousOverlayIp(InetAddress addr) {
        if (addr == null) {
            return false;
        }
        String lower = stripZoneId(addr.getHostAddress()).toLowerCase(Locale.ROOT);
        // Fake-IP (198.18.0.0/15), Tailscale/CGNAT (100.64.0.0/10), proxy/overlay ULA IPv6, loopback
        if (lower.startsWith("198.18.") || lower.startsWith("198.19.")
                || lower.startsWith("127.") || "::1".equals(lower)
                || lower.startsWith("fdfe:") || lower.startsWith("fd7a:")) {
            return true;
        }
        if (lower.startsWith("100.")) {
            int dot2 = lower.indexOf('.', 4);
            if (dot2 > 4) {
                try {
                    int second = Integer.parseInt(lower.substring(4, dot2));
                    if (second >= 64 && second <= 127) {
                        return true;
                    }
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return false;
    }

    public static boolean isGlobalUnicastIpv6(InetAddress addr) {
        if (!(addr instanceof Inet6Address)) {
            return false;
        }
        byte[] b = addr.getAddress();
        return b != null && b.length == 16 && (b[0] & 0xE0) == 0x20;
    }

    public static boolean isPublicNonPrivateIpv4(InetAddress addr) {
        if (!(addr instanceof Inet4Address)) {
            return false;
        }
        return !addr.isAnyLocalAddress()
                && !addr.isLoopbackAddress()
                && !addr.isLinkLocalAddress()
                && !addr.isSiteLocalAddress()
                && !addr.isMulticastAddress();
    }

    public static boolean isLeakyLocalAddress(InetAddress addr) {
        if (addr == null) {
            return false;
        }
        return isSuspiciousOverlayIp(addr) || isGlobalUnicastIpv6(addr) || isPublicNonPrivateIpv4(addr);
    }

    /**
     * Strict global clean public DNS allowlist.
     * Any DNS outside this set (fake-ip, ISP DNS, domestic public DNS, or global IPv6 DNS) is filtered out.
     */
    public static boolean isCleanPublicDns(InetAddress addr) {
        if (addr == null) {
            return false;
        }
        return isCleanPublicDns(addr.getHostAddress());
    }

    public static boolean isCleanPublicDns(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String normalized = stripZoneId(host).trim().toLowerCase(Locale.ROOT);
        return CLEAN_PUBLIC_DNS.contains(normalized);
    }

    public static boolean isBlockedLoopbackPort(int port) {
        return BLOCKED_LOOPBACK_PORTS.contains(port);
    }

    public static boolean isProxySysProp(String key) {
        return key != null && PROXY_SYS_PROPS.contains(key);
    }

    public static boolean isHiddenRootPath(String path) {
        if (path == null) {
            return false;
        }
        return HIDDEN_FILES.contains(path) || path.startsWith("/data/adb");
    }

    public static boolean isHiddenPackage(String targetPkg, String callerPkg) {
        if (targetPkg == null || targetPkg.isEmpty()) {
            return false;
        }
        // Hide Claude100 itself from third-party target apps, while keeping it visible to itself
        if (ShieldConfig.MODULE_PACKAGE.equals(targetPkg)) {
            return !ShieldConfig.MODULE_PACKAGE.equals(callerPkg);
        }
        return HIDDEN_PACKAGES.contains(targetPkg);
    }

    public static boolean isFilteredIme(String id, String pkg) {
        String combined = ((id != null ? id : "") + " " + (pkg != null ? pkg : "")).toLowerCase(Locale.ROOT);
        for (String kw : CN_IME_KEYWORDS) {
            if (combined.contains(kw)) {
                return true;
            }
        }
        return false;
    }

    public static String sanitizeGetpropLine(String line, ShieldConfig cfg, boolean krGate) {
        if (line == null) {
            return null;
        }
        if (cfg.hideRootArtifacts) {
            String lower = line.toLowerCase(Locale.ROOT);
            for (String kw : SENSITIVE_PROP_KEYWORDS) {
                if (lower.contains(kw)) {
                    return null;
                }
            }
        }

        if (cfg.spoofTelephony) {
            String simIso = cfg.effectiveCountryIso();
            String simUpper = cfg.effectiveCountryUpper();
            String simOp = cfg.effectiveOperatorNumeric();
            String simName = cfg.effectiveOperatorName();
            String locale = cfg.effectiveLocale();
            String netIso = cfg.effectiveNetCountryIso(krGate);
            String netOp = cfg.effectiveNetOperatorNumeric(krGate);
            String netName = cfg.effectiveNetOperatorName(krGate);

            if (line.startsWith("[gsm.sim.operator.iso-country]:")) {
                return "[gsm.sim.operator.iso-country]: [" + simIso + "]";
            }
            if (line.startsWith("[gsm.operator.iso-country]:")) {
                return "[gsm.operator.iso-country]: [" + netIso + "]";
            }
            if (line.startsWith("[gsm.sim.operator.numeric]:")) {
                return "[gsm.sim.operator.numeric]: [" + simOp + "]";
            }
            if (line.startsWith("[gsm.operator.numeric]:")) {
                return "[gsm.operator.numeric]: [" + netOp + "]";
            }
            if (line.startsWith("[gsm.sim.operator.alpha]:")) {
                return "[gsm.sim.operator.alpha]: [" + simName + "]";
            }
            if (line.startsWith("[gsm.operator.alpha]:")) {
                return "[gsm.operator.alpha]: [" + netName + "]";
            }
            if (line.startsWith("[gsm.sim.operator.orig.alpha]:")) {
                return "[gsm.sim.operator.orig.alpha]: [" + simName + "]";
            }
            if (line.startsWith("[gsm.operator.orig.alpha]:")) {
                return "[gsm.operator.orig.alpha]: [" + netName + "]";
            }
            if (line.startsWith("[gsm.operator.isroaming]:")) {
                return "[gsm.operator.isroaming]: [" + (krGate ? "true" : "false") + "]";
            }
            if (line.startsWith("[persist.sys.mcc.mnc]:")) {
                return "[persist.sys.mcc.mnc]: [" + simOp + "]";
            }
            if (line.startsWith("[ril.mcc.mnc0]:")) {
                return "[ril.mcc.mnc0]: [" + simOp + "]";
            }
            if (line.startsWith("[ril.mcc.mnc1]:")) {
                return "[ril.mcc.mnc1]: [" + simOp + "]";
            }
            if (line.startsWith("[ro.miui.region]:")) {
                return "[ro.miui.region]: [" + simUpper + "]";
            }
            if (line.startsWith("[ro.miui.build.region]:")) {
                return "[ro.miui.build.region]: [" + simIso + "]";
            }
            if (line.startsWith("[ro.vendor.miui.region]:")) {
                return "[ro.vendor.miui.region]: [" + simUpper + "]";
            }
            if (line.startsWith("[ro.vendor.radio.build_region]:")) {
                return "[ro.vendor.radio.build_region]: [" + simIso + "]";
            }
            if (line.startsWith("[ro.boot.ptcountrycode]:")) {
                return "[ro.boot.ptcountrycode]: [" + simIso + "]";
            }
            if (line.startsWith("[ro.product.locale]:")) {
                return "[ro.product.locale]: [" + locale + "]";
            }
            if (line.startsWith("[persist.sys.locale]:")) {
                return "[persist.sys.locale]: [" + locale + "]";
            }
            if (line.startsWith("[persist.sys.country]:")) {
                return "[persist.sys.country]: [" + simUpper + "]";
            }
        }

        if (cfg.maskDebugSettings) {
            if (line.startsWith("[sys.usb.state]:")) {
                return "[sys.usb.state]: [none]";
            }
            if (line.startsWith("[sys.usb.config]:")) {
                return "[sys.usb.config]: [none]";
            }
            if (line.startsWith("[persist.sys.usb.config]:")) {
                return "[persist.sys.usb.config]: [none]";
            }
            if (line.startsWith("[ro.debuggable]:")) {
                return "[ro.debuggable]: [0]";
            }
            if (line.startsWith("[service.adb.")) {
                return null;
            }
        }
        return line;
    }

    public static String sanitizeServiceListLine(String line) {
        if (line == null) {
            return null;
        }
        String lower = line.toLowerCase(Locale.ROOT);
        for (String kw : SENSITIVE_PROP_KEYWORDS) {
            if (lower.contains(kw)) {
                return null;
            }
        }
        return line;
    }

    public static String sanitizeMountLine(String line) {
        if (line == null) {
            return null;
        }
        String lower = line.toLowerCase(Locale.ROOT);
        for (String kw : SENSITIVE_PROP_KEYWORDS) {
            if (lower.contains(kw)) {
                return null;
            }
        }
        if (lower.contains("/data/adb") || lower.contains("overlay ")) {
            return null;
        }
        if ((lower.contains(" /system ") || lower.contains(" /vendor ") || lower.contains(" /sbin ") || lower.contains(" /product "))
                && (lower.contains("(rw,") || lower.contains(",rw,") || lower.contains(",rw)") || lower.contains(" rw,") || lower.contains(" rw "))) {
            return line.replace("rw,", "ro,").replace(",rw", ",ro").replace(" rw ", " ro ");
        }
        return line;
    }
}
