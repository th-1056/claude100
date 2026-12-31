package com.th1056.claude100.xposed;

import android.content.ContentResolver;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.IpPrefix;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.NetworkCapabilities;
import android.net.ProxyInfo;
import android.net.RouteInfo;
import android.net.Uri;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Debug;
import android.provider.Settings;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.telephony.TelephonyManager;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;

import com.th1056.claude100.core.ShieldConfig;
import com.th1056.claude100.core.ShieldSanitizer;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XSharedPreferences;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * Claude100 built-in LSPosed Environment Shield (zero-daemon, zero-root config via New XSharedPreferences).
 * Hooks stable Android Framework APIs across 8 configurable dimensions.
 */
public final class ClaudeShieldHook implements IXposedHookLoadPackage {

    private static final String TAG = "[Claude100Shield] ";

    private static final ThreadLocal<Boolean> IN_CAP_HOOK = new ThreadLocal<Boolean>() {
        @Override
        protected Boolean initialValue() {
            return Boolean.FALSE;
        }
    };

    private static final ConcurrentHashMap<String, Boolean> LOGGED_ONCE = new ConcurrentHashMap<>();

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.packageName == null) {
            return;
        }
        final String pkg = lpparam.packageName;
        // Safety guard: never touch system_server or Android framework core
        if ("android".equals(pkg) || "system".equals(pkg) || "com.android.systemui".equals(pkg)) {
            return;
        }

        final ShieldConfig cfg = loadConfig();
        final boolean isSelf = ShieldConfig.MODULE_PACKAGE.equals(pkg);

        if (isSelf) {
            hookSelfStatusBoolean(lpparam.classLoader, "isModuleInjectedInSelf", true);
            if (!cfg.masterEnabled || !cfg.applyToSelf) {
                XposedBridge.log(TAG + "Self-check ready in " + pkg + " (unshielded audit view)");
                return;
            }
        } else if (!cfg.masterEnabled) {
            XposedBridge.log(TAG + "Master switch OFF, skipping " + pkg);
            return;
        }

        final boolean krGate = cfg.shouldApplyKrRoamingGate(pkg);
        int installed = 0;

        if (cfg.maskVpnAndDns || cfg.sanitizeLocalIps) {
            installed += hookNetworkAndVpn(cfg);
            installed += hookNetworkInterfaces(cfg);
        }
        if (cfg.blockLoopbackScan) {
            installed += hookLoopbackPortScan();
        }
        if (cfg.maskWifiWapi) {
            installed += hookWifiWapi(cfg);
        }
        if (cfg.spoofTelephony) {
            installed += hookTelephonyProfile(cfg, krGate);
        }
        if (cfg.maskDebugSettings || cfg.maskVpnAndDns) {
            installed += hookSettingsAndDebug(cfg);
        }
        if (cfg.filterImeList) {
            installed += hookInputMethod();
        }
        if (cfg.hideRootArtifacts) {
            installed += hookRootPaths();
            installed += hookHiddenPackages(lpparam.classLoader, pkg);
        }
        if (cfg.hideRootArtifacts || cfg.spoofTelephony || cfg.maskDebugSettings) {
            installed += hookProcessBuilder(cfg, krGate);
        }

        String summary = cfg.spoofTelephony ? cfg.profileSummary(krGate) : "Carrier-PassThrough";
        if (isSelf) {
            hookSelfStatusBoolean(lpparam.classLoader, "isSelfShieldActive", true);
            hookSelfStatusInt(lpparam.classLoader, "getSelfHookCount", installed);
            hookSelfStatusString(lpparam.classLoader, "getSelfProfileSummary", summary);
        }

        XposedBridge.log(TAG + "Initialized v2.1.0 for " + lpparam.processName
                + " | profile=" + summary
                + " | dims=" + cfg.enabledDimensionCount() + "/8"
                + " | hooks=" + installed);
    }

    private static ShieldConfig loadConfig() {
        ShieldConfig def = ShieldConfig.defaults();
        try {
            XSharedPreferences prefs = new XSharedPreferences(
                    ShieldConfig.MODULE_PACKAGE, ShieldConfig.PREFS_NAME);
            prefs.reload();
            return new ShieldConfig(
                    prefs.getBoolean(ShieldConfig.KEY_MASTER_ENABLED, def.masterEnabled),
                    ShieldConfig.RegionPreset.fromId(
                            prefs.getString(ShieldConfig.KEY_PRESET, def.preset.id)),
                    prefs.getString(ShieldConfig.KEY_CUSTOM_ISO, def.customCountryIso),
                    prefs.getString(ShieldConfig.KEY_CUSTOM_OP_NUM, def.customOperatorNumeric),
                    prefs.getString(ShieldConfig.KEY_CUSTOM_OP_NAME, def.customOperatorName),
                    prefs.getString(ShieldConfig.KEY_LOCALE_OVERRIDE, def.localeOverride),
                    prefs.getBoolean(ShieldConfig.KEY_KR_ROAMING_GATE, def.krRoamingGate),
                    prefs.getBoolean(ShieldConfig.KEY_MASK_VPN_DNS, def.maskVpnAndDns),
                    prefs.getBoolean(ShieldConfig.KEY_SANITIZE_LOCAL_IPS, def.sanitizeLocalIps),
                    prefs.getBoolean(ShieldConfig.KEY_BLOCK_LOOPBACK, def.blockLoopbackScan),
                    prefs.getBoolean(ShieldConfig.KEY_MASK_WIFI_WAPI, def.maskWifiWapi),
                    prefs.getBoolean(ShieldConfig.KEY_SPOOF_TELEPHONY, def.spoofTelephony),
                    prefs.getBoolean(ShieldConfig.KEY_MASK_DEBUG, def.maskDebugSettings),
                    prefs.getBoolean(ShieldConfig.KEY_FILTER_IME, def.filterImeList),
                    prefs.getBoolean(ShieldConfig.KEY_HIDE_ROOT, def.hideRootArtifacts),
                    prefs.getBoolean(ShieldConfig.KEY_APPLY_TO_SELF, def.applyToSelf)
            );
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Falling back to defaults: " + t);
            return def;
        }
    }

    private static void hookSelfStatusBoolean(ClassLoader cl, String method, final boolean val) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists(
                    "com.th1056.claude100.xposed.ShieldRuntimeStatus", cl);
            if (cls != null) {
                XposedHelpers.findAndHookMethod(cls, method, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        param.setResult(val);
                    }
                });
            }
        } catch (Throwable ignored) {
        }
    }

    private static void hookSelfStatusInt(ClassLoader cl, String method, final int val) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists(
                    "com.th1056.claude100.xposed.ShieldRuntimeStatus", cl);
            if (cls != null) {
                XposedHelpers.findAndHookMethod(cls, method, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        param.setResult(val);
                    }
                });
            }
        } catch (Throwable ignored) {
        }
    }

    private static void hookSelfStatusString(ClassLoader cl, String method, final String val) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists(
                    "com.th1056.claude100.xposed.ShieldRuntimeStatus", cl);
            if (cls != null) {
                XposedHelpers.findAndHookMethod(cls, method, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        param.setResult(val);
                    }
                });
            }
        } catch (Throwable ignored) {
        }
    }

    private static void logOnce(String key, String msg) {
        if (LOGGED_ONCE.putIfAbsent(key, Boolean.TRUE) == null) {
            XposedBridge.log(TAG + msg);
        }
    }

    private static InetAddress getSpoofLanAddress(String ip) {
        try {
            return InetAddress.getByName(ip);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String pickCleanInterfaceName() {
        try {
            NetworkInterface wlan = NetworkInterface.getByName("wlan0");
            if (wlan != null && wlan.isUp()) {
                return "wlan0";
            }
        } catch (Throwable ignored) {
        }
        return "rmnet_data0";
    }

    private static List<InetAddress> defaultCleanDns() {
        List<InetAddress> list = new ArrayList<>(2);
        try {
            list.add(InetAddress.getByName("1.1.1.1"));
            list.add(InetAddress.getByName("8.8.8.8"));
        } catch (Throwable ignored) {
        }
        return list;
    }

    // 1. NetworkCapabilities / LinkProperties / Proxy masking
    private int hookNetworkAndVpn(final ShieldConfig cfg) {
        int count = 0;

        if (cfg.maskVpnAndDns) {
            try {
                XposedHelpers.findAndHookMethod(
                        NetworkCapabilities.class,
                        "hasTransport",
                        int.class,
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                if (Boolean.TRUE.equals(IN_CAP_HOOK.get())) {
                                    return;
                                }
                                int transport = (Integer) param.args[0];
                                if (transport == NetworkCapabilities.TRANSPORT_VPN) {
                                    if (Boolean.TRUE.equals(param.getResult())) {
                                        logOnce("cap_vpn", "Masked TRANSPORT_VPN -> false");
                                    }
                                    param.setResult(Boolean.FALSE);
                                    return;
                                }
                                if (transport == NetworkCapabilities.TRANSPORT_CELLULAR
                                        && Boolean.FALSE.equals(param.getResult())) {
                                    NetworkCapabilities nc = (NetworkCapabilities) param.thisObject;
                                    IN_CAP_HOOK.set(Boolean.TRUE);
                                    try {
                                        boolean wasVpn = nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                                        boolean hasWifi = nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
                                        if (wasVpn && !hasWifi) {
                                            param.setResult(Boolean.TRUE);
                                        }
                                    } finally {
                                        IN_CAP_HOOK.set(Boolean.FALSE);
                                    }
                                }
                            }
                        });
                count++;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed hasTransport: " + t);
            }

            try {
                XposedHelpers.findAndHookMethod(
                        NetworkCapabilities.class,
                        "hasCapability",
                        int.class,
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                int cap = (Integer) param.args[0];
                                if (cap == NetworkCapabilities.NET_CAPABILITY_NOT_VPN) {
                                    if (Boolean.FALSE.equals(param.getResult())) {
                                        logOnce("cap_not_vpn", "Masked NET_CAPABILITY_NOT_VPN -> true");
                                    }
                                    param.setResult(Boolean.TRUE);
                                }
                            }
                        });
                count++;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed hasCapability: " + t);
            }

            try {
                XposedHelpers.findAndHookMethod(
                        NetworkCapabilities.class,
                        "getTransportInfo",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                Object info = param.getResult();
                                if (info != null && info.getClass().getName().contains("VpnTransportInfo")) {
                                    logOnce("cap_vpn_info", "Masked VpnTransportInfo -> null");
                                    param.setResult(null);
                                }
                            }
                        });
                count++;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed getTransportInfo: " + t);
            }

            try {
                XposedHelpers.findAndHookMethod(
                        LinkProperties.class,
                        "getInterfaceName",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                String iface = (String) param.getResult();
                                if (ShieldSanitizer.isVpnInterfaceName(iface)) {
                                    String replacement = pickCleanInterfaceName();
                                    logOnce("lp_iface_" + iface, "Masked LinkProperties iface: " + iface + " -> " + replacement);
                                    param.setResult(replacement);
                                }
                            }
                        });
                count++;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed getInterfaceName: " + t);
            }

            try {
                XposedHelpers.findAndHookMethod(
                        LinkProperties.class,
                        "getDnsServers",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                @SuppressWarnings("unchecked")
                                List<InetAddress> orig = (List<InetAddress>) param.getResult();
                                if (orig == null) {
                                    return;
                                }
                                List<InetAddress> clean = new ArrayList<>(orig.size());
                                boolean changed = false;
                                for (InetAddress addr : orig) {
                                    if (ShieldSanitizer.isCleanPublicDns(addr)) {
                                        clean.add(addr);
                                    } else {
                                        changed = true;
                                    }
                                }
                                if (changed) {
                                    if (clean.isEmpty()) {
                                        clean = defaultCleanDns();
                                    }
                                    logOnce("lp_dns", "Sanitized LinkProperties.getDnsServers() -> " + clean);
                                    param.setResult(clean);
                                }
                            }
                        });
                count++;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed getDnsServers: " + t);
            }

            try {
                XposedHelpers.findAndHookMethod(
                        LinkProperties.class,
                        "getHttpProxy",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                if (param.getResult() != null) {
                                    logOnce("lp_proxy", "Masked LinkProperties.getHttpProxy() -> null");
                                    param.setResult(null);
                                }
                            }
                        });
                XposedHelpers.findAndHookMethod(
                        ConnectivityManager.class,
                        "getDefaultProxy",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                if (param.getResult() != null) {
                                    logOnce("cm_proxy", "Masked ConnectivityManager.getDefaultProxy() -> null");
                                    param.setResult(null);
                                }
                            }
                        });
                XposedHelpers.findAndHookMethod(
                        ProxyInfo.class,
                        "getHost",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                if (param.getResult() != null) {
                                    param.setResult(null);
                                }
                            }
                        });
                XposedHelpers.findAndHookMethod(
                        ProxyInfo.class,
                        "getPacFileUrl",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                param.setResult(Uri.EMPTY);
                            }
                        });
                count += 4;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed Proxy hooks: " + t);
            }

            try {
                ProxySelector defaultSelector = ProxySelector.getDefault();
                if (defaultSelector != null) {
                    XposedHelpers.findAndHookMethod(
                            defaultSelector.getClass(),
                            "select",
                            URI.class,
                            new XC_MethodHook() {
                                @Override
                                protected void afterHookedMethod(MethodHookParam param) {
                                    @SuppressWarnings("unchecked")
                                    List<Proxy> res = (List<Proxy>) param.getResult();
                                    if (res != null && !(res.size() == 1 && Proxy.NO_PROXY.equals(res.get(0)))) {
                                        logOnce("proxy_selector", "Masked ProxySelector.select() -> [NO_PROXY]");
                                        param.setResult(Collections.singletonList(Proxy.NO_PROXY));
                                    }
                                }
                            });
                    count++;
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed ProxySelector.select: " + t);
            }

            try {
                XposedHelpers.findAndHookMethod(
                        System.class,
                        "getProperty",
                        String.class,
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                String key = (String) param.args[0];
                                if (ShieldSanitizer.isProxySysProp(key)) {
                                    param.setResult(null);
                                }
                            }
                        });
                XposedHelpers.findAndHookMethod(
                        System.class,
                        "getProperty",
                        String.class,
                        String.class,
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                String key = (String) param.args[0];
                                if (ShieldSanitizer.isProxySysProp(key)) {
                                    param.setResult(param.args[1]);
                                }
                            }
                        });
                count += 2;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed System.getProperty: " + t);
            }
        }

        if (cfg.sanitizeLocalIps) {
            try {
                XposedHelpers.findAndHookMethod(
                        LinkProperties.class,
                        "getLinkAddresses",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                @SuppressWarnings("unchecked")
                                List<LinkAddress> orig = (List<LinkAddress>) param.getResult();
                                if (orig == null || orig.isEmpty()) {
                                    return;
                                }
                                List<LinkAddress> clean = new ArrayList<>(orig.size());
                                boolean changed = false;
                                for (LinkAddress la : orig) {
                                    if (la != null && ShieldSanitizer.isLeakyLocalAddress(la.getAddress())) {
                                        changed = true;
                                    } else {
                                        clean.add(la);
                                    }
                                }
                                if (changed) {
                                    logOnce("lp_addrs", "Filtered leaky entries from LinkProperties.getLinkAddresses()");
                                    param.setResult(clean);
                                }
                            }
                        });
                XposedHelpers.findAndHookMethod(
                        LinkProperties.class,
                        "getRoutes",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                @SuppressWarnings("unchecked")
                                List<RouteInfo> orig = (List<RouteInfo>) param.getResult();
                                if (orig == null || orig.isEmpty()) {
                                    return;
                                }
                                List<RouteInfo> clean = new ArrayList<>(orig.size());
                                boolean changed = false;
                                for (RouteInfo r : orig) {
                                    if (r == null) {
                                        continue;
                                    }
                                    IpPrefix dest = r.getDestination();
                                    InetAddress destAddr = dest != null ? dest.getAddress() : null;
                                    if (ShieldSanitizer.isVpnInterfaceName(r.getInterface())
                                            || ShieldSanitizer.isLeakyLocalAddress(r.getGateway())
                                            || ShieldSanitizer.isLeakyLocalAddress(destAddr)) {
                                        changed = true;
                                    } else {
                                        clean.add(r);
                                    }
                                }
                                if (changed) {
                                    logOnce("lp_routes", "Filtered leaky entries from LinkProperties.getRoutes()");
                                    param.setResult(clean);
                                }
                            }
                        });
                XposedHelpers.findAndHookMethod(
                        LinkProperties.class,
                        "getDhcpServerAddress",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                InetAddress dhcp = (InetAddress) param.getResult();
                                if (dhcp != null && ShieldSanitizer.isLeakyLocalAddress(dhcp)) {
                                    InetAddress fakeGw = getSpoofLanAddress(ShieldSanitizer.SPOOF_LAN_GW);
                                    if (fakeGw != null) {
                                        logOnce("lp_dhcp", "Sanitized DHCP server -> " + ShieldSanitizer.SPOOF_LAN_GW);
                                        param.setResult(fakeGw);
                                    }
                                }
                            }
                        });
                count += 3;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed LinkProperties IP hooks: " + t);
            }
        }

        return count;
    }

    // 2. NetworkInterface enumeration & address scrubbing
    private int hookNetworkInterfaces(final ShieldConfig cfg) {
        int count = 0;

        if (cfg.maskVpnAndDns) {
            try {
                XposedHelpers.findAndHookMethod(
                        NetworkInterface.class,
                        "getNetworkInterfaces",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                @SuppressWarnings("unchecked")
                                Enumeration<NetworkInterface> orig = (Enumeration<NetworkInterface>) param.getResult();
                                if (orig == null) {
                                    return;
                                }
                                List<NetworkInterface> clean = new ArrayList<>();
                                boolean filtered = false;
                                while (orig.hasMoreElements()) {
                                    NetworkInterface ni = orig.nextElement();
                                    String name = ni != null ? ni.getName() : null;
                                    if (ShieldSanitizer.isVpnInterfaceName(name)) {
                                        filtered = true;
                                    } else if (ni != null) {
                                        clean.add(ni);
                                    }
                                }
                                if (filtered) {
                                    logOnce("ni_enum", "Filtered virtual VPN/overlay interfaces");
                                }
                                param.setResult(Collections.enumeration(clean));
                            }
                        });
                XposedHelpers.findAndHookMethod(
                        NetworkInterface.class,
                        "getByName",
                        String.class,
                        new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                String name = (String) param.args[0];
                                if (ShieldSanitizer.isVpnInterfaceName(name)) {
                                    logOnce("ni_byname_" + name, "Blocked NetworkInterface.getByName(" + name + ")");
                                    param.setResult(null);
                                }
                            }
                        });
                count += 2;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed NetworkInterface enum hooks: " + t);
            }
        }

        if (cfg.sanitizeLocalIps) {
            try {
                XposedHelpers.findAndHookMethod(
                        NetworkInterface.class,
                        "getInetAddresses",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                @SuppressWarnings("unchecked")
                                Enumeration<InetAddress> orig = (Enumeration<InetAddress>) param.getResult();
                                if (orig == null) {
                                    return;
                                }
                                NetworkInterface self = (NetworkInterface) param.thisObject;
                                String iface = self != null ? self.getName() : "";
                                List<InetAddress> clean = new ArrayList<>();
                                boolean changed = false;
                                boolean replacedPublicV4 = false;
                                while (orig.hasMoreElements()) {
                                    InetAddress addr = orig.nextElement();
                                    if (addr == null) {
                                        continue;
                                    }
                                    if (ShieldSanitizer.isPublicNonPrivateIpv4(addr)) {
                                        changed = true;
                                        if (!replacedPublicV4 && iface != null && iface.startsWith("wlan")) {
                                            InetAddress fakeLan = getSpoofLanAddress(ShieldSanitizer.SPOOF_LAN_IP);
                                            if (fakeLan != null) {
                                                clean.add(fakeLan);
                                                replacedPublicV4 = true;
                                            }
                                        }
                                    } else if (ShieldSanitizer.isGlobalUnicastIpv6(addr)
                                            || (ShieldSanitizer.isSuspiciousOverlayIp(addr) && !"lo".equals(iface))) {
                                        changed = true;
                                    } else {
                                        clean.add(addr);
                                    }
                                }
                                if (changed) {
                                    logOnce("ni_addrs_" + iface, "Sanitized NetworkInterface(" + iface + ").getInetAddresses()");
                                    param.setResult(Collections.enumeration(clean));
                                }
                            }
                        });
                XposedHelpers.findAndHookMethod(
                        NetworkInterface.class,
                        "getInterfaceAddresses",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                @SuppressWarnings("unchecked")
                                List<InterfaceAddress> orig = (List<InterfaceAddress>) param.getResult();
                                if (orig == null || orig.isEmpty()) {
                                    return;
                                }
                                NetworkInterface self = (NetworkInterface) param.thisObject;
                                String iface = self != null ? self.getName() : "";
                                List<InterfaceAddress> clean = new ArrayList<>(orig.size());
                                boolean changed = false;
                                for (InterfaceAddress ia : orig) {
                                    InetAddress addr = ia != null ? ia.getAddress() : null;
                                    if (addr != null && (ShieldSanitizer.isPublicNonPrivateIpv4(addr)
                                            || ShieldSanitizer.isGlobalUnicastIpv6(addr)
                                            || (ShieldSanitizer.isSuspiciousOverlayIp(addr) && !"lo".equals(iface)))) {
                                        changed = true;
                                    } else if (ia != null) {
                                        clean.add(ia);
                                    }
                                }
                                if (changed) {
                                    logOnce("ni_ifaddrs_" + iface, "Sanitized NetworkInterface(" + iface + ").getInterfaceAddresses()");
                                    param.setResult(clean);
                                }
                            }
                        });
                count += 2;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed NetworkInterface addr hooks: " + t);
            }
        }

        return count;
    }

    // 3. Block 127.0.0.1 local proxy / ADB / Frida port probing
    private int hookLoopbackPortScan() {
        try {
            XposedHelpers.findAndHookMethod(
                    Socket.class,
                    "connect",
                    SocketAddress.class,
                    int.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            Object arg0 = param.args[0];
                            if (!(arg0 instanceof InetSocketAddress)) {
                                return;
                            }
                            InetSocketAddress isa = (InetSocketAddress) arg0;
                            int port = isa.getPort();
                            if (!ShieldSanitizer.isBlockedLoopbackPort(port)) {
                                return;
                            }
                            String host = isa.getHostString();
                            InetAddress addr = isa.getAddress();
                            boolean isLoopback = (addr != null && addr.isLoopbackAddress())
                                    || "127.0.0.1".equals(host)
                                    || "localhost".equalsIgnoreCase(host)
                                    || "::1".equals(host)
                                    || "0.0.0.0".equals(host);
                            if (isLoopback) {
                                logOnce("sock_scan_" + port, "Blocked loopback probe " + host + ":" + port);
                                param.setThrowable(new ConnectException("Connection refused"));
                            }
                        }
                    });
            return 1;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Failed Socket.connect: " + t);
            return 0;
        }
    }

    // 4. Mask Wi-Fi WAPI, country code, SSID, BSSID and public Wi-Fi IPv4
    private int hookWifiWapi(final ShieldConfig cfg) {
        int count = 0;
        final String countryUpper = cfg.effectiveCountryUpper();

        try {
            XposedHelpers.findAndHookMethod(
                    WifiManager.class,
                    "isWapiSupported",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            if (Boolean.TRUE.equals(param.getResult())) {
                                logOnce("wifi_wapi", "Masked WifiManager.isWapiSupported() -> false");
                            }
                            param.setResult(Boolean.FALSE);
                        }
                    });
            count++;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Failed isWapiSupported: " + t);
        }

        try {
            Set<XC_MethodHook.Unhook> ccHooks = XposedBridge.hookAllMethods(
                    WifiManager.class, "getCountryCode", new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object res = param.getResult();
                            if (res instanceof String && !countryUpper.equalsIgnoreCase((String) res)) {
                                logOnce("wifi_cc", "Masked WifiManager.getCountryCode() -> " + countryUpper);
                                param.setResult(countryUpper);
                            }
                        }
                    });
            if (ccHooks != null && !ccHooks.isEmpty()) {
                count++;
            }
        } catch (Throwable ignored) {
        }

        try {
            XposedHelpers.findAndHookMethod(
                    WifiInfo.class,
                    "getSSID",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            String ssid = (String) param.getResult();
                            if (ssid != null && !ssid.isEmpty() && !"<unknown ssid>".equals(ssid)) {
                                logOnce("wifi_ssid", "Masked WifiInfo.getSSID()");
                                param.setResult(ShieldSanitizer.SPOOF_WIFI_SSID);
                            }
                        }
                    });
            XposedHelpers.findAndHookMethod(
                    WifiInfo.class,
                    "getBSSID",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            String bssid = (String) param.getResult();
                            if (bssid != null && !bssid.isEmpty() && !ShieldSanitizer.SPOOF_WIFI_BSSID.equals(bssid)) {
                                logOnce("wifi_bssid", "Masked WifiInfo.getBSSID()");
                                param.setResult(ShieldSanitizer.SPOOF_WIFI_BSSID);
                            }
                        }
                    });
            XposedHelpers.findAndHookMethod(
                    WifiInfo.class,
                    "getIpAddress",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Integer ipInt = (Integer) param.getResult();
                            if (ipInt == null || ipInt == 0) {
                                return;
                            }
                            int b0 = ipInt & 0xFF;
                            int b1 = (ipInt >> 8) & 0xFF;
                            boolean isPrivate = (b0 == 10)
                                    || (b0 == 192 && b1 == 168)
                                    || (b0 == 172 && b1 >= 16 && b1 <= 31)
                                    || (b0 == 127);
                            if (!isPrivate) {
                                logOnce("wifi_ip", "Masked WifiInfo.getIpAddress() -> " + ShieldSanitizer.SPOOF_LAN_IP);
                                param.setResult(ShieldSanitizer.SPOOF_LAN_IP_INT);
                            }
                        }
                    });
            count += 3;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Failed WifiInfo hooks: " + t);
        }

        return count;
    }

    // 5. SIM & carrier profile spoofing (with optional Korea roaming compliance gate)
    private int hookTelephonyProfile(ShieldConfig cfg, boolean krGate) {
        String simIso = cfg.effectiveCountryIso();
        String simOp = cfg.effectiveOperatorNumeric();
        String simName = cfg.effectiveOperatorName();
        String netIso = cfg.effectiveNetCountryIso(krGate);
        String netOp = cfg.effectiveNetOperatorNumeric(krGate);
        String netName = cfg.effectiveNetOperatorName(krGate);
        Boolean isRoaming = krGate ? Boolean.TRUE : Boolean.FALSE;

        int count = 0;
        count += hookAllReturn(TelephonyManager.class, "getSimCountryIso", simIso, "tm_sim_iso");
        count += hookAllReturn(TelephonyManager.class, "getNetworkCountryIso", netIso, "tm_net_iso");
        count += hookAllReturn(TelephonyManager.class, "getSimOperator", simOp, "tm_sim_op");
        count += hookAllReturn(TelephonyManager.class, "getNetworkOperator", netOp, "tm_net_op");
        count += hookAllReturn(TelephonyManager.class, "getSimOperatorName", simName, "tm_sim_name");
        count += hookAllReturn(TelephonyManager.class, "getNetworkOperatorName", netName, "tm_net_name");
        count += hookAllReturn(TelephonyManager.class, "getSimCarrierIdName", simName, "tm_carrier_name");
        count += hookAllReturn(TelephonyManager.class, "isNetworkRoaming", isRoaming, "tm_net_roam");
        count += hookAllReturn(TelephonyManager.class, "isDataRoamingEnabled", isRoaming, "tm_data_roam");
        return count;
    }

    private int hookAllReturn(Class<?> cls, String methodName, final Object value, final String logKey) {
        try {
            Set<XC_MethodHook.Unhook> hooks = XposedBridge.hookAllMethods(cls, methodName, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object old = param.getResult();
                    if (value != null && !value.equals(old)) {
                        logOnce(logKey, "Spoofed " + cls.getSimpleName() + "." + methodName + "() -> " + value);
                    }
                    param.setResult(value);
                }
            });
            return hooks != null && !hooks.isEmpty() ? 1 : 0;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Failed " + cls.getSimpleName() + "." + methodName + ": " + t);
            return 0;
        }
    }

    // 6. Hide ADB, Developer Options, Debugger & Global HTTP Proxy settings
    private int hookSettingsAndDebug(final ShieldConfig cfg) {
        int count = 0;
        XC_MethodHook settingsHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                if (param.args == null || param.args.length < 2 || !(param.args[1] instanceof String)) {
                    return;
                }
                String key = (String) param.args[1];
                if (cfg.maskDebugSettings && ("adb_enabled".equals(key)
                        || "adb_wifi_enabled".equals(key)
                        || "development_settings_enabled".equals(key)
                        || "stay_on_while_plugged_in".equals(key))) {
                    if (!"0".equals(param.getResult())) {
                        logOnce("settings_" + key, "Masked Settings[" + key + "] -> 0");
                    }
                    param.setResult("0");
                } else if (cfg.maskVpnAndDns && ("http_proxy".equals(key)
                        || "global_http_proxy_host".equals(key)
                        || "global_http_proxy_port".equals(key)
                        || "global_http_proxy_pac".equals(key))) {
                    if (param.getResult() != null) {
                        logOnce("settings_" + key, "Masked Settings[" + key + "] -> null");
                    }
                    param.setResult(null);
                }
            }
        };

        try {
            XposedHelpers.findAndHookMethod(
                    Settings.Global.class, "getString", ContentResolver.class, String.class, settingsHook);
            XposedHelpers.findAndHookMethod(
                    Settings.Secure.class, "getString", ContentResolver.class, String.class, settingsHook);
            count += 2;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Failed Settings hooks: " + t);
        }

        if (cfg.maskDebugSettings) {
            try {
                XposedHelpers.findAndHookMethod(Debug.class, "isDebuggerConnected", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        param.setResult(Boolean.FALSE);
                    }
                });
                count++;
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed Debug.isDebuggerConnected: " + t);
            }
        }

        return count;
    }

    // 7. Filter enabled regional / custom IMEs
    private int hookInputMethod() {
        try {
            XposedHelpers.findAndHookMethod(
                    InputMethodManager.class,
                    "getEnabledInputMethodList",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            @SuppressWarnings("unchecked")
                            List<InputMethodInfo> orig = (List<InputMethodInfo>) param.getResult();
                            if (orig == null || orig.isEmpty()) {
                                return;
                            }
                            List<InputMethodInfo> clean = new ArrayList<>(orig.size());
                            boolean filtered = false;
                            for (InputMethodInfo info : orig) {
                                if (info == null) {
                                    continue;
                                }
                                if (ShieldSanitizer.isFilteredIme(info.getId(), info.getPackageName())) {
                                    filtered = true;
                                } else {
                                    clean.add(info);
                                }
                            }
                            if (filtered) {
                                logOnce("ime_list", "Filtered IMEs (remaining=" + clean.size() + ")");
                                param.setResult(clean);
                            }
                        }
                    });
            return 1;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Failed InputMethodManager: " + t);
            return 0;
        }
    }

    // 8a. Hide su / qemu / /data/adb file existence & stat
    private int hookRootPaths() {
        int count = 0;
        try {
            XposedHelpers.findAndHookMethod(File.class, "exists", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    File f = (File) param.thisObject;
                    String p = f != null ? f.getPath() : null;
                    if (ShieldSanitizer.isHiddenRootPath(p)) {
                        logOnce("file_" + p, "Masked File.exists(" + p + ") -> false");
                        param.setResult(Boolean.FALSE);
                    }
                }
            });
            count++;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Failed File.exists: " + t);
        }

        try {
            XposedHelpers.findAndHookMethod(Os.class, "access", String.class, int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    String p = (String) param.args[0];
                    if (ShieldSanitizer.isHiddenRootPath(p)) {
                        param.setResult(Boolean.FALSE);
                    }
                }
            });
            XposedHelpers.findAndHookMethod(Os.class, "stat", String.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    String p = (String) param.args[0];
                    if (ShieldSanitizer.isHiddenRootPath(p)) {
                        param.setThrowable(new ErrnoException("stat", OsConstants.ENOENT));
                    }
                }
            });
            XposedHelpers.findAndHookMethod(Os.class, "lstat", String.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    String p = (String) param.args[0];
                    if (ShieldSanitizer.isHiddenRootPath(p)) {
                        param.setThrowable(new ErrnoException("lstat", OsConstants.ENOENT));
                    }
                }
            });
            count += 3;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Failed android.system.Os: " + t);
        }

        return count;
    }

    // 8b. Hide Root / Hook / Proxy package queries
    private int hookHiddenPackages(ClassLoader classLoader, final String callerPkg) {
        int count = 0;
        Class<?> apmClass = XposedHelpers.findClassIfExists("android.app.ApplicationPackageManager", classLoader);
        if (apmClass == null) {
            return 0;
        }
        XC_MethodHook pkgHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args != null && param.args.length > 0 && param.args[0] instanceof String) {
                    String pkg = (String) param.args[0];
                    if (ShieldSanitizer.isHiddenPackage(pkg, callerPkg)) {
                        logOnce("pm_hide_" + pkg, "Hid package query: " + pkg);
                        param.setThrowable(new PackageManager.NameNotFoundException(pkg));
                    }
                }
            }
        };
        for (String method : new String[] { "getPackageInfo", "getApplicationInfo" }) {
            try {
                Set<XC_MethodHook.Unhook> hooks = XposedBridge.hookAllMethods(apmClass, method, pkgHook);
                if (hooks != null && !hooks.isEmpty()) {
                    count++;
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + "Failed ApplicationPackageManager." + method + ": " + t);
            }
        }
        return count;
    }

    // 8c. Sanitize ProcessBuilder(getprop / service list / mount) outputs for cross-source consistency
    private int hookProcessBuilder(final ShieldConfig cfg, final boolean krGate) {
        try {
            XposedHelpers.findAndHookMethod(
                    ProcessBuilder.class,
                    "start",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Process proc = (Process) param.getResult();
                            if (proc == null) {
                                return;
                            }
                            ProcessBuilder pb = (ProcessBuilder) param.thisObject;
                            List<String> cmd = pb != null ? pb.command() : null;
                            if (cmd == null || cmd.isEmpty()) {
                                return;
                            }
                            String exe = cmd.get(0);
                            if ("getprop".equals(exe) || exe.endsWith("/getprop")) {
                                logOnce("pb_getprop", "Sanitizing getprop output");
                                param.setResult(new SanitizedProcess(proc, SanitizedProcess.MODE_GETPROP, cfg, krGate));
                            } else if (cfg.hideRootArtifacts
                                    && ("service".equals(exe) || exe.endsWith("/service"))
                                    && cmd.size() >= 2 && "list".equals(cmd.get(1))) {
                                logOnce("pb_service", "Sanitizing service list output");
                                param.setResult(new SanitizedProcess(proc, SanitizedProcess.MODE_SERVICE, cfg, krGate));
                            } else if (cfg.hideRootArtifacts
                                    && ("mount".equals(exe) || exe.endsWith("/mount"))) {
                                logOnce("pb_mount", "Sanitizing mount output");
                                param.setResult(new SanitizedProcess(proc, SanitizedProcess.MODE_MOUNT, cfg, krGate));
                            }
                        }
                    });
            return 1;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Failed ProcessBuilder.start: " + t);
            return 0;
        }
    }

    private static final class SanitizedProcess extends Process {
        static final int MODE_GETPROP = 1;
        static final int MODE_SERVICE = 2;
        static final int MODE_MOUNT = 3;

        private final Process delegate;
        private final int mode;
        private final ShieldConfig cfg;
        private final boolean krGate;
        private volatile InputStream cachedInput;

        SanitizedProcess(Process delegate, int mode, ShieldConfig cfg, boolean krGate) {
            this.delegate = delegate;
            this.mode = mode;
            this.cfg = cfg;
            this.krGate = krGate;
        }

        @Override
        public OutputStream getOutputStream() {
            return delegate.getOutputStream();
        }

        @Override
        public synchronized InputStream getInputStream() {
            if (cachedInput != null) {
                return cachedInput;
            }
            StringBuilder sb = new StringBuilder(16384);
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(delegate.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                int totalChars = 0;
                while ((line = reader.readLine()) != null && totalChars < 1_500_000) {
                    String out;
                    if (mode == MODE_GETPROP) {
                        out = ShieldSanitizer.sanitizeGetpropLine(line, cfg, krGate);
                    } else if (mode == MODE_MOUNT) {
                        out = ShieldSanitizer.sanitizeMountLine(line);
                    } else {
                        out = ShieldSanitizer.sanitizeServiceListLine(line);
                    }
                    if (out != null) {
                        sb.append(out).append('\n');
                        totalChars += out.length() + 1;
                    }
                }
            } catch (IOException ignored) {
            }
            cachedInput = new ByteArrayInputStream(sb.toString().getBytes(StandardCharsets.UTF_8));
            return cachedInput;
        }

        @Override
        public InputStream getErrorStream() {
            return delegate.getErrorStream();
        }

        @Override
        public int waitFor() throws InterruptedException {
            return delegate.waitFor();
        }

        @Override
        public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
            return delegate.waitFor(timeout, unit);
        }

        @Override
        public int exitValue() {
            return delegate.exitValue();
        }

        @Override
        public void destroy() {
            delegate.destroy();
        }

        @Override
        public Process destroyForcibly() {
            return delegate.destroyForcibly();
        }

        @Override
        public boolean isAlive() {
            return delegate.isAlive();
        }
    }
}
