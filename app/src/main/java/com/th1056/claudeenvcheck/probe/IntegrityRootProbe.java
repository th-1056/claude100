package com.th1056.claudeenvcheck.probe;

import android.content.Context;
import android.content.pm.FeatureInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.ModuleInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.os.Debug;
import android.provider.Settings;
import android.system.Os;
import android.system.StructUtsname;
import com.th1056.claudeenvcheck.core.ProbeGroup;
import com.th1056.claudeenvcheck.core.ProbeItem;
import com.th1056.claudeenvcheck.core.RiskLevel;
import java.io.File;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Probes Root binaries/mounts, Sift 17 Root/Hook packages + common proxy/root managers,
 * ADB/Debug settings, getprop sensitive keys, service list, and install source / signing.
 */
public final class IntegrityRootProbe implements EnvProbe {

    private static final String[] SU_PATHS = {
            "/system/app/Superuser.apk",
            "/sbin/su",
            "/system/bin/su",
            "/system/xbin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/data/local/su",
            "/su/bin/su"
    };

    private static final String[] QEMU_PATHS = {
            "/vendor/bin/qemu-props",
            "/system/bin/qemu-props"
    };

    private static final Map<String, String> SIFT_AND_ENV_PACKAGES = new LinkedHashMap<>();

    static {
        // Sift Science SDK 17 known root/hook/cloaking packages
        SIFT_AND_ENV_PACKAGES.put("com.noshufou.android.su", "Sift: Superuser");
        SIFT_AND_ENV_PACKAGES.put("com.noshufou.android.su.elite", "Sift: Superuser Elite");
        SIFT_AND_ENV_PACKAGES.put("eu.chainfire.supersu", "Sift: SuperSU");
        SIFT_AND_ENV_PACKAGES.put("com.koushikdutta.superuser", "Sift: ClockworkMod SU");
        SIFT_AND_ENV_PACKAGES.put("com.thirdparty.superuser", "Sift: Thirdparty SU");
        SIFT_AND_ENV_PACKAGES.put("com.yellowes.su", "Sift: Yellowes SU");
        SIFT_AND_ENV_PACKAGES.put("com.topjohnwu.magisk", "Sift: Magisk");
        SIFT_AND_ENV_PACKAGES.put("com.kingroot.kinguser", "Sift: KingRoot");
        SIFT_AND_ENV_PACKAGES.put("com.kingo.root", "Sift: KingoRoot");
        SIFT_AND_ENV_PACKAGES.put("com.smedialink.oneclickroot", "Sift: OneClickRoot");
        SIFT_AND_ENV_PACKAGES.put("com.zhiqupk.root.global", "Sift: Zhiqupk Root");
        SIFT_AND_ENV_PACKAGES.put("com.alephzain.framaroot", "Sift: Framaroot");
        SIFT_AND_ENV_PACKAGES.put("com.koushikdutta.rommanager", "Sift: ROM Manager");
        SIFT_AND_ENV_PACKAGES.put("com.dimonvideo.luckypatcher", "Sift: Lucky Patcher");
        SIFT_AND_ENV_PACKAGES.put("com.chelpus.lackypatch", "Sift: Lucky Patcher (alt)");
        SIFT_AND_ENV_PACKAGES.put("com.ramdroid.appquarantine", "Sift: App Quarantine");
        SIFT_AND_ENV_PACKAGES.put("de.robv.android.xposed.installer", "Sift: Xposed Installer");

        // Modern Root / Hook / Proxy tools (extra self-check visibility)
        SIFT_AND_ENV_PACKAGES.put("me.weishu.kernelsu", "Root: KernelSU");
        SIFT_AND_ENV_PACKAGES.put("com.rifsxd.ksunext", "Root: KernelSU Next");
        SIFT_AND_ENV_PACKAGES.put("com.sukisu.ultra", "Root: SukiSU Ultra");
        SIFT_AND_ENV_PACKAGES.put("me.bmax.apatch", "Root: APatch");
        SIFT_AND_ENV_PACKAGES.put("org.lsposed.manager", "Hook: LSPosed Manager");
        SIFT_AND_ENV_PACKAGES.put("io.github.lsposed.manager", "Hook: LSPosed (Alt)");
        SIFT_AND_ENV_PACKAGES.put("com.follow.clash", "Proxy: FlClash");
        SIFT_AND_ENV_PACKAGES.put("com.github.kr328.clash", "Proxy: Clash for Android");
        SIFT_AND_ENV_PACKAGES.put("com.github.metacubex.clash.meta", "Proxy: Clash Meta");
        SIFT_AND_ENV_PACKAGES.put("com.v2ray.ang", "Proxy: v2rayNG");
        SIFT_AND_ENV_PACKAGES.put("io.nekohasekai.sfa", "Proxy: sing-box");
        SIFT_AND_ENV_PACKAGES.put("com.tailscale.ipn", "VPN: Tailscale");
    }

    @Override
    public List<ProbeItem> run(Context context, ProbeContext shared) {
        List<ProbeItem> items = new ArrayList<>();
        items.add(checkRootFilesAndMounts(shared));
        items.add(checkPackages(context));
        items.add(checkDebugAndSettings(context));
        items.add(checkGetpropAndServices(shared));
        items.add(checkInstallSourceAndModules(context));
        return items;
    }

    private ProbeItem checkRootFilesAndMounts(ProbeContext shared) {
        List<String> hitSu = new ArrayList<>();
        List<String> hitQemu = new ArrayList<>();
        StringBuilder details = new StringBuilder();

        for (String p : SU_PATHS) {
            boolean exists = false;
            try {
                exists = new File(p).exists();
                if (!exists) {
                    exists = Os.access(p, 0);
                }
            } catch (Throwable ignored) {}
            if (exists) hitSu.add(p);
        }
        for (String p : QEMU_PATHS) {
            boolean exists = false;
            try { exists = new File(p).exists(); } catch (Throwable ignored) {}
            if (exists) hitQemu.add(p);
        }

        details.append("su / Superuser 10 路径命中: ")
                .append(hitSu.isEmpty() ? "无" : String.join(", ", hitSu)).append("\n");
        details.append("qemu-props 2 路径命中: ")
                .append(hitQemu.isEmpty() ? "无" : String.join(", ", hitQemu)).append("\n");

        List<String> mountHits = new ArrayList<>();
        List<String> mounts = shared.getMountLines();
        String mountErr = shared.getMountError();
        if (!mountErr.isEmpty()) {
            details.append("mount 命令提示: ").append(mountErr).append("\n");
        }
        for (String line : mounts) {
            String low = line.toLowerCase(Locale.ROOT);
            if (low.contains("/data/adb")
                    || low.contains("magisk")
                    || low.contains("kernelsu")
                    || low.contains("ksu")
                    || low.contains("apatch")
                    || (low.contains(" on /system ") && low.contains("(rw,"))
                    || (low.contains(" on /vendor ") && low.contains("(rw,"))
                    || (low.contains(" on /product ") && low.contains("(rw,"))
                    || (low.startsWith("overlay ") && (low.contains("/system") || low.contains("/vendor") || low.contains("/product")))) {
                mountHits.add(line);
            }
        }
        details.append("mount 总行数: ").append(mounts.size())
                .append("，可疑挂载行数: ").append(mountHits.size()).append("\n");
        for (int i = 0; i < Math.min(mountHits.size(), 10); i++) {
            details.append("  ").append(mountHits.get(i)).append("\n");
        }

        RiskLevel level;
        String summary;
        if (!hitSu.isEmpty() || !hitQemu.isEmpty()) {
            level = RiskLevel.HIGH;
            summary = "命中 Root/模拟器二进制路径（su=" + hitSu.size() + ", qemu=" + hitQemu.size() + "）";
        } else if (!mountHits.isEmpty()) {
            level = RiskLevel.WARN;
            summary = "su 路径干净，但 mount 输出可见 " + mountHits.size() + " 条可疑挂载";
        } else {
            level = RiskLevel.PASS;
            summary = "10 条 su 路径、2 条 qemu 路径与 mount 分区状态均干净";
        }

        return ProbeItem.of(
                "int_root_files_mount",
                ProbeGroup.INTEGRITY,
                "Root 二进制、模拟器文件与分区挂载",
                level,
                summary,
                details.toString(),
                "Claude 静态探针（Lh24/n）与冷启动 Sift SDK 会直查 10 条 su 路径、2 条 qemu-props 路径，并执行 ProcessBuilder(\"mount\") 扫描 /data/adb、overlay 与可写系统分区。",
                "若你的手机已 Root 且在此处可见 su 或可疑挂载，请检查 Root 方案的隐藏列表（如 Zygisk DenyList / SUSFS / 卸载模块模式）是否已正确覆盖目标应用。"
        );
    }

    private ProbeItem checkPackages(Context context) {
        PackageManager pm = context.getPackageManager();
        List<String> hitSift = new ArrayList<>();
        List<String> hitModern = new ArrayList<>();
        StringBuilder details = new StringBuilder();

        for (Map.Entry<String, String> entry : SIFT_AND_ENV_PACKAGES.entrySet()) {
            String pkg = entry.getKey();
            String label = entry.getValue();
            if (isPackageVisible(pm, pkg)) {
                if (label.startsWith("Sift:")) hitSift.add(pkg + " (" + label + ")");
                else hitModern.add(pkg + " (" + label + ")");
            }
        }

        details.append("通过 Manifest <queries> 精准探测（未申请 QUERY_ALL_PACKAGES）：\n");
        details.append("Sift 17 个经典 Root/Hook 包命中: ").append(hitSift.size()).append("\n");
        for (String s : hitSift) details.append("  [高危] ").append(s).append("\n");
        details.append("常见现代 Root/Hook/代理管理器可见: ").append(hitModern.size()).append("\n");
        for (String s : hitModern) details.append("  [可见] ").append(s).append("\n");

        RiskLevel level;
        String summary;
        if (!hitSift.isEmpty()) {
            level = RiskLevel.HIGH;
            summary = "对普通 App 暴露了 " + hitSift.size() + " 个 Sift 重点监控 Root/Hook 包";
        } else if (!hitModern.isEmpty()) {
            level = RiskLevel.WARN;
            summary = "Sift 17 包不可见，但可见 " + hitModern.size() + " 个现代 Root/Hook/代理包";
        } else {
            level = RiskLevel.PASS;
            summary = "所探测的 Root / Hook / 代理包均对普通 App 不可见";
        }

        return ProbeItem.of(
                "int_root_hook_pkgs",
                ProbeGroup.INTEGRITY,
                "Root / Hook / 代理包名可见性探测",
                level,
                summary,
                details.toString(),
                "Sift SDK（集成于 Claude / Claude Duet）在 Android 11+ 无需 QUERY_ALL_PACKAGES 权限，只要在 Manifest 中用 <queries> 列出包名即可直接探测 Magisk/Xposed/SuperSU 等 17 个目标包。",
                "若此处扫出 Root 管理器或 Hook 框架，玩机用户可用隐藏应用列表（HMA）隔离目标 App，或使用随机包名隐藏管理器；普通代理 App 可见属常规信息。"
        );
    }

    private ProbeItem checkDebugAndSettings(Context context) {
        String adbEnabled = readGlobal(context, Settings.Global.ADB_ENABLED);
        String adbWifi = readGlobal(context, "adb_wifi_enabled");
        String devSettings = readGlobal(context, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED);
        String globalProxy = readGlobal(context, Settings.Global.HTTP_PROXY);
        String mockLocation = readSecure(context, "mock_location");
        boolean debugger = Debug.isDebuggerConnected();
        boolean waiting = Debug.waitingForDebugger();
        boolean safeMode = context.getPackageManager().isSafeMode();
        String kernelRelease = "";
        try {
            StructUtsname u = Os.uname();
            if (u != null) kernelRelease = u.release + " (" + u.machine + ")";
        } catch (Throwable ignored) {}

        StringBuilder details = new StringBuilder();
        details.append("Settings.Global.adb_enabled (USB 调试): ").append(emptyDash(adbEnabled)).append("\n");
        details.append("Settings.Global.adb_wifi_enabled (无线调试): ").append(emptyDash(adbWifi)).append("\n");
        details.append("Settings.Global.development_settings_enabled (开发者选项): ").append(emptyDash(devSettings)).append("\n");
        details.append("Settings.Global.http_proxy: ").append(emptyDash(globalProxy)).append("\n");
        details.append("Settings.Secure.mock_location: ").append(emptyDash(mockLocation)).append("\n");
        details.append("Debug.isDebuggerConnected / waiting: ").append(debugger).append(" / ").append(waiting).append("\n");
        details.append("PackageManager.isSafeMode: ").append(safeMode).append("\n");
        details.append("Os.uname().release (内核版本): ").append(emptyDash(kernelRelease)).append("\n");

        boolean kernelSuspicious = kernelRelease.toLowerCase(Locale.ROOT).contains("ksu")
                || kernelRelease.toLowerCase(Locale.ROOT).contains("sukisu")
                || kernelRelease.toLowerCase(Locale.ROOT).contains("magisk")
                || kernelRelease.toLowerCase(Locale.ROOT).contains("dirty");

        List<String> hits = new ArrayList<>();
        if ("1".equals(adbEnabled)) hits.add("USB 调试开启");
        if ("1".equals(adbWifi)) hits.add("无线调试开启");
        if ("1".equals(devSettings)) hits.add("开发者选项开启");
        if (debugger || waiting) hits.add("正在被调试器附加");
        if (kernelSuspicious) hits.add("内核版本串含 Root/自定义关键字");

        RiskLevel level;
        if (debugger || waiting || kernelSuspicious) {
            level = RiskLevel.HIGH;
        } else if (!hits.isEmpty()) {
            level = RiskLevel.WARN;
        } else {
            level = RiskLevel.PASS;
        }

        String summary = hits.isEmpty()
                ? "USB/无线调试、开发者选项与内核版本串均干净"
                : String.join("；", hits);

        return ProbeItem.of(
                "int_debug_settings",
                ProbeGroup.INTEGRITY,
                "ADB 调试开关、开发者选项与内核信息",
                level,
                summary,
                details.toString(),
                "Claude 探针通过 Settings.Global/Secure.getString()、Debug.isDebuggerConnected() 和 Os.uname().release 读取调试状态与内核编译指纹，用于识别逆向调试环境与自定义内核。",
                "日常使用如不需要连接电脑调试，可关闭“USB 调试 / 无线调试”；如果仅因开发需要常开，属于中低风险参考项。"
        );
    }

    private ProbeItem checkGetpropAndServices(ProbeContext shared) {
        Map<String, String> props = shared.getProps();
        String propErr = shared.getGetpropError();
        String roDebuggable = shared.getProp("ro.debuggable");
        String roSecure = shared.getProp("ro.secure");
        String roBuildTags = shared.getProp("ro.build.tags");
        String usbState = shared.getProp("sys.usb.state");
        String adbPort = shared.getProp("service.adb.tcp.port");

        List<String> sensitivePropHits = new ArrayList<>();
        String[] sensitiveKeywords = {"magisk", "kernelsu", "sukisu", "lsposed", "xposed", "frida", "clash", "tailscale"};
        for (Map.Entry<String, String> e : props.entrySet()) {
            String combined = (e.getKey() + "=" + e.getValue()).toLowerCase(Locale.ROOT);
            for (String kw : sensitiveKeywords) {
                if (combined.contains(kw)) {
                    sensitivePropHits.add(e.getKey() + " = " + e.getValue());
                    break;
                }
            }
        }

        List<String> services = shared.getServiceLines();
        String serviceErr = shared.getServiceError();

        StringBuilder details = new StringBuilder();
        details.append("getprop 读取条目数: ").append(props.size());
        if (!propErr.isEmpty()) details.append(" (错误: ").append(propErr).append(")");
        details.append("\n");
        details.append("ro.debuggable: ").append(emptyDash(roDebuggable)).append("\n");
        details.append("ro.secure: ").append(emptyDash(roSecure)).append("\n");
        details.append("ro.build.tags: ").append(emptyDash(roBuildTags)).append("\n");
        details.append("sys.usb.state: ").append(emptyDash(usbState)).append("\n");
        details.append("service.adb.tcp.port: ").append(emptyDash(adbPort)).append("\n");
        details.append("getprop 敏感关键字命中数: ").append(sensitivePropHits.size()).append("\n");
        for (int i = 0; i < Math.min(sensitivePropHits.size(), 10); i++) {
            details.append("  ").append(sensitivePropHits.get(i)).append("\n");
        }
        details.append("service list 返回行数: ").append(services.size());
        if (!serviceErr.isEmpty()) details.append(" (提示: ").append(serviceErr).append(")");
        details.append("\n");

        List<String> issues = new ArrayList<>();
        if ("1".equals(roDebuggable)) issues.add("ro.debuggable=1");
        if ("0".equals(roSecure)) issues.add("ro.secure=0");
        if (roBuildTags.contains("test-keys")) issues.add("test-keys 签名");
        if (!sensitivePropHits.isEmpty()) issues.add("敏感属性 " + sensitivePropHits.size() + " 条");
        if (!adbPort.isEmpty() && !"-1".equals(adbPort) && !"0".equals(adbPort)) {
            issues.add("ADB TCP 端口=" + adbPort);
        }

        RiskLevel level;
        if ("1".equals(roDebuggable) || "0".equals(roSecure) || !sensitivePropHits.isEmpty()) {
            level = RiskLevel.HIGH;
        } else if (!issues.isEmpty()) {
            level = RiskLevel.WARN;
        } else {
            level = RiskLevel.PASS;
        }

        String summary = issues.isEmpty()
                ? "getprop 核心安全属性正常（共读取 " + props.size() + " 条，service list " + services.size() + " 行）"
                : String.join("；", issues);

        return ProbeItem.of(
                "int_getprop_services",
                ProbeGroup.INTEGRITY,
                "getprop 安全属性与 Binder service list",
                level,
                summary,
                details.toString(),
                "Claude 静态探针（Lh24/n）直接启动子进程运行 getprop 与 service list，既查 ro.debuggable/ro.secure/test-keys 等构建属性，也会搜索 Magisk/LSPosed/Frida 遗留属性与异常系统服务。",
                "确保系统保持 release-keys、ro.debuggable=0、ro.secure=1，避免在全局属性中暴露敏感框架名。"
        );
    }

    private ProbeItem checkInstallSourceAndModules(Context context) {
        PackageManager pm = context.getPackageManager();
        String pkg = context.getPackageName();
        StringBuilder details = new StringBuilder();
        String installer = "";

        try {
            if (Build.VERSION.SDK_INT >= 30) {
                InstallSourceInfo src = pm.getInstallSourceInfo(pkg);
                installer = src.getInstallingPackageName();
                details.append("本应用 InstallingPackage: ").append(emptyDash(installer)).append("\n");
                details.append("本应用 InitiatingPackage: ").append(emptyDash(src.getInitiatingPackageName())).append("\n");
            } else {
                @SuppressWarnings("deprecation")
                String legacy = pm.getInstallerPackageName(pkg);
                installer = legacy;
                details.append("本应用 InstallerPackage: ").append(emptyDash(installer)).append("\n");
            }
        } catch (Throwable t) {
            details.append("读取安装来源异常: ").append(t.getMessage()).append("\n");
        }

        // Check Claude installation source too (declared in <queries> as com.anthropic.claude)
        try {
            if (isPackageVisible(pm, "com.anthropic.claude")) {
                String claudeInstaller = "";
                if (Build.VERSION.SDK_INT >= 30) {
                    InstallSourceInfo cSrc = pm.getInstallSourceInfo("com.anthropic.claude");
                    claudeInstaller = cSrc.getInstallingPackageName();
                } else {
                    @SuppressWarnings("deprecation")
                    String legacy = pm.getInstallerPackageName("com.anthropic.claude");
                    claudeInstaller = legacy;
                }
                details.append("已安装 Claude 安装来源: ").append(emptyDash(claudeInstaller)).append("\n");
            } else {
                details.append("未检测到本机安装 com.anthropic.claude\n");
            }
        } catch (Throwable ignored) {}

        try {
            String sigHash = getSelfSigningSha256(pm, pkg);
            details.append("本应用签名 SHA-256 前缀: ").append(sigHash).append("\n");
        } catch (Throwable ignored) {}

        try {
            FeatureInfo[] features = pm.getSystemAvailableFeatures();
            String[] libs = pm.getSystemSharedLibraryNames();
            details.append("系统特性 (SystemAvailableFeatures) 数量: ").append(features == null ? 0 : features.length).append("\n");
            details.append("系统共享库 (SystemSharedLibraryNames) 数量: ").append(libs == null ? 0 : libs.length).append("\n");
            if (Build.VERSION.SDK_INT >= 29) {
                List<ModuleInfo> mods = pm.getInstalledModules(0);
                details.append("系统 APEX 模块 (InstalledModules) 数量: ").append(mods.size()).append("\n");
            }
        } catch (Throwable ignored) {}

        return ProbeItem.of(
                "int_install_source",
                ProbeGroup.INTEGRITY,
                "应用安装来源、签名与系统特性画像",
                RiskLevel.INFO,
                "本应用安装源: " + emptyDash(installer),
                details.toString(),
                "Claude 探针会通过 PackageManager.getInstallSourceInfo() 与 SigningInfo 核验自身是否来自 Google Play 官方商店（com.android.vending）及签名是否被重打包，同时采集系统特性与 APEX 模块数量做设备画像。",
                "正式使用 Claude 时，建议始终通过 Google Play 商店安装与更新，避免使用第三方魔改或重打包 APK。"
        );
    }

    private static boolean isPackageVisible(PackageManager pm, String pkg) {
        try {
            pm.getPackageInfo(pkg, 0);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String getSelfSigningSha256(PackageManager pm, String pkg) throws Exception {
        Signature[] sigs = null;
        if (Build.VERSION.SDK_INT >= 28) {
            PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
            SigningInfo si = pi.signingInfo;
            if (si != null) {
                sigs = si.hasMultipleSigners() ? si.getApkContentsSigners() : si.getSigningCertificateHistory();
            }
        } else {
            @SuppressWarnings("deprecation")
            PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
            sigs = pi.signatures;
        }
        if (sigs == null || sigs.length == 0) return "(无)";
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(sigs[0].toByteArray());
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(8, digest.length); i++) {
            if (i > 0) sb.append(':');
            sb.append(String.format(Locale.US, "%02X", digest[i] & 0xFF));
        }
        return sb.append("...").toString();
    }

    private static String readGlobal(Context ctx, String key) {
        try { return Settings.Global.getString(ctx.getContentResolver(), key); } catch (Throwable t) { return ""; }
    }

    private static String readSecure(Context ctx, String key) {
        try { return Settings.Secure.getString(ctx.getContentResolver(), key); } catch (Throwable t) { return ""; }
    }

    private static String emptyDash(String s) {
        return (s == null || s.trim().isEmpty()) ? "(空)" : s.trim();
    }
}
