package com.th1056.claudeenvcheck.probe;

import android.content.Context;
import android.os.Build;
import android.os.LocaleList;
import android.os.SystemClock;
import android.telephony.TelephonyManager;
import android.telephony.euicc.EuiccManager;
import android.text.format.DateFormat;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;
import android.view.inputmethod.InputMethodSubtype;
import android.view.textservice.TextServicesManager;
import com.th1056.claudeenvcheck.core.ProbeClassifier;
import com.th1056.claudeenvcheck.core.ProbeGroup;
import com.th1056.claudeenvcheck.core.ProbeItem;
import com.th1056.claudeenvcheck.core.RiskLevel;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Probes SIM/Carrier/eSIM, Korea exemption gate, Locale/Timezone/Clock, IME list,
 * and cross-source consistency between Java APIs and getprop.
 */
public final class RegionCarrierProbe implements EnvProbe {

    @Override
    public List<ProbeItem> run(Context context, ProbeContext shared) {
        List<ProbeItem> items = new ArrayList<>();
        TelephonyManager tm = (TelephonyManager) context.getSystemService(Context.TELEPHONY_SERVICE);

        String simIso = safeCall(() -> tm == null ? "" : tm.getSimCountryIso());
        String netIso = safeCall(() -> tm == null ? "" : tm.getNetworkCountryIso());
        String simOp = safeCall(() -> tm == null ? "" : tm.getSimOperator());
        String netOp = safeCall(() -> tm == null ? "" : tm.getNetworkOperator());
        String simOpName = safeCall(() -> tm == null ? "" : tm.getSimOperatorName());
        String netOpName = safeCall(() -> tm == null ? "" : tm.getNetworkOperatorName());

        shared.simCountryIso = ProbeClassifier.normalizeIso(simIso);
        shared.networkCountryIso = ProbeClassifier.normalizeIso(netIso);
        shared.simOperator = ProbeClassifier.safeTrim(simOp);
        shared.networkOperator = ProbeClassifier.safeTrim(netOp);

        items.add(buildCarrierItem(context, tm, simIso, netIso, simOp, netOp, simOpName, netOpName));
        items.add(buildKoreaGateItem(netIso, netOp));
        items.add(buildLocaleTimezoneItem(context, shared));
        items.add(buildImeItem(context));
        items.add(buildCrossSourceConsistencyItem(shared));

        return items;
    }

    private ProbeItem buildCarrierItem(
            Context context, TelephonyManager tm,
            String simIso, String netIso, String simOp, String netOp,
            String simOpName, String netOpName) {
        StringBuilder details = new StringBuilder();
        details.append("SimCountryIso: ").append(emptyDash(simIso)).append("\n");
        details.append("NetworkCountryIso: ").append(emptyDash(netIso)).append("\n");
        details.append("SimOperator (MCC+MNC): ").append(emptyDash(simOp)).append("\n");
        details.append("NetworkOperator (MCC+MNC): ").append(emptyDash(netOp)).append("\n");
        details.append("SimOperatorName: ").append(emptyDash(simOpName)).append("\n");
        details.append("NetworkOperatorName: ").append(emptyDash(netOpName)).append("\n");

        if (tm != null) {
            if (Build.VERSION.SDK_INT >= 28) {
                details.append("SimCarrierId: ").append(safeCall(() -> String.valueOf(tm.getSimCarrierId()))).append("\n");
                details.append("SimCarrierIdName: ").append(safeCall(() -> String.valueOf(tm.getSimCarrierIdName()))).append("\n");
            }
            if (Build.VERSION.SDK_INT >= 29) {
                details.append("SimSpecificCarrierId: ").append(safeCall(() -> String.valueOf(tm.getSimSpecificCarrierId()))).append("\n");
                details.append("TypeAllocationCode (TAC): ").append(emptyDash(safeCall(tm::getTypeAllocationCode))).append("\n");
            }
            details.append("hasIccCard: ").append(safeCall(() -> String.valueOf(tm.hasIccCard()))).append("\n");
            details.append("SimState: ").append(safeCall(() -> simStateName(tm.getSimState()))).append("\n");
            details.append("isNetworkRoaming: ").append(safeCall(() -> String.valueOf(tm.isNetworkRoaming()))).append("\n");
            if (Build.VERSION.SDK_INT >= 29) {
                details.append("isDataRoamingEnabled: ").append(safeCall(() -> String.valueOf(tm.isDataRoamingEnabled()))).append("\n");
            }
            details.append("PhoneCount: ").append(safeCall(() -> String.valueOf(tm.getPhoneCount()))).append("\n");
            if (Build.VERSION.SDK_INT >= 30) {
                details.append("ActiveModemCount / Supported: ")
                        .append(safeCall(() -> tm.getActiveModemCount() + " / " + tm.getSupportedModemCount())).append("\n");
            }
            details.append("MmsUserAgent: ").append(emptyDash(safeCall(tm::getMmsUserAgent))).append("\n");
        }

        if (Build.VERSION.SDK_INT >= 28) {
            try {
                EuiccManager em = (EuiccManager) context.getSystemService(Context.EUICC_SERVICE);
                details.append("eSIM (EuiccManager.isEnabled): ").append(em != null && em.isEnabled()).append("\n");
            } catch (Throwable ignored) {}
        }
        details.append("RadioVersion (基带): ").append(emptyDash(Build.getRadioVersion())).append("\n");

        boolean cnCarrier = ProbeClassifier.isChinaCarrier(simIso, netIso, simOp, netOp, simOpName + " " + netOpName);
        boolean unsupported = ProbeClassifier.isUnsupportedClaudeCountry(simIso)
                || ProbeClassifier.isUnsupportedClaudeCountry(netIso);

        RiskLevel level;
        String summary;
        if (cnCarrier || unsupported) {
            level = RiskLevel.HIGH;
            summary = "检测到受限地区运营商信号（SIM=" + emptyDash(simIso) + "/" + emptyDash(simOp)
                    + ", Net=" + emptyDash(netIso) + "/" + emptyDash(netOp) + "）";
        } else if (simIso.isEmpty() && netIso.isEmpty()) {
            level = RiskLevel.INFO;
            summary = "无 SIM 卡或当前处于飞行模式 / 仅 Wi-Fi 设备";
        } else {
            level = RiskLevel.PASS;
            summary = "运营商归属为支持地区（SIM=" + emptyDash(simIso) + "/" + emptyDash(simOpName)
                    + ", Net=" + emptyDash(netIso) + "/" + emptyDash(netOpName) + "）";
        }

        return ProbeItem.of(
                "reg_sim_carrier",
                ProbeGroup.REGION,
                "SIM 卡、运营商、基带与 eSIM",
                level,
                summary,
                details.toString(),
                "Claude 冷启动、Sift SDK 与核心探针 VM 都会无需权限直接调用 TelephonyManager 读取 SIM 国家码、驻网国家码和 MCC+MNC（如中国大陆 460xx）以及 eSIM 支持度，并与出口 IP 做地域交叉验证。",
                "若长期在海外代理环境下使用却插着受限地区 SIM 卡，此处会显示明确地区信号；无卡 Wi-Fi 设备（如平板）通常为空值。"
        );
    }

    private ProbeItem buildKoreaGateItem(String netIso, String netOp) {
        boolean matched = ProbeClassifier.matchesKoreaExemptionGate(netIso, netOp);
        String details = "判定公式（实锤自 Claude v1.261218.19 Lh32/b;）:\n"
                + "  getNetworkCountryIso().equalsIgnoreCase(\"kr\") || getNetworkOperator().startsWith(\"450\")\n"
                + "当前实测值:\n"
                + "  NetworkCountryIso = " + emptyDash(netIso) + "\n"
                + "  NetworkOperator   = " + emptyDash(netOp) + "\n"
                + "命中结果: " + (matched ? "true（命中韩国免检门控）" : "false（未命中，会正常执行核心探针 VM）");

        return ProbeItem.of(
                "reg_kr_gate",
                ProbeGroup.REGION,
                "韩国合规免检门控判定 (v1.261218.19)",
                RiskLevel.INFO,
                matched ? "已命中韩国合规门控（kr / 450*）" : "未命中韩国门控（注册/登录/购买时将触发核心探针 VM）",
                details,
                "逆向证实 Claude Android 在触发 device_check_token 核心探针前，会先检查当前驻网国家是否为韩国（kr）或 MCC=450（推测用于韩国 PIPA 隐私合规豁免）；命中时直接跳过整套加密 VM 采集。",
                "本项仅作事实展示：普通用户所在地区非韩国时显示未命中属正常状态。"
        );
    }

    private ProbeItem buildLocaleTimezoneItem(Context context, ProbeContext shared) {
        LocaleList locales = LocaleList.getDefault();
        String primaryLoc = locales.size() > 0 ? locales.get(0).toLanguageTag() : Locale.getDefault().toLanguageTag();
        StringBuilder locList = new StringBuilder();
        for (int i = 0; i < locales.size(); i++) {
            if (i > 0) locList.append(", ");
            locList.append(locales.get(i).toLanguageTag());
        }
        TimeZone tz = TimeZone.getDefault();
        String tzId = tz.getID();
        boolean is24h = DateFormat.is24HourFormat(context);
        long uptimeMin = SystemClock.uptimeMillis() / 60000L;
        long elapsedMin = SystemClock.elapsedRealtime() / 60000L;

        shared.primaryLocale = primaryLoc;
        shared.timezoneId = tzId;

        String spellStatus = "未知";
        try {
            TextServicesManager tsm = (TextServicesManager) context.getSystemService(Context.TEXT_SERVICES_MANAGER_SERVICE);
            if (tsm != null && Build.VERSION.SDK_INT >= 31) {
                Method m = TextServicesManager.class.getMethod("isSpellCheckerEnabled");
                spellStatus = String.valueOf(m.invoke(tsm));
            }
        } catch (Throwable ignored) {}

        StringBuilder details = new StringBuilder();
        details.append("主语言 (Locale): ").append(primaryLoc).append("\n");
        details.append("完整语言列表 (LocaleList): ").append(locList).append("\n");
        details.append("系统时区 (TimeZone): ").append(tzId)
                .append(" (UTC").append(formatOffset(tz.getOffset(System.currentTimeMillis()))).append(")\n");
        details.append("24 小时制: ").append(is24h).append("\n");
        details.append("拼写检查启用: ").append(spellStatus).append("\n");
        details.append("系统开机时长 (elapsedRealtime): ").append(elapsedMin).append(" 分钟 (活跃 ").append(uptimeMin).append(" 分钟)\n");

        boolean cnTz = ProbeClassifier.isChinaRegionTimezone(tzId);
        boolean cnLoc = primaryLoc.toLowerCase(Locale.ROOT).contains("-cn")
                || primaryLoc.toLowerCase(Locale.ROOT).startsWith("zh-hans");

        RiskLevel level;
        String summary;
        if (cnTz) {
            level = RiskLevel.WARN;
            summary = "时区为 " + tzId + "，语言为 " + primaryLoc;
        } else if (cnLoc) {
            level = RiskLevel.INFO;
            summary = "时区 " + tzId + "（非大陆/港澳），语言为 " + primaryLoc;
        } else {
            level = RiskLevel.PASS;
            summary = "时区 " + tzId + "，语言 " + primaryLoc;
        }

        return ProbeItem.of(
                "reg_locale_tz_clock",
                ProbeGroup.REGION,
                "系统语言、时区与运行时长",
                level,
                summary,
                details.toString(),
                "Claude 探针会读取 LocaleList、TimeZone.getDefault().getID()、24 小时制以及开机运行时长（elapsedRealtime），用于与代理出口国家比对，以及识别刚重启刷机的云手机。",
                "若代理长期使用新加坡/马来西亚（同为 UTC+8），将系统时区设为 Asia/Singapore 或 Asia/Kuala_Lumpur 既不影响日常看时间，又能与出口节点保持一致。"
        );
    }

    private ProbeItem buildImeItem(Context context) {
        InputMethodManager imm = (InputMethodManager) context.getSystemService(Context.INPUT_METHOD_SERVICE);
        StringBuilder details = new StringBuilder();
        List<String> cnImes = new ArrayList<>();
        int totalImes = 0;

        try {
            if (imm != null) {
                List<InputMethodInfo> list = imm.getEnabledInputMethodList();
                totalImes = list.size();
                for (InputMethodInfo info : list) {
                    String id = info.getId();
                    CharSequence label = info.loadLabel(context.getPackageManager());
                    String labelStr = label == null ? "" : label.toString();
                    boolean isCn = ProbeClassifier.isChineseIme(id + " " + labelStr);
                    if (isCn) cnImes.add(labelStr.isEmpty() ? id : (labelStr + " (" + info.getPackageName() + ")"));

                    List<InputMethodSubtype> subs = imm.getEnabledInputMethodSubtypeList(info, true);
                    details.append(isCn ? "[国产/中文输入法] " : "[常规] ")
                            .append(labelStr).append(" | ").append(id)
                            .append(" (subtypes=").append(subs.size()).append(")\n");
                }
            }
        } catch (Throwable t) {
            details.append("读取输入法列表异常: ").append(t.getMessage()).append("\n");
        }

        RiskLevel level = cnImes.isEmpty() ? RiskLevel.PASS : RiskLevel.WARN;
        String summary = cnImes.isEmpty()
                ? "共启用 " + totalImes + " 个输入法，未见明显国产定制输入法"
                : "共 " + totalImes + " 个输入法，含 " + cnImes.size() + " 个国产/中文输入法";

        return ProbeItem.of(
                "reg_ime_list",
                ProbeGroup.REGION,
                "已启用输入法暴露检测",
                level,
                summary,
                details.toString(),
                "Claude 探针会调用 InputMethodManager.getEnabledInputMethodList() 与 SubtypeList。搜狗、百度、讯飞、微信输入法、小企鹅、MIUI 定制版等包名具有较强中文地区用户画像特征。",
                "如希望减少地区指纹暴露，可在系统输入法设置中仅保留 Gboard 等国际通用输入法并关闭多余输入法（注意 Gboard 本身支持中文拼音）。"
        );
    }

    private ProbeItem buildCrossSourceConsistencyItem(ProbeContext shared) {
        String propSimIso = ProbeClassifier.normalizeIso(shared.getProp("gsm.sim.operator.iso-country"));
        String propNetIso = ProbeClassifier.normalizeIso(shared.getProp("gsm.operator.iso-country"));
        String propSimOp = ProbeClassifier.safeTrim(shared.getProp("gsm.sim.operator.numeric"));
        String propNetOp = ProbeClassifier.safeTrim(shared.getProp("gsm.operator.numeric"));
        String miuiRegion = ProbeClassifier.safeTrim(shared.getProp("ro.miui.region"));
        String miuiBuildRegion = ProbeClassifier.safeTrim(shared.getProp("ro.miui.build.region"));
        String vendorMiuiRegion = ProbeClassifier.safeTrim(shared.getProp("ro.vendor.miui.region"));
        String bootCountry = ProbeClassifier.safeTrim(shared.getProp("ro.boot.ptcountrycode"));
        String propLocale = ProbeClassifier.safeTrim(shared.getProp("persist.sys.locale"));
        if (propLocale.isEmpty()) propLocale = ProbeClassifier.safeTrim(shared.getProp("ro.product.locale"));

        List<String> mismatches = new ArrayList<>();
        if (!shared.simCountryIso.isEmpty() && !propSimIso.isEmpty()
                && !shared.simCountryIso.equalsIgnoreCase(propSimIso)) {
            mismatches.add("SIM 国家不一致: Java=" + shared.simCountryIso + " vs getprop=" + propSimIso);
        }
        if (!shared.networkCountryIso.isEmpty() && !propNetIso.isEmpty()
                && !shared.networkCountryIso.equalsIgnoreCase(propNetIso)) {
            mismatches.add("驻网国家不一致: Java=" + shared.networkCountryIso + " vs getprop=" + propNetIso);
        }
        if ("CN".equalsIgnoreCase(miuiRegion) || "CN".equalsIgnoreCase(miuiBuildRegion)
                || "CN".equalsIgnoreCase(vendorMiuiRegion) || "CN".equalsIgnoreCase(bootCountry)) {
            mismatches.add("系统区域属性暴露国行标记 (CN)");
        }

        StringBuilder details = new StringBuilder();
        details.append("Java SimCountryIso: ").append(emptyDash(shared.simCountryIso))
                .append(" | getprop gsm.sim.operator.iso-country: ").append(emptyDash(propSimIso)).append("\n");
        details.append("Java NetworkCountryIso: ").append(emptyDash(shared.networkCountryIso))
                .append(" | getprop gsm.operator.iso-country: ").append(emptyDash(propNetIso)).append("\n");
        details.append("getprop gsm.sim.operator.numeric: ").append(emptyDash(propSimOp)).append("\n");
        details.append("getprop gsm.operator.numeric: ").append(emptyDash(propNetOp)).append("\n");
        details.append("getprop ro.miui.region / build / vendor: ")
                .append(emptyDash(miuiRegion)).append(" / ")
                .append(emptyDash(miuiBuildRegion)).append(" / ")
                .append(emptyDash(vendorMiuiRegion)).append("\n");
        details.append("getprop ro.boot.ptcountrycode: ").append(emptyDash(bootCountry)).append("\n");
        details.append("Java 主语言: ").append(emptyDash(shared.primaryLocale))
                .append(" | getprop locale: ").append(emptyDash(propLocale)).append("\n");
        if (!mismatches.isEmpty()) {
            details.append("\n发现差异/敏感项:\n");
            for (String m : mismatches) {
                details.append("  - ").append(m).append("\n");
            }
        }

        RiskLevel level;
        String summary;
        if (mismatches.isEmpty()) {
            level = RiskLevel.PASS;
            summary = "Java API 与 getprop 区域/运营商属性保持一致，未见 CN 区域属性";
        } else if (mismatches.size() == 1 && mismatches.get(0).contains("国行标记")) {
            level = RiskLevel.WARN;
            summary = "Java 与 getprop 运营商一致，但系统区域属性含 CN 标记";
        } else {
            level = RiskLevel.HIGH;
            summary = "发现 " + mismatches.size() + " 处跨源不一致或国行区域属性暴露";
        }

        return ProbeItem.of(
                "reg_cross_consistency",
                ProbeGroup.REGION,
                "Java API vs getprop 跨源一致性比对",
                level,
                summary,
                details.toString(),
                "Claude 同时读取 Java TelephonyManager 和子进程 getprop 全量输出。若仅用模块伪装了 Java 层运营商却未同步清洗 getprop，两层矛盾会成为极高风险的“伪装穿帮”信号。",
                "若你是玩机用户并使用了改机/伪装模块，请务必确保 Java API 与 getprop 输出逻辑一致；普通国行设备显示 ro.miui.region=CN 属固件固有属性。"
        );
    }

    private interface StringSupplier {
        String get() throws Throwable;
    }

    private static String safeCall(StringSupplier s) {
        try {
            String r = s.get();
            return r == null ? "" : r;
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String emptyDash(String s) {
        return (s == null || s.trim().isEmpty()) ? "(空)" : s.trim();
    }

    private static String formatOffset(int offsetMs) {
        int totalMin = offsetMs / 60000;
        String sign = totalMin >= 0 ? "+" : "-";
        int absMin = Math.abs(totalMin);
        int h = absMin / 60;
        int m = absMin % 60;
        return m == 0 ? (sign + h) : String.format(Locale.US, "%s%d:%02d", sign, h, m);
    }

    private static String simStateName(int state) {
        switch (state) {
            case TelephonyManager.SIM_STATE_ABSENT: return "ABSENT (无卡)";
            case TelephonyManager.SIM_STATE_READY: return "READY (就绪)";
            case TelephonyManager.SIM_STATE_NOT_READY: return "NOT_READY";
            case TelephonyManager.SIM_STATE_PIN_REQUIRED: return "PIN_REQUIRED";
            case TelephonyManager.SIM_STATE_PUK_REQUIRED: return "PUK_REQUIRED";
            default: return "STATE_" + state;
        }
    }
}
