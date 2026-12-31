package com.th1056.claude100.core;

import java.util.Locale;

/**
 * Pure Java configuration model shared by the Compose UI, LSPosed XSharedPreferences bridge,
 * and hook layer. Zero Android dependencies so it can be unit-tested directly on the JVM.
 */
public final class ShieldConfig {

    public static final String MODULE_PACKAGE = "com.th1056.claude100";
    public static final String PREFS_NAME = "claude100_shield_prefs";

    public static final String PKG_CLAUDE = "com.anthropic.claude";
    public static final String PKG_CLAUDE_DUET = "com.anthropic.aibo";

    // Preference keys
    public static final String KEY_MASTER_ENABLED = "master_enabled";
    public static final String KEY_PRESET = "region_preset";
    public static final String KEY_CUSTOM_ISO = "custom_country_iso";
    public static final String KEY_CUSTOM_OP_NUM = "custom_operator_numeric";
    public static final String KEY_CUSTOM_OP_NAME = "custom_operator_name";
    public static final String KEY_LOCALE_OVERRIDE = "locale_override";
    public static final String KEY_KR_ROAMING_GATE = "kr_roaming_gate";
    public static final String KEY_MASK_VPN_DNS = "mask_vpn_dns";
    public static final String KEY_SANITIZE_LOCAL_IPS = "sanitize_local_ips";
    public static final String KEY_BLOCK_LOOPBACK = "block_loopback";
    public static final String KEY_MASK_WIFI_WAPI = "mask_wifi_wapi";
    public static final String KEY_SPOOF_TELEPHONY = "spoof_telephony";
    public static final String KEY_MASK_DEBUG = "mask_debug";
    public static final String KEY_FILTER_IME = "filter_ime";
    public static final String KEY_HIDE_ROOT = "hide_root";
    public static final String KEY_APPLY_TO_SELF = "apply_to_self";

    // Korea compliance roaming profile (official network country kr / MCC 450 gate)
    public static final String KR_NET_COUNTRY_ISO = "kr";
    public static final String KR_NET_OPERATOR_NUMERIC = "45005";
    public static final String KR_NET_OPERATOR_NAME = "SKTelecom";

    public enum RegionPreset {
        MY("MY", "马来西亚", "my", "50212", "Maxis", "en-MY"),
        US("US", "美国", "us", "310260", "T-Mobile", "en-US"),
        SG("SG", "新加坡", "sg", "52501", "Singtel", "en-SG"),
        JP("JP", "日本", "jp", "44010", "NTT DOCOMO", "ja-JP"),
        GB("GB", "英国", "gb", "23415", "Vodafone UK", "en-GB"),
        CUSTOM("CUSTOM", "自定义", "us", "310260", "T-Mobile", "en-US");

        public final String id;
        public final String label;
        public final String countryIso;
        public final String operatorNumeric;
        public final String operatorName;
        public final String defaultLocale;

        RegionPreset(String id, String label, String countryIso, String operatorNumeric,
                     String operatorName, String defaultLocale) {
            this.id = id;
            this.label = label;
            this.countryIso = countryIso;
            this.operatorNumeric = operatorNumeric;
            this.operatorName = operatorName;
            this.defaultLocale = defaultLocale;
        }

        public static RegionPreset fromId(String id) {
            if (id == null) {
                return MY;
            }
            for (RegionPreset p : values()) {
                if (p.id.equalsIgnoreCase(id.trim())) {
                    return p;
                }
            }
            return MY;
        }
    }

    public final boolean masterEnabled;
    public final RegionPreset preset;
    public final String customCountryIso;
    public final String customOperatorNumeric;
    public final String customOperatorName;
    public final String localeOverride; // empty = follow preset default
    public final boolean krRoamingGate;
    public final boolean maskVpnAndDns;
    public final boolean sanitizeLocalIps;
    public final boolean blockLoopbackScan;
    public final boolean maskWifiWapi;
    public final boolean spoofTelephony;
    public final boolean maskDebugSettings;
    public final boolean filterImeList;
    public final boolean hideRootArtifacts;
    public final boolean applyToSelf;

    public ShieldConfig(
            boolean masterEnabled,
            RegionPreset preset,
            String customCountryIso,
            String customOperatorNumeric,
            String customOperatorName,
            String localeOverride,
            boolean krRoamingGate,
            boolean maskVpnAndDns,
            boolean sanitizeLocalIps,
            boolean blockLoopbackScan,
            boolean maskWifiWapi,
            boolean spoofTelephony,
            boolean maskDebugSettings,
            boolean filterImeList,
            boolean hideRootArtifacts,
            boolean applyToSelf) {
        this.masterEnabled = masterEnabled;
        this.preset = preset != null ? preset : RegionPreset.MY;
        this.customCountryIso = normalizeIso(customCountryIso, this.preset.countryIso);
        this.customOperatorNumeric = normalizeNumeric(customOperatorNumeric, this.preset.operatorNumeric);
        this.customOperatorName = normalizeText(customOperatorName, this.preset.operatorName);
        this.localeOverride = normalizeLocale(localeOverride);
        this.krRoamingGate = krRoamingGate;
        this.maskVpnAndDns = maskVpnAndDns;
        this.sanitizeLocalIps = sanitizeLocalIps;
        this.blockLoopbackScan = blockLoopbackScan;
        this.maskWifiWapi = maskWifiWapi;
        this.spoofTelephony = spoofTelephony;
        this.maskDebugSettings = maskDebugSettings;
        this.filterImeList = filterImeList;
        this.hideRootArtifacts = hideRootArtifacts;
        this.applyToSelf = applyToSelf;
    }

    public static ShieldConfig defaults() {
        return new ShieldConfig(
                true,
                RegionPreset.MY,
                RegionPreset.MY.countryIso,
                RegionPreset.MY.operatorNumeric,
                RegionPreset.MY.operatorName,
                "",
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                false
        );
    }

    public String effectiveCountryIso() {
        return preset == RegionPreset.CUSTOM ? customCountryIso : preset.countryIso;
    }

    public String effectiveCountryUpper() {
        return effectiveCountryIso().toUpperCase(Locale.ROOT);
    }

    public String effectiveOperatorNumeric() {
        return preset == RegionPreset.CUSTOM ? customOperatorNumeric : preset.operatorNumeric;
    }

    public String effectiveOperatorName() {
        return preset == RegionPreset.CUSTOM ? customOperatorName : preset.operatorName;
    }

    public String effectiveLocale() {
        if (localeOverride != null && !localeOverride.isEmpty()) {
            return localeOverride;
        }
        return preset.defaultLocale;
    }

    public boolean shouldApplyKrRoamingGate(String packageName) {
        if (!krRoamingGate || !spoofTelephony) {
            return false;
        }
        return PKG_CLAUDE.equals(packageName) || MODULE_PACKAGE.equals(packageName);
    }

    public String effectiveNetCountryIso(boolean krGate) {
        return krGate ? KR_NET_COUNTRY_ISO : effectiveCountryIso();
    }

    public String effectiveNetOperatorNumeric(boolean krGate) {
        return krGate ? KR_NET_OPERATOR_NUMERIC : effectiveOperatorNumeric();
    }

    public String effectiveNetOperatorName(boolean krGate) {
        return krGate ? KR_NET_OPERATOR_NAME : effectiveOperatorName();
    }

    public int enabledDimensionCount() {
        int n = 0;
        if (maskVpnAndDns) n++;
        if (sanitizeLocalIps) n++;
        if (blockLoopbackScan) n++;
        if (maskWifiWapi) n++;
        if (spoofTelephony) n++;
        if (maskDebugSettings) n++;
        if (filterImeList) n++;
        if (hideRootArtifacts) n++;
        return n;
    }

    public String profileSummary(boolean krGate) {
        String base = effectiveCountryUpper() + "/" + effectiveOperatorName()
                + "(" + effectiveOperatorNumeric() + ")";
        if (krGate) {
            return base + "+KR/" + KR_NET_OPERATOR_NAME + "(" + KR_NET_OPERATOR_NUMERIC + ",roaming)";
        }
        return base;
    }

    public static String normalizeIso(String raw, String fallback) {
        if (raw == null) {
            return fallback;
        }
        String s = raw.trim().toLowerCase(Locale.ROOT);
        if (s.length() == 2 && Character.isLetter(s.charAt(0)) && Character.isLetter(s.charAt(1))) {
            return s;
        }
        return fallback;
    }

    public static String normalizeNumeric(String raw, String fallback) {
        if (raw == null) {
            return fallback;
        }
        StringBuilder digits = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c >= '0' && c <= '9') {
                digits.append(c);
            }
        }
        if (digits.length() == 5 || digits.length() == 6) {
            return digits.toString();
        }
        return fallback;
    }

    public static String normalizeText(String raw, String fallback) {
        if (raw == null) {
            return fallback;
        }
        String s = raw.trim();
        return s.isEmpty() ? fallback : s;
    }

    public static String normalizeLocale(String raw) {
        if (raw == null) {
            return "";
        }
        String s = raw.trim().replace('_', '-');
        if (s.isEmpty() || s.length() > 16) {
            return "";
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '-') {
                return "";
            }
        }
        return s;
    }
}
