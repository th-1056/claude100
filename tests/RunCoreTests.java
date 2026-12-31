import com.th1056.claude100.core.KeyAttestationEvaluator;
import com.th1056.claude100.core.KeyAttestationParser;
import com.th1056.claude100.core.ProbeClassifier;
import com.th1056.claude100.core.ProbeGroup;
import com.th1056.claude100.core.ProbeItem;
import com.th1056.claude100.core.ReportExporter;
import com.th1056.claude100.core.RiskLevel;
import com.th1056.claude100.core.ShieldConfig;
import com.th1056.claude100.core.ShieldSanitizer;
import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.List;

public class RunCoreTests {

    private static int passed = 0;

    private static void assertTrue(String name, boolean cond) {
        if (!cond) {
            throw new AssertionError("FAILED: " + name);
        }
        passed++;
    }

    private static void assertEquals(String name, Object expected, Object actual) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("FAILED: " + name + " | expected=" + expected + ", actual=" + actual);
        }
        passed++;
    }

    // Minimal DER builder helpers for KeyAttestationParser synthetic tests
    private static byte[] derTlv(byte[] tagBytes, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tagBytes, 0, tagBytes.length);
        int len = content.length;
        if (len < 128) {
            out.write(len);
        } else if (len < 256) {
            out.write(0x81);
            out.write(len);
        } else {
            out.write(0x82);
            out.write((len >> 8) & 0xFF);
            out.write(len & 0xFF);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    private static byte[] derInt(int val) {
        if (val >= 0 && val < 128) {
            return derTlv(new byte[]{0x02}, new byte[]{(byte) val});
        }
        if (val < 32768) {
            return derTlv(new byte[]{0x02}, new byte[]{(byte) ((val >> 8) & 0xFF), (byte) (val & 0xFF)});
        }
        return derTlv(new byte[]{0x02}, new byte[]{
                (byte) ((val >> 24) & 0xFF),
                (byte) ((val >> 16) & 0xFF),
                (byte) ((val >> 8) & 0xFF),
                (byte) (val & 0xFF)
        });
    }

    private static byte[] derEnum(int val) {
        return derTlv(new byte[]{0x0A}, new byte[]{(byte) val});
    }

    private static byte[] derBool(boolean val) {
        return derTlv(new byte[]{0x01}, new byte[]{(byte) (val ? 0xFF : 0x00)});
    }

    private static byte[] derOctet(byte[] data) {
        return derTlv(new byte[]{0x04}, data);
    }

    private static byte[] derSeq(byte[]... items) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] item : items) out.write(item, 0, item.length);
        return derTlv(new byte[]{0x30}, out.toByteArray());
    }

    private static byte[] derExplicitHighTag(int tagNum, byte[] inner) {
        ByteArrayOutputStream tag = new ByteArrayOutputStream();
        tag.write(0xBF); // context-specific constructed high-tag-number
        if (tagNum < 128) {
            tag.write(tagNum);
        } else {
            tag.write(0x80 | ((tagNum >> 7) & 0x7F));
            tag.write(tagNum & 0x7F);
        }
        return derTlv(tag.toByteArray(), inner);
    }

    private static byte[] buildSyntheticAttestationExtension(
            int attVer, int attLevel, boolean deviceLocked, int bootState, int osPatch) {
        byte[] rot = derSeq(
                derOctet(new byte[32]),
                derBool(deviceLocked),
                derEnum(bootState),
                derOctet(new byte[32])
        );
        byte[] teeList = derSeq(
                derExplicitHighTag(704, rot),
                derExplicitHighTag(706, derInt(osPatch))
        );
        byte[] swList = derSeq();
        byte[] keyDesc = derSeq(
                derInt(attVer),
                derEnum(attLevel),
                derInt(attVer),
                derEnum(attLevel),
                derOctet(new byte[]{1, 2, 3, 4}),
                derOctet(new byte[0]),
                swList,
                teeList
        );
        // Wrap in outer OCTET STRING just like X509Certificate.getExtensionValue()
        return derOctet(keyDesc);
    }

    public static void main(String[] args) {
        // 1. IP & DNS classification tests
        assertEquals("Fake-IP detection", ProbeClassifier.IpCategory.FAKE_IP,
                ProbeClassifier.classifyIpAddress("198.18.0.1/16"));
        assertEquals("Tailscale CGNAT detection", ProbeClassifier.IpCategory.TAILSCALE_CGNAT,
                ProbeClassifier.classifyIpAddress("100.64.12.34"));
        assertEquals("Global IPv6 detection", ProbeClassifier.IpCategory.GLOBAL_IPV6,
                ProbeClassifier.classifyIpAddress("240e:3b7:1234::1"));
        assertEquals("CN IPv4 DNS detection", ProbeClassifier.DnsCategory.CHINA_DNS,
                ProbeClassifier.classifyDnsAddress("114.114.114.114"));
        assertEquals("CN IPv6 DNS detection", ProbeClassifier.DnsCategory.CHINA_DNS,
                ProbeClassifier.classifyDnsAddress("240e:1f:1::1"));
        assertEquals("Overseas DNS detection", ProbeClassifier.DnsCategory.OVERSEAS_PUBLIC_DNS,
                ProbeClassifier.classifyDnsAddress("1.1.1.1"));

        // 2. VPN interface, carrier, Korea gate, IME, timezone tests
        assertTrue("tun0 is VPN iface", ProbeClassifier.isVpnInterfaceName("tun0"));
        assertTrue("tailscale0 is VPN iface", ProbeClassifier.isVpnInterfaceName("tailscale0"));
        assertTrue("wlan0 is NOT VPN iface", !ProbeClassifier.isVpnInterfaceName("wlan0"));

        assertTrue("KR ISO matches gate", ProbeClassifier.matchesKoreaExemptionGate("kr", "50212"));
        assertTrue("KR MCC 450 matches gate", ProbeClassifier.matchesKoreaExemptionGate("", "45005"));
        assertTrue("MY does not match KR gate", !ProbeClassifier.matchesKoreaExemptionGate("my", "50212"));

        assertTrue("CN carrier detected", ProbeClassifier.isChinaCarrier("cn", "cn", "46000", "46000", "中国移动"));
        assertTrue("MY carrier clean", !ProbeClassifier.isChinaCarrier("my", "my", "50212", "50212", "Maxis"));
        assertTrue("MY Maxis + KR SKTelecom is NOT China carrier",
                !ProbeClassifier.isChinaCarrier("my", "kr", "50212", "45005", "Maxis SKTelecom"));
        assertTrue("China Telecom English name detected",
                ProbeClassifier.isChinaCarrier("", "", "", "", "China Telecom"));
        assertTrue("Sogou IME flagged", ProbeClassifier.isChineseIme("com.sohu.inputmethod.sogou/.SogouIME"));
        assertTrue("Gboard clean", !ProbeClassifier.isChineseIme("com.google.android.inputmethod.latin/.LatinIME"));
        assertTrue("Asia/Shanghai flagged", ProbeClassifier.isChinaRegionTimezone("Asia/Shanghai"));
        assertTrue("Asia/Singapore clean", !ProbeClassifier.isChinaRegionTimezone("Asia/Singapore"));

        // 3. Redaction tests (RFC 5737 documentation IP 203.0.113.42)
        String redacted = ProbeClassifier.redactSensitiveText(
                "LAN=192.168.31.188 Public=203.0.113.42 DNS=1.1.1.1 Fake=198.18.0.1 IPv6=240e:3b7:abcd:1234::99 MAC=AA:BB:CC:DD:EE:FF");
        assertTrue("Public IPv4 redacted", redacted.contains("203.0.*.*"));
        assertTrue("LAN IPv4 redacted", redacted.contains("192.168.*.*"));
        assertTrue("DNS 1.1.1.1 preserved", redacted.contains("1.1.1.1"));
        assertTrue("Fake-IP preserved", redacted.contains("198.18.0.1"));
        assertTrue("IPv6 redacted", redacted.contains("240e:3b7::****"));
        assertTrue("MAC redacted", redacted.contains("AA:BB:**:**:**:FF"));

        // 4. KeyAttestationParser ASN.1 DER tests
        byte[] lockedStrongBox = buildSyntheticAttestationExtension(300, 2, true, 0, 202612);
        KeyAttestationParser.ParsedAttestation p1 = KeyAttestationParser.parseExtensionValue(lockedStrongBox);
        assertEquals("attVersion=300", 300, p1.attestationVersion);
        assertEquals("StrongBox level=2", 2, p1.attestationSecurityLevel);
        assertEquals("deviceLocked=true", Boolean.TRUE, p1.deviceLocked);
        assertEquals("verifiedBootState=0", 0, p1.verifiedBootState);
        assertEquals("osPatchLevel=202612", 202612, p1.osPatchLevel);
        assertTrue("rootOfTrustFromTee", p1.rootOfTrustFromTee);

        byte[] unlockedTee = buildSyntheticAttestationExtension(100, 1, false, 2, 202506);
        KeyAttestationParser.ParsedAttestation p2 = KeyAttestationParser.parseExtensionValue(unlockedTee);
        assertEquals("deviceLocked=false", Boolean.FALSE, p2.deviceLocked);
        assertEquals("verifiedBootState=2", 2, p2.verifiedBootState);

        // 5. ReportExporter Markdown & JSON tests
        List<ProbeItem> sample = Arrays.asList(
                ProbeItem.of("t1", ProbeGroup.NETWORK, "测试项 \"引号\"", RiskLevel.HIGH,
                        "发现 203.0.113.42", "ip=203.0.113.42\ndns=1.1.1.1", "原因", "建议")
        );
        ReportExporter.ReportMeta meta = new ReportExporter.ReportMeta("1.0.0", "DemoPhone", "Android 16", "2026-12-21", true);
        String md = ReportExporter.toMarkdown(meta, sample);
        String json = ReportExporter.toJson(meta, sample);
        assertTrue("Markdown contains redacted IP", md.contains("203.0.*.*") && !md.contains("113.42"));
        assertTrue("JSON properly escapes quotes", json.contains("\\\"引号\\\""));
        assertTrue("JSON contains redacted IP", json.contains("203.0.*.*"));

        // 6. ShieldConfig presets, normalization & KR gate scoping tests
        ShieldConfig defCfg = ShieldConfig.defaults();
        assertTrue("Default masterEnabled=true", defCfg.masterEnabled);
        assertEquals("Default preset MY", ShieldConfig.RegionPreset.MY, defCfg.preset);
        assertEquals("Default enabled dims=8", 8, defCfg.enabledDimensionCount());
        assertTrue("Default applyToSelf=false", !defCfg.applyToSelf);
        assertTrue("KR gate applies to com.anthropic.claude",
                defCfg.shouldApplyKrRoamingGate(ShieldConfig.PKG_CLAUDE));
        assertTrue("KR gate does NOT apply to Claude Duet",
                !defCfg.shouldApplyKrRoamingGate(ShieldConfig.PKG_CLAUDE_DUET));
        assertEquals("MY+KR summary", "MY/Maxis(50212)+KR/SKTelecom(45005,roaming)",
                defCfg.profileSummary(true));

        ShieldConfig customCfg = new ShieldConfig(
                true, ShieldConfig.RegionPreset.CUSTOM,
                "JP", "440-10", "  NTT DOCOMO  ", "zh_SG",
                false, true, true, true, true, true, true, true, true, true);
        assertEquals("Custom ISO normalized", "jp", customCfg.effectiveCountryIso());
        assertEquals("Custom MCC+MNC normalized", "44010", customCfg.effectiveOperatorNumeric());
        assertEquals("Custom operator trimmed", "NTT DOCOMO", customCfg.effectiveOperatorName());
        assertEquals("Locale override normalized", "zh-SG", customCfg.effectiveLocale());
        assertTrue("KR gate disabled when toggled off",
                !customCfg.shouldApplyKrRoamingGate(ShieldConfig.PKG_CLAUDE));

        // 7. ShieldSanitizer strict global public DNS allowlist & line scrubbing tests
        assertTrue("1.1.1.1 is clean public DNS", ShieldSanitizer.isCleanPublicDns("1.1.1.1"));
        assertTrue("8.8.8.8 is clean public DNS", ShieldSanitizer.isCleanPublicDns("8.8.8.8"));
        assertTrue("9.9.9.9 is clean public DNS", ShieldSanitizer.isCleanPublicDns("9.9.9.9"));
        assertTrue("114.114.114.114 rejected by allowlist", !ShieldSanitizer.isCleanPublicDns("114.114.114.114"));
        assertTrue("198.18.0.2 fake-ip rejected by allowlist", !ShieldSanitizer.isCleanPublicDns("198.18.0.2"));
        assertTrue("RFC 5737 DNS rejected by allowlist", !ShieldSanitizer.isCleanPublicDns("203.0.113.53"));
        assertTrue("Global IPv6 DNS rejected by allowlist", !ShieldSanitizer.isCleanPublicDns("240e:1f:1::1"));

        try {
            assertTrue("198.18.0.1 is leaky local addr",
                    ShieldSanitizer.isLeakyLocalAddress(InetAddress.getByName("198.18.0.1")));
            assertTrue("192.168.1.5 is NOT leaky local addr",
                    !ShieldSanitizer.isLeakyLocalAddress(InetAddress.getByName("192.168.1.5")));
            assertTrue("203.0.113.10 public IPv4 is leaky",
                    ShieldSanitizer.isLeakyLocalAddress(InetAddress.getByName("203.0.113.10")));
        } catch (Exception e) {
            throw new AssertionError("Unexpected InetAddress error", e);
        }

        assertTrue("Claude100 hidden from third-party apps",
                ShieldSanitizer.isHiddenPackage(ShieldConfig.MODULE_PACKAGE, ShieldConfig.PKG_CLAUDE));
        assertTrue("Claude100 visible to itself",
                !ShieldSanitizer.isHiddenPackage(ShieldConfig.MODULE_PACKAGE, ShieldConfig.MODULE_PACKAGE));
        assertTrue("Hidden root path /data/adb/ksu", ShieldSanitizer.isHiddenRootPath("/data/adb/ksu"));
        assertEquals("getprop sim iso rewritten",
                "[gsm.sim.operator.iso-country]: [my]",
                ShieldSanitizer.sanitizeGetpropLine("[gsm.sim.operator.iso-country]: [cn]", defCfg, true));
        assertEquals("getprop net iso rewritten to kr under gate",
                "[gsm.operator.iso-country]: [kr]",
                ShieldSanitizer.sanitizeGetpropLine("[gsm.operator.iso-country]: [cn]", defCfg, true));
        assertEquals("getprop net iso rewritten to my without gate",
                "[gsm.operator.iso-country]: [my]",
                ShieldSanitizer.sanitizeGetpropLine("[gsm.operator.iso-country]: [cn]", defCfg, false));
        assertEquals("getprop sensitive magisk prop dropped",
                null,
                ShieldSanitizer.sanitizeGetpropLine("[init.svc.magiskd]: [running]", defCfg, true));
        assertEquals("mount rw system rewritten to ro",
                "/dev/block/dm-0 /system ext4 ro,seclabel 0 0",
                ShieldSanitizer.sanitizeMountLine("/dev/block/dm-0 /system ext4 rw,seclabel 0 0"));
        assertEquals("mount /data/adb dropped",
                null,
                ShieldSanitizer.sanitizeMountLine("tmpfs /data/adb/modules tmpfs rw 0 0"));

        // 8. KeyAttestationEvaluator RKP vs standard chain expiry threshold tests
        long fixedNow = 1798713600000L; // 2026-12-31 18:40 UTC+8
        long dayMs = KeyAttestationEvaluator.DAY_MS;
        List<KeyAttestationEvaluator.CertSummary> rkp4Days = Arrays.asList(
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Android Keystore Key,O=StrongBox",
                        "CN=Droid CA3,O=Google LLC",
                        fixedNow + 4L * dayMs),
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Droid CA3,O=Google LLC",
                        "CN=Droid CA2,O=Google LLC",
                        fixedNow + 14L * dayMs),
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Droid CA2,O=Google LLC",
                        "CN=Key Attestation CA1,OU=Android,O=Google LLC",
                        fixedNow + 365L * dayMs),
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Key Attestation CA1,OU=Android,O=Google LLC",
                        "CN=Key Attestation CA1,OU=Android,O=Google LLC",
                        fixedNow + 3650L * dayMs)
        );
        KeyAttestationEvaluator.AttestationVerdict rkp4dVerdict =
                KeyAttestationEvaluator.evaluate(p1, rkp4Days, fixedNow);
        assertTrue("RKP 4d identified as RKP chain", rkp4dVerdict.chainAssessment.isRkpChain);
        assertEquals("RKP 4d expiry state VALID",
                KeyAttestationEvaluator.ExpiryState.VALID, rkp4dVerdict.chainAssessment.expiryState);
        assertEquals("RKP 4d verdict PASS", RiskLevel.PASS, rkp4dVerdict.level);
        assertTrue("RKP 4d summary marks RKP rolling chain",
                rkp4dVerdict.summary.contains("RKP 滚动链") && rkp4dVerdict.summary.contains("UTC+8"));
        assertTrue("RKP 4d detail mentions 3-day auto-renewal & external keybox",
                rkp4dVerdict.expiryDetailNote.contains("约 3 天自动续期")
                        && rkp4dVerdict.expiryDetailNote.contains("外部 RKP keybox"));

        List<KeyAttestationEvaluator.CertSummary> rkp1Day = Arrays.asList(
                new KeyAttestationEvaluator.CertSummary(
                        "O=TEE",
                        "CN=Droid CA3, O=Google LLC",
                        fixedNow + dayMs),
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Droid CA3, O=Google LLC",
                        "CN=Droid CA2, O=Google LLC",
                        fixedNow + 10L * dayMs),
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Droid CA2, O=Google LLC",
                        "CN=Key Attestation CA1, OU=Android, O=Google LLC",
                        fixedNow + 365L * dayMs)
        );
        KeyAttestationEvaluator.AttestationVerdict rkp1dVerdict =
                KeyAttestationEvaluator.evaluate(p1, rkp1Day, fixedNow);
        assertTrue("RKP 1d identified as RKP chain", rkp1dVerdict.chainAssessment.isRkpChain);
        assertEquals("RKP 1d expiry state SOON_EXPIRING",
                KeyAttestationEvaluator.ExpiryState.SOON_EXPIRING, rkp1dVerdict.chainAssessment.expiryState);
        assertEquals("RKP 1d verdict WARN", RiskLevel.WARN, rkp1dVerdict.level);
        assertTrue("RKP 1d summary warns <= 2 days", rkp1dVerdict.summary.contains("≤ 2 天"));
        assertTrue("RKP 1d advice mentions Google network, charging, and keybox",
                rkp1dVerdict.advice.contains("联网访问 Google")
                        && rkp1dVerdict.advice.contains("充电条件")
                        && rkp1dVerdict.advice.contains("keybox"));

        // Exact 2-day boundary for RKP: <= 2d is WARN, > 2d is PASS
        List<KeyAttestationEvaluator.CertSummary> rkpExact2Days = Arrays.asList(
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Key Attestation CA1,OU=Android,O=Google LLC",
                        "CN=Key Attestation CA1,OU=Android,O=Google LLC",
                        fixedNow + 2L * dayMs)
        );
        KeyAttestationEvaluator.AttestationVerdict rkp2dExactVerdict =
                KeyAttestationEvaluator.evaluate(p1, rkpExact2Days, fixedNow);
        assertTrue("Key Attestation CA1 alone marks RKP chain", rkp2dExactVerdict.chainAssessment.isRkpChain);
        assertEquals("RKP exact 2d verdict WARN", RiskLevel.WARN, rkp2dExactVerdict.level);

        List<KeyAttestationEvaluator.CertSummary> rkpJustOver2Days = Arrays.asList(
                new KeyAttestationEvaluator.CertSummary(
                        "O=StrongBox",
                        "CN=Droid CA3,O=Google LLC",
                        fixedNow + 2L * dayMs + 1000L)
        );
        assertEquals("RKP >2d verdict PASS",
                RiskLevel.PASS, KeyAttestationEvaluator.evaluate(p1, rkpJustOver2Days, fixedNow).level);

        // Non-RKP chain with 4 days remaining -> WARN (< 7 days)
        List<KeyAttestationEvaluator.CertSummary> nonRkp4Days = Arrays.asList(
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Android Keystore Key",
                        "T=TEE,SERIALNUMBER=0123456789abcdef",
                        fixedNow + 4L * dayMs),
                new KeyAttestationEvaluator.CertSummary(
                        "T=TEE,SERIALNUMBER=0123456789abcdef",
                        "SERIALNUMBER=f92009e853b6b045",
                        fixedNow + 1000L * dayMs)
        );
        KeyAttestationEvaluator.AttestationVerdict nonRkp4dVerdict =
                KeyAttestationEvaluator.evaluate(p1, nonRkp4Days, fixedNow);
        assertTrue("Non-RKP 4d is NOT RKP chain", !nonRkp4dVerdict.chainAssessment.isRkpChain);
        assertEquals("Non-RKP 4d verdict WARN", RiskLevel.WARN, nonRkp4dVerdict.level);
        assertTrue("Non-RKP 4d summary warns within 7 days", nonRkp4dVerdict.summary.contains("7 天内过期"));

        // Non-RKP chain with 30 days remaining -> PASS
        List<KeyAttestationEvaluator.CertSummary> nonRkp30Days = Arrays.asList(
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Android Keystore Key",
                        "T=TEE,SERIALNUMBER=0123456789abcdef",
                        fixedNow + 30L * dayMs)
        );
        KeyAttestationEvaluator.AttestationVerdict nonRkp30dVerdict =
                KeyAttestationEvaluator.evaluate(p1, nonRkp30Days, fixedNow);
        assertEquals("Non-RKP 30d verdict PASS", RiskLevel.PASS, nonRkp30dVerdict.level);
        assertTrue("Non-RKP 30d summary does not label RKP", !nonRkp30dVerdict.summary.contains("RKP"));

        // Expired chains (RKP & non-RKP) -> HIGH
        List<KeyAttestationEvaluator.CertSummary> rkpExpired = Arrays.asList(
                new KeyAttestationEvaluator.CertSummary(
                        "O=StrongBox",
                        "CN=Droid CA3,O=Google LLC",
                        fixedNow - 3600_000L)
        );
        KeyAttestationEvaluator.AttestationVerdict rkpExpiredVerdict =
                KeyAttestationEvaluator.evaluate(p1, rkpExpired, fixedNow);
        assertEquals("Expired RKP verdict HIGH", RiskLevel.HIGH, rkpExpiredVerdict.level);
        assertEquals("Expired RKP expiry state EXPIRED",
                KeyAttestationEvaluator.ExpiryState.EXPIRED, rkpExpiredVerdict.chainAssessment.expiryState);
        assertTrue("Expired RKP summary flags expiry", rkpExpiredVerdict.summary.contains("证书链已过期"));

        List<KeyAttestationEvaluator.CertSummary> nonRkpExpired = Arrays.asList(
                new KeyAttestationEvaluator.CertSummary(
                        "CN=Android Keystore Key",
                        "SERIALNUMBER=f92009e853b6b045",
                        fixedNow - dayMs)
        );
        assertEquals("Expired non-RKP verdict HIGH",
                RiskLevel.HIGH, KeyAttestationEvaluator.evaluate(p1, nonRkpExpired, fixedNow).level);

        // Unlocked BL remains HIGH even on valid RKP chain
        assertEquals("Unlocked BL on valid RKP still HIGH",
                RiskLevel.HIGH, KeyAttestationEvaluator.evaluate(p2, rkp4Days, fixedNow).level);

        System.out.println("ALL CORE TESTS PASSED (" + passed + " assertions)");
    }
}
