package com.th1056.claudeenvcheck.probe;

import android.content.Context;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import com.th1056.claudeenvcheck.core.KeyAttestationParser;
import com.th1056.claudeenvcheck.core.ProbeGroup;
import com.th1056.claudeenvcheck.core.ProbeItem;
import com.th1056.claudeenvcheck.core.RiskLevel;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.text.SimpleDateFormat;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Generates an ephemeral EC secp256r1 key with attestation challenge in AndroidKeyStore,
 * parses OID 1.3.6.1.4.1.11129.2.1.17 offline, inspects Bootloader lock / Verified Boot /
 * hardware security level / certificate expiry, and immediately deletes the ephemeral key.
 */
public final class KeyAttestationProbe implements EnvProbe {

    private static final String ALIAS = "claude_env_check_ephemeral_att";

    @Override
    public List<ProbeItem> run(Context context, ProbeContext shared) {
        StringBuilder details = new StringBuilder();
        KeyStore ks = null;
        try {
            ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(ALIAS)) {
                ks.deleteEntry(ALIAS);
            }

            byte[] challenge = new byte[16];
            new SecureRandom().nextBytes(challenge);

            boolean usedStrongBox = false;
            Certificate[] chain = null;

            // Try StrongBox first on Android 9+, fall back cleanly to TEE
            if (Build.VERSION.SDK_INT >= 28) {
                try {
                    generateAttestedKey(challenge, true);
                    chain = ks.getCertificateChain(ALIAS);
                    usedStrongBox = true;
                } catch (Throwable ignored) {
                    try { if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS); } catch (Throwable ignored2) {}
                }
            }
            if (chain == null || chain.length == 0) {
                generateAttestedKey(challenge, false);
                chain = ks.getCertificateChain(ALIAS);
            }

            if (chain == null || chain.length == 0 || !(chain[0] instanceof X509Certificate)) {
                return Collections.singletonList(ProbeItem.of(
                        "int_key_attestation",
                        ProbeGroup.INTEGRITY,
                        "AndroidKeyStore 硬件密钥证明（离线解析）",
                        RiskLevel.WARN,
                        "系统未返回硬件证明证书链",
                        "getCertificateChain() 为空，当前设备可能不支持硬件 Key Attestation。",
                        "Claude 核心探针在认证时会创建双份 AndroidKeyStore EC secp256r1 硬件证明密钥（临时 c2 与持久化 sync_2）并向服务端上传整条证书链，用于验证 Bootloader 是否解锁与硬件根信任。",
                        "若设备支持 Key Attestation 却未返回证书链，可能存在 KeyMint/Keystore 异常。"
                ));
            }

            X509Certificate leaf = (X509Certificate) chain[0];
            X509Certificate root = (X509Certificate) chain[chain.length - 1];
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm 'UTC+8'", Locale.US);
            sdf.setTimeZone(TimeZone.getTimeZone("Asia/Singapore"));

            Date now = new Date();
            Date earliestExpiry = null;
            boolean anyExpired = false;
            boolean soonExpiring = false;
            long sevenDaysMs = 7L * 24L * 3600L * 1000L;

            details.append("密钥请求模式: ").append(usedStrongBox ? "StrongBox" : "TEE / 默认 KeyMint").append("\n");
            details.append("证书链长度: ").append(chain.length).append(" 级\n");
            for (int i = 0; i < chain.length; i++) {
                X509Certificate c = (X509Certificate) chain[i];
                Date notAfter = c.getNotAfter();
                if (notAfter != null) {
                    if (earliestExpiry == null || notAfter.before(earliestExpiry)) earliestExpiry = notAfter;
                    if (now.after(notAfter)) anyExpired = true;
                    else if (notAfter.getTime() - now.getTime() < sevenDaysMs) soonExpiring = true;
                }
                details.append("  [").append(i).append("] Subject: ").append(c.getSubjectX500Principal().getName()).append("\n");
                details.append("      Issuer : ").append(c.getIssuerX500Principal().getName()).append("\n");
                details.append("      有效期至: ").append(notAfter == null ? "(未知)" : sdf.format(notAfter)).append("\n");
            }

            byte[] extBytes = leaf.getExtensionValue(KeyAttestationParser.ATTESTATION_OID);
            if (extBytes == null) {
                return Collections.singletonList(ProbeItem.of(
                        "int_key_attestation",
                        ProbeGroup.INTEGRITY,
                        "AndroidKeyStore 硬件密钥证明（离线解析）",
                        RiskLevel.WARN,
                        "证书链缺少 Google Key Attestation 扩展 (OID 1.3.6.1.4.1.11129.2.1.17)",
                        details.toString(),
                        "Claude 服务端通过解析该 OID 读取硬件信任根（RootOfTrust），判断 Bootloader 锁定状态与系统校验状态。",
                        "部分老旧或定制系统未写入标准 Attestation 扩展，无法证明硬件完整性。"
                ));
            }

            KeyAttestationParser.ParsedAttestation parsed = KeyAttestationParser.parseExtensionValue(extBytes);
            String rootDn = root.getIssuerX500Principal().getName();
            boolean googleRoot = rootDn.contains("f92009e853b6b045")
                    || rootDn.toLowerCase(Locale.ROOT).contains("google")
                    || rootDn.toLowerCase(Locale.ROOT).contains("android");

            details.append("\n[ASN.1 离线解析结果]\n");
            details.append("attestationVersion: ").append(parsed.attestationVersion).append("\n");
            details.append("attestationSecurityLevel: ").append(parsed.securityLevelName(parsed.attestationSecurityLevel)).append("\n");
            details.append("keymasterVersion: ").append(parsed.keymasterVersion).append("\n");
            details.append("keymasterSecurityLevel: ").append(parsed.securityLevelName(parsed.keymasterSecurityLevel)).append("\n");
            if (parsed.hasRootOfTrust) {
                details.append("RootOfTrust 来源: ").append(parsed.rootOfTrustFromTee ? "TEE/StrongBox Enforced" : "Software Enforced").append("\n");
                details.append("deviceLocked (BL 锁定): ").append(parsed.deviceLocked).append("\n");
                details.append("verifiedBootState: ").append(parsed.verifiedBootStateName()).append("\n");
                details.append("verifiedBootKey / Hash 字节数: ")
                        .append(parsed.verifiedBootKeyLength).append(" / ").append(parsed.verifiedBootHashLength).append("\n");
            } else {
                details.append("RootOfTrust: 未包含\n");
            }
            if (parsed.osPatchLevel > 0) details.append("osPatchLevel: ").append(parsed.osPatchLevel).append("\n");
            if (parsed.vendorPatchLevel > 0) details.append("vendorPatchLevel: ").append(parsed.vendorPatchLevel).append("\n");
            if (parsed.bootPatchLevel > 0) details.append("bootPatchLevel: ").append(parsed.bootPatchLevel).append("\n");
            details.append("根证书签发者特征: ").append(googleRoot ? "标准硬件/Google 根链特征" : "非标准根证书 (" + rootDn + ")").append("\n");
            details.append("\n说明：Google Play Integrity 依赖服务端签发与 Play Console 配额，需在 Play 商店“设置 -> 常规 -> 开发者选项 -> 检查完整性”单独核验；本项离线完成硬件层证书自查。");

            RiskLevel level;
            String summary;
            boolean unlocked = Boolean.FALSE.equals(parsed.deviceLocked);
            boolean bootUnverified = parsed.hasRootOfTrust && parsed.verifiedBootState != 0;
            boolean softwareOnly = parsed.attestationSecurityLevel == 0;

            if (unlocked || bootUnverified || anyExpired || softwareOnly) {
                level = RiskLevel.HIGH;
                StringBuilder s = new StringBuilder();
                if (unlocked) s.append("BL 已解锁 (deviceLocked=false)");
                if (bootUnverified) {
                    if (s.length() > 0) s.append("；");
                    s.append("VerifiedBoot=").append(parsed.verifiedBootState == 2 ? "Unverified" : parsed.verifiedBootState);
                }
                if (softwareOnly) {
                    if (s.length() > 0) s.append("；");
                    s.append("仅软件级证明");
                }
                if (anyExpired) {
                    if (s.length() > 0) s.append("；");
                    s.append("证书链已过期！");
                }
                summary = s.toString();
            } else if (soonExpiring || !parsed.hasRootOfTrust) {
                level = RiskLevel.WARN;
                summary = soonExpiring
                        ? "硬件证明正常，但证书链将在 7 天内过期（至 " + sdf.format(earliestExpiry) + "）"
                        : "已获取硬件证书链，但未解析到 RootOfTrust";
            } else {
                level = RiskLevel.PASS;
                summary = "BL 锁定 + Verified + " + parsed.securityLevelName(parsed.attestationSecurityLevel)
                        + (earliestExpiry != null ? ("（有效期至 " + sdf.format(earliestExpiry) + "）") : "");
            }

            return Collections.singletonList(ProbeItem.of(
                    "int_key_attestation",
                    ProbeGroup.INTEGRITY,
                    "AndroidKeyStore 硬件密钥证明（离线解析）",
                    level,
                    summary,
                    details.toString(),
                    "Claude 注册/登录/购买时会调用 AndroidKeyStore 生成带挑战的硬件证明证书链上传服务端（无需任何权限）。若 Bootloader 已解锁或软件伪造，服务端可直接从证书扩展中看出 deviceLocked=false 与 Unverified 状态。",
                    "未解锁原厂设备此处应为全绿；已解锁玩机设备若此处显红或提示证书即将过期，请检查 TrickyStore 与 keybox 有效期，并在 Google Play 商店中复核 Play Integrity。"
            ));
        } catch (Throwable t) {
            return Collections.singletonList(ProbeItem.of(
                    "int_key_attestation",
                    ProbeGroup.INTEGRITY,
                    "AndroidKeyStore 硬件密钥证明（离线解析）",
                    RiskLevel.WARN,
                    "生成或解析硬件证明失败: " + t.getClass().getSimpleName(),
                    "异常信息: " + t.getMessage() + "\n" + details,
                    "Claude 探针依赖 AndroidKeyStore 硬件密钥证明来验证设备硬件信任根。",
                    "部分精简 ROM、模拟器或异常 KeyMint 环境会抛出 ProviderException，属高风险信号。"
            ));
        } finally {
            if (ks != null) {
                try { if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS); } catch (Throwable ignored) {}
            }
        }
    }

    private static void generateAttestedKey(byte[] challenge, boolean strongBox) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge);
        if (strongBox && Build.VERSION.SDK_INT >= 28) {
            builder.setIsStrongBoxBacked(true);
        }
        kpg.initialize(builder.build());
        kpg.generateKeyPair();
    }
}
