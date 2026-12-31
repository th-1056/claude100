package com.th1056.claude100.core;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Pure Java certificate chain classification and expiry risk evaluation for Android Key Attestation.
 * Distinguishes short-lived rolling Google RKP chains (Droid CA / Key Attestation CA1) from
 * standard long-lived/static chains so native RKP renewal cycles do not trigger false warnings.
 */
public final class KeyAttestationEvaluator {

    public static final long DAY_MS = 24L * 60L * 60L * 1000L;
    public static final long RKP_WARN_THRESHOLD_MS = 2L * DAY_MS;
    public static final long STANDARD_WARN_THRESHOLD_MS = 7L * DAY_MS;

    private static final String DEFAULT_ADVICE =
            "未解锁原厂设备此处应为全绿；已解锁玩机设备若此处显红或提示证书即将过期，请检查 TrickyStore 与 keybox 有效期，并在 Google Play 商店中复核 Play Integrity。";

    private KeyAttestationEvaluator() {}

    public enum ExpiryState {
        VALID,
        SOON_EXPIRING,
        EXPIRED,
        UNKNOWN
    }

    public static final class CertSummary {
        public final String subjectDn;
        public final String issuerDn;
        public final Long notAfterMillis;

        public CertSummary(String subjectDn, String issuerDn, Long notAfterMillis) {
            this.subjectDn = subjectDn == null ? "" : subjectDn;
            this.issuerDn = issuerDn == null ? "" : issuerDn;
            this.notAfterMillis = notAfterMillis;
        }
    }

    public static final class ChainAssessment {
        public final boolean isRkpChain;
        public final ExpiryState expiryState;
        public final Long earliestExpiryMillis;
        public final Long remainingMillis;
        public final long warnThresholdMs;

        public ChainAssessment(
                boolean isRkpChain,
                ExpiryState expiryState,
                Long earliestExpiryMillis,
                Long remainingMillis,
                long warnThresholdMs) {
            this.isRkpChain = isRkpChain;
            this.expiryState = expiryState;
            this.earliestExpiryMillis = earliestExpiryMillis;
            this.remainingMillis = remainingMillis;
            this.warnThresholdMs = warnThresholdMs;
        }

        public boolean isExpired() {
            return expiryState == ExpiryState.EXPIRED;
        }

        public boolean isSoonExpiring() {
            return expiryState == ExpiryState.SOON_EXPIRING;
        }
    }

    public static final class AttestationVerdict {
        public final RiskLevel level;
        public final String summary;
        public final String chainTypeLabel;
        public final String expiryDetailNote;
        public final String advice;
        public final ChainAssessment chainAssessment;

        public AttestationVerdict(
                RiskLevel level,
                String summary,
                String chainTypeLabel,
                String expiryDetailNote,
                String advice,
                ChainAssessment chainAssessment) {
            this.level = level;
            this.summary = summary;
            this.chainTypeLabel = chainTypeLabel;
            this.expiryDetailNote = expiryDetailNote;
            this.advice = advice;
            this.chainAssessment = chainAssessment;
        }
    }

    /**
     * Checks whether a single X.500 Distinguished Name carries Google RKP issuer markers
     * (e.g. "CN=Droid CA3,O=Google LLC", "CN=Droid CA2,O=Google LLC",
     * or "CN=Key Attestation CA1,OU=Android,O=Google LLC").
     */
    public static boolean isRkpDistinguishedName(String dn) {
        if (dn == null || dn.isEmpty()) return false;
        String low = dn.toLowerCase(Locale.ROOT);
        return low.contains("droid ca") || low.contains("key attestation ca1");
    }

    /**
     * Returns true when any certificate in the attestation chain carries Google RKP issuer features.
     */
    public static boolean isRkpChain(List<CertSummary> chain) {
        if (chain == null || chain.isEmpty()) return false;
        for (CertSummary cert : chain) {
            if (cert == null) continue;
            if (isRkpDistinguishedName(cert.subjectDn) || isRkpDistinguishedName(cert.issuerDn)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Classifies certificate chain type and evaluates expiry status against nowMillis.
     * - Expired (remaining <= 0): EXPIRED
     * - RKP chain: remaining <= 2 days -> SOON_EXPIRING, remaining > 2 days -> VALID
     * - Non-RKP chain: remaining < 7 days -> SOON_EXPIRING, remaining >= 7 days -> VALID
     */
    public static ChainAssessment assessChain(List<CertSummary> chain, long nowMillis) {
        boolean rkp = isRkpChain(chain);
        long thresholdMs = rkp ? RKP_WARN_THRESHOLD_MS : STANDARD_WARN_THRESHOLD_MS;

        Long earliestExpiry = null;
        if (chain != null) {
            for (CertSummary cert : chain) {
                if (cert == null || cert.notAfterMillis == null) continue;
                if (earliestExpiry == null || cert.notAfterMillis < earliestExpiry) {
                    earliestExpiry = cert.notAfterMillis;
                }
            }
        }

        if (earliestExpiry == null) {
            return new ChainAssessment(rkp, ExpiryState.UNKNOWN, null, null, thresholdMs);
        }

        long remainingMs = earliestExpiry - nowMillis;
        ExpiryState state;
        if (remainingMs <= 0L) {
            state = ExpiryState.EXPIRED;
        } else if (rkp) {
            state = remainingMs <= RKP_WARN_THRESHOLD_MS ? ExpiryState.SOON_EXPIRING : ExpiryState.VALID;
        } else {
            state = remainingMs < STANDARD_WARN_THRESHOLD_MS ? ExpiryState.SOON_EXPIRING : ExpiryState.VALID;
        }
        return new ChainAssessment(rkp, state, earliestExpiry, remainingMs, thresholdMs);
    }

    /**
     * Computes final RiskLevel, summary, detail note, and advice from parsed attestation data
     * and certificate chain metadata.
     */
    public static AttestationVerdict evaluate(
            KeyAttestationParser.ParsedAttestation parsed,
            List<CertSummary> chain,
            long nowMillis) {
        ChainAssessment assessment = assessChain(chain, nowMillis);
        String expiryText = assessment.earliestExpiryMillis != null
                ? formatUtc8(assessment.earliestExpiryMillis)
                : null;

        String chainTypeLabel = assessment.isRkpChain
                ? "Google RKP 短效滚动链（预警阈值 ≤ 2 天）"
                : "常规长期/静态证书链（预警阈值 < 7 天）";

        String expiryDetailNote = "";
        if (assessment.isRkpChain) {
            if (assessment.isExpired()) {
                expiryDetailNote = "RKP 过期说明：当前 RKP 证书链已过期，请检查原生 RKP 自动续期是否正常（需联网访问 Google 且满足充电条件）；若使用手动导入的外部 RKP keybox，请立即更换。";
            } else if (assessment.isSoonExpiring()) {
                expiryDetailNote = "RKP 续期预警：当前 RKP 证书剩余有效期已 ≤ 2 天，建议检查原生 RKP 自动续期是否正常（需联网访问 Google 且满足充电条件）；若使用手动导入的外部 RKP keybox，请在到期前及时更换。";
            } else {
                expiryDetailNote = "RKP 续期说明：原生 RKP 会在到期前约 3 天自动续期；若使用手动导入的外部 RKP keybox，请在到期前及时更换。";
            }
        }

        boolean unlocked = Boolean.FALSE.equals(parsed.deviceLocked);
        boolean bootUnverified = parsed.hasRootOfTrust && parsed.verifiedBootState != 0;
        boolean softwareOnly = parsed.attestationSecurityLevel == 0;
        boolean anyExpired = assessment.isExpired();
        boolean soonExpiring = assessment.isSoonExpiring();

        RiskLevel level;
        String summary;
        String advice = DEFAULT_ADVICE;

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
            if (anyExpired && assessment.isRkpChain && !unlocked && !bootUnverified && !softwareOnly) {
                advice = "RKP 证书链已过期：请检查原生 RKP 自动续期是否正常（需联网访问 Google 且满足充电条件）或手动更换 keybox，并在 Google Play 商店中复核 Play Integrity。";
            }
        } else if (soonExpiring || !parsed.hasRootOfTrust) {
            level = RiskLevel.WARN;
            if (soonExpiring) {
                if (assessment.isRkpChain) {
                    summary = "硬件证明正常，但 RKP 证书链即将过期（≤ 2 天，至 " + expiryText + "）"
                            + (parsed.hasRootOfTrust ? "" : "；且未解析到 RootOfTrust");
                    advice = "RKP 证书即将过期：请检查原生 RKP 自动续期是否正常（需联网访问 Google 且满足充电条件），或手动更换 keybox，并在 Google Play 商店中复核 Play Integrity。";
                } else {
                    summary = "硬件证明正常，但证书链将在 7 天内过期（至 " + expiryText + "）"
                            + (parsed.hasRootOfTrust ? "" : "；且未解析到 RootOfTrust");
                }
            } else {
                summary = "已获取硬件证书链，但未解析到 RootOfTrust";
            }
        } else {
            level = RiskLevel.PASS;
            if (assessment.isRkpChain) {
                summary = "BL 锁定 + Verified + " + parsed.securityLevelName(parsed.attestationSecurityLevel)
                        + (expiryText != null ? ("（RKP 滚动链，有效期至 " + expiryText + "）") : "（RKP 滚动链）");
                advice = "原生 RKP 会在到期前约 3 天自动续期；若使用手动导入的外部 RKP keybox，请在到期前及时更换，并在 Google Play 商店中复核 Play Integrity。";
            } else {
                summary = "BL 锁定 + Verified + " + parsed.securityLevelName(parsed.attestationSecurityLevel)
                        + (expiryText != null ? ("（有效期至 " + expiryText + "）") : "");
            }
        }

        return new AttestationVerdict(level, summary, chainTypeLabel, expiryDetailNote, advice, assessment);
    }

    public static String formatUtc8(long epochMillis) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm 'UTC+8'", Locale.US);
        sdf.setTimeZone(TimeZone.getTimeZone("Asia/Singapore"));
        return sdf.format(new Date(epochMillis));
    }
}
