package com.th1056.claudeenvcheck.core;

public enum RiskLevel {
    HIGH("高风险", 3, 0xFFD92D20, 0xFFFEE4E2),
    WARN("需关注", 2, 0xFFB54708, 0xFFFEF0C7),
    PASS("正常", 1, 0xFF067647, 0xFFDCFAE6),
    INFO("信息参考", 0, 0xFF475467, 0xFFF2F4F7);

    public final String label;
    public final int severity;
    public final int fgColor;
    public final int bgColor;

    RiskLevel(String label, int severity, int fgColor, int bgColor) {
        this.label = label;
        this.severity = severity;
        this.fgColor = fgColor;
        this.bgColor = bgColor;
    }
}
