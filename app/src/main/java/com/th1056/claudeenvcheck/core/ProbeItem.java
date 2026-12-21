package com.th1056.claudeenvcheck.core;

public final class ProbeItem {
    public final String id;
    public final ProbeGroup group;
    public final String title;
    public final RiskLevel level;
    public final String summary;
    public final String rawDetails;
    public final String redactedDetails;
    public final String whyChecked;
    public final String advice;

    public ProbeItem(
            String id,
            ProbeGroup group,
            String title,
            RiskLevel level,
            String summary,
            String rawDetails,
            String redactedDetails,
            String whyChecked,
            String advice) {
        this.id = id;
        this.group = group;
        this.title = title;
        this.level = level;
        this.summary = summary == null ? "" : summary;
        this.rawDetails = rawDetails == null ? "" : rawDetails;
        this.redactedDetails = redactedDetails == null ? this.rawDetails : redactedDetails;
        this.whyChecked = whyChecked == null ? "" : whyChecked;
        this.advice = advice == null ? "" : advice;
    }

    public static ProbeItem of(
            String id,
            ProbeGroup group,
            String title,
            RiskLevel level,
            String summary,
            String rawDetails,
            String whyChecked,
            String advice) {
        return new ProbeItem(
                id,
                group,
                title,
                level,
                summary,
                rawDetails,
                ProbeClassifier.redactSensitiveText(rawDetails),
                whyChecked,
                advice);
    }
}
