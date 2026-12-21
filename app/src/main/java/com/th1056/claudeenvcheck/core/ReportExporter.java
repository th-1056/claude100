package com.th1056.claudeenvcheck.core;

import java.util.List;

/**
 * Formats probe results into Markdown or JSON reports with optional redaction.
 */
public final class ReportExporter {

    private ReportExporter() {}

    public static final class ReportMeta {
        public final String appVersion;
        public final String deviceLabel;
        public final String androidVersion;
        public final String scanTime;
        public final boolean redacted;

        public ReportMeta(String appVersion, String deviceLabel, String androidVersion, String scanTime, boolean redacted) {
            this.appVersion = appVersion;
            this.deviceLabel = deviceLabel;
            this.androidVersion = androidVersion;
            this.scanTime = scanTime;
            this.redacted = redacted;
        }
    }

    public static String toMarkdown(ReportMeta meta, List<ProbeItem> items) {
        int high = 0, warn = 0, pass = 0, info = 0;
        for (ProbeItem item : items) {
            switch (item.level) {
                case HIGH: high++; break;
                case WARN: warn++; break;
                case PASS: pass++; break;
                case INFO: info++; break;
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("# ClaudeEnvCheck Android 环境自查报告\n\n");
        sb.append("- **工具版本**: ").append(meta.appVersion).append("\n");
        sb.append("- **设备型号**: ").append(meta.deviceLabel).append("\n");
        sb.append("- **系统版本**: ").append(meta.androidVersion).append("\n");
        sb.append("- **检测时间**: ").append(meta.scanTime).append("\n");
        sb.append("- **脱敏状态**: ").append(meta.redacted ? "已开启自动脱敏" : "原始未脱敏").append("\n");
        sb.append("- **结果总览**: 高风险 ").append(high)
                .append(" 项 / 需关注 ").append(warn)
                .append(" 项 / 正常 ").append(pass)
                .append(" 项 / 信息参考 ").append(info).append(" 项\n\n");
        sb.append("> 说明：报告反映当前设备对普通 App 可见的系统与网络暴露面。服务端风控权重未公开，风险分级用于辅助定位异常与不一致项。\n\n");

        for (ProbeGroup group : ProbeGroup.values()) {
            boolean hasAny = false;
            for (ProbeItem item : items) {
                if (item.group == group) {
                    hasAny = true;
                    break;
                }
            }
            if (!hasAny) continue;

            sb.append("## ").append(group.title).append("\n\n");
            for (ProbeItem item : items) {
                if (item.group != group) continue;
                sb.append("### [").append(item.level.label).append("] ").append(item.title).append("\n");
                sb.append("- **结论**: ").append(meta.redacted ? ProbeClassifier.redactSensitiveText(item.summary) : item.summary).append("\n");
                String details = meta.redacted ? item.redactedDetails : item.rawDetails;
                if (!details.isEmpty()) {
                    sb.append("- **检测详情**:\n```text\n").append(details.trim()).append("\n```\n");
                }
                if (!item.whyChecked.isEmpty()) {
                    sb.append("- **关注原因**: ").append(item.whyChecked).append("\n");
                }
                if (!item.advice.isEmpty()) {
                    sb.append("- **排查建议**: ").append(item.advice).append("\n");
                }
                sb.append("\n");
            }
        }
        return sb.toString();
    }

    public static String toJson(ReportMeta meta, List<ProbeItem> items) {
        int high = 0, warn = 0, pass = 0, info = 0;
        for (ProbeItem item : items) {
            switch (item.level) {
                case HIGH: high++; break;
                case WARN: warn++; break;
                case PASS: pass++; break;
                case INFO: info++; break;
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"meta\": {\n");
        sb.append("    \"appVersion\": ").append(q(meta.appVersion)).append(",\n");
        sb.append("    \"device\": ").append(q(meta.deviceLabel)).append(",\n");
        sb.append("    \"androidVersion\": ").append(q(meta.androidVersion)).append(",\n");
        sb.append("    \"scanTime\": ").append(q(meta.scanTime)).append(",\n");
        sb.append("    \"redacted\": ").append(meta.redacted).append("\n");
        sb.append("  },\n");
        sb.append("  \"counts\": {\n");
        sb.append("    \"high\": ").append(high).append(",\n");
        sb.append("    \"warn\": ").append(warn).append(",\n");
        sb.append("    \"pass\": ").append(pass).append(",\n");
        sb.append("    \"info\": ").append(info).append("\n");
        sb.append("  },\n");
        sb.append("  \"items\": [\n");
        for (int i = 0; i < items.size(); i++) {
            ProbeItem item = items.get(i);
            String summary = meta.redacted ? ProbeClassifier.redactSensitiveText(item.summary) : item.summary;
            String details = meta.redacted ? item.redactedDetails : item.rawDetails;
            sb.append("    {\n");
            sb.append("      \"id\": ").append(q(item.id)).append(",\n");
            sb.append("      \"group\": ").append(q(item.group.name())).append(",\n");
            sb.append("      \"groupTitle\": ").append(q(item.group.title)).append(",\n");
            sb.append("      \"title\": ").append(q(item.title)).append(",\n");
            sb.append("      \"level\": ").append(q(item.level.name())).append(",\n");
            sb.append("      \"levelLabel\": ").append(q(item.level.label)).append(",\n");
            sb.append("      \"summary\": ").append(q(summary)).append(",\n");
            sb.append("      \"details\": ").append(q(details)).append(",\n");
            sb.append("      \"whyChecked\": ").append(q(item.whyChecked)).append(",\n");
            sb.append("      \"advice\": ").append(q(item.advice)).append("\n");
            sb.append("    }").append(i + 1 < items.size() ? ",\n" : "\n");
        }
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static String q(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder(s.length() + 8);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
