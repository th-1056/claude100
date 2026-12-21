package com.th1056.claudeenvcheck.probe;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shared immutable/cached scan context so expensive shell commands (getprop, mount, service list)
 * and cross-probe facts (SIM/network ISO, timezone, locale) are collected once per scan.
 */
public final class ProbeContext {

    private static final Pattern GETPROP_LINE = Pattern.compile("^\\[([^\\]]+)\\]: \\[(.*)\\]$");

    private Map<String, String> props;
    private List<String> mountLines;
    private List<String> serviceLines;
    private boolean getpropAttempted = false;
    private boolean mountAttempted = false;
    private boolean serviceAttempted = false;
    private String getpropError = "";
    private String mountError = "";
    private String serviceError = "";

    // Populated by RegionCarrierProbe and reused by ExitIpProbe for cross-consistency checks
    public volatile String simCountryIso = "";
    public volatile String networkCountryIso = "";
    public volatile String simOperator = "";
    public volatile String networkOperator = "";
    public volatile String timezoneId = "";
    public volatile String primaryLocale = "";

    public synchronized Map<String, String> getProps() {
        if (!getpropAttempted) {
            getpropAttempted = true;
            Map<String, String> map = new LinkedHashMap<>();
            CommandResult res = runCommand(new String[]{"getprop"}, 2500);
            getpropError = res.error;
            for (String line : res.lines) {
                Matcher m = GETPROP_LINE.matcher(line.trim());
                if (m.matches()) {
                    map.put(m.group(1), m.group(2));
                }
            }
            props = Collections.unmodifiableMap(map);
        }
        return props;
    }

    public synchronized String getGetpropError() {
        getProps();
        return getpropError;
    }

    public synchronized List<String> getMountLines() {
        if (!mountAttempted) {
            mountAttempted = true;
            CommandResult res = runCommand(new String[]{"mount"}, 2500);
            mountError = res.error;
            mountLines = Collections.unmodifiableList(res.lines);
        }
        return mountLines;
    }

    public synchronized String getMountError() {
        getMountLines();
        return mountError;
    }

    public synchronized List<String> getServiceLines() {
        if (!serviceAttempted) {
            serviceAttempted = true;
            CommandResult res = runCommand(new String[]{"service", "list"}, 2500);
            serviceError = res.error;
            serviceLines = Collections.unmodifiableList(res.lines);
        }
        return serviceLines;
    }

    public synchronized String getServiceError() {
        getServiceLines();
        return serviceError;
    }

    public String getProp(String key) {
        String v = getProps().get(key);
        return v == null ? "" : v;
    }

    private static final class CommandResult {
        final List<String> lines;
        final String error;

        CommandResult(List<String> lines, String error) {
            this.lines = lines;
            this.error = error;
        }
    }

    private static CommandResult runCommand(String[] cmd, long timeoutMs) {
        List<String> lines = new ArrayList<>();
        Process proc = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            proc = pb.start();
            final Process p = proc;
            Thread readerThread = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        lines.add(line);
                    }
                } catch (Throwable ignored) {}
            });
            readerThread.start();
            boolean finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!finished) {
                proc.destroyForcibly();
                readerThread.join(300);
                return new CommandResult(lines, "执行超时 (" + timeoutMs + "ms)");
            }
            readerThread.join(500);
            return new CommandResult(lines, "");
        } catch (Throwable t) {
            if (proc != null) {
                try { proc.destroyForcibly(); } catch (Throwable ignored) {}
            }
            return new CommandResult(lines, t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }
}
