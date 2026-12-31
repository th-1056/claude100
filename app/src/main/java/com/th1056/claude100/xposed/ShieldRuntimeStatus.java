package com.th1056.claude100.xposed;

/**
 * Runtime self-check bridge hooked by ClaudeShieldHook when Claude100 is included in LSPosed scope.
 * Keep methods non-inlineable via ProGuard -keep rules.
 */
public final class ShieldRuntimeStatus {

    private ShieldRuntimeStatus() {}

    public static boolean isModuleInjectedInSelf() {
        return false;
    }

    public static boolean isSelfShieldActive() {
        return false;
    }

    public static int getSelfHookCount() {
        return 0;
    }

    public static String getSelfProfileSummary() {
        return "";
    }
}
