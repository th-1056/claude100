# Keep reflection targets used in probes (WifiManager.isWapiSupported, TextServicesManager.isSpellCheckerEnabled)
-keep class com.th1056.claude100.core.** { *; }
-keep class com.th1056.claude100.probe.** { *; }

# Keep LSPosed / Xposed entry point and self-check bridge intact under R8
-keep class com.th1056.claude100.xposed.** { *; }
-dontwarn de.robv.android.xposed.**
