package com.th1056.claude100.ui

import android.content.Context
import android.content.SharedPreferences
import com.th1056.claude100.core.ShieldConfig

data class ShieldStoreState(
    val config: ShieldConfig,
    val xSharedPrefsReady: Boolean
)

object ShieldPrefsStore {

    @Suppress("DEPRECATION")
    private fun openPrefs(context: Context): Pair<SharedPreferences, Boolean> {
        return try {
            val prefs = context.getSharedPreferences(
                ShieldConfig.PREFS_NAME,
                Context.MODE_WORLD_READABLE
            )
            prefs to true
        } catch (_: SecurityException) {
            val prefs = context.getSharedPreferences(
                ShieldConfig.PREFS_NAME,
                Context.MODE_PRIVATE
            )
            prefs to false
        }
    }

    fun load(context: Context): ShieldStoreState {
        val (prefs, worldReadable) = openPrefs(context.applicationContext)
        val def = ShieldConfig.defaults()
        val cfg = ShieldConfig(
            prefs.getBoolean(ShieldConfig.KEY_MASTER_ENABLED, def.masterEnabled),
            ShieldConfig.RegionPreset.fromId(prefs.getString(ShieldConfig.KEY_PRESET, def.preset.id)),
            prefs.getString(ShieldConfig.KEY_CUSTOM_ISO, def.customCountryIso),
            prefs.getString(ShieldConfig.KEY_CUSTOM_OP_NUM, def.customOperatorNumeric),
            prefs.getString(ShieldConfig.KEY_CUSTOM_OP_NAME, def.customOperatorName),
            prefs.getString(ShieldConfig.KEY_LOCALE_OVERRIDE, def.localeOverride),
            prefs.getBoolean(ShieldConfig.KEY_KR_ROAMING_GATE, def.krRoamingGate),
            prefs.getBoolean(ShieldConfig.KEY_MASK_VPN_DNS, def.maskVpnAndDns),
            prefs.getBoolean(ShieldConfig.KEY_SANITIZE_LOCAL_IPS, def.sanitizeLocalIps),
            prefs.getBoolean(ShieldConfig.KEY_BLOCK_LOOPBACK, def.blockLoopbackScan),
            prefs.getBoolean(ShieldConfig.KEY_MASK_WIFI_WAPI, def.maskWifiWapi),
            prefs.getBoolean(ShieldConfig.KEY_SPOOF_TELEPHONY, def.spoofTelephony),
            prefs.getBoolean(ShieldConfig.KEY_MASK_DEBUG, def.maskDebugSettings),
            prefs.getBoolean(ShieldConfig.KEY_FILTER_IME, def.filterImeList),
            prefs.getBoolean(ShieldConfig.KEY_HIDE_ROOT, def.hideRootArtifacts),
            prefs.getBoolean(ShieldConfig.KEY_APPLY_TO_SELF, def.applyToSelf)
        )
        return ShieldStoreState(cfg, worldReadable)
    }

    fun save(context: Context, cfg: ShieldConfig): Boolean {
        val (prefs, worldReadable) = openPrefs(context.applicationContext)
        prefs.edit()
            .putBoolean(ShieldConfig.KEY_MASTER_ENABLED, cfg.masterEnabled)
            .putString(ShieldConfig.KEY_PRESET, cfg.preset.id)
            .putString(ShieldConfig.KEY_CUSTOM_ISO, cfg.customCountryIso)
            .putString(ShieldConfig.KEY_CUSTOM_OP_NUM, cfg.customOperatorNumeric)
            .putString(ShieldConfig.KEY_CUSTOM_OP_NAME, cfg.customOperatorName)
            .putString(ShieldConfig.KEY_LOCALE_OVERRIDE, cfg.localeOverride)
            .putBoolean(ShieldConfig.KEY_KR_ROAMING_GATE, cfg.krRoamingGate)
            .putBoolean(ShieldConfig.KEY_MASK_VPN_DNS, cfg.maskVpnAndDns)
            .putBoolean(ShieldConfig.KEY_SANITIZE_LOCAL_IPS, cfg.sanitizeLocalIps)
            .putBoolean(ShieldConfig.KEY_BLOCK_LOOPBACK, cfg.blockLoopbackScan)
            .putBoolean(ShieldConfig.KEY_MASK_WIFI_WAPI, cfg.maskWifiWapi)
            .putBoolean(ShieldConfig.KEY_SPOOF_TELEPHONY, cfg.spoofTelephony)
            .putBoolean(ShieldConfig.KEY_MASK_DEBUG, cfg.maskDebugSettings)
            .putBoolean(ShieldConfig.KEY_FILTER_IME, cfg.filterImeList)
            .putBoolean(ShieldConfig.KEY_HIDE_ROOT, cfg.hideRootArtifacts)
            .putBoolean(ShieldConfig.KEY_APPLY_TO_SELF, cfg.applyToSelf)
            .apply()
        return worldReadable
    }
}
