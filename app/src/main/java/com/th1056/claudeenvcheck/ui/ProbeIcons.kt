package com.th1056.claudeenvcheck.ui

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccessibilityNew
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CompareArrows
import androidx.compose.material.icons.rounded.DeveloperMode
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Sensors
import androidx.compose.material.icons.rounded.SettingsEthernet
import androidx.compose.material.icons.rounded.SimCard
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.Store
import androidx.compose.material.icons.rounded.SwapHoriz
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.TravelExplore
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.VpnLock
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.ui.graphics.vector.ImageVector
import com.th1056.claudeenvcheck.core.ProbeGroup
import com.th1056.claudeenvcheck.core.RiskLevel

object ProbeIcons {
    fun forProbeId(id: String, group: ProbeGroup): ImageVector = when (id) {
        "net_vpn_caps" -> Icons.Rounded.VpnLock
        "net_interfaces" -> Icons.Rounded.SettingsEthernet
        "net_dns_routes" -> Icons.Rounded.Dns
        "net_system_proxy" -> Icons.Rounded.SwapHoriz
        "net_loopback_ports" -> Icons.Rounded.Hub
        "net_wifi_wapi" -> Icons.Rounded.Wifi
        "reg_sim_carrier" -> Icons.Rounded.SimCard
        "reg_kr_gate" -> Icons.Rounded.Public
        "reg_locale_tz_clock" -> Icons.Rounded.Schedule
        "reg_ime_list" -> Icons.Rounded.Keyboard
        "reg_cross_consistency" -> Icons.Rounded.CompareArrows
        "int_key_attestation" -> Icons.Rounded.VerifiedUser
        "int_root_files_mount" -> Icons.Rounded.AdminPanelSettings
        "int_root_hook_pkgs" -> Icons.Rounded.Apps
        "int_debug_settings" -> Icons.Rounded.DeveloperMode
        "int_getprop_services" -> Icons.Rounded.Terminal
        "int_install_source" -> Icons.Rounded.Store
        "hw_build_cpu" -> Icons.Rounded.Memory
        "hw_egl_gpu" -> Icons.Rounded.Palette
        "hw_drm_codecs" -> Icons.Rounded.Lock
        "hw_vibrator_sensors" -> Icons.Rounded.Sensors
        "hw_display_screen" -> Icons.Rounded.Smartphone
        "hw_human_usage" -> Icons.Rounded.Person
        "hw_accessibility_auto" -> Icons.Rounded.AccessibilityNew
        "exit_ip_domain", "exit_ip_v4_v6", "exit_ip_consistency" -> Icons.Rounded.TravelExplore
        else -> forGroup(group)
    }

    fun forGroup(group: ProbeGroup): ImageVector = when (group) {
        ProbeGroup.NETWORK -> Icons.Rounded.Wifi
        ProbeGroup.REGION -> Icons.Rounded.Public
        ProbeGroup.INTEGRITY -> Icons.Rounded.Security
        ProbeGroup.HARDWARE -> Icons.Rounded.Memory
        ProbeGroup.EXIT_IP -> Icons.Rounded.TravelExplore
    }

    fun shortLabel(group: ProbeGroup): String = when (group) {
        ProbeGroup.NETWORK -> "网络"
        ProbeGroup.REGION -> "地区"
        ProbeGroup.INTEGRITY -> "完整性"
        ProbeGroup.HARDWARE -> "硬件与痕迹"
        ProbeGroup.EXIT_IP -> "出口 IP"
    }

    fun forLevel(level: RiskLevel): ImageVector = when (level) {
        RiskLevel.HIGH -> Icons.Rounded.Error
        RiskLevel.WARN -> Icons.Rounded.Warning
        RiskLevel.PASS -> Icons.Rounded.CheckCircle
        RiskLevel.INFO -> Icons.Rounded.Info
    }
}
