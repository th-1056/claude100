package com.th1056.claude100.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.th1056.claude100.core.ShieldConfig
import com.th1056.claude100.xposed.ShieldRuntimeStatus

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ShieldScreen(
    config: ShieldConfig,
    xSharedPrefsReady: Boolean,
    onUpdateConfig: (ShieldConfig) -> Unit,
    onResetDefaults: () -> Unit
) {
    val semantic = LocalSemanticColors.current
    val selfInjected = remember { ShieldRuntimeStatus.isModuleInjectedInSelf() }
    val selfShieldActive = remember { ShieldRuntimeStatus.isSelfShieldActive() }
    val selfHookCount = remember { ShieldRuntimeStatus.getSelfHookCount() }
    val selfProfileSummary = remember { ShieldRuntimeStatus.getSelfProfileSummary() }

    var customIsoText by remember(config.customCountryIso) { mutableStateOf(config.customCountryIso) }
    var customOpNumText by remember(config.customOperatorNumeric) { mutableStateOf(config.customOperatorNumeric) }
    var customOpNameText by remember(config.customOperatorName) { mutableStateOf(config.customOperatorName) }

    fun update(
        masterEnabled: Boolean = config.masterEnabled,
        preset: ShieldConfig.RegionPreset = config.preset,
        customIso: String = config.customCountryIso,
        customOpNum: String = config.customOperatorNumeric,
        customOpName: String = config.customOperatorName,
        localeOverride: String = config.localeOverride,
        krRoamingGate: Boolean = config.krRoamingGate,
        maskVpnAndDns: Boolean = config.maskVpnAndDns,
        sanitizeLocalIps: Boolean = config.sanitizeLocalIps,
        blockLoopbackScan: Boolean = config.blockLoopbackScan,
        maskWifiWapi: Boolean = config.maskWifiWapi,
        spoofTelephony: Boolean = config.spoofTelephony,
        maskDebugSettings: Boolean = config.maskDebugSettings,
        filterImeList: Boolean = config.filterImeList,
        hideRootArtifacts: Boolean = config.hideRootArtifacts,
        applyToSelf: Boolean = config.applyToSelf
    ) {
        onUpdateConfig(
            ShieldConfig(
                masterEnabled,
                preset,
                customIso,
                customOpNum,
                customOpName,
                localeOverride,
                krRoamingGate,
                maskVpnAndDns,
                sanitizeLocalIps,
                blockLoopbackScan,
                maskWifiWapi,
                spoofTelephony,
                maskDebugSettings,
                filterImeList,
                hideRootArtifacts,
                applyToSelf
            )
        )
    }

    val statusPair = when {
        selfShieldActive -> semantic.pass
        xSharedPrefsReady -> semantic.pass
        else -> semantic.info
    }
    val statusTitle = when {
        selfShieldActive -> "LSPosed 已激活 · 本页套盾对照中（$selfHookCount 项 Hook）"
        xSharedPrefsReady && selfInjected -> "LSPosed 已激活 · 零 Root 配置通道就绪"
        xSharedPrefsReady -> "LSPosed 已激活 · 零 Root 配置通道就绪"
        else -> "零 Root 纯自查模式 · 未检测到 LSPosed 激活"
    }
    val statusSubtitle = when {
        selfShieldActive -> "当前自查结果反映护盾生效后的视角（画像：$selfProfileSummary）；关闭下方「套盾对照」并重启本应用可切回真实视角。"
        xSharedPrefsReady -> "在 LSPosed / Vector 勾选目标应用（如 Claude / Claude Duet）后强停重开生效；本页保持未套盾真实视角。修改配置后需重开目标应用。"
        else -> "无需 Root 也可正常使用「概览 / 全量项 / 报告」全部 27 项检测；如需启用护盾净化，请在 LSPosed / Vector 中激活本模块并勾选目标作用域。"
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Hero status & master switch
        item {
            Surface(
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = statusPair.bg,
                        border = BorderStroke(1.dp, statusPair.border),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Icon(
                                imageVector = if (xSharedPrefsReady || selfShieldActive) {
                                    Icons.Rounded.VerifiedUser
                                } else {
                                    Icons.Rounded.Info
                                },
                                contentDescription = null,
                                tint = statusPair.fg,
                                modifier = Modifier.size(18.dp).padding(top = 1.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = statusTitle,
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.Bold,
                                    color = statusPair.fg
                                )
                                Spacer(Modifier.height(3.dp))
                                Text(
                                    text = statusSubtitle,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    lineHeight = 17.sp
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(14.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(22.dp)
                            )
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(
                                    text = "环境护盾总开关",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = "已开启 ${config.enabledDimensionCount()}/8 项净化 · 目标画像 ${
                                        config.profileSummary(config.krRoamingGate && config.spoofTelephony)
                                    }",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Spacer(Modifier.width(12.dp))
                        Switch(
                            checked = config.masterEnabled,
                            onCheckedChange = { update(masterEnabled = it) }
                        )
                    }
                }
            }
        }

        // 2. Region & Carrier Preset Card
        item {
            Surface(
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "地区与运营商画像",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "建议与你的代理出口地区保持一致，同时自动同步 getprop 区域属性确保跨源一致。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(10.dp))

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        ShieldConfig.RegionPreset.entries.forEach { preset ->
                            FilterChip(
                                selected = config.preset == preset,
                                enabled = config.masterEnabled && config.spoofTelephony,
                                onClick = { update(preset = preset) },
                                label = {
                                    Text(
                                        if (preset == ShieldConfig.RegionPreset.CUSTOM) {
                                            preset.label
                                        } else {
                                            "${preset.label} (${preset.operatorName})"
                                        }
                                    )
                                }
                            )
                        }
                    }

                    if (config.preset == ShieldConfig.RegionPreset.CUSTOM) {
                        Spacer(Modifier.height(10.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedTextField(
                                value = customIsoText,
                                onValueChange = {
                                    customIsoText = it.take(2)
                                    update(customIso = customIsoText)
                                },
                                label = { Text("国家码 (2位)") },
                                placeholder = { Text("us") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                            OutlinedTextField(
                                value = customOpNumText,
                                onValueChange = {
                                    customOpNumText = it.filter { ch -> ch.isDigit() }.take(6)
                                    update(customOpNum = customOpNumText)
                                },
                                label = { Text("MCC+MNC") },
                                placeholder = { Text("310260") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = customOpNameText,
                            onValueChange = {
                                customOpNameText = it.take(32)
                                update(customOpName = customOpNameText)
                            },
                            label = { Text("运营商名称") },
                            placeholder = { Text("T-Mobile") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "属性 Locale 覆写（getprop ro.product.locale / persist.sys.locale）",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(4.dp))
                    val localeChoices = listOf(
                        "" to "跟随地区 (${config.preset.defaultLocale})",
                        "en-US" to "en-US",
                        "zh-SG" to "zh-SG"
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        localeChoices.forEach { (value, label) ->
                            FilterChip(
                                selected = config.localeOverride == value,
                                enabled = config.masterEnabled && config.spoofTelephony,
                                onClick = { update(localeOverride = value) },
                                label = { Text(label) }
                            )
                        }
                    }

                    HorizontalDivider(
                        modifier = Modifier.padding(vertical = 12.dp),
                        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f)
                    )

                    ShieldToggleRow(
                        title = "韩国合规漫游门控（kr / 45005）",
                        subtitle = "对 com.anthropic.claude 与本应用对照模式将驻网伪装为韩国 SKTelecom 漫游态（归属 SIM 仍保持上方选定地区），触发官方韩国合规门控；Claude Duet 保持纯归属地画像。",
                        checked = config.krRoamingGate,
                        enabled = config.masterEnabled && config.spoofTelephony,
                        onCheckedChange = { update(krRoamingGate = it) }
                    )
                }
            }
        }

        // 3. 8 Sanitization Dimensions Card
        item {
            Surface(
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "8 项环境净化维度",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "全部面向稳定 Android Framework 公开 API，无后台进程，随目标进程按需加载。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(10.dp))

                    ShieldToggleRow(
                        title = "1. VPN、代理与 DNS 白名单净化",
                        subtitle = "隐藏 TRANSPORT_VPN、tun/wg/tailscale 虚拟网卡与系统代理；非全球公共白名单 DNS（1.1.1.1 / 8.8.8.8 / 9.9.9.9 等）自动替换为 1.1.1.1 与 8.8.8.8。",
                        checked = config.maskVpnAndDns,
                        enabled = config.masterEnabled,
                        onCheckedChange = { update(maskVpnAndDns = it) }
                    )
                    ItemDivider()
                    ShieldToggleRow(
                        title = "2. 物理网卡公网 IPv4 / 全球 IPv6 清洗",
                        subtitle = "过滤 LinkProperties 与 NetworkInterface 中的公网 IPv4、全球单播 IPv6（2000::/3）、Fake-IP（198.18/15）与 CGNAT（100.64/10）。",
                        checked = config.sanitizeLocalIps,
                        enabled = config.masterEnabled,
                        onCheckedChange = { update(sanitizeLocalIps = it) }
                    )
                    ItemDivider()
                    ShieldToggleRow(
                        title = "3. 本地 127.0.0.1 代理/调试端口拦截",
                        subtitle = "拦截发往本机 7890 / 1080 / 10808 / 5555 / 27042 等 25 个常见代理、ADB 与 Frida 端口的探测。",
                        checked = config.blockLoopbackScan,
                        enabled = config.masterEnabled,
                        onCheckedChange = { update(blockLoopbackScan = it) }
                    )
                    ItemDivider()
                    ShieldToggleRow(
                        title = "4. Wi-Fi WAPI 与物理层特征净化",
                        subtitle = "关闭 WifiManager.isWapiSupported()，统一 Wi-Fi 国家码、隐藏真实 SSID / BSSID 及非私网 Wi-Fi IP。",
                        checked = config.maskWifiWapi,
                        enabled = config.masterEnabled,
                        onCheckedChange = { update(maskWifiWapi = it) }
                    )
                    ItemDivider()
                    ShieldToggleRow(
                        title = "5. SIM 与运营商画像伪装",
                        subtitle = "统一 TelephonyManager 国家码、MCC+MNC、运营商名与漫游标志，并联动清洗 getprop 对应键值。",
                        checked = config.spoofTelephony,
                        enabled = config.masterEnabled,
                        onCheckedChange = { update(spoofTelephony = it) }
                    )
                    ItemDivider()
                    ShieldToggleRow(
                        title = "6. ADB / 开发者选项与调试器隐藏",
                        subtitle = "隐藏 Settings 中的 adb_enabled、adb_wifi_enabled、development_settings_enabled 与 Debug.isDebuggerConnected()。",
                        checked = config.maskDebugSettings,
                        enabled = config.masterEnabled,
                        onCheckedChange = { update(maskDebugSettings = it) }
                    )
                    ItemDivider()
                    ShieldToggleRow(
                        title = "7. 区域/自定义输入法列表过滤",
                        subtitle = "从 getEnabledInputMethodList() 中剔除常见国内与自定义输入法暴露项。",
                        checked = config.filterImeList,
                        enabled = config.masterEnabled,
                        onCheckedChange = { update(filterImeList = it) }
                    )
                    ItemDivider()
                    ShieldToggleRow(
                        title = "8. Root 路径、敏感包名与命令输出清洗",
                        subtitle = "隐藏 su / /data/adb 文件探测及 Sift/Root/代理包名查询（同步隐藏 Claude100 自身），并清洗 getprop / service list / mount 输出。",
                        checked = config.hideRootArtifacts,
                        enabled = config.masterEnabled,
                        onCheckedChange = { update(hideRootArtifacts = it) }
                    )
                }
            }
        }

        // 4. Self-audit toggle & reset card
        item {
            Surface(
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "套盾对照验证与重置",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Spacer(Modifier.height(10.dp))

                    ShieldToggleRow(
                        title = "对 Claude100 自身生效（套盾对照模式）",
                        subtitle = "默认关闭以保持真实环境检测；开启并在 LSPosed 勾选 Claude100 后重启本应用，即可在「概览 / 全量项」直接验证套盾效果。",
                        checked = config.applyToSelf,
                        enabled = config.masterEnabled,
                        onCheckedChange = { update(applyToSelf = it) }
                    )

                    Spacer(Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = onResetDefaults,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(Icons.Rounded.RestartAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("恢复默认护盾配置")
                    }
                }
            }
        }
    }
}

@Composable
private fun ShieldToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f)
                }
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                lineHeight = 17.sp
            )
        }
        Spacer(Modifier.width(12.dp))
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = onCheckedChange
        )
    }
}

@Composable
private fun ItemDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(vertical = 10.dp),
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f)
    )
}
