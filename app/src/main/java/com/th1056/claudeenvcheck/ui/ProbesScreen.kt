package com.th1056.claudeenvcheck.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.TravelExplore
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SecondaryScrollableTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.th1056.claudeenvcheck.core.ProbeGroup
import com.th1056.claudeenvcheck.core.ProbeItem
import com.th1056.claudeenvcheck.core.RiskLevel

private val GROUP_TABS = listOf(
    ProbeGroup.NETWORK,
    ProbeGroup.REGION,
    ProbeGroup.INTEGRITY,
    ProbeGroup.HARDWARE,
    ProbeGroup.EXIT_IP
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProbesScreen(
    allItems: List<ProbeItem>,
    selectedGroup: ProbeGroup,
    scanningExitIp: Boolean,
    onSelectGroup: (ProbeGroup) -> Unit,
    onRunExitIp: () -> Unit,
    onSelectItem: (ProbeItem) -> Unit
) {
    val selectedIndex = GROUP_TABS.indexOf(selectedGroup).coerceAtLeast(0)
    val semantic = LocalSemanticColors.current
    val groupItems = allItems.filter { it.group == selectedGroup }

    Column(modifier = Modifier.fillMaxSize()) {
        SecondaryScrollableTabRow(
            selectedTabIndex = selectedIndex,
            edgePadding = 12.dp,
            containerColor = MaterialTheme.colorScheme.surface
        ) {
            GROUP_TABS.forEachIndexed { index, group ->
                val itemsInGroup = allItems.filter { it.group == group }
                val hasHigh = itemsInGroup.any { it.level == RiskLevel.HIGH }
                val hasWarn = itemsInGroup.any { it.level == RiskLevel.WARN }

                Tab(
                    selected = index == selectedIndex,
                    onClick = { onSelectGroup(group) },
                    text = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = ProbeIcons.shortLabel(group),
                                fontWeight = if (index == selectedIndex) FontWeight.Bold else FontWeight.Medium
                            )
                            if (hasHigh || hasWarn) {
                                Spacer(Modifier.width(5.dp))
                                Box(
                                    modifier = Modifier
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(if (hasHigh) semantic.high.fg else semantic.warn.fg)
                                )
                            }
                        }
                    }
                )
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = ProbeIcons.forGroup(selectedGroup),
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = selectedGroup.subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            if (selectedGroup == ProbeGroup.EXIT_IP && groupItems.isEmpty()) {
                item {
                    Surface(
                        shape = RoundedCornerShape(22.dp),
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.TravelExplore,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(44.dp)
                            )
                            Spacer(Modifier.height(12.dp))
                            Text(
                                text = "尚未发起外部联网校验",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = "为保护隐私，本模块不会在启动时自动运行。点击下方按钮将向 Cloudflare 与 ip.sb 发起双栈查询，核验出口国家与 IPv6 是否泄露。",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(16.dp))
                            Button(
                                onClick = onRunExitIp,
                                enabled = !scanningExitIp,
                                shape = RoundedCornerShape(999.dp)
                            ) {
                                if (scanningExitIp) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(16.dp),
                                        strokeWidth = 2.dp
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Text("正在查询双栈出口...")
                                } else {
                                    Text("立即检测出口 IPv4 / IPv6")
                                }
                            }
                        }
                    }
                }
            } else {
                if (selectedGroup == ProbeGroup.EXIT_IP) {
                    item {
                        Button(
                            onClick = onRunExitIp,
                            enabled = !scanningExitIp,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp)
                        ) {
                            Text(if (scanningExitIp) "正在重新校验双栈出口..." else "重新检测出口 IPv4 / IPv6")
                        }
                    }
                }

                items(groupItems, key = { it.id }) { item ->
                    ProbeRowCard(item = item, onClick = { onSelectItem(item) })
                }
            }
        }
    }
}
