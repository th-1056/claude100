package com.th1056.claudeenvcheck.ui

import android.os.Build
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.TravelExplore
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.th1056.claudeenvcheck.core.ProbeGroup
import com.th1056.claudeenvcheck.core.ProbeItem
import com.th1056.claudeenvcheck.core.RiskLevel

@Composable
fun OverviewScreen(
    allItems: List<ProbeItem>,
    scanningLocal: Boolean,
    scanningExitIp: Boolean,
    lastScanCostMs: Long,
    lastScanTime: String,
    hasExitIpResult: Boolean,
    onRunExitIp: () -> Unit,
    onSelectItem: (ProbeItem) -> Unit,
    onJumpToProbes: (ProbeGroup?) -> Unit
) {
    val highCount = allItems.count { it.level == RiskLevel.HIGH }
    val warnCount = allItems.count { it.level == RiskLevel.WARN }
    val passCount = allItems.count { it.level == RiskLevel.PASS }
    val infoCount = allItems.count { it.level == RiskLevel.INFO }
    val issueItems = allItems
        .filter { it.level == RiskLevel.HIGH || it.level == RiskLevel.WARN }
        .sortedByDescending { it.level.severity }

    // Clean ratio based on scored items (HIGH + WARN + PASS)
    val scoredTotal = (highCount + warnCount + passCount).coerceAtLeast(1)
    val cleanRatio = if (allItems.isEmpty()) 0f else (passCount.toFloat() / scoredTotal.toFloat())

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Hero Score & Gauge Card
        item {
            HeroDashboardCard(
                cleanRatio = cleanRatio,
                highCount = highCount,
                warnCount = warnCount,
                passCount = passCount,
                infoCount = infoCount,
                totalCount = allItems.size,
                scanningLocal = scanningLocal,
                lastScanCostMs = lastScanCostMs,
                lastScanTime = lastScanTime,
                onJumpToProbes = { onJumpToProbes(null) }
            )
        }

        // 2. Manual Exit-IP Compact Action Card
        item {
            ManualExitIpCard(
                scanningExitIp = scanningExitIp,
                hasResult = hasExitIpResult,
                onRunExitIp = onRunExitIp,
                onViewExitIpTab = { onJumpToProbes(ProbeGroup.EXIT_IP) }
            )
        }

        // 3. Issues Focus Section Header
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 4.dp, start = 4.dp, end = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = if (issueItems.isEmpty()) "风险排查状态" else "待关注项（${issueItems.size}）",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                TextButton(onClick = { onJumpToProbes(null) }) {
                    Text("查看全部 ${allItems.size} 项")
                }
            }
        }

        if (issueItems.isEmpty() && !scanningLocal) {
            item {
                val passColors = LocalSemanticColors.current.pass
                Surface(
                    shape = RoundedCornerShape(22.dp),
                    color = passColors.bg.copy(alpha = 0.75f),
                    border = BorderStroke(1.dp, passColors.border),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(18.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = passColors.fg,
                            modifier = Modifier.size(34.dp)
                        )
                        Spacer(Modifier.width(14.dp))
                        Column {
                            Text(
                                text = "高危与关注项全部清零",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = passColors.fg
                            )
                            Spacer(Modifier.height(3.dp))
                            Text(
                                text = "当前设备的网络、地区、Root 与硬件证明读数均保持干净。点击下方「全量项」可查看全部 ${allItems.size} 项详细数值。",
                                style = MaterialTheme.typography.bodySmall,
                                color = passColors.fg.copy(alpha = 0.9f)
                            )
                        }
                    }
                }
            }
        } else {
            items(issueItems, key = { it.id }) { item ->
                ProbeRowCard(item = item, onClick = { onSelectItem(item) })
            }
        }
    }
}

@Composable
private fun HeroDashboardCard(
    cleanRatio: Float,
    highCount: Int,
    warnCount: Int,
    passCount: Int,
    infoCount: Int,
    totalCount: Int,
    scanningLocal: Boolean,
    lastScanCostMs: Long,
    lastScanTime: String,
    onJumpToProbes: () -> Unit
) {
    val semantic = LocalSemanticColors.current
    val gaugeColor = when {
        scanningLocal -> MaterialTheme.colorScheme.primary
        highCount > 0 -> semantic.high.fg
        warnCount > 0 -> semantic.warn.fg
        else -> semantic.pass.fg
    }
    val headline = when {
        scanningLocal -> "正在并发扫描本地探针..."
        highCount > 0 -> "发现 $highCount 项高风险暴露"
        warnCount > 0 -> "无高危项 · $warnCount 项需关注"
        else -> "环境干净 · 检测全绿"
    }
    val subline = when {
        scanningLocal -> "启动零外联 · 正在核验网络/地区/硬件证明"
        else -> "共 $totalCount 项探针 · ${lastScanCostMs}ms · $lastScanTime"
    }

    val animatedSweep by animateFloatAsState(
        targetValue = if (scanningLocal) 0.25f else cleanRatio,
        animationSpec = tween(durationMillis = 700),
        label = "gauge"
    )

    Surface(
        shape = RoundedCornerShape(26.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
        tonalElevation = 2.dp,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth()
            ) {
                // Animated Arc Gauge
                Box(
                    modifier = Modifier.size(92.dp),
                    contentAlignment = Alignment.Center
                ) {
                    val trackColor = MaterialTheme.colorScheme.surfaceContainerHighest
                    Canvas(modifier = Modifier.size(86.dp)) {
                        val stroke = Stroke(width = 9.dp.toPx(), cap = StrokeCap.Round)
                        drawArc(
                            color = trackColor,
                            startAngle = 140f,
                            sweepAngle = 260f,
                            useCenter = false,
                            style = stroke
                        )
                        drawArc(
                            color = gaugeColor,
                            startAngle = 140f,
                            sweepAngle = 260f * animatedSweep.coerceIn(0.03f, 1f),
                            useCenter = false,
                            style = stroke
                        )
                    }
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            text = if (scanningLocal) "..." else "${(cleanRatio * 100).toInt()}%",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            color = gaugeColor
                        )
                        Text(
                            text = "通过率",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 10.sp
                        )
                    }
                }

                Spacer(Modifier.width(16.dp))

                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = headline,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = subline,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(8.dp))
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh
                    ) {
                        Text(
                            text = "${Build.BRAND} ${Build.MODEL} · Android ${Build.VERSION.RELEASE}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
            }

            if (scanningLocal) {
                Spacer(Modifier.height(12.dp))
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp)
                        .clip(RoundedCornerShape(999.dp))
                )
            }

            Spacer(Modifier.height(16.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                MetricBox("高风险", highCount, semantic.high, Modifier.weight(1f), onJumpToProbes)
                MetricBox("需关注", warnCount, semantic.warn, Modifier.weight(1f), onJumpToProbes)
                MetricBox("正常", passCount, semantic.pass, Modifier.weight(1f), onJumpToProbes)
                MetricBox("参考", infoCount, semantic.info, Modifier.weight(1f), onJumpToProbes)
            }
        }
    }
}

@Composable
private fun MetricBox(
    label: String,
    count: Int,
    colors: RiskColorPair,
    modifier: Modifier,
    onClick: () -> Unit
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(14.dp),
        color = colors.bg,
        border = BorderStroke(0.5.dp, colors.border),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(vertical = 9.dp, horizontal = 4.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = count.toString(),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = colors.fg
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = colors.fg.copy(alpha = 0.9f),
                fontSize = 11.sp
            )
        }
    }
}

@Composable
private fun ManualExitIpCard(
    scanningExitIp: Boolean,
    hasResult: Boolean,
    onRunExitIp: () -> Unit,
    onViewExitIpTab: () -> Unit
) {
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.65f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.TravelExplore,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.size(22.dp)
                )
            }

            Spacer(Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "出口 IP 双栈一致性",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (hasResult) {
                        "已完成检测，可查看 IPv4/IPv6 与本机交叉核验"
                    } else {
                        "默认零外联 · 按需请求 Cloudflare / ip.sb"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(Modifier.width(8.dp))

            Button(
                onClick = if (hasResult && !scanningExitIp) onViewExitIpTab else onRunExitIp,
                enabled = !scanningExitIp,
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                shape = RoundedCornerShape(999.dp)
            ) {
                if (scanningExitIp) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(15.dp),
                        strokeWidth = 2.dp,
                        color = Color.White
                    )
                    Spacer(Modifier.width(6.dp))
                    Text("检测中", style = MaterialTheme.typography.labelMedium)
                } else {
                    Text(
                        text = if (hasResult) "查看" else "检测",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }
    }
}
