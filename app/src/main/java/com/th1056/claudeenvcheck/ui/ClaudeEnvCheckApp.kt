package com.th1056.claudeenvcheck.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Assessment
import androidx.compose.material.icons.rounded.Checklist
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import com.th1056.claudeenvcheck.core.ProbeGroup
import com.th1056.claudeenvcheck.core.ProbeItem
import com.th1056.claudeenvcheck.core.RiskLevel
import com.th1056.claudeenvcheck.probe.ExitIpProbe
import com.th1056.claudeenvcheck.probe.HardwareUsageProbe
import com.th1056.claudeenvcheck.probe.IntegrityRootProbe
import com.th1056.claudeenvcheck.probe.KeyAttestationProbe
import com.th1056.claudeenvcheck.probe.NetworkProbe
import com.th1056.claudeenvcheck.probe.PortScanProbe
import com.th1056.claudeenvcheck.probe.ProbeContext
import com.th1056.claudeenvcheck.probe.RegionCarrierProbe
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

private const val APP_VERSION = "2.0.0"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ClaudeEnvCheckApp(
    dynamicColor: Boolean,
    onToggleDynamicColor: (Boolean) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    var selectedTab by remember { mutableIntStateOf(0) }
    var selectedProbeGroup by remember { mutableStateOf(ProbeGroup.NETWORK) }

    var sharedCtx by remember { mutableStateOf(ProbeContext()) }
    var localItems by remember { mutableStateOf<List<ProbeItem>>(emptyList()) }
    var exitIpItems by remember { mutableStateOf<List<ProbeItem>>(emptyList()) }
    var scanningLocal by remember { mutableStateOf(false) }
    var scanningExitIp by remember { mutableStateOf(false) }
    var lastScanCostMs by remember { mutableLongStateOf(0L) }
    var lastScanTime by remember { mutableStateOf("") }
    var detailItem by remember { mutableStateOf<ProbeItem?>(null) }

    val allItems = remember(localItems, exitIpItems) {
        buildList {
            addAll(exitIpItems)
            addAll(localItems)
        }
    }

    fun formatNow(): String {
        val sdf = SimpleDateFormat("HH:mm:ss", Locale.US)
        sdf.timeZone = TimeZone.getDefault()
        return sdf.format(Date())
    }

    fun runLocalScan() {
        if (scanningLocal) return
        scanningLocal = true
        val appCtx = context.applicationContext
        scope.launch {
            val t0 = System.currentTimeMillis()
            val nextShared = ProbeContext()
            val collected = withContext(Dispatchers.IO) {
                val probes = listOf(
                    NetworkProbe(),
                    PortScanProbe(),
                    RegionCarrierProbe(),
                    KeyAttestationProbe(),
                    IntegrityRootProbe(),
                    HardwareUsageProbe()
                )
                val out = mutableListOf<ProbeItem>()
                for (probe in probes) {
                    try {
                        out.addAll(probe.run(appCtx, nextShared))
                    } catch (t: Throwable) {
                        out.add(
                            ProbeItem.of(
                                "err_${probe.javaClass.simpleName}",
                                ProbeGroup.INTEGRITY,
                                "探针异常 (${probe.javaClass.simpleName})",
                                RiskLevel.WARN,
                                "${t.javaClass.simpleName}: ${t.message}",
                                t.toString(),
                                "单模块异常已隔离，其余探针不受影响。",
                                "可点击右上角刷新重试。"
                            )
                        )
                    }
                }
                out
            }
            sharedCtx = nextShared
            localItems = collected
            lastScanCostMs = System.currentTimeMillis() - t0
            lastScanTime = formatNow()
            scanningLocal = false
        }
    }

    fun runExitIpCheck() {
        if (scanningExitIp) return
        scanningExitIp = true
        val appCtx = context.applicationContext
        val ctxSnapshot = sharedCtx
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                ExitIpProbe().run(appCtx, ctxSnapshot)
            }
            exitIpItems = res
            lastScanTime = formatNow()
            scanningExitIp = false
            selectedProbeGroup = ProbeGroup.EXIT_IP
            snackbarHostState.showSnackbar("出口 IP 双栈核验完成")
        }
    }

    fun copyText(label: String, text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        cm?.setPrimaryClip(ClipData.newPlainText(label, text))
        scope.launch { snackbarHostState.showSnackbar("已复制到剪贴板") }
    }

    fun shareText(text: String) {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "ClaudeEnvCheck Android 环境自查报告")
            putExtra(Intent.EXTRA_TEXT, text)
        }
        context.startActivity(Intent.createChooser(send, "分享环境自查报告"))
    }

    LaunchedEffect(Unit) {
        runLocalScan()
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "ClaudeEnvCheck",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Android 环境暴露面自查",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { runLocalScan() }, enabled = !scanningLocal) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "重新检测")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            )
        },
        bottomBar = {
            NavigationBar(
                containerColor = MaterialTheme.colorScheme.surfaceContainerLow
            ) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Rounded.Assessment, contentDescription = "概览") },
                    label = { Text("概览") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Rounded.Checklist, contentDescription = "全量项") },
                    label = { Text("全量项") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Rounded.Description, contentDescription = "报告") },
                    label = { Text("报告") }
                )
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.padding(innerPadding)) {
            when (selectedTab) {
                0 -> OverviewScreen(
                    allItems = allItems,
                    scanningLocal = scanningLocal,
                    scanningExitIp = scanningExitIp,
                    lastScanCostMs = lastScanCostMs,
                    lastScanTime = lastScanTime,
                    hasExitIpResult = exitIpItems.isNotEmpty(),
                    onRunExitIp = { runExitIpCheck() },
                    onSelectItem = { detailItem = it },
                    onJumpToProbes = { group ->
                        if (group != null) selectedProbeGroup = group
                        selectedTab = 1
                    }
                )
                1 -> ProbesScreen(
                    allItems = allItems,
                    selectedGroup = selectedProbeGroup,
                    scanningExitIp = scanningExitIp,
                    onSelectGroup = { selectedProbeGroup = it },
                    onRunExitIp = { runExitIpCheck() },
                    onSelectItem = { detailItem = it }
                )
                else -> ReportScreen(
                    allItems = allItems,
                    appVersion = APP_VERSION,
                    lastScanTime = lastScanTime,
                    dynamicColor = dynamicColor,
                    onToggleDynamicColor = onToggleDynamicColor,
                    onCopyReport = { label, text -> copyText(label, text) },
                    onShareReport = { text -> shareText(text) }
                )
            }
        }
    }

    detailItem?.let { item ->
        ProbeDetailBottomSheet(
            item = item,
            onDismiss = { detailItem = null },
            onCopy = { text -> copyText("ClaudeEnvCheck-${item.id}", text) }
        )
    }
}
