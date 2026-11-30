package com.shzxm.carwithingateway

import android.content.Context
import android.os.Build
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class GatewayRuntimeState(
    val running: Boolean = false,
    val statusText: String = "已停止",
    val currentUpstream: String = "未探测",
)

object GatewayLog {
    private const val MAX_UI_LINES = 500
    private const val MAX_FILE_BYTES = 10L * 1024L * 1024L // 10 MB per day file cap
    private const val KEEP_LOG_FILES = 7

    private val lock = Any()
    private val lines = ArrayDeque<String>(MAX_UI_LINES)
    private val uiTimeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    private val fileTimeFmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
    private val dayFmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)

    @Volatile
    private var logDir: File? = null

    @Volatile
    private var initialized: Boolean = false

    private val _logsFlow = MutableStateFlow("等待启动...\n")
    val logsFlow: StateFlow<String> = _logsFlow

    private val _stateFlow = MutableStateFlow(GatewayRuntimeState())
    val stateFlow: StateFlow<GatewayRuntimeState> = _stateFlow

    fun init(context: Context) {
        val appCtx = context.applicationContext
        val dir = appCtx.getExternalFilesDir("logs") ?: File(appCtx.filesDir, "logs")
        var shouldLogHeader = false
        synchronized(lock) {
            if (!dir.exists()) {
                dir.mkdirs()
            }
            logDir = dir
            if (!initialized) {
                initialized = true
                shouldLogHeader = true
                pruneOldFilesLocked(dir)
                // Pre-load tail of today's log if present so user sees continuity across app restarts
                val todayFile = currentLogFileLocked()
                if (todayFile != null && todayFile.exists() && lines.isEmpty()) {
                    try {
                        val tail = todayFile.readLines(Charsets.UTF_8).takeLast(120)
                        tail.forEach { lines.addLast(it) }
                        if (lines.isNotEmpty()) {
                            _logsFlow.value = lines.joinToString("\n") + "\n"
                        }
                    } catch (_: Exception) {
                    }
                }
            }
        }
        if (shouldLogHeader) {
            val abis = Build.SUPPORTED_ABIS.joinToString(",")
            val versionName = try {
                appCtx.packageManager.getPackageInfo(appCtx.packageName, 0).versionName ?: "unknown"
            } catch (_: Exception) {
                "unknown"
            }
            append("[sys] App v$versionName | Device=${Build.MANUFACTURER} ${Build.MODEL} | Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) | ABI=$abis")
            append("[sys] 日志持久化目录: ${dir.absolutePath}")
        }
    }

    fun getCurrentLogPath(): String {
        synchronized(lock) {
            return currentLogFileLocked()?.absolutePath ?: "(未初始化)"
        }
    }

    fun append(msg: String) {
        val now = Date()
        val uiLine = "[${uiTimeFmt.format(now)}] $msg"
        val fileLine = "[${fileTimeFmt.format(now)}] $msg"
        synchronized(lock) {
            if (lines.size >= MAX_UI_LINES) {
                lines.removeFirst()
            }
            lines.addLast(uiLine)
            _logsFlow.value = lines.joinToString("\n") + "\n"
            writeFileLineLocked(fileLine)
        }
    }

    fun clear() {
        synchronized(lock) {
            lines.clear()
            _logsFlow.value = ""
        }
    }

    fun readPersistedLogsForExport(): String {
        synchronized(lock) {
            val f = currentLogFileLocked()
            if (f != null && f.exists()) {
                try {
                    val content = f.readText(Charsets.UTF_8)
                    if (content.isNotBlank()) return content
                } catch (_: Exception) {
                }
            }
            return lines.joinToString("\n")
        }
    }

    fun buildDiagnosticReport(context: Context, cfg: GatewayConfig): String {
        val nowStr = fileTimeFmt.format(Date())
        val versionName = try {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "unknown"
        } catch (_: Exception) {
            "unknown"
        }
        val maskedToken = when {
            cfg.cloudflareApiToken.length > 8 ->
                "${cfg.cloudflareApiToken.take(4)}****${cfg.cloudflareApiToken.takeLast(4)} (len=${cfg.cloudflareApiToken.length})"
            cfg.cloudflareApiToken.isNotBlank() ->
                "**** (len=${cfg.cloudflareApiToken.length})"
            else -> "(未填写)"
        }
        val sb = StringBuilder()
        sb.appendLine("==================================================")
        sb.appendLine("CarWithin Gateway 开发与运行诊断日志")
        sb.appendLine("导出时间: $nowStr")
        sb.appendLine("App 版本: $versionName")
        sb.appendLine("设备信息: ${Build.MANUFACTURER} ${Build.MODEL} / Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) / ABI=${Build.SUPPORTED_ABIS.joinToString(",")}")
        sb.appendLine("本地日志: ${getCurrentLogPath()}")
        sb.appendLine("--------------------------------------------------")
        sb.appendLine("[当前配置快照（敏感字段已脱敏）]")
        sb.appendLine("  domain           = ${cfg.domain}")
        sb.appendLine("  hijack_ip        = ${cfg.hijackIp}")
        sb.appendLine("  listen_port      = ${cfg.listenPort}")
        sb.appendLine("  control_port     = ${cfg.controlPort}")
        sb.appendLine("  auto_ddns        = ${cfg.autoDdns}")
        sb.appendLine("  tls_mode         = ${cfg.tlsMode}")
        sb.appendLine("  cf_token         = $maskedToken")
        sb.appendLine("  target_port      = ${cfg.targetPort}")
        sb.appendLine("  upstream_scheme  = ${cfg.normalizedUpstreamScheme()}")
        sb.appendLine("  scan_extra_ports = ${cfg.scanExtraPorts}")
        sb.appendLine("  target_mac       = ${cfg.targetMac.ifBlank { "(自动)" }}")
        sb.appendLine("  manual_upstream  = ${cfg.manualUpstreamIp.ifBlank { "(自动追踪)" }}")
        sb.appendLine("  runtime_state    = ${_stateFlow.value}")
        sb.appendLine("--------------------------------------------------")
        sb.appendLine("[完整运行与局域网扫描日志]")
        sb.append(readPersistedLogsForExport())
        return sb.toString()
    }

    fun exportDiagnosticFile(context: Context, cfg: GatewayConfig): File {
        val dir = File(context.cacheDir, "exports").apply { mkdirs() }
        val ts = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val out = File(dir, "carwithin-diag-$ts.log")
        out.writeText(buildDiagnosticReport(context, cfg), Charsets.UTF_8)
        return out
    }

    fun updateState(
        running: Boolean = _stateFlow.value.running,
        statusText: String = _stateFlow.value.statusText,
        currentUpstream: String = _stateFlow.value.currentUpstream,
    ) {
        _stateFlow.value = GatewayRuntimeState(
            running = running,
            statusText = statusText,
            currentUpstream = currentUpstream,
        )
    }

    private fun currentLogFileLocked(): File? {
        val dir = logDir ?: return null
        val name = "gateway-${dayFmt.format(Date())}.log"
        return File(dir, name)
    }

    private fun writeFileLineLocked(line: String) {
        val file = currentLogFileLocked() ?: return
        try {
            if (file.exists() && file.length() > MAX_FILE_BYTES) {
                val backup = File(file.parentFile, "${file.nameWithoutExtension}.prev.log")
                if (backup.exists()) backup.delete()
                file.renameTo(backup)
            }
            FileOutputStream(file, true).use { fos ->
                fos.write((line + "\n").toByteArray(Charsets.UTF_8))
            }
        } catch (_: Exception) {
        }
    }

    private fun pruneOldFilesLocked(dir: File) {
        try {
            val logFiles = dir.listFiles { f -> f.isFile && f.name.endsWith(".log") }
                ?.sortedByDescending { it.lastModified() }
                ?: return
            if (logFiles.size > KEEP_LOG_FILES) {
                logFiles.drop(KEEP_LOG_FILES).forEach { it.delete() }
            }
        } catch (_: Exception) {
        }
    }
}
