package com.shzxm.carwithingateway

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

data class OpenPortInfo(
    val port: Int,
    val rttMs: Long,
    val banner: String = "",
)

data class LocalSubnet(
    val iface: String,
    val localIp: String,
    val prefix24: String,
    val prefixLength: Int,
)

data class NeighborEntry(
    val ip: String,
    val mac: String,
    val state: String,
    val iface: String = "",
    val portOpen: Boolean = false,
    val openPorts: List<OpenPortInfo> = emptyList(),
)

data class LanScanReport(
    val subnets: List<LocalSubnet>,
    val scannedPorts: List<Int>,
    val totalProbedIps: Int,
    val durationMs: Long,
    val entries: List<NeighborEntry>,
)

object UpstreamDiscovery {
    private val ipv4Regex = Regex("""^(\d{1,3}\.){3}\d{1,3}$""")
    private const val SCAN_CONCURRENCY = 64

    fun parsePorts(primaryPort: Int, extraPortsRaw: String): List<Int> {
        val result = LinkedHashSet<Int>()
        if (primaryPort in 1..65535) {
            result.add(primaryPort)
        }
        extraPortsRaw
            .split(',', ' ', ';', '\n', '\t', '，')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { token ->
                val p = token.toIntOrNull()
                if (p != null && p in 1..65535) {
                    result.add(p)
                }
            }
        return result.toList()
    }

    /**
     * Reads Android ARP/neighbor table and probes `targetPort` (default 9888) to locate the main iPhone.
     * Falls back to a fast `/24` LAN subnet sweep on hotspot/Wi-Fi interfaces if ARP table has no match yet.
     */
    suspend fun discover(
        targetPort: Int,
        preferredMac: String = "",
        scheme: String = "https",
    ): String? = withContext(Dispatchers.IO) {
        val normalizedScheme = if (scheme.equals("http", ignoreCase = true)) "http" else "https"
        val entries = readNeighbors()
        val normalizedMac = preferredMac.trim().lowercase()

        if (normalizedMac.isNotEmpty()) {
            val macMatch = entries.firstOrNull { it.mac.equals(normalizedMac, ignoreCase = true) }
            if (macMatch != null) {
                return@withContext "$normalizedScheme://${macMatch.ip}:$targetPort"
            }
        }

        if (entries.isNotEmpty()) {
            val foundInArp = coroutineScope {
                entries.map { entry ->
                    async(Dispatchers.IO) {
                        if (probeTcpPort(entry.ip, targetPort, 300) != null) entry.ip else null
                    }
                }.awaitAll().firstOrNull { it != null }
            }
            if (foundInArp != null) {
                return@withContext "$normalizedScheme://$foundInArp:$targetPort"
            }
        }

        // Fallback: sweep active local /24 subnets for targetPort (discovers newly joined devices absent from ARP)
        val subnets = detectLocalSubnets()
        if (subnets.isEmpty()) return@withContext null
        val sem = Semaphore(SCAN_CONCURRENCY)
        val localIps = subnets.map { it.localIp }.toSet()
        val candidateIps = subnets.flatMap { subnet ->
            (1..254).map { host -> "${subnet.prefix24}.$host" }
        }.distinct().filter { it !in localIps }

        val foundInSweep = coroutineScope {
            candidateIps.map { ip ->
                async(Dispatchers.IO) {
                    sem.withPermit {
                        if (probeTcpPort(ip, targetPort, 180) != null) ip else null
                    }
                }
            }.awaitAll().firstOrNull { it != null }
        }

        if (foundInSweep != null) {
            GatewayLog.append("[discovery] 全网段端口扫描命中目标: $normalizedScheme://$foundInSweep:$targetPort")
            return@withContext "$normalizedScheme://$foundInSweep:$targetPort"
        }
        null
    }

    /**
     * Performs a full LAN + hotspot multi-port scan (ARP neighbors + active /24 subnets)
     * and writes structured diagnostic logs for future analysis & development.
     */
    suspend fun scanLanPorts(primaryPort: Int, extraPortsRaw: String = ""): LanScanReport = withContext(Dispatchers.IO) {
        val startedAt = System.currentTimeMillis()
        val ports = parsePorts(primaryPort, extraPortsRaw)
        val subnets = detectLocalSubnets()
        val initialArp = readNeighbors().associateBy { it.ip }

        GatewayLog.append(
            "[scan] 开始局域网端口扫描 | 端口=${ports.joinToString(",")} | 本机局域网接口=" +
                if (subnets.isEmpty()) "无" else subnets.joinToString(", ") { "${it.iface}:${it.localIp}/${it.prefixLength}" }
        )

        val localIps = subnets.map { it.localIp }.toSet()
        val candidateIps = LinkedHashSet<String>()
        initialArp.keys.forEach { candidateIps.add(it) }
        subnets.forEach { subnet ->
            for (host in 1..254) {
                val ip = "${subnet.prefix24}.$host"
                if (ip !in localIps) {
                    candidateIps.add(ip)
                }
            }
        }

        val sem = Semaphore(SCAN_CONCURRENCY)
        val openMap = coroutineScope {
            candidateIps.map { ip ->
                async(Dispatchers.IO) {
                    val foundPorts = mutableListOf<OpenPortInfo>()
                    for (port in ports) {
                        val rtt = sem.withPermit { probeTcpPort(ip, port, 220) }
                        if (rtt != null) {
                            val banner = probeHttpBanner(ip, port, 300)
                            foundPorts.add(OpenPortInfo(port = port, rttMs = rtt, banner = banner))
                        }
                    }
                    ip to foundPorts
                }
            }.awaitAll().toMap()
        }

        // Re-read ARP table after active TCP probes so kernel populates MAC addresses of responsive hosts
        val postArp = readNeighbors().associateBy { it.ip }

        val mergedIps = LinkedHashSet<String>()
        openMap.filterValues { it.isNotEmpty() }.keys.forEach { mergedIps.add(it) }
        postArp.keys.forEach { mergedIps.add(it) }
        initialArp.keys.forEach { mergedIps.add(it) }

        val entries = mergedIps.map { ip ->
            val arp = postArp[ip] ?: initialArp[ip]
            val openPorts = openMap[ip].orEmpty()
            val primaryOpen = openPorts.any { it.port == primaryPort }
            NeighborEntry(
                ip = ip,
                mac = arp?.mac ?: "",
                state = arp?.state ?: if (openPorts.isNotEmpty()) "TCP_OPEN" else "UNKNOWN",
                iface = arp?.iface ?: findMatchingIface(ip, subnets),
                portOpen = primaryOpen,
                openPorts = openPorts,
            )
        }.sortedWith(
            compareByDescending<NeighborEntry> { it.portOpen }
                .thenByDescending { it.openPorts.size }
                .thenBy { ipSortKey(it.ip) }
        )

        val durationMs = System.currentTimeMillis() - startedAt
        val openHostCount = entries.count { it.openPorts.isNotEmpty() }
        GatewayLog.append(
            "[scan] 扫描完成 | 耗时=${durationMs}ms | 探测IP=${candidateIps.size} | 发现设备=${entries.size} | 开放端口主机=$openHostCount"
        )
        entries.forEach { host ->
            val portSummary = if (host.openPorts.isEmpty()) {
                "无目标端口开放"
            } else {
                host.openPorts.joinToString(", ") { p ->
                    val b = if (p.banner.isNotBlank()) " <${p.banner}>" else ""
                    "${p.port}(${p.rttMs}ms)$b"
                }
            }
            val macStr = host.mac.ifBlank { "未知MAC" }
            val ifaceStr = host.iface.ifBlank { "-" }
            GatewayLog.append("[scan] host ip=${host.ip} mac=$macStr iface=$ifaceStr state=${host.state} ports=[$portSummary]")
        }

        LanScanReport(
            subnets = subnets,
            scannedPorts = ports,
            totalProbedIps = candidateIps.size,
            durationMs = durationMs,
            entries = entries,
        )
    }

    fun detectLocalSubnets(): List<LocalSubnet> {
        val subnets = mutableListOf<LocalSubnet>()
        val seenPrefix = mutableSetOf<String>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return emptyList()
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                val name = nif.name ?: continue
                if (name.startsWith("rmnet") || name.startsWith("ccmni") || name.startsWith("tun") || name.startsWith("dummy")) {
                    continue
                }
                for (ia in nif.interfaceAddresses) {
                    val addr = ia.address
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (!isPrivateLanIp(ip)) continue
                        val parts = ip.split('.')
                        if (parts.size != 4) continue
                        val prefix24 = "${parts[0]}.${parts[1]}.${parts[2]}"
                        if (seenPrefix.add("$name|$prefix24")) {
                            subnets.add(
                                LocalSubnet(
                                    iface = name,
                                    localIp = ip,
                                    prefix24 = prefix24,
                                    prefixLength = ia.networkPrefixLength.toInt(),
                                )
                            )
                        }
                    }
                }
            }
        } catch (e: Exception) {
            GatewayLog.append("[scan] 读取本机网卡失败: ${e.message}")
        }
        return subnets.sortedByDescending { isHotspotInterface(it.iface) }
    }

    private fun isHotspotInterface(name: String): Boolean {
        val lower = name.lowercase()
        return lower.startsWith("ap") || lower.startsWith("swlan") || lower.startsWith("softap") || lower.startsWith("wlan")
    }

    private fun findMatchingIface(ip: String, subnets: List<LocalSubnet>): String {
        val parts = ip.split('.')
        if (parts.size != 4) return ""
        val prefix = "${parts[0]}.${parts[1]}.${parts[2]}"
        return subnets.firstOrNull { it.prefix24 == prefix }?.iface ?: ""
    }

    private fun readNeighbors(): List<NeighborEntry> {
        val res = RootIptables.runRoot("ip -4 neigh show")
        val lines = if (res.exitCode == 0 && res.stdout.isNotBlank()) {
            res.stdout.lines()
        } else {
            readProcNetArp()
        }
        if (lines.isEmpty()) return emptyList()

        val result = mutableListOf<NeighborEntry>()
        val seen = mutableSetOf<String>()
        lines.forEach { rawLine ->
            val parts = rawLine.trim().split(Regex("\\s+"))
            if (parts.isEmpty()) return@forEach
            val ip = parts[0]
            if (!ipv4Regex.matches(ip) || !isPrivateLanIp(ip)) return@forEach

            val state = parts.lastOrNull()?.uppercase() ?: ""
            if (state == "FAILED" || state == "INCOMPLETE") return@forEach

            val devIdx = parts.indexOf("dev")
            val iface = if (devIdx >= 0 && devIdx + 1 < parts.size) parts[devIdx + 1] else ""

            val lladdrIdx = parts.indexOf("lladdr")
            val mac = if (lladdrIdx >= 0 && lladdrIdx + 1 < parts.size) parts[lladdrIdx + 1] else ""
            if (seen.add(ip)) {
                result.add(NeighborEntry(ip = ip, mac = mac, state = state, iface = iface))
            }
        }
        return result
    }

    private fun readProcNetArp(): List<String> {
        return try {
            val f = File("/proc/net/arp")
            if (!f.exists() || !f.canRead()) return emptyList()
            f.readLines().drop(1).mapNotNull { line ->
                val p = line.trim().split(Regex("\\s+"))
                if (p.size >= 6 && p[3] != "00:00:00:00:00:00") {
                    "${p[0]} dev ${p[5]} lladdr ${p[3]} REACHABLE"
                } else {
                    null
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun isPrivateLanIp(ip: String): Boolean {
        if (ip.startsWith("192.168.") || ip.startsWith("10.")) return true
        if (ip.startsWith("172.")) {
            val second = ip.split('.').getOrNull(1)?.toIntOrNull() ?: return false
            return second in 16..31
        }
        return false
    }

    private fun probeTcpPort(ip: String, port: Int, timeoutMs: Int): Long? {
        val t0 = System.nanoTime()
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            }
        } catch (_: Exception) {
            null
        }
    }

    private val insecureSslSocketFactory by lazy {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(tm), SecureRandom())
        }.socketFactory
    }

    /**
     * Lightweight TLS/HTTP HEAD probe to capture protocol, status line & Server header for diagnostic logging.
     */
    private fun probeHttpBanner(ip: String, port: Int, timeoutMs: Int): String {
        val preferTls = port == 443 || port == 8443 || port == 9888
        if (preferTls) {
            val tlsBanner = probeTlsHttpBanner(ip, port, timeoutMs + 250)
            if (tlsBanner.isNotBlank()) return tlsBanner
        }
        val plainBanner = probePlainHttpBanner(ip, port, timeoutMs)
        if (plainBanner.isNotBlank()) return plainBanner
        if (!preferTls) {
            return probeTlsHttpBanner(ip, port, timeoutMs + 250)
        }
        return ""
    }

    private fun probeTlsHttpBanner(ip: String, port: Int, timeoutMs: Int): String {
        return try {
            Socket().use { rawSocket ->
                rawSocket.connect(InetSocketAddress(ip, port), timeoutMs)
                rawSocket.soTimeout = timeoutMs
                (insecureSslSocketFactory.createSocket(rawSocket, ip, port, true) as SSLSocket).use { ssl ->
                    ssl.soTimeout = timeoutMs
                    ssl.startHandshake()
                    val writer = OutputStreamWriter(ssl.outputStream, Charsets.US_ASCII)
                    writer.write("HEAD / HTTP/1.1\r\nHost: $ip:$port\r\nConnection: close\r\n\r\n")
                    writer.flush()
                    val reader = BufferedReader(InputStreamReader(ssl.inputStream, Charsets.ISO_8859_1))
                    val statusLine = reader.readLine()?.trim()
                    if (statusLine.isNullOrBlank()) return "HTTPS"
                    if (!statusLine.startsWith("HTTP/")) return "HTTPS | ${statusLine.take(32)}"
                    var server = ""
                    for (i in 0 until 8) {
                        val hdr = reader.readLine() ?: break
                        if (hdr.isBlank()) break
                        if (hdr.startsWith("Server:", ignoreCase = true)) {
                            server = hdr.substringAfter(":").trim().take(28)
                        }
                    }
                    if (server.isNotBlank()) "HTTPS $statusLine | $server" else "HTTPS ${statusLine.take(32)}"
                }
            }
        } catch (_: Exception) {
            ""
        }
    }

    private fun probePlainHttpBanner(ip: String, port: Int, timeoutMs: Int): String {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                socket.soTimeout = timeoutMs
                val writer = OutputStreamWriter(socket.getOutputStream(), Charsets.US_ASCII)
                writer.write("HEAD / HTTP/1.1\r\nHost: $ip:$port\r\nConnection: close\r\n\r\n")
                writer.flush()
                val reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.ISO_8859_1))
                val statusLine = reader.readLine()?.trim() ?: return ""
                if (!statusLine.startsWith("HTTP/")) return statusLine.take(40)
                var server = ""
                for (i in 0 until 8) {
                    val hdr = reader.readLine() ?: break
                    if (hdr.isBlank()) break
                    if (hdr.startsWith("Server:", ignoreCase = true)) {
                        server = hdr.substringAfter(":").trim().take(32)
                    }
                }
                if (server.isNotBlank()) "$statusLine | $server" else statusLine.take(40)
            }
        } catch (_: Exception) {
            ""
        }
    }

    private fun ipSortKey(ip: String): Long {
        val parts = ip.split('.')
        if (parts.size != 4) return Long.MAX_VALUE
        return parts.fold(0L) { acc, s -> (acc shl 8) + (s.toLongOrNull() ?: 0L) }
    }
}
