package com.example.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.example.BuildConfig
import com.example.MainActivity
import com.example.R
import com.example.data.DeadServerStore
import com.example.data.SoliSpiritRepository
import com.example.data.VerifiedServerPoolStore
import com.example.model.V2RayConfig
import com.example.model.V2RayConfigParser
import com.example.telemetry.MehTelemetry
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import org.amnezia.awg.hevtunnel.TProxyService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

enum class VpnLogLevel {
  SYSTEM,
  SOURCE,
  SCAN,
  SUCCESS,
  ERROR,
}

data class VpnRealtimeLog(
  val message: String,
  val level: VpnLogLevel = VpnLogLevel.SYSTEM,
)

data class VpnTunnelSession(
  val isRunning: Boolean = false,
  val serverName: String = "",
  val serverAddress: String = "",
  val serverPort: Int = 0,
  val protocolLabel: String = "",
  val currentPingMs: Long = 0L,
  val localProxyPort: Int = 0,
  val errorMessage: String? = null,
)

class MehVpnService : VpnService() {

  private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private var vpnInterface: ParcelFileDescriptor? = null
  private val poolLock = Any()
  @Volatile private var serverPool: List<V2RayConfig> = emptyList()
  private val poolCursor = AtomicInteger(0)
  @Volatile private var activeConfigState: V2RayConfig? = null
  @Volatile private var activeUseFragment: Boolean = false
  @Volatile private var localSocksPort: Int = 0
  @Volatile private var nativeCoreStarted: Boolean = false
  @Volatile private var hevTunnelRunning: Boolean = false

  private var connectJob: Job? = null
  private var keepAliveJob: Job? = null
  private var refineJob: Job? = null
  private var topUpPoolJob: Job? = null
  @Volatile private var sessionConnectedAtMs: Long = 0L
  @Volatile private var initialUpgradeCompleted: Boolean = false

  private val nodeRepository by lazy { SoliSpiritRepository() }
  @Volatile private var refineBatchIndex: Int = 0
  private val allSubBatches by lazy { SoliSpiritRepository.SOLISPIRIT_SOURCES.chunked(4) }

  @Volatile private var underlyingPhysicalNetwork: Network? = null
  private var networkCallback: ConnectivityManager.NetworkCallback? = null

  override fun onCreate() {
    super.onCreate()
    VerifiedServerPoolStore.resetCachesIfAppUpdated(applicationContext, BuildConfig.VERSION_CODE)
    MehTelemetry.initialize(this)
    registerPhysicalNetworkTracker()
    BackgroundServerScanScheduler.ensurePeriodicScheduled(applicationContext)
    observeBackgroundVerifiedPool()
  }

  private fun observeBackgroundVerifiedPool() {
    serviceScope.launch {
      VerifiedServerPoolStore.poolUpdates.collect { freshServers ->
        if (!_tunnelSession.value.isRunning || freshServers.isEmpty()) return@collect
        val added = appendFreshStandbyServers(freshServers)
        if (added > 0) {
          android.util.Log.i(
            "MehVpnService",
            "Added $added freshly verified background server(s) to standby pool",
          )
        }
      }
    }
  }

  private fun registerPhysicalNetworkTracker() {
    try {
      val cm = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
      val requestBuilder =
        NetworkRequest.Builder()
          .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
          .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
      val callback =
        object : ConnectivityManager.NetworkCallback() {
          override fun onAvailable(network: Network) {
            underlyingPhysicalNetwork = network
          }

          override fun onLost(network: Network) {
            if (underlyingPhysicalNetwork == network) {
              underlyingPhysicalNetwork = null
            }
          }
        }
      cm.registerNetworkCallback(requestBuilder.build(), callback)
      networkCallback = callback
    } catch (_: Exception) {}
  }

  private fun unregisterPhysicalNetworkTracker() {
    try {
      val cm = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager
      val cb = networkCallback
      if (cm != null && cb != null) {
        cm.unregisterNetworkCallback(cb)
      }
    } catch (_: Exception) {}
    networkCallback = null
  }

  private fun protectOutboundSocket(socket: Socket): Boolean {
    return try {
      protect(socket)
    } catch (_: Exception) {
      false
    }
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    when (intent?.action) {
      ACTION_SWITCH_SERVER -> {
        handleManualSwitchServer()
        return START_STICKY
      }
      ACTION_DISCONNECT -> {
        stopTunnel()
        return START_NOT_STICKY
      }
      ACTION_CONNECT -> {
        val rawUri = intent.getStringExtra(EXTRA_RAW_URI).orEmpty()
        val resolvedIp = intent.getStringExtra(EXTRA_RESOLVED_IP).orEmpty()
        val primaryProfile = intent.getStringExtra(EXTRA_FRAGMENT_PROFILE).orEmpty()
        val primaryCiphers = intent.getStringExtra(EXTRA_CIPHER_SUITES).orEmpty()
        val candidateUris = intent.getStringArrayListExtra(EXTRA_CANDIDATE_URIS).orEmpty()
        val candidateIps = intent.getStringArrayListExtra(EXTRA_CANDIDATE_IPS).orEmpty()
        val candidateProfiles = intent.getStringArrayListExtra(EXTRA_CANDIDATE_PROFILES).orEmpty()
        val candidateCiphers = intent.getStringArrayListExtra(EXTRA_CANDIDATE_CIPHERS).orEmpty()

        val parsedPrimary = V2RayConfigParser.parseSingleUri(rawUri)
        val serverName =
          intent.getStringExtra(EXTRA_SERVER_NAME) ?: parsedPrimary?.cleanTitle ?: "V2Ray Server"
        val initialPing = intent.getLongExtra(EXTRA_INITIAL_PING, 80L)

        if (parsedPrimary == null) {
          stopTunnel("کانفیگ سرور نامعتبر است")
          return START_NOT_STICKY
        }

        val candidateConfigs = mutableListOf<V2RayConfig>()
        candidateConfigs.add(
          parsedPrimary.copy(
            resolvedIp = resolvedIp,
            latencyMs = initialPing,
            fragmentProfile = primaryProfile.ifBlank { parsedPrimary.fragmentProfile },
            cipherSuites = primaryCiphers.ifBlank { parsedPrimary.cipherSuites },
          )
        )
        for (i in candidateUris.indices) {
          val uri = candidateUris[i]
          val ip = candidateIps.getOrNull(i).orEmpty()
          val prof = candidateProfiles.getOrNull(i).orEmpty()
          val ciph = candidateCiphers.getOrNull(i).orEmpty()
          val cfg = V2RayConfigParser.parseSingleUri(uri)
          if (cfg != null) {
            val withProfile =
              cfg.copy(
                resolvedIp = ip,
                fragmentProfile = prof.ifBlank { cfg.fragmentProfile },
                cipherSuites = ciph.ifBlank { cfg.cipherSuites },
              )
            if (candidateConfigs.none { it.endpointKey == withProfile.endpointKey }) {
              candidateConfigs.add(withProfile)
            }
          }
        }

        createNotificationChannel()
        val notification = buildForegroundNotification(serverName, initialPing)
        startForeground(NOTIFICATION_ID, notification)

        connectJob?.cancel()
        connectJob =
          serviceScope.launch {
            startTunnelAsync(
              configs = candidateConfigs,
              serverName = serverName,
              initialPing = initialPing,
            )
          }
        return START_STICKY
      }
      else -> return START_NOT_STICKY
    }
  }

  private fun startTunnelAsync(
    configs: List<V2RayConfig>,
    serverName: String,
    initialPing: Long,
  ) {
    try {
      stopHevTunnel()
      stopNativeXray()
      try {
        vpnInterface?.close()
      } catch (_: Exception) {}
      vpnInterface = null

      val deadKeys = DeadServerStore.deadKeys(applicationContext)
      val backgroundBackups =
        VerifiedServerPoolStore.getFastest(applicationContext)
          .filter { it.endpointKey !in deadKeys }
      val mergedInputConfigs =
        (configs + backgroundBackups)
          .distinctBy { it.endpointKey }
          .take(MAX_STANDBY_POOL_SIZE)

      val effectiveConfigs =
        mergedInputConfigs.map { cfg ->
          val ip =
            cfg.resolvedIp.ifBlank {
              V2RayOutboundClient.resolveEndpointIpv4(cfg.address).orEmpty()
            }
          cfg.copy(resolvedIp = ip)
        }

      synchronized(poolLock) {
        serverPool = effectiveConfigs
        poolCursor.set(0)
      }

      // Allocate one fixed local SOCKS5 port for this VPN session.
      // hev-socks5-tunnel owns the Android TUN interface (`tunFd`) permanently while native Xray
      // listens on `127.0.0.1:fixedSocksPort` (`socks-in`), so server switches hot-swap Xray
      // seamlessly without tearing down the OS VPN interface.
      val fixedSocksPort = NativeXrayEngine.allocateLocalPort()
      localSocksPort = fixedSocksPort

      var startedConfig: V2RayConfig? = null
      var verifiedPingMs: Long = initialPing
      var connectedReport: SocialProbeReport? = null
      var dnsYoutubeOnlyFallback: Triple<V2RayConfig, Boolean, SocialProbeReport>? = null
      var tcpOnlyFallback: Triple<V2RayConfig, Boolean, SocialProbeReport>? = null
      var extraSocialSearchTries = 0
      var extraDnsSearchTries = 0
      var lastError: String? = null
      for (idx in effectiveConfigs.indices) {
        val candidate = effectiveConfigs[idx]
        if (!NativeXrayEngine.supportsNativeXray(candidate)) continue
        emitRealtimeLog(
          "راه‌اندازی و تست هسته Xray روی ${candidate.cleanTitle}...",
          VpnLogLevel.SCAN,
        )
        val (verifiedCfg, report, candidateErr) =
          launchVerifiedNativeXraySocksWithReport(
            candidate = candidate,
            socksPort = fixedSocksPort,
            verifyTimeoutMs = 4500,
          )
        if (verifiedCfg != null && report != null && report.anyPassed) {
          val livePing = report.bestLatencyMs ?: initialPing
          val hasMoreCandidates = idx + 1 < effectiveConfigs.size
          if (!report.dnsPassed && hasMoreCandidates && extraDnsSearchTries < 4) {
            if (tcpOnlyFallback == null || (report.socialPassed && !tcpOnlyFallback.third.socialPassed)) {
              tcpOnlyFallback = Triple(verifiedCfg, activeUseFragment, report)
            }
            extraDnsSearchTries++
            emitRealtimeLog(
              "این سرور در تست واقعی DNS پاسخ نداد؛ بررسی سرور بعدی...",
              VpnLogLevel.SCAN,
            )
            stopNativeXray()
            continue
          }
          // Prefer a server that passes both real DNS and Instagram/Twitter over a YouTube-only node.
          if (!report.socialPassed && hasMoreCandidates && extraSocialSearchTries < 2) {
            if (report.dnsPassed && dnsYoutubeOnlyFallback == null) {
              dnsYoutubeOnlyFallback = Triple(verifiedCfg, activeUseFragment, report)
            } else if (!report.dnsPassed && tcpOnlyFallback == null) {
              tcpOnlyFallback = Triple(verifiedCfg, activeUseFragment, report)
            }
            extraSocialSearchTries++
            emitRealtimeLog(
              "این سرور فقط یوتیوب را باز کرد (اینستاگرام/توییتر پاسخ نداد)؛ بررسی سرور بعدی...",
              VpnLogLevel.SCAN,
            )
            stopNativeXray()
            continue
          }
          startedConfig = verifiedCfg
          verifiedPingMs = livePing
          connectedReport = report
          synchronized(poolLock) { poolCursor.set(idx) }
          break
        }
        stopNativeXray()
        if (candidateErr != null) {
          lastError = candidateErr
        } else if (lastError == null) {
          lastError = "سرور ${candidate.cleanTitle} ترافیک اینترنت را عبور نداد"
        }
        DeadServerStore.markDead(applicationContext, candidate.endpointKey)
        VerifiedServerPoolStore.removeEndpoint(applicationContext, candidate.endpointKey)
      }

      val bestFallback = dnsYoutubeOnlyFallback ?: tcpOnlyFallback
      if (startedConfig == null && bestFallback != null) {
        val (fallbackCfg, fallbackFrag, fallbackReport) = bestFallback
        val restoreErr =
          launchNativeXraySocksCore(
            config = fallbackCfg,
            socksPort = fixedSocksPort,
            useFragmentOverride = fallbackFrag,
          )
        if (restoreErr == null) {
          startedConfig = fallbackCfg
          verifiedPingMs = fallbackReport.bestLatencyMs ?: initialPing
          connectedReport = fallbackReport
          val fallbackIdx = effectiveConfigs.indexOfFirst { it.endpointKey == fallbackCfg.endpointKey }
          if (fallbackIdx >= 0) {
            synchronized(poolLock) { poolCursor.set(fallbackIdx) }
          }
        }
      }

      val active =
        startedConfig
          ?: throw IllegalStateException(
            lastError ?: "هیچ‌یک از سرورها از هسته Xray عبور نکردند"
          )

      val effectiveName = active.cleanTitle.ifBlank { serverName }
      val effectivePing = verifiedPingMs.coerceAtLeast(1L)

      if (connectJob?.isActive == false) {
        stopNativeXray()
        return
      }

      // Establish IPv4-only Android TUN interface (/24 subnet matching Xray & Android 9+ routing)
      // bridged by hev-socks5-tunnel using real DNS (1.1.1.1 & 8.8.8.8 routed through Xray
      // `dns-out` -> DoH/TCP over proxy, zero Fake-IP / mapdns, port 853 DoT blocked).
      // IMPORTANT: Do NOT add an IPv6 address/route and do NOT call `allowFamily(AF_INET6)`!
      // Android automatically fails IPv6 fast (`ENETUNREACH`), preventing AAAA stalls & IPv6 leaks.
      val builder =
        Builder()
          .setSession("MEH • $effectiveName")
          .setMtu(TUN_MTU)
          .addAddress(TUN_IPV4_ADDRESS, 24)
          .addRoute("0.0.0.0", 0)
          .addDnsServer(PRIMARY_DNS_ADDRESS)
          .addDnsServer(SECONDARY_DNS_ADDRESS)

      try {
        builder.addDisallowedApplication(packageName)
      } catch (_: Exception) {}

      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        builder.setMetered(false)
      }

      val establishedPfd =
        builder.establish() ?: throw IllegalStateException("TUN establish returned null")
      vpnInterface = establishedPfd

      val hevYaml =
        GfwKnockerXrayCore.buildHevSocks5TunnelYaml(
          socksPort = fixedSocksPort,
          tunMtu = TUN_MTU,
          tunIpv4 = TUN_IPV4_ADDRESS,
          tunIpv6 = null,
        )
      val hevConfigFile = File(filesDir, "hev_socks5_tunnel.yml")
      hevConfigFile.writeText(hevYaml)
      TProxyService.TProxyStartService(hevConfigFile.absolutePath, establishedPfd.fd)
      hevTunnelRunning = true

      _tunnelSession.value =
        VpnTunnelSession(
          isRunning = true,
          serverName = effectiveName,
          serverAddress = active.address,
          serverPort = active.port,
          protocolLabel = active.protocol.label,
          currentPingMs = effectivePing,
          localProxyPort = fixedSocksPort,
          errorMessage = null,
        )

      sessionConnectedAtMs = System.currentTimeMillis()
      initialUpgradeCompleted = effectivePing <= FAST_ENOUGH_PING_MS
      VerifiedServerPoolStore.upsertVerified(
        applicationContext,
        listOf(active.copy(latencyMs = effectivePing)),
      )

      emitRealtimeLog(
        "متصل و تایید شد: $effectiveName (${active.protocol.label} • پینگ ${effectivePing}ms)",
        VpnLogLevel.SUCCESS,
      )
      connectedReport?.let { report ->
        emitRealtimeLog(
          report.formatDiagnosticLog(),
          if (report.socialPassed) VpnLogLevel.SUCCESS else VpnLogLevel.SYSTEM,
        )
      }

      startProtectedKeepAliveProbe(effectiveName, effectivePing)
      startBackgroundNodeRefinement(effectivePing)
    } catch (ce: CancellationException) {
      throw ce
    } catch (t: Throwable) {
      MehTelemetry.logError(
        stage = "vpn_tunnel_establish",
        errorMessage = t.localizedMessage ?: t.javaClass.simpleName,
        throwable = t,
      )
      stopTunnel("خطا در راه‌اندازی هسته Xray:\n${t.localizedMessage ?: t.javaClass.simpleName}")
    }
  }

  private fun launchVerifiedNativeXraySocksWithReport(
    candidate: V2RayConfig,
    socksPort: Int,
    verifyTimeoutMs: Int = 4500,
  ): Triple<V2RayConfig?, SocialProbeReport?, String?> {
    val defaultFrag =
      candidate.fragmentProfile.isNotBlank() &&
        !candidate.fragmentProfile.equals("direct_tls", ignoreCase = true)
    var lastError: String? = null
    for (fragMode in listOf(defaultFrag, !defaultFrag)) {
      val startErr =
        launchNativeXraySocksCore(
          config = candidate,
          socksPort = socksPort,
          useFragmentOverride = fragMode,
        )
      if (startErr != null) {
        lastError = startErr
        break
      }
      val report = probeSocialConnectivityOverSocks(socksPort, timeoutMs = verifyTimeoutMs)
      if (report.anyPassed) {
        val verifiedCfg = activeConfigState ?: candidate
        return Triple(verifiedCfg, report, null)
      }
    }
    return Triple(null, null, lastError)
  }

  private fun launchVerifiedNativeXraySocks(
    candidate: V2RayConfig,
    socksPort: Int,
    verifyTimeoutMs: Int = 4500,
  ): Triple<V2RayConfig?, Long?, String?> {
    val defaultFrag =
      candidate.fragmentProfile.isNotBlank() &&
        !candidate.fragmentProfile.equals("direct_tls", ignoreCase = true)
    var lastError: String? = null
    for (fragMode in listOf(defaultFrag, !defaultFrag)) {
      val startErr =
        launchNativeXraySocksCore(
          config = candidate,
          socksPort = socksPort,
          useFragmentOverride = fragMode,
        )
      if (startErr != null) {
        lastError = startErr
        break
      }
      val livePing = verifyRealPathViaProxy(socksPort, timeoutMs = verifyTimeoutMs)
      if (livePing != null) {
        val verifiedCfg = activeConfigState ?: candidate
        return Triple(verifiedCfg, livePing, null)
      }
    }
    return Triple(null, null, lastError)
  }

  /**
   * Starts (or hot-restarts) native Go Xray-core in SOCKS5-only inbound mode while
   * `hev-socks5-tunnel` permanently owns the Android TUN file descriptor.
   */
  private fun launchNativeXraySocksCore(
    config: V2RayConfig,
    socksPort: Int,
    useFragmentOverride: Boolean? = null,
  ): String? {
    if (socksPort <= 0) return "Invalid local SOCKS5 port"
    val resolvedConfig =
      if (config.resolvedIp.isNotBlank()) {
        config
      } else {
        val ip = V2RayOutboundClient.resolveEndpointIpv4(config.address).orEmpty()
        config.copy(resolvedIp = ip)
      }

    val effectiveFragment =
      useFragmentOverride
        ?: (resolvedConfig.fragmentProfile.isNotBlank() &&
          !resolvedConfig.fragmentProfile.equals("direct_tls", ignoreCase = true))
    val xrayJson =
      GfwKnockerXrayCore.buildXrayCoreJson(
        config = resolvedConfig,
        includeTunInbound = false,
        tunMtu = TUN_MTU,
        localSocksPort = socksPort,
        useFragment = effectiveFragment,
      )
    try {
      File(filesDir, "active_v2ray_config.json").writeText(xrayJson)
    } catch (_: Exception) {}

    val result =
      NativeXrayEngine.startTunnel(
        datDir = filesDir.absolutePath,
        tunFd = null,
        configJson = xrayJson,
        protectFd = { fd ->
          if (vpnInterface == null) {
            true
          } else {
            try {
              protect(fd)
            } catch (_: Throwable) {
              true
            }
          }
        },
      )

    return if (result.success) {
      nativeCoreStarted = true
      activeConfigState = resolvedConfig
      activeUseFragment = effectiveFragment
      localSocksPort = socksPort
      null
    } else {
      nativeCoreStarted = false
      result.error ?: "Failed to start Xray core"
    }
  }

  private fun stopHevTunnel() {
    if (hevTunnelRunning) {
      hevTunnelRunning = false
      try {
        TProxyService.TProxyStopService()
      } catch (_: Throwable) {}
    }
  }

  private fun stopNativeXray() {
    if (nativeCoreStarted || NativeXrayEngine.isRunning()) {
      nativeCoreStarted = false
      try {
        NativeXrayEngine.stopTunnel()
      } catch (_: Throwable) {}
    }
  }

  private fun currentActiveConfig(): V2RayConfig? =
    activeConfigState ?: synchronized(poolLock) { serverPool.firstOrNull() }

  private fun currentPoolSnapshot(): List<V2RayConfig> =
    synchronized(poolLock) { serverPool }

  private fun switchToNextHealthyNode(reason: String): V2RayConfig? {
    val socksPort = localSocksPort
    if (socksPort <= 0) return currentActiveConfig()
    val previousActive = currentActiveConfig()
    val previousFrag = activeUseFragment
    val candidate =
      synchronized(poolLock) {
        if (serverPool.isEmpty()) return previousActive
        val nextIdx = (poolCursor.get() + 1) % serverPool.size
        poolCursor.set(nextIdx)
        serverPool[nextIdx]
      }
    val err = launchNativeXraySocksCore(candidate, socksPort)
    if (err == null) {
      android.util.Log.i(
        "MehVpnService",
        "Switched native Xray node ($reason) -> ${candidate.cleanTitle}",
      )
      return candidate
    }
    if (previousActive != null) {
      launchNativeXraySocksCore(previousActive, socksPort, useFragmentOverride = previousFrag)
    }
    return previousActive
  }

  private fun replaceServerPool(newPool: List<V2RayConfig>): V2RayConfig? {
    val clean =
      newPool
        .filter { NativeXrayEngine.supportsNativeXray(it) }
        .distinctBy { it.endpointKey }
    if (clean.isEmpty()) return null
    val socksPort = localSocksPort
    if (socksPort <= 0) return clean.first()
    val previousActive = currentActiveConfig()
    val previousFrag = activeUseFragment

    val swapped =
      executeSafeServerSwap(
        candidates = clean.take(3),
        previousActive = previousActive,
        preVerifyIsolated = { candidate ->
          NativeXrayEngine.pingConfig(
            datDir = filesDir.absolutePath,
            tempDir = cacheDir,
            config = candidate,
            timeoutSec = 4,
            protectFd = { fd ->
              if (vpnInterface == null) true else try { protect(fd) } catch (_: Throwable) { true }
            },
          )
        },
        launchAndVerifyLive = { candidate ->
          val (verifiedCfg, livePing, _) =
            launchVerifiedNativeXraySocks(
              candidate = candidate,
              socksPort = socksPort,
              verifyTimeoutMs = 4000,
            )
          if (verifiedCfg != null && livePing != null) verifiedCfg to livePing else null
        },
        restorePrevious = { prev ->
          launchNativeXraySocksCore(prev, socksPort, useFragmentOverride = previousFrag)
        },
        isLiveCoreRunning = { NativeXrayEngine.isRunning() },
      )

    if (swapped != null) {
      val (idx, verifiedCfg, livePing) = swapped
      synchronized(poolLock) {
        serverPool = clean
        poolCursor.set(idx)
      }
      return verifiedCfg.copy(latencyMs = livePing)
    }
    return null
  }

  private fun appendToServerPool(more: List<V2RayConfig>): Int {
    if (more.isEmpty()) return currentPoolSnapshot().size
    synchronized(poolLock) {
      val merged =
        (serverPool + more.filter { NativeXrayEngine.supportsNativeXray(it) })
          .distinctBy { it.endpointKey }
          .take(MAX_STANDBY_POOL_SIZE)
      serverPool = merged
      return merged.size
    }
  }

  /**
   * Appends newly discovered verified servers that are not yet in [serverPool] without moving
   * [poolCursor] or interrupting the active tunnel, so repeated manual switches cycle smoothly
   * into newly found background servers.
   */
  private fun appendFreshStandbyServers(candidates: List<V2RayConfig>): Int {
    if (candidates.isEmpty()) return 0
    val deadKeys = DeadServerStore.deadKeys(applicationContext)
    val supported =
      candidates.filter {
        it.endpointKey !in deadKeys && NativeXrayEngine.supportsNativeXray(it)
      }
    if (supported.isEmpty()) return 0
    synchronized(poolLock) {
      val existingKeys = serverPool.map { it.endpointKey }.toSet()
      val brandNew = supported.filter { it.endpointKey !in existingKeys }
      if (brandNew.isEmpty()) return 0
      val merged = (serverPool + brandNew).distinctBy { it.endpointKey }.take(MAX_STANDBY_POOL_SIZE)
      val addedCount = (merged.size - serverPool.size).coerceAtLeast(0)
      serverPool = merged
      return addedCount
    }
  }

  /**
   * Places newly discovered fast standby servers immediately after [active] (index 0) so the next
   * automatic failover or manual switch picks the fastest verified standby server right away
   * without interrupting the current active connection.
   */
  private fun prioritizeStandbyPool(
    active: V2RayConfig,
    standbyCandidates: List<V2RayConfig>,
  ): Int {
    val supportedStandby = standbyCandidates.filter { NativeXrayEngine.supportsNativeXray(it) }
    if (supportedStandby.isEmpty()) return currentPoolSnapshot().size
    synchronized(poolLock) {
      val reordered =
        buildReorderedStandbyPool(
          active = active,
          standbyCandidates = supportedStandby,
          existingPool = serverPool,
          maxSize = MAX_STANDBY_POOL_SIZE,
        )
      serverPool = reordered
      poolCursor.set(0)
      return reordered.size
    }
  }

  private fun verifyNodeCapability(config: V2RayConfig): Long? {
    val directProbe =
      V2RayOutboundClient.verifyHttpsAndDnsCapability(
        config = config,
        timeoutMs = 3500,
        protector = { socket -> protectOutboundSocket(socket) },
      )
    if (directProbe != null) return directProbe
    return NativeXrayEngine.pingConfig(
      datDir = filesDir.absolutePath,
      tempDir = cacheDir,
      config = config,
      timeoutSec = 4,
      protectFd = { fd -> protect(fd) },
    )
  }

  /**
   * Verifies real TLS/HTTPS connectivity through the live local SOCKS5 Xray inbound.
   * Never falls back to plain HTTP port 80 so TLS-broken or captive proxies cannot pass.
   */
  private fun verifyRealPathViaProxy(proxyPort: Int, timeoutMs: Int = 3500): Long? =
    verifyRealPathOverSocks(proxyPort, timeoutMs)

  private fun verifyNodeFully(config: V2RayConfig, proxyPort: Int): Long? {
    val directPing = verifyNodeCapability(config)
    val realPing = verifyRealPathViaProxy(proxyPort)
    return realPing ?: directPing
  }

  private fun failoverToNextVerifiedNode(
    failedCfg: V2RayConfig,
    reason: String,
  ): Pair<V2RayConfig, Long?> {
    val socksPort = localSocksPort
    if (socksPort <= 0) return failedCfg to null
    val failedFrag = activeUseFragment
    appendFreshStandbyServers(VerifiedServerPoolStore.getFastest(applicationContext))
    val standbyCandidates =
      currentPoolSnapshot()
        .filter { it.endpointKey != failedCfg.endpointKey && NativeXrayEngine.supportsNativeXray(it) }
        .take(4)

    val result =
      executeFailoverWithRollback(
        failedCfg = failedCfg,
        standbyCandidates = standbyCandidates,
        launchAndVerify = { candidate ->
          val (verifiedCfg, livePing, _) =
            launchVerifiedNativeXraySocks(
              candidate = candidate,
              socksPort = socksPort,
              verifyTimeoutMs = 4500,
            )
          if (verifiedCfg != null && livePing != null) {
            val idx = currentPoolSnapshot().indexOfFirst { it.endpointKey == verifiedCfg.endpointKey }
            if (idx >= 0) synchronized(poolLock) { poolCursor.set(idx) }
            verifiedCfg to livePing
          } else {
            null
          }
        },
        markDead = { deadCfg ->
          DeadServerStore.markDead(applicationContext, deadCfg.endpointKey)
          VerifiedServerPoolStore.removeEndpoint(applicationContext, deadCfg.endpointKey)
        },
        restoreFailed = { prev ->
          val restoreErr = launchNativeXraySocksCore(prev, socksPort, useFragmentOverride = failedFrag)
          if (restoreErr == null) {
            val idx = currentPoolSnapshot().indexOfFirst { it.endpointKey == prev.endpointKey }
            if (idx >= 0) synchronized(poolLock) { poolCursor.set(idx) }
          }
        },
      )

    if (result.second != null) {
      VerifiedServerPoolStore.upsertVerified(
        applicationContext,
        listOf(result.first.copy(latencyMs = result.second!!)),
      )
    }
    return result
  }

  private fun handleManualSwitchServer() {
    val beforeCfg = currentActiveConfig() ?: return
    val beforeFrag = activeUseFragment
    appendFreshStandbyServers(VerifiedServerPoolStore.getFastest(applicationContext))
    val poolSize = currentPoolSnapshot().size
    if (poolSize <= 1) {
      serviceScope.launch {
        val found =
          try {
            refineNodesOnce(force = true)
          } catch (_: Exception) {
            false
          }
        if (found) {
          currentActiveConfig()?.let { freshCfg ->
            updateSessionAndNotification(freshCfg, freshCfg.latencyMs.coerceAtLeast(1L))
          }
        }
      }
      return
    }

    val switchedCfg = switchToNextHealthyNode("manual") ?: return
    emitRealtimeLog("تعویض دستی به سرور: ${switchedCfg.cleanTitle}", VpnLogLevel.SYSTEM)
    updateSessionAndNotification(switchedCfg, switchedCfg.latencyMs.coerceAtLeast(1L))
    serviceScope.launch {
      var candidate = switchedCfg
      var attempts = 0
      while (attempts < 3) {
        val realPing = verifyRealPathViaProxy(localSocksPort)
        if (realPing != null) {
          VerifiedServerPoolStore.upsertVerified(applicationContext, listOf(candidate.copy(latencyMs = realPing)))
          emitRealtimeLog(
            "سرور جدید متصل شد: ${candidate.cleanTitle} (پینگ ${realPing}ms)",
            VpnLogLevel.SUCCESS,
          )
          updateSessionAndNotification(candidate, realPing)
          return@launch
        }
        attempts++
        DeadServerStore.markDead(applicationContext, candidate.endpointKey)
        VerifiedServerPoolStore.removeEndpoint(applicationContext, candidate.endpointKey)
        if (attempts >= 3) break
        val nextCfg = switchToNextHealthyNode("manual_verification") ?: break
        if (nextCfg.endpointKey == candidate.endpointKey || nextCfg.endpointKey == beforeCfg.endpointKey) break
        candidate = nextCfg
        updateSessionAndNotification(candidate, candidate.latencyMs.coerceAtLeast(1L))
      }

      // None of the switched candidates passed live verification: roll back to the previous working
      // node instead of leaving a dead server active while showing "متصل".
      val socksPort = localSocksPort
      if (socksPort > 0) {
        val restoreErr = launchNativeXraySocksCore(beforeCfg, socksPort, useFragmentOverride = beforeFrag)
        val restoredPing = if (restoreErr == null) verifyRealPathViaProxy(socksPort, timeoutMs = 3500) else null
        if (restoredPing != null) {
          updateSessionAndNotification(beforeCfg, restoredPing)
          emitRealtimeLog(
            "سرورهای جایگزین پاسخ ندادند؛ بازگشت به سرور قبلی (${beforeCfg.cleanTitle} • ${restoredPing}ms)",
            VpnLogLevel.SYSTEM,
          )
          return@launch
        }
      }
      // Previous server also died -> force a fresh scan for a working replacement.
      try {
        refineNodesOnce(force = true)
      } catch (_: Exception) {}
    }
  }

  private fun updateSessionAndNotification(config: V2RayConfig, pingMs: Long) {
    val name = config.cleanTitle.ifBlank { config.address }
    _tunnelSession.value =
      _tunnelSession.value.copy(
        isRunning = true,
        serverName = name,
        serverAddress = config.address,
        serverPort = config.port,
        protocolLabel = config.protocol.label,
        currentPingMs = pingMs,
        localProxyPort = localSocksPort,
        errorMessage = null,
      )
    try {
      val nm = getSystemService(NotificationManager::class.java)
      nm?.notify(NOTIFICATION_ID, buildForegroundNotification(name, pingMs))
    } catch (_: Exception) {}
  }

  private fun startProtectedKeepAliveProbe(
    serverName: String,
    initialPing: Long,
  ) {
    keepAliveJob?.cancel()
    keepAliveJob =
      serviceScope.launch {
        val startedAtMs = System.currentTimeMillis()
        var lastPing = initialPing
        var tickCount = 0
        var consecutiveFailures = 0
        var consecutiveSkippedProbes = 0
        var lastOtherAppsRxBytes = safeOtherAppsRxBytes()

        if (BuildConfig.DEBUG) {
          launch {
            while (isActive) {
              delay(DIAG_LOG_INTERVAL_MS)
              android.util.Log.i("MehDiag", MehDiag.formatCompactSummary())
            }
          }
        }

        while (isActive) {
          delay(if (tickCount == 0) KEEP_ALIVE_FIRST_CHECK_MS else KEEP_ALIVE_INTERVAL_MS)
          tickCount++
          var activeCfg = currentActiveConfig() ?: continue

          val nowOtherRxBytes = safeOtherAppsRxBytes()
          val rxDelta =
            if (lastOtherAppsRxBytes >= 0L && nowOtherRxBytes >= lastOtherAppsRxBytes) {
              nowOtherRxBytes - lastOtherAppsRxBytes
            } else {
              0L
            }
          lastOtherAppsRxBytes = nowOtherRxBytes

          if (rxDelta > 65_536L && consecutiveSkippedProbes < 2) {
            consecutiveSkippedProbes++
            MehDiag.recordRealDownloadBytes(rxDelta)
            MehDiag.recordKeepAliveSkippedActiveTraffic()
            consecutiveFailures = 0
          } else {
            consecutiveSkippedProbes = 0
            MehDiag.recordKeepAliveProbeRun()
            var coreDied = false
            if (!NativeXrayEngine.isRunning() && localSocksPort > 0) {
              coreDied = true
              launchNativeXraySocksCore(activeCfg, localSocksPort, useFragmentOverride = activeUseFragment)
            }
            var realPing = verifyRealPathViaProxy(localSocksPort, timeoutMs = 5500)
            if (realPing == null) {
              delay(2_500L)
              realPing = verifyRealPathViaProxy(localSocksPort, timeoutMs = 5500)
            }
            if (realPing != null) {
              lastPing = realPing
              consecutiveFailures = 0
            } else {
              consecutiveFailures++
              // Require 2 consecutive failed keep-alive ticks (unless Xray actually exited) so a
              // temporary slowdown while Instagram/Twitter downloads media never kills live sockets.
              if (coreDied || consecutiveFailures >= 2) {
                val (switchedCfg, switchedPing) =
                  failoverToNextVerifiedNode(activeCfg, "keep_alive_timeout")
                if (switchedCfg.endpointKey != activeCfg.endpointKey) {
                  activeCfg = switchedCfg
                  consecutiveFailures = 0
                  emitRealtimeLog(
                    "افت یا قطع نود قبلی؛ انتقال خودکار به ${switchedCfg.cleanTitle}" +
                      if (switchedPing != null) " (${switchedPing}ms)" else "",
                    VpnLogLevel.SYSTEM,
                  )
                  if (switchedPing != null) {
                    lastPing = switchedPing
                  } else {
                    launch {
                      try {
                        refineNodesOnce(force = true)
                      } catch (_: Exception) {}
                    }
                  }
                } else {
                  launch {
                    try {
                      refineNodesOnce(force = true)
                    } catch (_: Exception) {}
                  }
                  if (consecutiveFailures == 3) {
                    MehTelemetry.logError(
                      stage = "keep_alive_probe",
                      errorMessage = "3 consecutive keep-alive probes timed out on ${activeCfg.cleanTitle}",
                    )
                  }
                }
              }
            }
          }

          val effectiveServerName = activeCfg.cleanTitle.ifBlank { serverName }
          updateSessionAndNotification(activeCfg.copy(remarks = effectiveServerName), lastPing)

          if (tickCount % HEARTBEAT_EVERY_N_TICKS == 0) {
            val uptimeSeconds = ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(1L)
            MehTelemetry.logActiveSessionHeartbeat(
              serverName = effectiveServerName,
              protocol = activeCfg.protocol.label,
              latencyMs = lastPing,
              uptimeSeconds = uptimeSeconds,
            )
          }
        }
      }
  }

  /**
   * Reads RX bytes for all apps EXCEPT our own process (using standard Android [TrafficStats] +
   * [android.os.Process.myUid]) so background probing never counts as user traffic and we avoid
   * extra JNI stats calls into `hev-socks5-tunnel`.
   */
  private fun safeOtherAppsRxBytes(): Long {
    return try {
      val totalRx = TrafficStats.getTotalRxBytes()
      if (totalRx < 0L) return -1L
      val ownRx = TrafficStats.getUidRxBytes(android.os.Process.myUid()).coerceAtLeast(0L)
      (totalRx - ownRx).coerceAtLeast(0L)
    } catch (_: Throwable) {
      -1L
    }
  }

  /** Reads combined TX + RX bytes for all other apps (excluding our own UID). */
  private fun safeOtherAppsTotalBytes(): Long {
    return try {
      val totalRx = TrafficStats.getTotalRxBytes()
      val totalTx = TrafficStats.getTotalTxBytes()
      if (totalRx < 0L || totalTx < 0L) return -1L
      val myUid = android.os.Process.myUid()
      val ownRx = TrafficStats.getUidRxBytes(myUid).coerceAtLeast(0L)
      val ownTx = TrafficStats.getUidTxBytes(myUid).coerceAtLeast(0L)
      ((totalRx - ownRx).coerceAtLeast(0L) + (totalTx - ownTx).coerceAtLeast(0L))
    } catch (_: Throwable) {
      -1L
    }
  }

  /**
   * Samples other-app network byte counters over [ACTIVE_TRAFFIC_SAMPLE_MS] to detect active
   * downloads, video playback, or calls so a background upgrade never drops an in-progress session.
   */
  private suspend fun isUserTunnelTrafficActive(): Boolean {
    val before = safeOtherAppsTotalBytes()
    if (before < 0L) return false
    delay(ACTIVE_TRAFFIC_SAMPLE_MS)
    val after = safeOtherAppsTotalBytes()
    if (after < before) return false
    return (after - before) >= ACTIVE_TRAFFIC_THRESHOLD_BYTES
  }

  /**
   * Smart, non-disruptive background refinement:
   * - If the initial server is already fast (<= 350ms), warms up a standby pool once and stops
   *   scanning so active calls/downloads and IP stability are never disturbed.
   * - If the initial server is slow (> 350ms), searches during a short 2-minute initial upgrade
   *   window to perform at most ONE upgrade when the tunnel is idle; afterwards (or if user
   *   traffic is active), faster servers are placed at the front of the standby pool for instant
   *   failover or manual switching.
   */
  private fun startBackgroundNodeRefinement(initialPingMs: Long) {
    refineJob?.cancel()
    refineBatchIndex = 0
    refineJob =
      serviceScope.launch {
        if (initialUpgradeCompleted) {
          delay(STANDBY_WARMUP_DELAY_MS)
          if (currentPoolSnapshot().size < STANDBY_POOL_TARGET_SIZE) {
            try {
              refineNodesOnce(force = false)
            } catch (ce: CancellationException) {
              throw ce
            } catch (t: Throwable) {
              android.util.Log.w("MehRefine", "standby warm-up failed: ${t.javaClass.simpleName}")
            }
          }
          return@launch
        }

        emitRealtimeLog(
          "سرور فعلی پینگ ${initialPingMs}ms دارد؛ جستجوی ارتقای یک‌باره در پس‌زمینه فعال شد...",
          VpnLogLevel.SYSTEM,
        )
        delay(REFINE_FIRST_DELAY_MS)
        var attempts = 0
        while (isActive && !initialUpgradeCompleted && attempts < MAX_INITIAL_UPGRADE_ATTEMPTS) {
          val elapsed = System.currentTimeMillis() - sessionConnectedAtMs
          if (elapsed > INITIAL_UPGRADE_WINDOW_MS) break
          attempts++
          var upgraded = false
          try {
            upgraded = refineNodesOnce(force = false)
          } catch (ce: CancellationException) {
            throw ce
          } catch (t: Throwable) {
            android.util.Log.w("MehRefine", "initial upgrade scan failed: ${t.javaClass.simpleName}")
          }
          if (upgraded || initialUpgradeCompleted) break
          val remainingMs = INITIAL_UPGRADE_WINDOW_MS - (System.currentTimeMillis() - sessionConnectedAtMs)
          if (remainingMs <= 3_000L) break
          val stepDelay =
            if (isPhysicalNetworkMetered()) {
              REFINE_RETRY_METERED_MS
            } else {
              REFINE_RETRY_IDLE_MS
            }
          delay(stepDelay.coerceAtMost(remainingMs))
        }
      }
  }

  private suspend fun refineNodesOnce(force: Boolean = false): Boolean {
    val active = currentActiveConfig() ?: return false
    val others = currentPoolSnapshot().filter { it.endpointKey != active.endpointKey }
    val deadKeys = DeadServerStore.deadKeys(applicationContext)
    val batches = allSubBatches
    if (batches.isEmpty() && others.isEmpty()) return false

    val batchIdx = if (batches.isNotEmpty()) (refineBatchIndex++ % batches.size) else 0
    val batch = batches.getOrNull(batchIdx).orEmpty()
    val sourceLabel = batch.firstOrNull()?.repoLabel ?: "ساب‌ها"
    val standbyOnlyMode = !force && (initialUpgradeCompleted || (System.currentTimeMillis() - sessionConnectedAtMs) > INITIAL_UPGRADE_WINDOW_MS)
    emitRealtimeLog(
      if (standbyOnlyMode) {
        "آماده‌سازی صف سرورهای ذخیره ($sourceLabel • دسته ${batchIdx + 1}/${batches.size.coerceAtLeast(1)}) ..."
      } else {
        "جستجوی سرور سریع‌تر در پس‌زمینه ($sourceLabel • دسته ${batchIdx + 1}/${batches.size.coerceAtLeast(1)}) ..."
      },
      VpnLogLevel.SOURCE,
    )

    val batchConfigs =
      if (batch.isNotEmpty()) {
        try {
          nodeRepository.fetchBatchSupportedConfigs(
            sources = batch,
            excludedEndpointKeys = deadKeys + setOf(active.endpointKey),
          )
        } catch (ce: CancellationException) {
          throw ce
        } catch (_: Exception) {
          emptyList()
        }
      } else {
        emptyList()
      }

    val challengers = batchConfigs.filter { it.endpointKey != active.endpointKey }
    if (challengers.isEmpty() && others.isEmpty()) return false

    emitRealtimeLog(
      "تست سرعت ${challengers.size} کانفیگ جدید در پس‌زمینه ...",
      VpnLogLevel.SCAN,
    )

    val fresh =
      nodeRepository.testAndSelectFastestCandidates(
        configs = challengers,
        maxCount = REFINE_POOL_SIZE,
        prioritizedSavedNodes = others,
        maxWaves = 2,
        concurrency = REFINE_CONCURRENCY,
        verifyConcurrency = 3,
      ) { _ -> }
    val nonActiveFresh = fresh.filter { it.endpointKey != active.endpointKey }
    val best = nonActiveFresh.firstOrNull() ?: return false

    // Always place freshly verified fast backups right after the active node in the standby pool
    // and persist them to VerifiedServerPoolStore for future fast reconnects & switches.
    val standbyCount = prioritizeStandbyPool(active, nonActiveFresh)
    VerifiedServerPoolStore.upsertVerified(applicationContext, nonActiveFresh)

    val currentPing = _tunnelSession.value.currentPingMs.coerceAtLeast(1L)
    val elapsedMs = (System.currentTimeMillis() - sessionConnectedAtMs).coerceAtLeast(0L)
    val shouldCheckTraffic =
      !force &&
        !initialUpgradeCompleted &&
        elapsedMs <= INITIAL_UPGRADE_WINDOW_MS &&
        currentPing > FAST_ENOUGH_PING_MS
    val userTrafficBusy = if (shouldCheckTraffic) isUserTunnelTrafficActive() else false

    val decision =
      decideBackgroundRefineAction(
        forceFailover = force,
        initialUpgradeCompleted = initialUpgradeCompleted,
        elapsedSinceConnectMs = elapsedMs,
        currentPingMs = currentPing,
        challengerPingMs = best.latencyMs,
        isUserTrafficActive = userTrafficBusy,
      )

    when (decision) {
      RefineAction.STORE_STANDBY_ONLY -> {
        emitRealtimeLog(
          "صف ذخیره به‌روز شد (${standbyCount - 1} سرور آماده • سریع‌ترین: ${best.cleanTitle} ${best.latencyMs}ms) — اتصال فعلی ثابت ماند.",
          VpnLogLevel.SYSTEM,
        )
        return false
      }
      RefineAction.DEFER_ACTIVE_TRAFFIC -> {
        emitRealtimeLog(
          "سرور سریع‌تر پیدا شد (${best.cleanTitle} • ${best.latencyMs}ms)؛ به‌دلیل مصرف فعال اینترنت، در صف ذخیره قرار گرفت تا اتصال قطع نشود.",
          VpnLogLevel.SYSTEM,
        )
        return false
      }
      RefineAction.UPGRADE_NOW -> {
        emitRealtimeLog(
          "کانفیگ سریع‌تر پیدا شد: ${best.cleanTitle} (${best.protocol.label} • پینگ ${best.latencyMs}ms)",
          VpnLogLevel.SUCCESS,
        )
        val newPool =
          (nonActiveFresh.take(REFINE_POOL_SIZE - 1) + listOf(active) + others)
            .distinctBy { it.endpointKey }
            .take(MAX_STANDBY_POOL_SIZE)
        val newActive = replaceServerPool(newPool) ?: return false
        val upgradedPing = newActive.latencyMs.coerceAtLeast(1L)
        if (!force) {
          initialUpgradeCompleted = true
        }
        updateSessionAndNotification(newActive, upgradedPing)
        emitRealtimeLog(
          if (force) {
            "اتصال به سرور جایگزین برقرار شد: ${newActive.cleanTitle} (${upgradedPing}ms)"
          } else {
            "ارتقای یک‌باره به سرور سریع‌تر انجام شد: ${newActive.cleanTitle} (${upgradedPing}ms) — اتصال برای پایداری ثابت می‌ماند."
          },
          VpnLogLevel.SUCCESS,
        )
        return true
      }
    }
  }

  private fun isPhysicalNetworkMetered(): Boolean {
    return try {
      val cm = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
      val network = underlyingPhysicalNetwork ?: return false
      cm.getNetworkCapabilities(network)
        ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
    } catch (_: Exception) {
      false
    }
  }

  private fun stopTunnel(errorMsg: String? = null) {
    connectJob?.cancel()
    connectJob = null
    keepAliveJob?.cancel()
    keepAliveJob = null
    refineJob?.cancel()
    refineJob = null
    topUpPoolJob?.cancel()
    topUpPoolJob = null
    sessionConnectedAtMs = 0L
    initialUpgradeCompleted = false
    stopHevTunnel()
    stopNativeXray()
    localSocksPort = 0
    activeConfigState = null
    try {
      vpnInterface?.close()
    } catch (_: Exception) {}
    vpnInterface = null

    _tunnelSession.value =
      VpnTunnelSession(
        isRunning = false,
        errorMessage = errorMsg,
      )

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
      stopForeground(STOP_FOREGROUND_REMOVE)
    } else {
      @Suppress("DEPRECATION")
      stopForeground(true)
    }
    BackgroundServerScanScheduler.ensurePeriodicScheduled(applicationContext)
    BackgroundServerScanScheduler.scheduleWarmupIfNeeded(applicationContext)
    stopSelf()
  }

  override fun onRevoke() {
    stopTunnel()
    super.onRevoke()
  }

  override fun onDestroy() {
    connectJob?.cancel()
    keepAliveJob?.cancel()
    refineJob?.cancel()
    topUpPoolJob?.cancel()
    stopHevTunnel()
    stopNativeXray()
    try {
      vpnInterface?.close()
    } catch (_: Exception) {}
    vpnInterface = null
    unregisterPhysicalNetworkTracker()
    _tunnelSession.value = VpnTunnelSession(isRunning = false)
    serviceScope.cancel()
    super.onDestroy()
  }

  private fun createNotificationChannel() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val channel =
        NotificationChannel(
          CHANNEL_ID,
          getString(R.string.vpn_notification_channel),
          NotificationManager.IMPORTANCE_LOW,
        ).apply {
          setShowBadge(false)
        }
      val manager = getSystemService(NotificationManager::class.java)
      manager?.createNotificationChannel(channel)
    }
  }

  private fun buildForegroundNotification(serverName: String, pingMs: Long): Notification {
    val immutableFlag =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0

    val openIntent =
      Intent(this, MainActivity::class.java).apply {
        flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
      }
    val openPendingIntent =
      PendingIntent.getActivity(
        this,
        0,
        openIntent,
        PendingIntent.FLAG_UPDATE_CURRENT or immutableFlag,
      )

    val disconnectIntent =
      Intent(this, MehVpnService::class.java).apply {
        action = ACTION_DISCONNECT
      }
    val disconnectPendingIntent =
      PendingIntent.getService(
        this,
        1,
        disconnectIntent,
        PendingIntent.FLAG_UPDATE_CURRENT or immutableFlag,
      )

    return NotificationCompat.Builder(this, CHANNEL_ID)
      .setSmallIcon(android.R.drawable.ic_lock_lock)
      .setContentTitle(getString(R.string.vpn_notification_title))
      .setContentText("متصل به $serverName • پینگ ${pingMs}ms")
      .setContentIntent(openPendingIntent)
      .setOngoing(true)
      .addAction(
        0,
        getString(R.string.vpn_notification_disconnect),
        disconnectPendingIntent,
      )
      .build()
  }

  internal enum class RefineAction {
    UPGRADE_NOW,
    DEFER_ACTIVE_TRAFFIC,
    STORE_STANDBY_ONLY,
  }

  internal data class SocialProbeReport(
    val youtubeMs: Long?,
    val instagramMs: Long?,
    val twitterMs: Long?,
    val dnsMs: Long? = null,
  ) {
    val anyPassed: Boolean
      get() = youtubeMs != null || instagramMs != null || twitterMs != null

    val socialPassed: Boolean
      get() = instagramMs != null || twitterMs != null

    val dnsPassed: Boolean
      get() = dnsMs != null

    val bestLatencyMs: Long?
      get() = listOfNotNull(instagramMs, twitterMs, youtubeMs).minOrNull()

    fun formatDiagnosticLog(): String {
      fun fmt(ms: Long?): String = if (ms != null) "✓ ${ms}ms" else "✗"
      return "تست مسیر زنده: DNS ${fmt(dnsMs)} • اینستاگرام ${fmt(instagramMs)} • توییتر ${fmt(twitterMs)} • یوتیوب ${fmt(youtubeMs)}"
    }
  }

  companion object {
    const val ACTION_CONNECT = "com.example.vpn.ACTION_CONNECT"
    const val ACTION_DISCONNECT = "com.example.vpn.ACTION_DISCONNECT"
    const val ACTION_SWITCH_SERVER = "com.example.vpn.ACTION_SWITCH_SERVER"

    const val EXTRA_RAW_URI = "extra_raw_uri"
    const val EXTRA_RESOLVED_IP = "extra_resolved_ip"
    const val EXTRA_FRAGMENT_PROFILE = "extra_fragment_profile"
    const val EXTRA_CIPHER_SUITES = "extra_cipher_suites"
    const val EXTRA_CANDIDATE_URIS = "extra_candidate_uris"
    const val EXTRA_CANDIDATE_IPS = "extra_candidate_ips"
    const val EXTRA_CANDIDATE_PROFILES = "extra_candidate_profiles"
    const val EXTRA_CANDIDATE_CIPHERS = "extra_candidate_ciphers"
    const val EXTRA_SERVER_NAME = "extra_server_name"
    const val EXTRA_SERVER_ADDRESS = "extra_server_address"
    const val EXTRA_SERVER_PORT = "extra_server_port"
    const val EXTRA_PROTOCOL_LABEL = "extra_protocol_label"
    const val EXTRA_INITIAL_PING = "extra_initial_ping"
    const val EXTRA_CORE_JSON = "extra_core_json"

    internal const val TUN_MTU = 1400
    internal const val TUN_IPV4_ADDRESS = "10.10.14.1"
    internal const val TUN_IPV6_ADDRESS = "fd00::10:10:14:1"
    internal const val PRIMARY_DNS_ADDRESS = "1.1.1.1"
    internal const val SECONDARY_DNS_ADDRESS = "8.8.8.8"
    private const val CHANNEL_ID = "meh_vpn_channel"
    private const val NOTIFICATION_ID = 1001

    private const val REFINE_FIRST_DELAY_MS = 25_000L
    private const val STANDBY_WARMUP_DELAY_MS = 20_000L
    private const val INITIAL_UPGRADE_WINDOW_MS = 120_000L
    private const val MAX_INITIAL_UPGRADE_ATTEMPTS = 4
    private const val REFINE_RETRY_IDLE_MS = 20_000L
    private const val REFINE_RETRY_METERED_MS = 30_000L
    private const val FAST_ENOUGH_PING_MS = 1_200L
    private const val FAST_TARGET_PING_MS = 250L
    private const val INITIAL_UPGRADE_RATIO = 0.60
    private const val ACTIVE_TRAFFIC_SAMPLE_MS = 1_200L
    private const val ACTIVE_TRAFFIC_THRESHOLD_BYTES = 12_288L
    private const val REFINE_POOL_SIZE = 6
    private const val MAX_STANDBY_POOL_SIZE = 8
    private const val STANDBY_POOL_TARGET_SIZE = 4
    private const val REFINE_CONCURRENCY = 6

    private const val DIAG_LOG_INTERVAL_MS = 30_000L
    private const val KEEP_ALIVE_FIRST_CHECK_MS = 20_000L
    private const val KEEP_ALIVE_INTERVAL_MS = 30_000L
    private const val HEARTBEAT_EVERY_N_TICKS = 24

    /**
     * Probes YouTube, Instagram, X/Twitter, and real SOCKS5 UDP DNS resolution in parallel over
     * the live Xray SOCKS5 inbound so initial connect verifies BOTH TCP censorship bypass AND
     * non-poisoned DNS resolution through `dns-out` -> DoH/TCP over proxy.
     */
    internal fun probeSocialConnectivityOverSocks(
      proxyPort: Int,
      timeoutMs: Int = 4500,
    ): SocialProbeReport {
      if (proxyPort <= 0) return SocialProbeReport(null, null, null, null)
      val ytRef = AtomicReference<Long?>(null)
      val igRef = AtomicReference<Long?>(null)
      val xRef = AtomicReference<Long?>(null)
      val dnsRef = AtomicReference<Long?>(null)
      val latch = CountDownLatch(4)

      thread(isDaemon = true, name = "socks-probe-yt") {
        try {
          ytRef.set(
            verifyHttpsOverSocks(
              proxyPort = proxyPort,
              targetHost = "www.youtube.com",
              requestPath = "/generate_204",
              timeoutMs = timeoutMs,
              requireStatus204Or200 = true,
            )
          )
        } finally {
          latch.countDown()
        }
      }
      thread(isDaemon = true, name = "socks-probe-ig") {
        try {
          igRef.set(
            verifyHttpsOverSocks(
              proxyPort = proxyPort,
              targetHost = "i.instagram.com",
              requestPath = "/api/v1/si/fetch_headers/",
              timeoutMs = timeoutMs,
              requireStatus204Or200 = false,
            )
          )
        } finally {
          latch.countDown()
        }
      }
      thread(isDaemon = true, name = "socks-probe-x") {
        try {
          xRef.set(
            verifyHttpsOverSocks(
              proxyPort = proxyPort,
              targetHost = "api.x.com",
              requestPath = "/1.1/help/settings.json",
              timeoutMs = timeoutMs,
              requireStatus204Or200 = false,
            )
          )
        } finally {
          latch.countDown()
        }
      }
      thread(isDaemon = true, name = "socks-probe-dns") {
        try {
          val dnsMs =
            verifyDnsOverSocksUdp(
              proxyPort = proxyPort,
              domain = "i.instagram.com",
              dnsServerIp = PRIMARY_DNS_ADDRESS,
              timeoutMs = timeoutMs,
            )
              ?: verifyDnsOverSocksUdp(
                proxyPort = proxyPort,
                domain = "www.youtube.com",
                dnsServerIp = SECONDARY_DNS_ADDRESS,
                timeoutMs = timeoutMs.coerceAtMost(2500),
              )
          dnsRef.set(dnsMs)
        } finally {
          latch.countDown()
        }
      }

      try {
        latch.await(timeoutMs.toLong() + 1_200L, TimeUnit.MILLISECONDS)
      } catch (_: InterruptedException) {}

      return SocialProbeReport(
        youtubeMs = ytRef.get(),
        instagramMs = igRef.get(),
        twitterMs = xRef.get(),
        dnsMs = dnsRef.get(),
      )
    }

    /**
     * Executes a real RFC 1928 SOCKS5 `UDP ASSOCIATE` DNS A-record query to [dnsServerIp]:53
     * through Xray's `socks-in` -> `port:53 -> dns-out -> dns-internal (DoH/TCP) -> proxy` path
     * and validates that the resolved IPv4 address is a real, non-poisoned public IP.
     */
    internal fun verifyDnsOverSocksUdp(
      proxyPort: Int,
      domain: String = "i.instagram.com",
      dnsServerIp: String = PRIMARY_DNS_ADDRESS,
      timeoutMs: Int = 4500,
    ): Long? {
      if (proxyPort <= 0) return null
      val startedNs = System.nanoTime()
      var tcpControl: Socket? = null
      var udpSocket: DatagramSocket? = null
      return try {
        tcpControl = Socket()
        tcpControl.soTimeout = timeoutMs
        tcpControl.connect(InetSocketAddress("127.0.0.1", proxyPort), timeoutMs)
        val tcpOut = tcpControl.getOutputStream()
        val tcpIn = DataInputStream(tcpControl.getInputStream())

        // 1. SOCKS5 greeting (NOAUTH)
        tcpOut.write(byteArrayOf(0x05, 0x01, 0x00))
        tcpOut.flush()
        val ver = tcpIn.readUnsignedByte()
        val method = tcpIn.readUnsignedByte()
        if (ver != 0x05 || method != 0x00) return null

        // 2. SOCKS5 UDP ASSOCIATE (CMD = 0x03)
        tcpOut.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        tcpOut.flush()
        val repVer = tcpIn.readUnsignedByte()
        val repStatus = tcpIn.readUnsignedByte()
        tcpIn.readUnsignedByte() // RSV
        val atyp = tcpIn.readUnsignedByte()
        if (repVer != 0x05 || repStatus != 0x00) return null

        val relayHost =
          when (atyp) {
            0x01 -> {
              val addr = ByteArray(4)
              tcpIn.readFully(addr)
              InetAddress.getByAddress(addr).hostAddress.orEmpty()
            }
            0x04 -> {
              val addr = ByteArray(16)
              tcpIn.readFully(addr)
              InetAddress.getByAddress(addr).hostAddress.orEmpty()
            }
            0x03 -> {
              val len = tcpIn.readUnsignedByte()
              val hostBytes = ByteArray(len)
              tcpIn.readFully(hostBytes)
              String(hostBytes, Charsets.US_ASCII)
            }
            else -> return null
          }
        val relayPort = tcpIn.readUnsignedShort()
        if (relayPort !in 1..65535) return null
        val effectiveRelayHost =
          if (relayHost.isBlank() || relayHost == "0.0.0.0" || relayHost == "::" || relayHost == "0:0:0:0:0:0:0:0") {
            "127.0.0.1"
          } else {
            relayHost
          }

        // 3. Build DNS A query wrapped in RFC 1928 SOCKS5 UDP request header
        val txId = ((System.nanoTime() xor domain.hashCode().toLong()) and 0xFFFFL).toInt().let {
          if (it == 0) 0x4D45 else it
        }
        val dnsQuery = buildDnsAQueryPacket(domain, txId)
        val dnsIpBytes = InetAddress.getByName(dnsServerIp).address
        if (dnsIpBytes.size != 4) return null

        val socksUdpPacket = ByteArray(10 + dnsQuery.size)
        socksUdpPacket[0] = 0x00 // RSV
        socksUdpPacket[1] = 0x00 // RSV
        socksUdpPacket[2] = 0x00 // FRAG
        socksUdpPacket[3] = 0x01 // ATYP = IPv4
        System.arraycopy(dnsIpBytes, 0, socksUdpPacket, 4, 4)
        socksUdpPacket[8] = 0x00 // Port 53 high byte
        socksUdpPacket[9] = 0x35 // Port 53 low byte
        System.arraycopy(dnsQuery, 0, socksUdpPacket, 10, dnsQuery.size)

        val elapsedSoFarMs = ((System.nanoTime() - startedNs) / 1_000_000L).toInt()
        val remainingMs = (timeoutMs - elapsedSoFarMs).coerceAtLeast(800)

        udpSocket = DatagramSocket()
        udpSocket.soTimeout = remainingMs
        udpSocket.send(
          DatagramPacket(
            socksUdpPacket,
            socksUdpPacket.size,
            InetAddress.getByName(effectiveRelayHost),
            relayPort,
          )
        )

        val recvBuf = ByteArray(1500)
        val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
        udpSocket.receive(recvPacket)
        val totalLen = recvPacket.length
        if (totalLen < 12) return null

        // 4. Strip SOCKS5 UDP header and parse DNS A answer
        val respAtyp = recvBuf[3].toInt() and 0xFF
        val dnsOffset =
          when (respAtyp) {
            0x01 -> 4 + 4 + 2
            0x04 -> 4 + 16 + 2
            0x03 -> {
              if (totalLen < 6) return null
              val domainLen = recvBuf[4].toInt() and 0xFF
              5 + domainLen + 2
            }
            else -> return null
          }
        if (dnsOffset >= totalLen) return null

        val dnsPayload = recvBuf.copyOfRange(dnsOffset, totalLen)
        val resolvedIp = parseFirstIpv4FromDnsResponse(dnsPayload, expectedTxId = txId) ?: return null
        if (!isPublicNonPoisonedIpv4(resolvedIp)) return null
        ((System.nanoTime() - startedNs) / 1_000_000L).coerceAtLeast(1L)
      } catch (_: Exception) {
        null
      } finally {
        try { udpSocket?.close() } catch (_: Exception) {}
        try { tcpControl?.close() } catch (_: Exception) {}
      }
    }

    internal fun buildDnsAQueryPacket(domain: String, transactionId: Int): ByteArray {
      val out = ByteArrayOutputStream(64)
      // Header (12 bytes): TXID, RD=1 (0x0100), QDCOUNT=1, AN/NS/AR=0
      out.write((transactionId ushr 8) and 0xFF)
      out.write(transactionId and 0xFF)
      out.write(0x01)
      out.write(0x00)
      out.write(0x00)
      out.write(0x01)
      out.write(0x00)
      out.write(0x00)
      out.write(0x00)
      out.write(0x00)
      out.write(0x00)
      out.write(0x00)

      for (label in domain.trim().trimEnd('.').split('.')) {
        val bytes = label.toByteArray(Charsets.US_ASCII)
        if (bytes.isEmpty() || bytes.size > 63) continue
        out.write(bytes.size)
        out.write(bytes)
      }
      out.write(0x00) // Root label
      out.write(0x00)
      out.write(0x01) // QTYPE = A
      out.write(0x00)
      out.write(0x01) // QCLASS = IN
      return out.toByteArray()
    }

    internal fun parseFirstIpv4FromDnsResponse(packet: ByteArray, expectedTxId: Int): String? {
      if (packet.size < 12) return null
      val txId = ((packet[0].toInt() and 0xFF) shl 8) or (packet[1].toInt() and 0xFF)
      if (txId != (expectedTxId and 0xFFFF)) return null
      val flags = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
      val isResponse = (flags and 0x8000) != 0
      val rcode = flags and 0x000F
      if (!isResponse || rcode != 0) return null

      val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
      val anCount = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
      if (anCount <= 0) return null

      var offset = 12
      repeat(qdCount) {
        offset = skipDnsName(packet, offset)
        if (offset < 0 || offset + 4 > packet.size) return null
        offset += 4 // QTYPE + QCLASS
      }

      repeat(anCount) {
        offset = skipDnsName(packet, offset)
        if (offset < 0 || offset + 10 > packet.size) return null
        val type = ((packet[offset].toInt() and 0xFF) shl 8) or (packet[offset + 1].toInt() and 0xFF)
        val clazz = ((packet[offset + 2].toInt() and 0xFF) shl 8) or (packet[offset + 3].toInt() and 0xFF)
        val rdLength = ((packet[offset + 8].toInt() and 0xFF) shl 8) or (packet[offset + 9].toInt() and 0xFF)
        offset += 10
        if (offset + rdLength > packet.size) return null
        if (type == 1 && clazz == 1 && rdLength == 4) {
          val a = packet[offset].toInt() and 0xFF
          val b = packet[offset + 1].toInt() and 0xFF
          val c = packet[offset + 2].toInt() and 0xFF
          val d = packet[offset + 3].toInt() and 0xFF
          return "$a.$b.$c.$d"
        }
        offset += rdLength
      }
      return null
    }

    private fun skipDnsName(packet: ByteArray, startOffset: Int): Int {
      var pos = startOffset
      var steps = 0
      while (pos < packet.size && steps < 128) {
        val len = packet[pos].toInt() and 0xFF
        if (len == 0) return pos + 1
        if ((len and 0xC0) == 0xC0) {
          return if (pos + 2 <= packet.size) pos + 2 else -1
        }
        if ((len and 0xC0) != 0) return -1
        pos += 1 + len
        steps++
      }
      return -1
    }

    internal fun isPublicNonPoisonedIpv4(ip: String): Boolean {
      val parts = ip.trim().split('.')
      if (parts.size != 4) return false
      val a = parts[0].toIntOrNull() ?: return false
      val b = parts[1].toIntOrNull() ?: return false
      val c = parts[2].toIntOrNull() ?: return false
      val d = parts[3].toIntOrNull() ?: return false
      if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return false
      return when {
        a == 0 -> false
        a == 10 -> false // RFC1918 & Iranian poisoned 10.10.34.x
        a == 127 -> false // Loopback
        a == 169 && b == 254 -> false // Link-local
        a == 172 && b in 16..31 -> false // RFC1918
        a == 192 && b == 168 -> false // RFC1918
        a == 100 && b in 64..127 -> false // CGNAT
        a == 198 && b in 18..19 -> false // RFC2544 / Fake-IP
        a >= 224 -> false // Multicast / Reserved
        else -> true
      }
    }

    /**
     * Verifies real censorship bypass over the live Xray SOCKS5 inbound using strictly CA-verified
     * TLS 443 probes to genuinely filtered destinations (`www.youtube.com`, fallback `i.instagram.com`,
     * fallback `api.x.com`). Never relies solely on unfiltered hosts like `google.com`/`cloudflare.com`
     * or plain HTTP port 80, so domestic relays or filtered exit IPs cannot pass as "connected".
     */
    internal fun verifyRealPathOverSocks(proxyPort: Int, timeoutMs: Int = 3500): Long? {
      if (proxyPort <= 0) return null
      val fallbackTimeout = timeoutMs.coerceAtMost(3000)
      return verifyHttpsOverSocks(
        proxyPort = proxyPort,
        targetHost = "www.youtube.com",
        requestPath = "/generate_204",
        timeoutMs = timeoutMs,
        requireStatus204Or200 = true,
      )
        ?: verifyHttpsOverSocks(
          proxyPort = proxyPort,
          targetHost = "i.instagram.com",
          requestPath = "/api/v1/si/fetch_headers/",
          timeoutMs = fallbackTimeout,
          requireStatus204Or200 = false,
        )
        ?: verifyHttpsOverSocks(
          proxyPort = proxyPort,
          targetHost = "api.x.com",
          requestPath = "/1.1/help/settings.json",
          timeoutMs = fallbackTimeout,
          requireStatus204Or200 = false,
        )
    }

    internal fun verifyHttpsOverSocks(
      proxyPort: Int,
      targetHost: String = "www.youtube.com",
      requestPath: String = "/generate_204",
      timeoutMs: Int = 3500,
      requireStatus204Or200: Boolean = true,
    ): Long? {
      val startedNs = System.nanoTime()
      var socket: Socket? = null
      return try {
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", proxyPort))
        socket = Socket(proxy)
        socket.soTimeout = timeoutMs
        socket.connect(InetSocketAddress.createUnresolved(targetHost, 443), timeoutMs)
        val (tlsIn, tlsOut) =
          GfwKnockerXrayCore.openSslEngineOverStreams(
            sslContext = javax.net.ssl.SSLContext.getDefault(),
            rawIn = socket.getInputStream(),
            rawOut = socket.getOutputStream(),
            sniHost = targetHost,
            port = 443,
            alpnProtocols = arrayOf("http/1.1"),
          )
        val request =
          "GET $requestPath HTTP/1.1\r\nHost: $targetHost\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
        tlsOut.write(request.toByteArray(Charsets.US_ASCII))
        tlsOut.flush()
        val statusLine = BufferedReader(InputStreamReader(tlsIn, Charsets.US_ASCII)).readLine()
        val code = statusLine?.split(" ")?.getOrNull(1)?.toIntOrNull()
        val validStatus =
          if (requireStatus204Or200) {
            code == 204 || code == 200
          } else {
            code != null && code in 200..499
          }
        if (validStatus) {
          val ms = ((System.nanoTime() - startedNs) / 1_000_000L).coerceAtLeast(1L)
          MehDiag.recordBytesDownloaded(128L)
          ms
        } else {
          null
        }
      } catch (_: Exception) {
        null
      } finally {
        try { socket?.close() } catch (_: Exception) {}
      }
    }

    internal fun executeFailoverWithRollback(
      failedCfg: V2RayConfig,
      standbyCandidates: List<V2RayConfig>,
      launchAndVerify: (V2RayConfig) -> Pair<V2RayConfig, Long>?,
      markDead: (V2RayConfig) -> Unit,
      restoreFailed: (V2RayConfig) -> Unit,
    ): Pair<V2RayConfig, Long?> {
      for (candidate in standbyCandidates) {
        if (candidate.endpointKey == failedCfg.endpointKey) continue
        val verified = launchAndVerify(candidate)
        if (verified != null) {
          markDead(failedCfg)
          return verified.first to verified.second
        }
        markDead(candidate)
      }
      // No standby candidate passed: roll back to failedCfg rather than leaving Xray stuck on a
      // dead backup node while reporting "connected".
      restoreFailed(failedCfg)
      return failedCfg to null
    }

    internal fun executeSafeServerSwap(
      candidates: List<V2RayConfig>,
      previousActive: V2RayConfig?,
      preVerifyIsolated: (V2RayConfig) -> Long?,
      launchAndVerifyLive: (V2RayConfig) -> Pair<V2RayConfig, Long>?,
      restorePrevious: (V2RayConfig) -> Unit,
      isLiveCoreRunning: () -> Boolean,
    ): Triple<Int, V2RayConfig, Long>? {
      for ((idx, candidate) in candidates.withIndex()) {
        if (preVerifyIsolated(candidate) == null) continue
        val liveResult = launchAndVerifyLive(candidate)
        if (liveResult != null) {
          return Triple(idx, liveResult.first, liveResult.second)
        }
        if (previousActive != null) {
          restorePrevious(previousActive)
        }
      }
      if (previousActive != null && !isLiveCoreRunning()) {
        restorePrevious(previousActive)
      }
      return null
    }

    internal fun buildReorderedStandbyPool(
      active: V2RayConfig,
      standbyCandidates: List<V2RayConfig>,
      existingPool: List<V2RayConfig>,
      maxSize: Int = MAX_STANDBY_POOL_SIZE,
    ): List<V2RayConfig> {
      val cleanStandby =
        standbyCandidates
          .filter { it.endpointKey != active.endpointKey }
          .distinctBy { it.endpointKey }
      if (cleanStandby.isEmpty()) return existingPool
      val existingOthers =
        existingPool.filter { existing ->
          existing.endpointKey != active.endpointKey &&
            cleanStandby.none { it.endpointKey == existing.endpointKey }
        }
      return (listOf(active) + cleanStandby + existingOthers)
        .distinctBy { it.endpointKey }
        .take(maxSize)
    }

    internal fun decideBackgroundRefineAction(
      forceFailover: Boolean,
      initialUpgradeCompleted: Boolean,
      elapsedSinceConnectMs: Long,
      currentPingMs: Long,
      challengerPingMs: Long,
      isUserTrafficActive: Boolean,
    ): RefineAction {
      if (forceFailover) return RefineAction.UPGRADE_NOW
      if (initialUpgradeCompleted) return RefineAction.STORE_STANDBY_ONLY
      if (elapsedSinceConnectMs > INITIAL_UPGRADE_WINDOW_MS) return RefineAction.STORE_STANDBY_ONLY
      if (currentPingMs in 1L..FAST_ENOUGH_PING_MS) return RefineAction.STORE_STANDBY_ONLY
      if (challengerPingMs <= 0L || challengerPingMs >= currentPingMs) {
        return RefineAction.STORE_STANDBY_ONLY
      }
      val significantlyFaster =
        challengerPingMs <= FAST_TARGET_PING_MS ||
          challengerPingMs <= (currentPingMs * INITIAL_UPGRADE_RATIO).toLong()
      if (!significantlyFaster) return RefineAction.STORE_STANDBY_ONLY
      return if (isUserTrafficActive) {
        RefineAction.DEFER_ACTIVE_TRAFFIC
      } else {
        RefineAction.UPGRADE_NOW
      }
    }

    private val _tunnelSession = MutableStateFlow(VpnTunnelSession())
    val tunnelSession: StateFlow<VpnTunnelSession> = _tunnelSession.asStateFlow()

    private val _realtimeLogs = MutableSharedFlow<VpnRealtimeLog>(extraBufferCapacity = 64)
    val realtimeLogs: SharedFlow<VpnRealtimeLog> = _realtimeLogs.asSharedFlow()

    fun emitRealtimeLog(message: String, level: VpnLogLevel = VpnLogLevel.SYSTEM) {
      _realtimeLogs.tryEmit(VpnRealtimeLog(message = message, level = level))
    }
  }
}
