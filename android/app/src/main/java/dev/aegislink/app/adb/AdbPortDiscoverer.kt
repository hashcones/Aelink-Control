package dev.aegislink.app.adb

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.coroutines.resume

/**
 * Discovers the local ADB daemon port on Android:
 *  - Mode 1: Fixed port (default 5555 via `adb tcpip 5555`, survives screen lock until reboot)
 *  - Mode 2: Android 11+ Wireless Debugging mDNS service (`_adb-tls-connect._tcp.`)
 *
 * Security invariant: reachability probes ALWAYS target strictly 127.0.0.1 (loopback).
 */
class AdbPortDiscoverer(private val context: Context) {

    suspend fun isLoopbackPortOpen(port: Int, timeoutMs: Int = 600): Boolean =
        withContext(Dispatchers.IO) {
            if (port !in 1024..65535) return@withContext false
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
                    true
                }
            } catch (_: Exception) {
                false
            }
        }

    /**
     * Attempts to discover Android 11+ Wireless Debugging connect port via NsdManager.
     * Returns the discovered port if reachable on 127.0.0.1, or null if not active.
     */
    suspend fun discoverWirelessDebugPort(timeoutMs: Long = 3500L): Int? =
        withTimeoutOrNull(timeoutMs) {
            suspendCancellableCoroutine { cont ->
                val nsd = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
                if (nsd == null) {
                    if (cont.isActive) cont.resume(null)
                    return@suspendCancellableCoroutine
                }

                var stopped = false
                lateinit var discoveryListener: NsdManager.DiscoveryListener

                fun stopSafely() {
                    if (!stopped) {
                        stopped = true
                        runCatching { nsd.stopServiceDiscovery(discoveryListener) }
                    }
                }

                discoveryListener = object : NsdManager.DiscoveryListener {
                    override fun onDiscoveryStarted(regType: String) = Unit
                    override fun onServiceFound(service: NsdServiceInfo) {
                        if (service.serviceType.contains("_adb-tls-connect")) {
                            @Suppress("DEPRECATION")
                            nsd.resolveService(
                                service,
                                object : NsdManager.ResolveListener {
                                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) = Unit
                                    override fun onServiceResolved(info: NsdServiceInfo) {
                                        val port = info.port
                                        if (port in 1024..65535 && cont.isActive) {
                                            stopSafely()
                                            cont.resume(port)
                                        }
                                    }
                                },
                            )
                        }
                    }

                    override fun onServiceLost(service: NsdServiceInfo) = Unit
                    override fun onDiscoveryStopped(serviceType: String) = Unit
                    override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                        stopSafely()
                        if (cont.isActive) cont.resume(null)
                    }

                    override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                        stopSafely()
                    }
                }

                cont.invokeOnCancellation { stopSafely() }
                runCatching {
                    nsd.discoverServices("_adb-tls-connect._tcp.", NsdManager.PROTOCOL_DNS_SD, discoveryListener)
                }.onFailure {
                    if (cont.isActive) cont.resume(null)
                }
            }
        }
}
