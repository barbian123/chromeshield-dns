package com.chromeshield.dns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class AdBlockVpnService : VpnService() {

    companion object {
        private const val TAG = "AdBlockVpnService"

        const val ACTION_START = "com.chromeshield.dns.ACTION_START"
        const val ACTION_STOP = "com.chromeshield.dns.ACTION_STOP"
        const val ACTION_STATE_CHANGED = "com.chromeshield.dns.ACTION_STATE_CHANGED"
        const val EXTRA_IS_RUNNING = "extra_is_running"

        private const val NOTIFICATION_CHANNEL_ID = "chromeshield_dns_vpn"
        private const val NOTIFICATION_ID = 1001

        private const val VPN_ADDRESS = "10.111.222.1"
        private const val VPN_DNS_SERVER = "10.111.222.2"
        private const val VPN_MTU = 1500
        private const val PACKET_BUFFER_SIZE = 32767
        private const val DNS_PORT = 53
        private const val UPSTREAM_TIMEOUT_MS = 3000

        private val UPSTREAM_DNS_SERVERS = listOf("1.1.1.1", "9.9.9.9")

        private const val WHITELIST_FILENAME = "whitelist_domains.txt"

        @Volatile
        var isRunning: Boolean = false
            private set

        fun start(context: Context) {
            val intent = Intent(context, AdBlockVpnService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, AdBlockVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    private val runningFlag = AtomicBoolean(false)
    private val outputLock = Any()

    @Volatile
    private var vpnInterface: ParcelFileDescriptor? = null

    @Volatile
    private var tunThread: Thread? = null

    @Volatile
    private var forwardExecutor: ExecutorService? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }

            ACTION_START, null -> {
                startVpn()
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startVpn() {
        if (runningFlag.get()) {
            return
        }

        startForegroundWithNotification(
            contentText = "Protegiendo DNS en segundo plano…"
        )

        val rulesCount = NativeDnsFilter.ensureRulesLoaded(this)
        loadPersistedWhitelistIntoNative()

        val builder = Builder()
            .setSession("ChromeShield DNS")
            .setMtu(VPN_MTU)
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(VPN_DNS_SERVER)
            .addRoute(VPN_DNS_SERVER, 32)
            .setBlocking(true)

        val established = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "Error al establecer la interfaz TUN", e)
            null
        }

        if (established == null) {
            Log.e(TAG, "VpnService.Builder.establish() devolvió null")
            stopVpn()
            stopSelf()
            return
        }

        vpnInterface = established
        runningFlag.set(true)
        isRunning = true
        broadcastState(true)

        updateNotification("Escudo activo • $rulesCount dominios filtrados")

        forwardExecutor = Executors.newFixedThreadPool(8)
        tunThread = Thread({ runTunLoop(established) }, "ChromeShield-TunLoop").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopVpn() {
        runningFlag.set(false)
        isRunning = false

        try {
            forwardExecutor?.shutdownNow()
        } catch (_: Exception) {
        }
        forwardExecutor = null

        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null

        try {
            tunThread?.interrupt()
        } catch (_: Exception) {
        }
        tunThread = null

        stopForeground(STOP_FOREGROUND_REMOVE)
        broadcastState(false)
    }

    private fun runTunLoop(pfd: ParcelFileDescriptor) {
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(PACKET_BUFFER_SIZE)

        try {
            while (runningFlag.get() && !Thread.currentThread().isInterrupted) {
                val length = try {
                    inputStream.read(buffer)
                } catch (e: Exception) {
                    if (runningFlag.get()) {
                        Log.w(TAG, "Lectura TUN interrumpida: ${e.message}")
                    }
                    break
                }

                if (length <= 0) {
                    continue
                }

                val queriedDomain = NativeDnsFilter.nativeInspectDnsPacket(buffer, length)
                if (queriedDomain.isNullOrEmpty()) {
                    continue
                }

                val shouldBlock = NativeDnsFilter.nativeShouldBlockDomain(queriedDomain)
                if (shouldBlock) {
                    val blockedPacket = NativeDnsFilter.nativeBuildBlockedResponse(
                        packet = buffer,
                        length = length,
                        useZeroIp = false
                    )
                    if (blockedPacket != null && blockedPacket.isNotEmpty()) {
                        writeTunPacket(outputStream, blockedPacket)
                    }
                    continue
                }

                val packetCopy = buffer.copyOf(length)
                val executor = forwardExecutor
                if (executor != null && !executor.isShutdown) {
                    executor.execute {
                        forwardDnsQuery(packetCopy, length, outputStream)
                    }
                }
            }
        } finally {
            try {
                inputStream.close()
            } catch (_: Exception) {
            }
            try {
                outputStream.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun forwardDnsQuery(
        rawIpv4Packet: ByteArray,
        packetLength: Int,
        outputStream: FileOutputStream
    ) {
        if (!runningFlag.get()) return

        val ihl = (rawIpv4Packet[0].toInt() and 0x0F) * 4
        val dnsOffset = ihl + 8
        if (packetLength <= dnsOffset) return

        val dnsPayload = rawIpv4Packet.copyOfRange(dnsOffset, packetLength)
        val responseBuffer = ByteArray(4096)

        for (upstreamIp in UPSTREAM_DNS_SERVERS) {
            if (!runningFlag.get()) return
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                if (!protect(socket)) {
                    Log.w(TAG, "protect(socket) devolvió false para $upstreamIp")
                    continue
                }
                socket.soTimeout = UPSTREAM_TIMEOUT_MS

                val serverAddr = InetAddress.getByName(upstreamIp)
                val outPacket = DatagramPacket(dnsPayload, dnsPayload.size, serverAddr, DNS_PORT)
                socket.send(outPacket)

                val inPacket = DatagramPacket(responseBuffer, responseBuffer.size)
                socket.receive(inPacket)

                if (inPacket.length > 0) {
                    val wrappedResponse = NativeDnsFilter.nativeWrapUdpPayload(
                        queryPacket = rawIpv4Packet,
                        queryLength = packetLength,
                        dnsResponse = responseBuffer,
                        responseLength = inPacket.length
                    )
                    if (wrappedResponse != null && wrappedResponse.isNotEmpty()) {
                        writeTunPacket(outputStream, wrappedResponse)
                    }
                    return
                }
            } catch (e: Exception) {
                Log.d(TAG, "Fallo consultando upstream $upstreamIp: ${e.message}")
            } finally {
                try {
                    socket?.close()
                } catch (_: Exception) {
                }
            }
        }
    }

    private fun writeTunPacket(outputStream: FileOutputStream, data: ByteArray) {
        synchronized(outputLock) {
            if (!runningFlag.get()) return
            try {
                outputStream.write(data)
                outputStream.flush()
            } catch (e: Exception) {
                if (runningFlag.get()) {
                    Log.w(TAG, "Error escribiendo paquete en TUN: ${e.message}")
                }
            }
        }
    }

    private fun loadPersistedWhitelistIntoNative() {
        val file = File(filesDir, WHITELIST_FILENAME)
        if (!file.exists()) {
            NativeDnsFilter.nativeClearWhitelist()
            return
        }
        try {
            val domains = file.readLines()
                .map { it.trim().lowercase() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .toTypedArray()
            NativeDnsFilter.nativeSetWhitelist(domains)
        } catch (e: Exception) {
            Log.e(TAG, "Error cargando lista blanca desde disco", e)
        }
    }

    private fun broadcastState(running: Boolean) {
        val intent = Intent(ACTION_STATE_CHANGED).apply {
            setPackage(packageName)
            putExtra(EXTRA_IS_RUNNING, running)
        }
        sendBroadcast(intent)
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "Escudo DNS de ChromeShield",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Mantiene activo el filtrado DNS local para bloquear anuncios."
                setShowBadge(false)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(contentText: String): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java)
        val openPendingIntent = PendingIntent.getActivity(
            this,
            0,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, AdBlockVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("ChromeShield DNS activo")
            .setContentText(contentText)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openPendingIntent)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                "Desactivar",
                stopPendingIntent
            )
            .build()
    }

    private fun startForegroundWithNotification(contentText: String) {
        val notification = buildNotification(contentText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(contentText: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(contentText))
    }
}
