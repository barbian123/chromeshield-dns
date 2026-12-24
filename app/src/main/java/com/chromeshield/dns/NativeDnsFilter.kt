package com.chromeshield.dns

import android.content.Context
import android.util.Log
import java.io.File
import java.io.FileOutputStream

object NativeDnsFilter {

    private const val TAG = "NativeDnsFilter"
    const val BINARY_CACHE_FILENAME = "blocked_domains_v1.bin"
    const val ACTIVE_HOSTS_FILENAME = "active_hosts.txt"
    const val ASSET_DEFAULT_HOSTS = "default_hosts.txt"

    @Volatile
    private var libraryLoaded = false

    init {
        try {
            System.loadLibrary("dns_adblock")
            libraryLoaded = true
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "No se pudo cargar libdns_adblock.so", e)
            libraryLoaded = false
        }
    }

    fun isAvailable(): Boolean = libraryLoaded

    @JvmStatic
    external fun nativeLoadHostsFromFile(path: String): Int

    @JvmStatic
    external fun nativeSaveBinaryCache(cachePath: String): Boolean

    @JvmStatic
    external fun nativeLoadBinaryCache(cachePath: String): Int

    @JvmStatic
    external fun nativeSetWhitelist(domains: Array<String>)

    @JvmStatic
    external fun nativeClearWhitelist()

    @JvmStatic
    external fun nativeGetBlockedDomainCount(): Int

    @JvmStatic
    external fun nativeGetBlockedQueryCount(): Long

    @JvmStatic
    external fun nativeResetBlockedQueryCount()

    @JvmStatic
    external fun nativeInspectDnsPacket(packet: ByteArray, length: Int): String?

    @JvmStatic
    external fun nativeShouldBlockDomain(domain: String): Boolean

    @JvmStatic
    external fun nativeBuildBlockedResponse(
        packet: ByteArray,
        length: Int,
        useZeroIp: Boolean
    ): ByteArray?

    @JvmStatic
    external fun nativeWrapUdpPayload(
        queryPacket: ByteArray,
        queryLength: Int,
        dnsResponse: ByteArray,
        responseLength: Int
    ): ByteArray?

    fun getCacheFile(context: Context): File = File(context.filesDir, BINARY_CACHE_FILENAME)

    fun getActiveHostsFile(context: Context): File = File(context.filesDir, ACTIVE_HOSTS_FILENAME)

    fun ensureRulesLoaded(context: Context): Int {
        if (!libraryLoaded) return -1

        val currentCount = nativeGetBlockedDomainCount()
        if (currentCount > 0) return currentCount

        val cacheFile = getCacheFile(context)
        if (cacheFile.exists() && cacheFile.length() > 12L) {
            val cachedCount = nativeLoadBinaryCache(cacheFile.absolutePath)
            if (cachedCount > 0) {
                Log.i(TAG, "Cargados $cachedCount dominios desde caché binario.")
                return cachedCount
            }
        }

        val activeHosts = getActiveHostsFile(context)
        if (!activeHosts.exists() || activeHosts.length() == 0L) {
            copyDefaultHostsFromAssets(context, activeHosts)
        }

        if (activeHosts.exists() && activeHosts.length() > 0L) {
            val loaded = nativeLoadHostsFromFile(activeHosts.absolutePath)
            if (loaded > 0) {
                nativeSaveBinaryCache(cacheFile.absolutePath)
                Log.i(TAG, "Cargados $loaded dominios desde hosts y compilado caché binario.")
                return loaded
            }
        }

        Log.w(TAG, "No se encontraron reglas de dominios para cargar.")
        return 0
    }

    private fun copyDefaultHostsFromAssets(context: Context, destination: File) {
        try {
            context.assets.open(ASSET_DEFAULT_HOSTS).use { input ->
                FileOutputStream(destination).use { output ->
                    input.copyTo(output, bufferSize = 32 * 1024)
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "No se pudo copiar $ASSET_DEFAULT_HOSTS desde assets", e)
        }
    }
}
