package com.chromeshield.dns

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedWriter
import java.io.File
import java.io.FileWriter
import java.net.HttpURLConnection
import java.net.URL

object HostsRepository {

    private const val TAG = "HostsRepository"
    private const val PREFS_NAME = "chromeshield_hosts_prefs"
    private const val KEY_ETAG_PREFIX = "etag_"
    private const val KEY_LAST_UPDATE_MS = "last_update_ms"
    private const val CONNECT_TIMEOUT_MS = 12_000
    private const val READ_TIMEOUT_MS = 30_000

    val FILTER_URLS = listOf(
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/light.txt"
    )

    sealed class UpdateResult {
        data class Updated(val domainCount: Int) : UpdateResult()
        data class NotModified(val domainCount: Int) : UpdateResult()
        data class Failed(val reason: String) : UpdateResult()
    }

    fun getLastUpdateTimestamp(context: Context): Long {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getLong(KEY_LAST_UPDATE_MS, 0L)
    }

    suspend fun updateFilterLists(context: Context, force: Boolean = false): UpdateResult =
        withContext(Dispatchers.IO) {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val tempCombined = File(context.filesDir, "combined_hosts.tmp")
            var anyDownloaded = false
            var anyNotModified = false
            var lastError = ""

            try {
                BufferedWriter(FileWriter(tempCombined, false), 32 * 1024).use { writer ->
                    for (sourceUrl in FILTER_URLS) {
                        val etagKey = KEY_ETAG_PREFIX + sourceUrl.hashCode()
                        val savedEtag = if (force) null else prefs.getString(etagKey, null)
                        val cachedPart = File(context.filesDir, "part_${sourceUrl.hashCode()}.txt")

                        val downloadOutcome = downloadSingleList(
                            urlString = sourceUrl,
                            savedEtag = savedEtag,
                            targetPartFile = cachedPart
                        )

                        when (downloadOutcome) {
                            is SingleDownloadOutcome.Downloaded -> {
                                anyDownloaded = true
                                prefs.edit().apply {
                                    if (!downloadOutcome.newEtag.isNullOrBlank()) {
                                        putString(etagKey, downloadOutcome.newEtag)
                                    }
                                }.apply()
                            }

                            SingleDownloadOutcome.NotModified -> {
                                anyNotModified = true
                            }

                            is SingleDownloadOutcome.Error -> {
                                lastError = downloadOutcome.message
                                Log.w(TAG, "Error descargando $sourceUrl: ${downloadOutcome.message}")
                            }
                        }

                        if (cachedPart.exists() && cachedPart.length() > 0L) {
                            cachedPart.bufferedReader().useLines { lines ->
                                lines.forEach { line ->
                                    writer.write(line)
                                    writer.newLine()
                                }
                            }
                        }
                    }
                }

                if (!anyDownloaded && anyNotModified) {
                    val count = NativeDnsFilter.ensureRulesLoaded(context)
                    prefs.edit().putLong(KEY_LAST_UPDATE_MS, System.currentTimeMillis()).apply()
                    if (tempCombined.exists()) tempCombined.delete()
                    return@withContext UpdateResult.NotModified(count)
                }

                if (!anyDownloaded && (!tempCombined.exists() || tempCombined.length() < 1024L)) {
                    if (tempCombined.exists()) tempCombined.delete()
                    return@withContext UpdateResult.Failed(
                        lastError.ifBlank { "No se pudieron descargar las listas hosts." }
                    )
                }

                val activeHosts = NativeDnsFilter.getActiveHostsFile(context)
                if (activeHosts.exists()) {
                    activeHosts.delete()
                }
                if (!tempCombined.renameTo(activeHosts)) {
                    tempCombined.copyTo(activeHosts, overwrite = true)
                    tempCombined.delete()
                }

                val loadedCount = NativeDnsFilter.nativeLoadHostsFromFile(activeHosts.absolutePath)
                if (loadedCount > 0) {
                    val cacheFile = NativeDnsFilter.getCacheFile(context)
                    NativeDnsFilter.nativeSaveBinaryCache(cacheFile.absolutePath)
                    WhitelistManager.syncToNative(context)
                    prefs.edit().putLong(KEY_LAST_UPDATE_MS, System.currentTimeMillis()).apply()
                    return@withContext UpdateResult.Updated(loadedCount)
                }

                return@withContext UpdateResult.Failed("La lista descargada no contiene dominios válidos.")
            } catch (e: Exception) {
                Log.e(TAG, "Fallo actualizando listas hosts", e)
                if (tempCombined.exists()) tempCombined.delete()
                return@withContext UpdateResult.Failed(e.message ?: "Error desconocido")
            }
        }

    private sealed class SingleDownloadOutcome {
        data class Downloaded(val newEtag: String?) : SingleDownloadOutcome()
        data object NotModified : SingleDownloadOutcome()
        data class Error(val message: String) : SingleDownloadOutcome()
    }

    private fun downloadSingleList(
        urlString: String,
        savedEtag: String?,
        targetPartFile: File
    ): SingleDownloadOutcome {
        var connection: HttpURLConnection? = null
        val tmpPart = File(targetPartFile.parentFile, "${targetPartFile.name}.tmp")
        return try {
            val url = URL(urlString)
            connection = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "ChromeShieldDNS/1.0 (Android)")
                if (!savedEtag.isNullOrBlank() && targetPartFile.exists()) {
                    setRequestProperty("If-None-Match", savedEtag)
                }
            }

            val code = connection.responseCode
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                return SingleDownloadOutcome.NotModified
            }

            if (code !in 200..299) {
                return SingleDownloadOutcome.Error("HTTP $code")
            }

            val contentType = (connection.contentType ?: "").lowercase()
            if (contentType.contains("text/html")) {
                return SingleDownloadOutcome.Error("Respuesta HTML inesperada (posible portal cautivo)")
            }

            val newEtag = connection.getHeaderField("ETag")
            connection.inputStream.use { input ->
                tmpPart.outputStream().use { output ->
                    input.copyTo(output, bufferSize = 32 * 1024)
                }
            }

            if (tmpPart.length() < 256L) {
                tmpPart.delete()
                return SingleDownloadOutcome.Error("Archivo demasiado pequeño")
            }

            val preview = tmpPart.bufferedReader().use { reader ->
                reader.readLine().orEmpty() + "\n" + reader.readLine().orEmpty()
            }.lowercase()
            if (preview.contains("<!doctype html") || preview.contains("<html")) {
                tmpPart.delete()
                return SingleDownloadOutcome.Error("Contenido HTML detectado (portal cautivo)")
            }

            if (targetPartFile.exists()) {
                targetPartFile.delete()
            }
            tmpPart.renameTo(targetPartFile)
            SingleDownloadOutcome.Downloaded(newEtag)
        } catch (e: Exception) {
            if (tmpPart.exists()) tmpPart.delete()
            SingleDownloadOutcome.Error(e.message ?: "Error de red")
        } finally {
            connection?.disconnect()
        }
    }
}
