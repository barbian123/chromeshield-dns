package com.chromeshield.dns

import android.content.Context
import android.util.Log
import java.io.File
import java.util.Locale

object WhitelistManager {

    private const val TAG = "WhitelistManager"
    const val WHITELIST_FILENAME = "whitelist_domains.txt"

    private fun getFile(context: Context): File = File(context.filesDir, WHITELIST_FILENAME)

    fun normalizeDomain(input: String): String {
        var cleaned = input.trim().lowercase(Locale.ROOT)
        if (cleaned.startsWith("https://")) {
            cleaned = cleaned.removePrefix("https://")
        } else if (cleaned.startsWith("http://")) {
            cleaned = cleaned.removePrefix("http://")
        }
        cleaned = cleaned.substringBefore("/").substringBefore("?").substringBefore("#")
        cleaned = cleaned.substringBefore(":")
        cleaned = cleaned.trimEnd('.')
        return cleaned
    }

    @Synchronized
    fun getAll(context: Context): List<String> {
        val file = getFile(context)
        if (!file.exists()) return emptyList()
        return try {
            file.readLines()
                .map { normalizeDomain(it) }
                .filter { it.isNotEmpty() && !it.startsWith("#") && it.contains(".") }
                .distinct()
                .sorted()
        } catch (e: Exception) {
            Log.e(TAG, "Error leyendo la lista blanca", e)
            emptyList()
        }
    }

    @Synchronized
    fun add(context: Context, rawDomain: String): Boolean {
        val domain = normalizeDomain(rawDomain)
        if (domain.isEmpty() || !domain.contains(".") || domain.contains(" ")) {
            return false
        }
        val current = getAll(context).toMutableSet()
        val added = current.add(domain)
        if (added) {
            saveAndSync(context, current.sorted())
        }
        return added
    }

    @Synchronized
    fun remove(context: Context, rawDomain: String): Boolean {
        val domain = normalizeDomain(rawDomain)
        val current = getAll(context).toMutableSet()
        val removed = current.remove(domain)
        if (removed) {
            saveAndSync(context, current.sorted())
        }
        return removed
    }

    @Synchronized
    fun syncToNative(context: Context) {
        if (!NativeDnsFilter.isAvailable()) return
        val domains = getAll(context).toTypedArray()
        if (domains.isEmpty()) {
            NativeDnsFilter.nativeClearWhitelist()
        } else {
            NativeDnsFilter.nativeSetWhitelist(domains)
        }
    }

    private fun saveAndSync(context: Context, domains: List<String>) {
        val file = getFile(context)
        val tmpFile = File(context.filesDir, "$WHITELIST_FILENAME.tmp")
        try {
            tmpFile.writeText(domains.joinToString("\n"))
            if (file.exists()) {
                file.delete()
            }
            tmpFile.renameTo(file)
            syncToNative(context)
        } catch (e: Exception) {
            Log.e(TAG, "Error guardando la lista blanca", e)
            if (tmpFile.exists()) tmpFile.delete()
        }
    }
}
