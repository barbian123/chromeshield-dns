package com.chromeshield.dns

import android.content.Context
import android.util.Log
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

class HostsUpdateWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    companion object {
        private const val TAG = "HostsUpdateWorker"
        private const val UNIQUE_WORK_NAME = "chromeshield_hosts_periodic_update"
        private const val UPDATE_INTERVAL_DAYS = 3L

        fun schedulePeriodicUpdate(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.UNMETERED)
                .setRequiresBatteryNotLow(true)
                .build()

            val request = PeriodicWorkRequestBuilder<HostsUpdateWorker>(
                UPDATE_INTERVAL_DAYS,
                TimeUnit.DAYS
            )
                .setConstraints(constraints)
                .build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                UNIQUE_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }
    }

    override suspend fun doWork(): Result {
        return when (val outcome = HostsRepository.updateFilterLists(applicationContext, force = false)) {
            is HostsRepository.UpdateResult.Updated -> {
                Log.i(TAG, "Listas actualizadas en segundo plano: ${outcome.domainCount} dominios.")
                Result.success()
            }

            is HostsRepository.UpdateResult.NotModified -> {
                Log.i(TAG, "Listas sin cambios (HTTP 304): ${outcome.domainCount} dominios.")
                Result.success()
            }

            is HostsRepository.UpdateResult.Failed -> {
                Log.w(TAG, "Reintentando actualización más tarde: ${outcome.reason}")
                Result.retry()
            }
        }
    }
}
