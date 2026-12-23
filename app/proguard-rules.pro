# Conservar el puente JNI hacia libdns_adblock.so
-keep class com.chromeshield.dns.NativeDnsFilter {
    public *;
    private native *;
    native *;
}

# Conservar VpnService y Workers de WorkManager
-keep class com.chromeshield.dns.AdBlockVpnService { *; }
-keep class com.chromeshield.dns.HostsUpdateWorker { *; }

# Reglas de WorkManager y corrutinas
-keep class * extends androidx.work.Worker
-keep class * extends androidx.work.CoroutineWorker
-keepattributes Signature
-keepattributes *Annotation*
