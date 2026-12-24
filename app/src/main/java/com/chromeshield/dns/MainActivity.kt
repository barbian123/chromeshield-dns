package com.chromeshield.dns

import android.Manifest
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import com.google.android.material.textfield.TextInputEditText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

class MainActivity : AppCompatActivity() {

    private lateinit var tvStatusBadge: TextView
    private lateinit var tvBlockedCount: TextView
    private lateinit var tvRulesInfo: TextView
    private lateinit var tvUpdateStatus: TextView
    private lateinit var btnToggleVpn: MaterialButton
    private lateinit var btnResetCounter: MaterialButton
    private lateinit var btnCopyChromeFlag: MaterialButton
    private lateinit var btnChromeGuide: MaterialButton
    private lateinit var btnUpdateLists: MaterialButton
    private lateinit var etWhitelistDomain: TextInputEditText
    private lateinit var btnAddWhitelist: MaterialButton
    private lateinit var whitelistContainer: LinearLayout

    private val uiHandler = Handler(Looper.getMainLooper())
    private val statsRefreshRunnable = object : Runnable {
        override fun run() {
            refreshStats()
            uiHandler.postDelayed(this, 1500L)
        }
    }

    private val vpnStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == AdBlockVpnService.ACTION_STATE_CHANGED) {
                val running = intent.getBooleanExtra(AdBlockVpnService.EXTRA_IS_RUNNING, false)
                updateVpnUi(running)
            }
        }
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            AdBlockVpnService.start(this)
        } else {
            Toast.makeText(
                this,
                "Se requiere permiso de VPN local para filtrar DNS.",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        requestVpnAndStart()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        bindViews()
        setupListeners()
        HostsUpdateWorker.schedulePeriodicUpdate(this)

        lifecycleScope.launch(Dispatchers.IO) {
            val loaded = NativeDnsFilter.ensureRulesLoaded(this@MainActivity)
            WhitelistManager.syncToNative(this@MainActivity)
            withContext(Dispatchers.Main) {
                tvRulesInfo.text = "Reglas cargadas: $loaded"
                updateLastUpdateLabel()
                renderWhitelist()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val filter = IntentFilter(AdBlockVpnService.ACTION_STATE_CHANGED)
        ContextCompat.registerReceiver(
            this,
            vpnStateReceiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        updateVpnUi(AdBlockVpnService.isRunning)
        uiHandler.post(statsRefreshRunnable)
    }

    override fun onStop() {
        super.onStop()
        uiHandler.removeCallbacks(statsRefreshRunnable)
        try {
            unregisterReceiver(vpnStateReceiver)
        } catch (_: IllegalArgumentException) {
        }
    }

    private fun bindViews() {
        tvStatusBadge = findViewById(R.id.tvStatusBadge)
        tvBlockedCount = findViewById(R.id.tvBlockedCount)
        tvRulesInfo = findViewById(R.id.tvRulesInfo)
        tvUpdateStatus = findViewById(R.id.tvUpdateStatus)
        btnToggleVpn = findViewById(R.id.btnToggleVpn)
        btnResetCounter = findViewById(R.id.btnResetCounter)
        btnCopyChromeFlag = findViewById(R.id.btnCopyChromeFlag)
        btnChromeGuide = findViewById(R.id.btnChromeGuide)
        btnUpdateLists = findViewById(R.id.btnUpdateLists)
        etWhitelistDomain = findViewById(R.id.etWhitelistDomain)
        btnAddWhitelist = findViewById(R.id.btnAddWhitelist)
        whitelistContainer = findViewById(R.id.whitelistContainer)
    }

    private fun setupListeners() {
        btnToggleVpn.setOnClickListener {
            if (AdBlockVpnService.isRunning) {
                AdBlockVpnService.stop(this)
            } else {
                ensureNotificationPermissionAndStart()
            }
        }

        btnResetCounter.setOnClickListener {
            NativeDnsFilter.nativeResetBlockedQueryCount()
            refreshStats()
            Toast.makeText(this, "Contador reiniciado.", Toast.LENGTH_SHORT).show()
        }

        btnCopyChromeFlag.setOnClickListener {
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = ClipData.newPlainText("Chrome DNS Flag", "chrome://flags/#async-dns")
            clipboard.setPrimaryClip(clip)
            Toast.makeText(
                this,
                "Copiado: chrome://flags/#async-dns",
                Toast.LENGTH_SHORT
            ).show()
        }

        btnChromeGuide.setOnClickListener {
            showChromeSecureDnsGuide()
        }

        btnUpdateLists.setOnClickListener {
            triggerManualUpdate()
        }

        btnAddWhitelist.setOnClickListener {
            val raw = etWhitelistDomain.text?.toString().orEmpty()
            if (WhitelistManager.add(this, raw)) {
                etWhitelistDomain.setText("")
                renderWhitelist()
                Toast.makeText(this, "Dominio añadido a la lista blanca.", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(
                    this,
                    "Ingresa un dominio válido (ej. ejemplo.com).",
                    Toast.LENGTH_SHORT
                ).show()
            }
        }
    }

    private fun ensureNotificationPermissionAndStart() {
        if (!NativeDnsFilter.isAvailable()) {
            Toast.makeText(
                this,
                "Motor nativo Rust no disponible.",
                Toast.LENGTH_LONG
            ).show()
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }

        requestVpnAndStart()
    }

    private fun requestVpnAndStart() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            AdBlockVpnService.start(this)
        }
    }

    private fun updateVpnUi(isRunning: Boolean) {
        if (isRunning) {
            tvStatusBadge.text = "● Escudo activo"
            tvStatusBadge.setTextColor(Color.parseColor("#22C55E"))
            btnToggleVpn.text = "Desactivar escudo DNS"
            btnToggleVpn.backgroundTintList = ColorStateList.valueOf(Color.parseColor("#EF4444"))
        } else {
            tvStatusBadge.text = "● Escudo desactivado"
            tvStatusBadge.setTextColor(Color.parseColor("#EF4444"))
            btnToggleVpn.text = "Activar escudo DNS"
            btnToggleVpn.backgroundTintList = ColorStateList.valueOf(Color.parseColor("#22C55E"))
        }
    }

    private fun refreshStats() {
        if (!NativeDnsFilter.isAvailable()) return
        val blocked = NativeDnsFilter.nativeGetBlockedQueryCount()
        val domainCount = NativeDnsFilter.nativeGetBlockedDomainCount()
        tvBlockedCount.text = blocked.toString()
        tvRulesInfo.text = "Reglas cargadas: $domainCount"
    }

    private fun triggerManualUpdate() {
        btnUpdateLists.isEnabled = false
        btnUpdateLists.text = "Actualizando…"
        tvUpdateStatus.text = "Descargando listas y validando ETag…"

        lifecycleScope.launch {
            val result = HostsRepository.updateFilterLists(this@MainActivity, force = false)
            btnUpdateLists.isEnabled = true
            btnUpdateLists.text = "Actualizar listas ahora"

            when (result) {
                is HostsRepository.UpdateResult.Updated -> {
                    tvRulesInfo.text = "Reglas cargadas: ${result.domainCount}"
                    updateLastUpdateLabel()
                    Toast.makeText(
                        this@MainActivity,
                        "Listas actualizadas: ${result.domainCount} dominios.",
                        Toast.LENGTH_SHORT
                    ).show()
                }

                is HostsRepository.UpdateResult.NotModified -> {
                    tvRulesInfo.text = "Reglas cargadas: ${result.domainCount}"
                    updateLastUpdateLabel()
                    Toast.makeText(
                        this@MainActivity,
                        "Tus listas ya están al día (HTTP 304).",
                        Toast.LENGTH_SHORT
                    ).show()
                }

                is HostsRepository.UpdateResult.Failed -> {
                    tvUpdateStatus.text = "Error al actualizar: ${result.reason}"
                    Toast.makeText(
                        this@MainActivity,
                        "No se pudo actualizar: ${result.reason}",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
        }
    }

    private fun updateLastUpdateLabel() {
        val ts = HostsRepository.getLastUpdateTimestamp(this)
        tvUpdateStatus.text = if (ts > 0L) {
            val formatted = DateFormat.getDateTimeInstance(
                DateFormat.SHORT,
                DateFormat.SHORT
            ).format(Date(ts))
            "Última actualización: $formatted (automática cada 3 días)"
        } else {
            "Actualización automática cada 3 días con Wi-Fi."
        }
    }

    private fun renderWhitelist() {
        whitelistContainer.removeAllViews()
        val domains = WhitelistManager.getAll(this)

        if (domains.isEmpty()) {
            val emptyTv = TextView(this).apply {
                text = "Sin dominios en la lista blanca."
                setTextColor(Color.parseColor("#64748B"))
                textSize = 12f
            }
            whitelistContainer.addView(emptyTv)
            return
        }

        for (domain in domains) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    bottomMargin = 8
                }
            }

            val tvDomain = TextView(this).apply {
                text = domain
                setTextColor(Color.parseColor("#E2E8F0"))
                textSize = 14f
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }

            val btnRemove = MaterialButton(
                this,
                null,
                com.google.android.material.R.attr.materialButtonOutlinedStyle
            ).apply {
                text = "Quitar"
                isAllCaps = false
                textSize = 12f
                setTextColor(Color.parseColor("#EF4444"))
                strokeColor = ColorStateList.valueOf(Color.parseColor("#334155"))
                setOnClickListener {
                    WhitelistManager.remove(this@MainActivity, domain)
                    renderWhitelist()
                }
            }

            row.addView(tvDomain)
            row.addView(btnRemove)
            whitelistContainer.addView(row)
        }
    }

    private fun showChromeSecureDnsGuide() {
        AlertDialog.Builder(this)
            .setTitle("Configurar Google Chrome")
            .setMessage(
                "1. Abre Google Chrome.\n" +
                    "2. Ve a ⋮ Ajustes > Privacidad y seguridad > Usar DNS seguro.\n" +
                    "3. Desactívalo (o elige que use el DNS del sistema).\n\n" +
                    "Opcional: pega chrome://flags/#async-dns en la barra de Chrome, selecciona Disabled y reinicia Chrome."
            )
            .setPositiveButton("Abrir Chrome") { _, _ ->
                val launchIntent = packageManager.getLaunchIntentForPackage("com.android.chrome")
                if (launchIntent != null) {
                    startActivity(launchIntent)
                } else {
                    Toast.makeText(
                        this,
                        "Google Chrome no está instalado.",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
            .setNegativeButton("Cerrar", null)
            .show()
    }
}
