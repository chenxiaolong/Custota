/*
 * SPDX-FileCopyrightText: 2022-2026 Andrew Gunnerson
 * SPDX-License-Identifier: GPL-3.0-only
 * Based on BCR code.
 */

package org.evolution.updater.settings

import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.SharedPreferences
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.DocumentsContract
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.net.toUri
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.updatePadding
import androidx.fragment.app.viewModels
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.preference.Preference
import androidx.preference.PreferenceCategory
import androidx.preference.PreferenceFragmentCompat
import androidx.preference.SwitchPreferenceCompat
import androidx.preference.get
import androidx.preference.size
import androidx.recyclerview.widget.RecyclerView
import org.evolution.updater.BuildConfig
import org.evolution.updater.Permissions
import org.evolution.updater.Preferences
import org.evolution.updater.R
import org.evolution.updater.dialog.ErrorDetailsDialogFragment
import org.evolution.updater.dialog.OtaSourceDialogFragment
import org.evolution.updater.extension.EXTERNAL_STORAGE_AUTHORITY
import org.evolution.updater.extension.formattedString
import org.evolution.updater.extension.isGuaranteedLocalFile
import org.evolution.updater.updater.OtaPaths
import org.evolution.updater.updater.UpdaterJob
import org.evolution.updater.updater.UpdaterThread
import org.evolution.updater.view.LongClickablePreference
import org.evolution.updater.view.OnPreferenceLongClickListener
import org.evolution.updater.wrapper.SystemPropertiesProxy
import com.google.android.material.snackbar.BaseTransientBottomBar
import com.google.android.material.snackbar.Snackbar
import kotlinx.coroutines.launch
import java.security.PublicKey
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.security.interfaces.DSAPublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

class SettingsFragment : PreferenceFragmentCompat(), Preference.OnPreferenceClickListener,
    OnPreferenceLongClickListener, SharedPreferences.OnSharedPreferenceChangeListener {
    private val viewModel: SettingsViewModel by viewModels()

    private lateinit var prefs: Preferences
    private lateinit var categoryPermissions: PreferenceCategory
    private lateinit var categoryCertificates: PreferenceCategory
    private lateinit var categoryDebug: PreferenceCategory
    private lateinit var prefCheckForUpdates: Preference
    private lateinit var prefOtaSource: LongClickablePreference
    private lateinit var prefUnmeteredOnly: SwitchPreferenceCompat
    private lateinit var prefAllowLocalNetwork: Preference
    private lateinit var prefAndroidVersion: Preference
    private lateinit var prefSecurityPatchLevel: Preference
    private lateinit var prefFingerprint: Preference
    private lateinit var prefVbmetaDigest: Preference
    private lateinit var prefBootSlot: Preference
    private lateinit var prefBootloaderStatus: Preference
    private lateinit var prefNoCertificates: Preference
    private lateinit var prefVersion: LongClickablePreference
    private lateinit var prefOpenLogDir: Preference
    private lateinit var prefRevertCompleted: Preference
    private lateinit var prefInstallCsigCert: Preference

    private var scheduledAction: UpdaterThread.Action? = null
    private val certByKey = mutableMapOf<String, X509Certificate>()
    private var activeAlertSnackbar: Snackbar? = null

    private val requestPermissionsRequired =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
            if (granted.all { it.value }) {
                refreshPermissionsCategory()

                if (scheduledAction != null) {
                    performAction()
                }
            } else {
                startActivity(Permissions.getAppInfoIntent(requireContext()))
            }
        }
    private val requestSafInstallCsigCert =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let {
                viewModel.installCsigCert(it)
            }
        }

    override fun onCreateRecyclerView(
        inflater: LayoutInflater,
        parent: ViewGroup,
        savedInstanceState: Bundle?,
    ): RecyclerView {
        val view = super.onCreateRecyclerView(inflater, parent, savedInstanceState)

        view.clipToPadding = false

        ViewCompat.setOnApplyWindowInsetsListener(view) { v, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars()
                        or WindowInsetsCompat.Type.displayCutout()
            )

            // This is a little bit ugly in landscape mode because the divider lines for categories
            // extend into the inset area. However, it's worth applying the left/right padding here
            // anyway because it allows the inset area to be used for scrolling instead of just
            // being a useless dead zone.
            v.updatePadding(
                bottom = insets.bottom,
                left = insets.left,
                right = insets.right,
            )

            WindowInsetsCompat.CONSUMED
        }

        return view
    }

    override fun onCreatePreferences(savedInstanceState: Bundle?, rootKey: String?) {
        val context = requireContext()

        scheduledAction = savedInstanceState?.getString(STATE_SCHEDULED_ACTION)?.let {
            UpdaterThread.Action.valueOf(it)
        }

        // This Preferences instance is constructed first to ensure migrations are run, just in case
        // we happen to run before PostUnlockInitReceiver.
        prefs = Preferences(context)
        preferenceManager.setStorageDeviceProtected()
        setPreferencesFromResource(R.xml.preferences_root, rootKey)

        categoryPermissions = findPreference(Preferences.CATEGORY_PERMISSIONS)!!
        categoryCertificates = findPreference(Preferences.CATEGORY_CERTIFICATES)!!
        categoryDebug = findPreference(Preferences.CATEGORY_DEBUG)!!

        prefCheckForUpdates = findPreference(Preferences.PREF_CHECK_FOR_UPDATES)!!
        prefCheckForUpdates.onPreferenceClickListener = this

        prefOtaSource = findPreference(Preferences.PREF_OTA_SOURCE)!!
        prefOtaSource.onPreferenceClickListener = this
        prefOtaSource.onPreferenceLongClickListener = this

        prefUnmeteredOnly = findPreference(Preferences.PREF_UNMETERED_ONLY)!!

        prefAllowLocalNetwork = findPreference(Preferences.PREF_ALLOW_LOCAL_NETWORK)!!
        prefAllowLocalNetwork.onPreferenceClickListener = this

        prefAndroidVersion = findPreference(Preferences.PREF_ANDROID_VERSION)!!
        prefAndroidVersion.summary = Build.VERSION.RELEASE

        prefSecurityPatchLevel = findPreference(Preferences.PREF_SECURITY_PATCH_LEVEL)!!
        prefSecurityPatchLevel.summary = SystemPropertiesProxy.get(UpdaterThread.PROP_SECURITY_PATCH)

        prefFingerprint = findPreference(Preferences.PREF_FINGERPRINT)!!
        prefFingerprint.summary = Build.FINGERPRINT.replace("([/:])".toRegex(), "$1\u200b")

        prefVbmetaDigest = findPreference(Preferences.PREF_VBMETA_DIGEST)!!
        prefVbmetaDigest.summary = formatVbmetaDigest(
            SystemPropertiesProxy.get(UpdaterThread.PROP_VBMETA_DIGEST)
        )

        prefBootSlot = findPreference(Preferences.PREF_BOOT_SLOT)!!
        prefBootSlot.summary = SystemPropertiesProxy.get("ro.boot.slot_suffix")
            .removePrefix("_").uppercase()

        prefBootloaderStatus = findPreference(Preferences.PREF_BOOTLOADER_STATUS)!!

        prefNoCertificates = findPreference(Preferences.PREF_NO_CERTIFICATES)!!
        prefNoCertificates.summary = getString(
            R.string.pref_no_certificates_desc, OtaPaths.OTACERTS_ZIP)

        prefVersion = findPreference(Preferences.PREF_VERSION)!!
        prefVersion.onPreferenceClickListener = this
        prefVersion.onPreferenceLongClickListener = this

        prefOpenLogDir = findPreference(Preferences.PREF_OPEN_LOG_DIR)!!
        prefOpenLogDir.onPreferenceClickListener = this

        prefRevertCompleted = findPreference(Preferences.PREF_REVERT_COMPLETED)!!
        prefRevertCompleted.onPreferenceClickListener = this

        prefInstallCsigCert = findPreference(Preferences.PREF_INSTALL_CSIG_CERT)!!
        prefInstallCsigCert.onPreferenceClickListener = this

        refreshCheckForUpdates()
        refreshOtaSource()
        refreshPermissionsCategory()
        refreshVersion()
        refreshDebugPrefs()
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    viewModel.certificates.collect {
                        addCertPreferences(it)
                    }
                }

                launch {
                    viewModel.bootloaderStatus.collect {
                        if (it != null) {
                            updateBootloaderStatus(it)
                        }
                    }
                }

                launch {
                    viewModel.alerts.collect { alerts ->
                        showNextAlert(alerts.firstOrNull())
                    }
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(STATE_SCHEDULED_ACTION, scheduledAction?.name)
    }

    override fun onStart() {
        super.onStart()

        preferenceScreen.sharedPreferences!!.registerOnSharedPreferenceChangeListener(this)

        refreshCheckForUpdates()
        refreshOtaSource()
        refreshVersion()
        refreshDebugPrefs()
    }

    override fun onResume() {
        super.onResume()

        refreshPermissionsCategory()

        // Make sure we refresh this every time the user switches back to the app.
        viewModel.refreshBootloaderStatus()
    }

    override fun onStop() {
        super.onStop()

        preferenceScreen.sharedPreferences!!.unregisterOnSharedPreferenceChangeListener(this)
    }

    override fun onDestroyView() {
        activeAlertSnackbar = null
        super.onDestroyView()
    }

    private fun refreshCheckForUpdates() {
        prefCheckForUpdates.isEnabled = prefs.otaSource != null
    }

    private fun refreshOtaSource() {
        prefOtaSource.summary = prefs.otaSource?.formattedString
            ?: getString(R.string.pref_ota_source_none)

        prefUnmeteredOnly.isVisible = prefs.otaSource?.isGuaranteedLocalFile != true
    }

    private fun refreshPermissionsCategory() {
        val missingLocalNetwork = !Permissions.have(requireContext(), Permissions.LOCAL_NETWORK)
        prefAllowLocalNetwork.isVisible = missingLocalNetwork
        categoryPermissions.isVisible = missingLocalNetwork
    }

    private fun refreshVersion() {
        val suffix = if (prefs.isDebugMode) {
            "+debugmode"
        } else {
            ""
        }
        prefVersion.summary = "${Build.ID.take(4)} (App Build: ${java.time.Instant.ofEpochSecond(BuildConfig.BUILD_UNIX_TIME)
            .atZone(java.time.ZoneId.systemDefault())
            .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd"))})"
    }

    private fun refreshDebugPrefs() {
        categoryDebug.isVisible = prefs.isDebugMode
    }

    private fun updateBootloaderStatus(status: SettingsViewModel.BootloaderStatus) {
        prefBootloaderStatus.summary = buildString {
            when (status) {
                is SettingsViewModel.BootloaderStatus.Success -> {
                    if (status.unlocked) {
                        append(getString(R.string.pref_bootloader_status_unlocked))
                    } else {
                        append(getString(R.string.pref_bootloader_status_locked))
                    }
                    append('\n')
                    if (status.allowedByCarrier) {
                        append(getString(R.string.pref_bootloader_status_oemlock_carrier_allowed))
                    } else {
                        append(getString(R.string.pref_bootloader_status_oemlock_carrier_blocked))
                    }
                    append('\n')
                    if (status.allowedByUser) {
                        append(getString(R.string.pref_bootloader_status_oemlock_user_allowed))
                    } else {
                        append(getString(R.string.pref_bootloader_status_oemlock_user_blocked))
                    }
                }
                is SettingsViewModel.BootloaderStatus.Failure -> {
                    append(getString(R.string.pref_bootloader_status_unknown))
                    append('\n')
                    append(status.errorMsg)
                }
            }
        }
    }

    private fun showNextAlert(alert: Alert?) {
        if (alert == null || activeAlertSnackbar != null) {
            return
        }

        val anchorView = requireActivity().findViewById<View>(R.id.coordinator) ?: requireView()
        val msg = when (alert) {
            is Alert.SystemCertLoadFailure ->
                getString(R.string.alert_system_cert_load_failure)
            is Alert.CsigCertLoadFailure ->
                getString(R.string.alert_csig_cert_load_failure)
            Alert.BrowserNotFound ->
                getString(R.string.alert_browser_not_found)
            Alert.DocumentsUINotFound ->
                getString(R.string.alert_documentsui_not_found)
        }
        val details = when (alert) {
            is Alert.SystemCertLoadFailure -> alert.error
            is Alert.CsigCertLoadFailure -> alert.error
            Alert.BrowserNotFound -> null
            Alert.DocumentsUINotFound -> null
        }

        val snackbar = Snackbar.make(anchorView, msg, Snackbar.LENGTH_LONG)
        if (details != null) {
            snackbar.setAction(R.string.action_details) {
                ErrorDetailsDialogFragment.newInstance(details)
                    .show(parentFragmentManager, ErrorDetailsDialogFragment.TAG)
            }
        }
        snackbar.addCallback(object : BaseTransientBottomBar.BaseCallback<Snackbar>() {
            override fun onDismissed(transientBottomBar: Snackbar?, event: Int) {
                if (activeAlertSnackbar === transientBottomBar) {
                    activeAlertSnackbar = null
                }
                viewModel.acknowledgeFirstAlert()
            }
        })

        activeAlertSnackbar = snackbar
        snackbar.show()
    }

    private fun performAction(): Boolean {
        val context = requireContext()
        val action = scheduledAction ?: return false

        return if (Permissions.have(context, Permissions.NOTIFICATION)) {
            UpdaterJob.scheduleImmediate(context, action)
            scheduledAction = null
            true
        } else {
            false
        }
    }

    private fun performActionOrRequestPermissions() {
        if (!performAction()) {
            requestPermissionsRequired.launch(Permissions.NOTIFICATION)
        }
    }

    override fun onPreferenceClick(preference: Preference): Boolean {
        when (preference) {
            prefCheckForUpdates -> {
                scheduledAction = UpdaterThread.Action.CHECK
                performActionOrRequestPermissions()
                return true
            }
            prefOtaSource -> {
                OtaSourceDialogFragment().show(parentFragmentManager.beginTransaction(),
                    OtaSourceDialogFragment.TAG)
                return true
            }
            prefAllowLocalNetwork -> {
                requestPermissionsRequired.launch(Permissions.LOCAL_NETWORK)
                return true
            }
            prefVersion -> {
                val uri = BuildConfig.PROJECT_URL_AT_COMMIT.toUri()
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, uri))
                } catch (_: ActivityNotFoundException) {
                    viewModel.addAlert(Alert.BrowserNotFound)
                }
                return true
            }
            prefOpenLogDir -> {
                val externalDir = Environment.getExternalStorageDirectory()
                val filesDir = requireContext().getExternalFilesDir(null)!!
                val relPath = filesDir.relativeTo(externalDir)
                val uri = DocumentsContract.buildDocumentUri(
                    EXTERNAL_STORAGE_AUTHORITY, "primary:$relPath")
                val intent = Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(uri, "vnd.android.document/directory")
                }
                try {
                    startActivity(intent)
                } catch (_: ActivityNotFoundException) {
                    viewModel.addAlert(Alert.DocumentsUINotFound)
                }
                return true
            }
            prefRevertCompleted -> {
                scheduledAction = UpdaterThread.Action.REVERT
                performActionOrRequestPermissions()
                return true
            }
            prefInstallCsigCert -> {
                // See AOSP's frameworks/base/mime/java-res/android.mime.types
                requestSafInstallCsigCert.launch(arrayOf(
                    "application/x-x509-ca-cert",
                    "application/x-x509-user-cert",
                    "application/x-x509-server-cert",
                    "application/x-pem-file",
                ))
                return true
            }
        }

        return false
    }

    override fun onPreferenceLongClick(preference: Preference): Boolean {
        when {
            preference === prefOtaSource -> {
                prefs.otaSource = null
                return true
            }
            preference === prefVersion -> {
                prefs.isDebugMode = !prefs.isDebugMode
                refreshVersion()
                refreshDebugPrefs()
                return true
            }
            preference.key.startsWith(PREF_CERT_PREFIX) -> {
                certByKey[preference.key]?.let { cert ->
                    viewModel.removeCsigCert(cert)
                    return true
                }
            }
        }

        return false
    }

    override fun onSharedPreferenceChanged(sharedPreferences: SharedPreferences?, key: String?) {
        when (key) {
            Preferences.PREF_OTA_SOURCE -> {
                refreshCheckForUpdates()
                refreshOtaSource()
                UpdaterJob.schedulePeriodic(requireContext(), true)
            }
            Preferences.PREF_AUTOMATIC_CHECK,
            Preferences.PREF_AUTOMATIC_INSTALL,
            Preferences.PREF_UNMETERED_ONLY,
            Preferences.PREF_BATTERY_NOT_LOW,
            Preferences.PREF_CHARGING -> {
                UpdaterJob.schedulePeriodic(requireContext(), true)
            }
        }
    }

    private fun addCertPreferences(certs: List<Pair<X509Certificate, Boolean>>) {
        val context = requireContext()

        prefNoCertificates.isVisible = certs.isEmpty()

        for (i in (0 until categoryCertificates.size).reversed()) {
            val p = categoryCertificates[i]

            if (p.key.startsWith(PREF_CERT_PREFIX)) {
                categoryCertificates.removePreference(p)
            }
        }
        certByKey.clear()

        for ((i, item) in certs.withIndex()) {
            val (cert, isSystem) = item
            val validates = if (isSystem) { "OTA + csig" } else { "csig" }
            val key = PREF_CERT_PREFIX + i

            certByKey[key] = cert

            val p = LongClickablePreference(context).apply {
                this.key = key
                isPersistent = false
                title = getString(R.string.pref_certificate_name, (i + 1).toString(), validates)
                summary = buildString {
                    append(getString(R.string.pref_certificate_desc_subject,
                        cert.subjectDN.toString()))
                    append('\n')

                    append(getString(R.string.pref_certificate_desc_serial,
                        cert.serialNumber.toString(16)))
                    append('\n')

                    append(getString(R.string.pref_certificate_desc_type, cert.typeName))
                }
                isIconSpaceReserved = false

                if (!isSystem) {
                    onPreferenceLongClickListener = this@SettingsFragment
                }
            }

            categoryCertificates.addPreference(p)
        }
    }

    companion object {
        private const val PREF_CERT_PREFIX = "certificate_"
        private const val STATE_SCHEDULED_ACTION = "scheduled_action"

        private fun formatVbmetaDigest(digest: String): String {
            if (digest.length < 4) {
                return digest
            }

            // Always break into two lines to match what the bootloader does, but also allow
            // splitting at quadrants if the halves don't fit.
            val q1 = digest.length / 4
            val q2 = digest.length / 2
            val q3 = q1 * 3

            return buildString {
                append(digest.substring(0, q1))
                append('\u200b')
                append(digest.substring(q1, q2))
                append('\n')
                append(digest.substring(q2, q3))
                append('\u200b')
                append(digest.substring(q3))
            }
        }

        private val PublicKey.keyLength: Int
            get() {
                when (this) {
                    is ECPublicKey -> params?.order?.bitLength()?.let { return it }
                    is RSAPublicKey -> return modulus.bitLength()
                    is DSAPublicKey -> return if (params != null) {
                        params.p.bitLength()
                    } else {
                        y.bitLength()
                    }
                }

                return -1
            }

        private val Certificate.typeName: String
            get() = buildString {
                append(publicKey.algorithm)
                val keyLength = publicKey.keyLength
                if (keyLength >= 0) {
                    append(' ')
                    append(keyLength)
                }
            }
    }
}
