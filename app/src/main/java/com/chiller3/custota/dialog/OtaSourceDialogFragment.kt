/*
 * SPDX-FileCopyrightText: 2023-2026 Andrew Gunnerson
 * SPDX-License-Identifier: GPL-3.0-only
 */

package com.chiller3.custota.dialog

import android.app.Dialog
import android.content.ContentResolver
import android.content.DialogInterface
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.core.net.toUri
import androidx.core.view.isVisible
import androidx.core.widget.addTextChangedListener
import androidx.fragment.app.DialogFragment
import androidx.fragment.app.setFragmentResult
import com.chiller3.custota.Preferences
import com.chiller3.custota.R
import com.chiller3.custota.extension.formattedString
import com.chiller3.custota.settings.OpenPersistentDocumentTree
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import java.net.MalformedURLException
import java.net.URL

class OtaSourceDialogFragment : DialogFragment() {
    companion object {
        val TAG: String = OtaSourceDialogFragment::class.java.simpleName

        const val RESULT_SUCCESS = "success"
        private const val STATE_IS_LOCAL = "is_local"
        private const val STATE_URI_LOCAL = "uri_local"
    }

    private lateinit var prefs: Preferences
    private lateinit var viewMessage: TextView
    private lateinit var viewUrlLayout: TextInputLayout
    private lateinit var viewUrl: TextInputEditText
    private lateinit var viewChangeDirectory: MaterialButton
    private var uriRemote: Uri? = null
    private var uriLocal: Uri? = null
    private var isLocal = false
    private var success: Boolean = false

    private val requestSafDirectory =
        registerForActivityResult(OpenPersistentDocumentTree()) { uri ->
            uri?.let {
                uriLocal = it
            }

            refreshModeState()
            refreshOkButtonEnabledState()
        }

    override fun onCreateDialog(savedInstanceState: Bundle?): Dialog {
        val context = requireContext()
        prefs = Preferences(context)

        val view = layoutInflater.inflate(R.layout.dialog_ota_source, null)
        viewMessage = view.findViewById(R.id.message)
        viewUrlLayout = view.findViewById(R.id.url_layout)
        viewUrl = view.findViewById(R.id.url)
        viewChangeDirectory = view.findViewById(R.id.change_directory)

        viewUrl.hint = getString(R.string.dialog_ota_source_server_url_hint)
        viewUrl.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        viewUrl.addTextChangedListener {
            uriRemote = null

            try {
                if (it.isNullOrEmpty()) {
                    // Avoid showing error initially
                    viewUrlLayout.error = null
                    viewUrlLayout.isErrorEnabled = false
                } else {
                    // The URL round trip is used for validation because Uri allows any input
                    val newUri = URL(it.toString()).toString().toUri()

                    if (newUri.scheme == "http" || newUri.scheme == "https") {
                        uriRemote = newUri
                        viewUrlLayout.error = null
                        // Don't keep the layout space for the error message reserved
                        viewUrlLayout.isErrorEnabled = false
                    } else {
                        viewUrlLayout.error =
                            getString(R.string.dialog_ota_source_server_url_error_bad_protocol)
                    }
                }
            } catch (_: MalformedURLException) {
                viewUrlLayout.error =
                    getString(R.string.dialog_ota_source_server_url_error_malformed)
            }

            refreshModeState()
            refreshOkButtonEnabledState()
        }

        viewChangeDirectory.setOnClickListener {
            requestSafDirectory.launch(null)
        }

        if (savedInstanceState == null) {
            val oldUri = prefs.otaSource

            isLocal = oldUri?.scheme == ContentResolver.SCHEME_CONTENT

            if (isLocal) {
                uriLocal = oldUri
            } else {
                // The text change listener will set uriRemote
                viewUrl.setText(oldUri?.toString())
            }
        } else {
            isLocal = savedInstanceState.getBoolean(STATE_IS_LOCAL)
            uriLocal = savedInstanceState.getParcelable(STATE_URI_LOCAL, Uri::class.java)
        }

        isCancelable = false

        return MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.dialog_ota_source_title)
            .setView(view)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val uri = if (isLocal) uriLocal else uriRemote
                prefs.otaSource = uri
                success = true
            }
            .setNegativeButton(android.R.string.cancel, null)
            .setNeutralButton("<dummy>", null)
            .create()
            .apply {
                setCanceledOnTouchOutside(false)
            }
    }

    override fun onStart() {
        super.onStart()

        // This is set separately to prevent the builtin dismiss callback from being called
        (dialog as AlertDialog?)!!.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
            isLocal = !isLocal
            refreshModeState()
            refreshOkButtonEnabledState()
        }

        refreshModeState()
        refreshOkButtonEnabledState()
    }

    override fun onDismiss(dialog: DialogInterface) {
        super.onDismiss(dialog)

        setFragmentResult(tag!!, Bundle().apply { putBoolean(RESULT_SUCCESS, success) })
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(STATE_IS_LOCAL, isLocal)
        outState.putParcelable(STATE_URI_LOCAL, uriLocal)
    }

    private fun refreshModeState() {
        (dialog as AlertDialog?)?.getButton(AlertDialog.BUTTON_NEUTRAL)?.text = if (isLocal) {
            getString(R.string.dialog_ota_source_use_server_url)
        } else {
            getString(R.string.dialog_ota_source_use_local_path)
        }

        viewMessage.setText(if (isLocal) {
            R.string.dialog_ota_source_local_path_message
        } else {
            R.string.dialog_ota_source_server_url_message
        })

        viewUrlLayout.isVisible = !isLocal
        viewChangeDirectory.isVisible = isLocal
        if (uriLocal != null) {
            viewChangeDirectory.text = uriLocal?.formattedString
        } else {
            viewChangeDirectory.setText(R.string.dialog_ota_source_local_path_select_directory)
        }
    }

    private fun refreshOkButtonEnabledState() {
        val uri = if (isLocal) uriLocal else uriRemote

        (dialog as AlertDialog?)?.getButton(AlertDialog.BUTTON_POSITIVE)?.isEnabled = uri != null
    }
}
