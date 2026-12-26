/*
 * SPDX-FileCopyrightText: 2024-2026 Andrew Gunnerson
 * SPDX-License-Identifier: GPL-3.0-only
 */

package org.evolution.updater.dialog

import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.os.Bundle
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.DialogFragment
import org.evolution.updater.R
import org.evolution.updater.databinding.DialogErrorDetailsBinding
import com.google.android.material.dialog.MaterialAlertDialogBuilder

class ErrorDetailsDialogFragment : DialogFragment() {
    private var message: String? = null
    private var showCopy: Boolean = true

    override fun onCreateDialog(savedInstanceState: Bundle?): Dialog {
        val args = requireArguments()
        message = args.getString(ARG_MESSAGE)
        showCopy = args.getBoolean(ARG_SHOW_COPY, true)

        val binding = DialogErrorDetailsBinding.inflate(layoutInflater)
        binding.message.text = message

        isCancelable = false

        val builder = MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.dialog_error_details_title)
            .setView(binding.root)
            .setPositiveButton(android.R.string.ok, null)

        if (message != null && showCopy) {
            builder.setNegativeButton(android.R.string.copy, null)
        }

        return builder.create().apply {
            setCanceledOnTouchOutside(false)
        }
    }

    override fun onStart() {
        super.onStart()

        val msg = message
        if (msg != null && showCopy) {
            // Set separately so copying does not dismiss the dialog.
            (dialog as AlertDialog?)?.getButton(AlertDialog.BUTTON_NEGATIVE)?.setOnClickListener {
                val clipboardManager = requireContext().getSystemService(ClipboardManager::class.java)
                val clipData = ClipData.newPlainText("message", msg)

                // UsePropertyAccessSyntax is wrong because getPrimaryClip() returns a
                // nullable ClipData while setPrimaryClip() takes a non-null ClipData, which
                // prevents Kotlin's property access magic.
                @Suppress("UsePropertyAccessSyntax")
                clipboardManager.setPrimaryClip(clipData)
            }
        }
    }

    companion object {
        val TAG: String = ErrorDetailsDialogFragment::class.java.simpleName

        private const val ARG_MESSAGE = "message"
        private const val ARG_SHOW_COPY = "show_copy"

        fun newInstance(message: String, showCopy: Boolean = true): ErrorDetailsDialogFragment =
            ErrorDetailsDialogFragment().apply {
                arguments = Bundle().apply {
                    putString(ARG_MESSAGE, message)
                    putBoolean(ARG_SHOW_COPY, showCopy)
                }
            }
    }
}
