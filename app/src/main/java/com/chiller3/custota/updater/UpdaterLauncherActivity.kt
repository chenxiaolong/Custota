/*
 * SPDX-FileCopyrightText: 2025-2026 Andrew Gunnerson
 * SPDX-License-Identifier: GPL-3.0-only
 */

package com.chiller3.custota.updater

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import com.chiller3.custota.Permissions
import com.chiller3.custota.settings.SettingsActivity
import com.chiller3.custota.updateractivity.UpdaterActivity

class UpdaterLauncherActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Permissions.have(this, Permissions.NOTIFICATION)) {
            UpdaterJob.scheduleImmediate(this, UpdaterThread.Action.CHECK)
        } else {
            startActivity(Intent(this, SettingsActivity::class.java))
        }

        finish()
    }
}
