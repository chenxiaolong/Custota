/*
 * SPDX-FileCopyrightText: 2025-2026 Andrew Gunnerson
 * SPDX-License-Identifier: GPL-3.0-only
 */

package org.evolution.updater.updater

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import org.evolution.updater.Permissions
import org.evolution.updater.settings.SettingsActivity
import org.evolution.updater.updateractivity.UpdaterActivity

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
