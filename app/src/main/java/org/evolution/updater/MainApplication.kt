/*
 * SPDX-FileCopyrightText: 2022-2026 Andrew Gunnerson
 * SPDX-License-Identifier: GPL-3.0-only
 */

package org.evolution.updater

import android.app.Application
import android.util.Log
import java.io.File

class MainApplication : Application() {
    override fun onCreate() {
        super.onCreate()

        val oldCrashHandler = Thread.getDefaultUncaughtExceptionHandler()

        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            try {
                getExternalFilesDir(null)?.let { externalFilesDir ->
                    val logcatFile = File(externalFilesDir, "crash.log")

                    Log.e(TAG, "Saving logcat to $logcatFile due to uncaught exception in $t", e)

                    ProcessBuilder("logcat", "-d", "*:V")
                        .redirectOutput(logcatFile)
                        .redirectErrorStream(true)
                        .start()
                        .waitFor()
                }
            } finally {
                oldCrashHandler?.uncaughtException(t, e)
            }
        }

        Notifications(this).updateChannels()

        PostUnlockInit.initIfUnlocked(this)
    }

    companion object {
        private val TAG = MainApplication::class.java.simpleName
    }
}
