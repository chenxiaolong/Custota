package org.evolution.updater.updateractivity

import android.app.Activity
import android.content.Intent
import android.widget.TextView
import androidx.appcompat.widget.Toolbar
import org.evolution.updater.R
import org.evolution.updater.settings.SettingsActivity
class UpdaterSetup(private val activity: Activity) {

    fun bindMenuOptions() {
        val toolbar = activity.findViewById<Toolbar>(R.id.toolbar)

        toolbar.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                R.id.menu_preferences -> {
                    val intent = Intent(activity, SettingsActivity::class.java)
                    activity.startActivity(intent)
                    true
                }
                else -> false
            }
        }
    }
    fun setupStats() {
        val version = activity.findViewById<TextView>(R.id.header_title)
        val androidVerView = activity.findViewById<TextView>(R.id.header_build_version)
//        val evoVersion = "Evolution X\n" + getProp("ro.modversion", "??.?")
        val evoVersion = "System\nUpdates"
        val androidVer = "Android " + getProp("ro.build.version.release", "??")
        version.text = evoVersion
        androidVerView.text = androidVer
    }

    fun getProp(key: String, defaultValue: String = ""): String {
        return try {
            val process = ProcessBuilder("/system/bin/getprop", key)
                .redirectErrorStream(true)
                .start()

            val result = process.inputStream.bufferedReader().use { it.readText().trim() }
            process.waitFor()

            result.ifEmpty { defaultValue }
        } catch (e: Exception) {
            defaultValue
        }
    }
}
