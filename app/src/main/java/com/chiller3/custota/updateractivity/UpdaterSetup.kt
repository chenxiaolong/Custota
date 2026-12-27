package com.chiller3.custota.updateractivity

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.widget.TextView
import androidx.appcompat.widget.Toolbar
import com.chiller3.custota.R
import com.chiller3.custota.settings.SettingsActivity
import android.os.SystemProperties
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
        val evoVersion = "Evolution X\n" + SystemProperties.get("ro.modversion", "??.?")
        val androidVer = "Android ${Build.VERSION.RELEASE}"
        version.text = evoVersion
        androidVerView.text = androidVer
    }
}
