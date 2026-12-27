package com.domainsofshame.android.data

import android.content.Context
import java.io.File

/**
 * Local offline persistence for customized domains.yml, category toggles, custom rules,
 * upstream DNS selection, heuristic settings, and APK patch mode.
 */
class DosPreferences(private val context: Context) {

    private val prefs = context.getSharedPreferences("dos_android_prefs", Context.MODE_PRIVATE)

    val localYamlFile: File
        get() = File(context.filesDir, "domains.yml")

    val patchedApksDir: File
        get() = File(context.filesDir, "patched").apply { mkdirs() }

    val backupsDir: File
        get() = File(context.filesDir, "backups").apply { mkdirs() }

    val keysDir: File
        get() = File(context.filesDir, "keys").apply { mkdirs() }

    val exportsDir: File
        get() = File(context.filesDir, "exports").apply { mkdirs() }

    fun loadDatabase(): DomainsDatabase {
        val yamlText = if (localYamlFile.exists() && localYamlFile.length() > 100) {
            localYamlFile.readText(Charsets.UTF_8)
        } else {
            val bundled = context.assets.open("domains.yml").bufferedReader().use { it.readText() }
            localYamlFile.writeText(bundled, Charsets.UTF_8)
            bundled
        }
        return DomainsDatabase.parseYaml(
            yamlContent = yamlText,
            customBlocked = prefs.getStringSet(KEY_CUSTOM_BLOCKED, emptySet()) ?: emptySet(),
            customAllowed = prefs.getStringSet(KEY_CUSTOM_ALLOWED, emptySet()) ?: emptySet(),
            disabledCategories = prefs.getStringSet(KEY_DISABLED_CATS, emptySet()) ?: emptySet()
        )
    }

    fun saveDatabase(db: DomainsDatabase) {
        localYamlFile.writeText(db.rawYaml, Charsets.UTF_8)
        prefs.edit()
            .putStringSet(KEY_CUSTOM_BLOCKED, db.customBlockedHosts)
            .putStringSet(KEY_CUSTOM_ALLOWED, db.customAllowedHosts)
            .putStringSet(KEY_DISABLED_CATS, db.disabledCategoryNames())
            .apply()
    }

    fun resetToBundledYaml(): DomainsDatabase {
        val bundled = context.assets.open("domains.yml").bufferedReader().use { it.readText() }
        localYamlFile.writeText(bundled, Charsets.UTF_8)
        prefs.edit()
            .remove(KEY_CUSTOM_BLOCKED)
            .remove(KEY_CUSTOM_ALLOWED)
            .remove(KEY_DISABLED_CATS)
            .apply()
        return DomainsDatabase.parseYaml(bundled)
    }

    var heuristicEnabled: Boolean
        get() = prefs.getBoolean(KEY_HEURISTIC, true)
        set(v) = prefs.edit().putBoolean(KEY_HEURISTIC, v).apply()

    var includeSystemApps: Boolean
        get() = prefs.getBoolean(KEY_INCLUDE_SYSTEM, true)
        set(v) = prefs.edit().putBoolean(KEY_INCLUDE_SYSTEM, v).apply()

    var upstreamDns: String
        get() = prefs.getString(KEY_UPSTREAM_DNS, "1.1.1.1") ?: "1.1.1.1"
        set(v) = prefs.edit().putString(KEY_UPSTREAM_DNS, v).apply()

    var useLoopbackPatchMode: Boolean
        get() = prefs.getBoolean(KEY_LOOPBACK_MODE, false)
        set(v) = prefs.edit().putBoolean(KEY_LOOPBACK_MODE, v).apply()

    companion object {
        private const val KEY_CUSTOM_BLOCKED = "custom_blocked"
        private const val KEY_CUSTOM_ALLOWED = "custom_allowed"
        private const val KEY_DISABLED_CATS = "disabled_categories"
        private const val KEY_HEURISTIC = "heuristic_enabled"
        private const val KEY_INCLUDE_SYSTEM = "include_system_apps"
        private const val KEY_UPSTREAM_DNS = "upstream_dns"
        private const val KEY_LOOPBACK_MODE = "loopback_patch_mode"
    }
}
