package com.domainsofshame.android.hardener

import android.content.Context
import android.content.pm.PackageManager
import com.domainsofshame.android.data.DomainsDatabase
import java.io.File

enum class BloatAction {
    DISABLE_PACKAGE,      // Safe reversible pm disable-user --user 0
    RESTRICT_BACKGROUND   // Keep usable, kill background wakeups via appops + standby-bucket restricted
}

data class TelemetryPackageRule(
    val packageName: String,
    val vendor: String,
    val description: String,
    val recommendedAction: BloatAction
)

data class DetectedTelemetryPackage(
    val rule: TelemetryPackageRule,
    val isInstalled: Boolean,
    val isEnabled: Boolean
)

data class AndroidTelemetrySetting(
    val id: String,
    val namespace: String, // "global" or "secure"
    val key: String,
    val hardenedValue: String,
    val defaultValue: String,
    val title: String,
    val description: String
)

data class RootExecutionResult(
    val success: Boolean,
    val log: String
)

/**
 * Universal Android OEM Telemetry Debloater, System Settings Hardener,
 * Magisk/System Hosts Blocker, and Non-Root Tailored ADB Script Generator.
 */
object AndroidSystemHardener {

    val TELEMETRY_PACKAGES: List<TelemetryPackageRule> = listOf(
        // InMobi / Glance Adware
        TelemetryPackageRule("com.inmobi.installer", "InMobi / Glance", "Silent adware & bloatware app installer", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.glance.internet", "InMobi / Glance", "Glance lockscreen adware & telemetry engine", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.glance.lockscreenM", "InMobi / Glance", "Glance lockscreen ads & beacon reporter", BloatAction.DISABLE_PACKAGE),

        // Motorola / Lenovo OEM Telemetry (full parity with Debloat-MotorolaAndroid.ps1)
        TelemetryPackageRule("udc.lenovo.com.udclient", "Lenovo", "Universal Device Client telemetry & 21 UDC phone-home subdomains", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.motocare", "Motorola", "MotoCare diagnostic & background telemetry daemon", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.appforecast", "Motorola", "App usage forecasting & behavioral analytics", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.lifetimedata", "Motorola", "Device lifetime usage & telemetry collector", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.dciservice", "Motorola", "Device collection intelligence service", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.wifi.motowifimetrics", "Motorola", "Wi-Fi telemetry & network metrics uploader", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.bach.modemstats", "Motorola", "Cellular modem statistics collector", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.bug2go", "Motorola", "Bug2Go crash/diagnostic log uploader", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.help.extlog", "Motorola", "Motorola Help extended log uploader", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.help", "Motorola", "Motorola Device Help telemetry & surveys", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.paks", "Motorola", "Motorola PAKS telemetry & China-hosted AWS endpoints", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.paks.notification", "Motorola", "Motorola PAKS promotional notifications", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.discovery", "Motorola", "Motorola Discovery ad & app recommendation feed", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.ccc.notification", "Motorola", "Bundles FingerprintJS, Digital Turbine, Taboola & RudderStack", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.ccc.devicemanagement", "Motorola", "Motorola remote device management telemetry", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.ccc.mainplm", "Motorola", "Motorola product lifecycle telemetry", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.timeweatherwidget", "Motorola", "Bundles Glance adware, Baidu Maps SDK, Fyber & Taboola", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.mototour", "Motorola", "Preinstalled Moto Tour bloatware", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.demo", "Motorola", "Retail demo bloatware", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.genie", "Motorola", "Motorola Genie bloatware", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.brapps", "Motorola", "Carrier/regional promotional app installer", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.aiservices", "Motorola", "Motorola AI telemetry & background service", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.omadm.service", "Motorola", "Carrier OMA-DM telemetry service", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.omadm.vzw", "Motorola / Verizon", "Verizon OMA-DM telemetry service", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.motorola.vzw.pco.extensions.pcoreceiver", "Motorola / Verizon", "Verizon PCO receiver bloat", BloatAction.DISABLE_PACKAGE),

        // Meta / Facebook Preinstalled System Stubs & Aura Adware
        TelemetryPackageRule("com.facebook.aura", "Meta / IronSource", "Preinstalled Aura silent app installer & adware", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.facebook.appmanager", "Meta", "Preinstalled Meta silent installer & telemetry daemon", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.facebook.services", "Meta", "Preinstalled Meta background services daemon", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.facebook.system", "Meta", "Preinstalled Meta system updater & telemetry", BloatAction.DISABLE_PACKAGE),

        // Qualcomm & MediaTek Chipset Telemetry
        TelemetryPackageRule("com.qti.qcc", "Qualcomm", "Qualcomm Connected Cloud (qcc.qualcomm.com) telemetry", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.qualcomm.qti.devicestatisticsservice", "Qualcomm", "Qualcomm device statistics telemetry uploader", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.mediatek.lbs.em2.ui", "MediaTek", "MediaTek LBS diagnostic telemetry logger", BloatAction.DISABLE_PACKAGE),

        // Samsung Telemetry & Bloatware
        TelemetryPackageRule("com.samsung.android.rubin.app", "Samsung", "Samsung Customization Service behavioral profiling", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.sec.android.diagmonagent", "Samsung", "Samsung Diagnostic Monitor telemetry uploader", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.samsung.android.dqagent", "Samsung", "Samsung Device Quality Agent telemetry", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.samsung.android.da.daagent", "Samsung", "Samsung Device Analytics agent", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.samsung.android.beaconmanager", "Samsung", "Samsung BLE beacon scanning & telemetry", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.aura.oobe.samsung", "Samsung / IronSource", "Samsung AppCloud / Aura adware installer", BloatAction.DISABLE_PACKAGE),

        // Xiaomi / MIUI / HyperOS Telemetry
        TelemetryPackageRule("com.miui.analytics", "Xiaomi", "MIUI persistent analytics & telemetry daemon", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.miui.msa.global", "Xiaomi", "MIUI System Ads (MSA) ad delivery daemon", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.miui.daemon", "Xiaomi", "MIUI background telemetry & system metrics daemon", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.xiaomi.joyose", "Xiaomi", "Xiaomi Joyose cloud telemetry & ad config service", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.xiaomi.discover", "Xiaomi", "Xiaomi Discover ad recommendations", BloatAction.DISABLE_PACKAGE),

        // OnePlus / Oppo / Realme / ColorOS Telemetry
        TelemetryPackageRule("com.oplus.statistics.rom", "Oppo / OnePlus", "OPlus/ColorOS ROM telemetry & analytics uploader", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.nearme.statistics.rom", "Oppo / Realme", "NearMe ROM telemetry collector", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("net.oneplus.odm", "OnePlus", "OnePlus Device Manager analytics collector", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("net.oneplus.odm.provider", "OnePlus", "OnePlus ODM telemetry provider", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.heytap.mcs", "Oppo / HeyTap", "HeyTap cloud push & analytics daemon", BloatAction.DISABLE_PACKAGE),

        // Carrier Bloatware
        TelemetryPackageRule("com.verizon.loginengine.unbranded", "Verizon", "Unused Verizon carrier login/telemetry bloat", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.verizon.mips.services", "Verizon", "Verizon MIPS telemetry services", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.tmobile.pr.adapt", "T-Mobile", "T-Mobile AppSelector / carrier telemetry", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.dti.att", "AT&T / Digital Turbine", "AT&T Digital Turbine silent bloatware installer", BloatAction.DISABLE_PACKAGE),
        TelemetryPackageRule("com.dish.wireless.activation", "Dish", "Carrier activation telemetry service", BloatAction.RESTRICT_BACKGROUND),

        // Google AdServices & Protected System Telemetry (restrict background safely)
        TelemetryPackageRule("com.google.android.adservices.api", "Google", "Android Privacy Sandbox / AdServices API", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("com.google.android.federatedcompute", "Google", "Google Federated Compute background ML telemetry", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("com.google.android.feedback", "Google", "Google crash/feedback reporting agent", BloatAction.RESTRICT_BACKGROUND),

        // High-Telemetry Third-Party Background Hogs (from ANDROID_MOTOROLA_TELEMETRY.md)
        TelemetryPackageRule("com.zhiliaoapp.musically", "ByteDance / TikTok", "Heavy ByteDance logging (51 telemetry domains)", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("com.tmobile.tuesdays", "T-Mobile", "Bundles Radar.io, Quantum Metric, Amplitude, Branch & Instabug", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("com.intsig.camscanner", "IntSig", "Bundles Pangle Ads, Volcano Engine APM & IntSig collectors", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("cn.wps.moffice_eng", "Kingsoft", "WPS Office ad & push telemetry SDKs", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("com.alibaba.aliexpresshd", "Alibaba", "UCWeb/Alibaba AppLog & HiCloud telemetry", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("com.huawei.maps.app", "Huawei", "HMS / HiCloud metrics & log services", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("net.quetta.browser", "Quetta", "Proprietary Quetta browser telemetry + Firebase", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("com.mx.browser", "Maxthon", "Maxthon mobile browser telemetry & crash reporting", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("com.happymod.apk", "HappyMod", "Obfuscated adware APK store", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("io.apkmody.sai", "APKMODY", "Adware APK installer with AdMob/Crashlytics", BloatAction.RESTRICT_BACKGROUND),
        TelemetryPackageRule("com.tul.aviate", "Yahoo", "Discontinued launcher firing Flurry/Kochava/AppsFlyer alarms", BloatAction.RESTRICT_BACKGROUND)
    )

    val SYSTEM_SETTINGS: List<AndroidTelemetrySetting> = listOf(
        AndroidTelemetrySetting(
            "upload_log_pref", "global", "upload_log_pref", "0", "1",
            "Disable OS Diagnostic Log Upload",
            "Stops Android system & OEM diagnostic log uploads"
        ),
        AndroidTelemetrySetting(
            "send_action_app_error", "global", "send_action_app_error", "0", "1",
            "Disable App Crash Error Reporting",
            "Prevents automatic app error telemetry submissions"
        ),
        AndroidTelemetrySetting(
            "usage_stats_enabled", "global", "usage_stats_enabled", "0", "1",
            "Disable System Usage Telemetry",
            "Reduces OS-level usage statistics collection"
        ),
        AndroidTelemetrySetting(
            "multi_cb", "secure", "multi_cb", "0", "1",
            "Disable Google Usage & Diagnostics Opt-In",
            "Turns off the Google Usage & Diagnostics consent bit"
        ),
        AndroidTelemetrySetting(
            "captive_portal_mode", "global", "captive_portal_mode", "0", "1",
            "Disable Captive Portal Connectivity Pings",
            "Stops background probes to connectivitycheck.gstatic.com"
        ),
        AndroidTelemetrySetting(
            "wifi_scan_always_enabled", "global", "wifi_scan_always_enabled", "0", "1",
            "Disable Background Wi-Fi Location Scanning",
            "Prevents apps & GMS from scanning nearby Wi-Fi BSSIDs while Wi-Fi is off"
        ),
        AndroidTelemetrySetting(
            "ble_scan_always_enabled", "global", "ble_scan_always_enabled", "0", "1",
            "Disable Background Bluetooth Beacon Scanning",
            "Prevents silent BLE beacon proximity tracking while Bluetooth is off"
        ),
        AndroidTelemetrySetting(
            "ad_id_opt_out", "secure", "ad_id_opt_out", "1", "0",
            "Opt Out of Ad Personalization",
            "Sets system advertising personalization opt-out flag"
        )
    )

    fun detectInstalledTelemetryPackages(context: Context): List<DetectedTelemetryPackage> {
        val pm = context.packageManager
        val out = ArrayList<DetectedTelemetryPackage>()
        for (rule in TELEMETRY_PACKAGES) {
            try {
                val ai = pm.getApplicationInfo(rule.packageName, PackageManager.MATCH_DISABLED_COMPONENTS)
                out.add(
                    DetectedTelemetryPackage(
                        rule = rule,
                        isInstalled = true,
                        isEnabled = ai.enabled
                    )
                )
            } catch (_: PackageManager.NameNotFoundException) {
                // Package not present on this device
            } catch (_: Exception) {
            }
        }
        return out.sortedWith(compareByDescending<DetectedTelemetryPackage> { it.isEnabled }.thenBy { it.rule.vendor })
    }

    fun isRootAvailable(): Boolean {
        val paths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/su/bin/su", "/data/adb/magisk/magisk", "/data/adb/ksu/bin/ksud"
        )
        if (paths.any { File(it).exists() }) return true
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "id"))
            val code = p.waitFor()
            code == 0
        } catch (_: Exception) {
            false
        }
    }

    fun executeRootCommands(commands: List<String>): RootExecutionResult {
        if (commands.isEmpty()) return RootExecutionResult(true, "No commands to execute.")
        return try {
            val script = commands.joinToString("\n")
            val proc = ProcessBuilder("su", "-c", script)
                .redirectErrorStream(true)
                .start()
            val output = proc.inputStream.bufferedReader().use { it.readText() }
            val exit = proc.waitFor()
            RootExecutionResult(exit == 0, output.ifBlank { if (exit == 0) "OK (exit 0)" else "Failed (exit $exit)" })
        } catch (e: Exception) {
            RootExecutionResult(false, "Root execution failed: ${e.message}")
        }
    }

    fun applyRootHostsBlocklist(db: DomainsDatabase, appVersion: String = "1.0.0"): RootExecutionResult {
        val blockContent = db.generateHostsFile(appVersion)
        val magiskHosts = "/data/adb/modules/hosts/system/etc/hosts"
        val targetPath = if (File(magiskHosts).exists()) magiskHosts else "/system/etc/hosts"

        val tmpFile = "/data/local/tmp/dos_hosts_block.txt"
        val escaped = blockContent.replace("'", "'\"'\"'")
        val cmds = listOf(
            "if [ \"$targetPath\" = \"/system/etc/hosts\" ]; then mount -o rw,remount /system 2>/dev/null || mount -o rw,remount / 2>/dev/null; fi",
            "cp -f \"$targetPath\" \"${targetPath}.dos.bak\" 2>/dev/null || true",
            "sed '/${DomainsDatabase.HOSTS_START_MARKER}/,/${DomainsDatabase.HOSTS_END_MARKER}/d' \"$targetPath\" > \"$tmpFile\"",
            "printf '\\n%s\\n' '$escaped' >> \"$tmpFile\"",
            "cat \"$tmpFile\" > \"$targetPath\"",
            "chmod 644 \"$targetPath\"",
            "rm -f \"$tmpFile\"",
            "ndc resolver flushdefaultif 2>/dev/null || true"
        )
        val res = executeRootCommands(cmds)
        return res.copy(
            log = "Target hosts: $targetPath (${db.dnsSafeDomains.size} domains)\n${res.log}"
        )
    }

    fun removeRootHostsBlocklist(): RootExecutionResult {
        val magiskHosts = "/data/adb/modules/hosts/system/etc/hosts"
        val targetPath = if (File(magiskHosts).exists()) magiskHosts else "/system/etc/hosts"
        val tmpFile = "/data/local/tmp/dos_hosts_clean.txt"
        val cmds = listOf(
            "if [ \"$targetPath\" = \"/system/etc/hosts\" ]; then mount -o rw,remount /system 2>/dev/null || mount -o rw,remount / 2>/dev/null; fi",
            "sed '/${DomainsDatabase.HOSTS_START_MARKER}/,/${DomainsDatabase.HOSTS_END_MARKER}/d' \"$targetPath\" > \"$tmpFile\"",
            "cat \"$tmpFile\" > \"$targetPath\"",
            "chmod 644 \"$targetPath\"",
            "rm -f \"$tmpFile\"",
            "ndc resolver flushdefaultif 2>/dev/null || true"
        )
        val res = executeRootCommands(cmds)
        return res.copy(log = "Cleaned managed blocklist from $targetPath\n${res.log}")
    }

    fun buildHardeningCommandsForPackages(
        detected: List<DetectedTelemetryPackage>,
        includeSettings: Boolean,
        restore: Boolean = false
    ): List<String> {
        val cmds = ArrayList<String>()
        for (item in detected) {
            val pkg = item.rule.packageName
            if (!restore) {
                if (item.rule.recommendedAction == BloatAction.DISABLE_PACKAGE) {
                    cmds.add("pm disable-user --user 0 $pkg")
                    cmds.add("am force-stop $pkg")
                } else {
                    cmds.add("cmd appops set $pkg RUN_IN_BACKGROUND ignore")
                    cmds.add("cmd appops set $pkg RUN_ANY_IN_BACKGROUND ignore")
                    cmds.add("am set-standby-bucket $pkg restricted")
                    cmds.add("am force-stop $pkg")
                }
            } else {
                if (item.rule.recommendedAction == BloatAction.DISABLE_PACKAGE) {
                    cmds.add("pm enable $pkg")
                } else {
                    cmds.add("cmd appops set $pkg RUN_IN_BACKGROUND allow")
                    cmds.add("cmd appops set $pkg RUN_ANY_IN_BACKGROUND allow")
                    cmds.add("am set-standby-bucket $pkg active")
                }
            }
        }
        if (includeSettings) {
            for (s in SYSTEM_SETTINGS) {
                val value = if (restore) s.defaultValue else s.hardenedValue
                cmds.add("settings put ${s.namespace} ${s.key} $value")
            }
        }
        return cmds
    }

    /**
     * Generates a tailored, non-destructive ADB Bash script (.sh) for PC execution (non-root!).
     */
    fun generateAdbBashScript(
        detected: List<DetectedTelemetryPackage>,
        privateDnsHostname: String? = "dns.adguard-dns.com",
        restore: Boolean = false
    ): String {
        val sb = StringBuilder()
        sb.append("#!/usr/bin/env bash\n")
        sb.append("# Domains of Shame Android — Tailored Non-Root ADB ")
        sb.append(if (restore) "Restore" else "Telemetry Hardener & Debloat")
        sb.append(" Script\n")
        sb.append("# Detected telemetry packages on this device: ").append(detected.size).append("\n")
        sb.append("set -u\n\n")
        sb.append("echo \"Checking connected ADB device...\"\n")
        sb.append("adb devices\n\n")

        val cmds = buildHardeningCommandsForPackages(detected, includeSettings = true, restore = restore)
        for (cmd in cmds) {
            sb.append("echo \"-> ").append(cmd).append("\"\n")
            sb.append("adb shell ").append(cmd).append(" || true\n")
        }

        if (!restore && !privateDnsHostname.isNullOrBlank()) {
            sb.append("\n# Enable Private DNS (DoT) for system-wide ad/telemetry blocking without VPN slot\n")
            sb.append("adb shell settings put global private_dns_mode hostname\n")
            sb.append("adb shell settings put global private_dns_specifier ").append(privateDnsHostname).append("\n")
        } else if (restore) {
            sb.append("\nadb shell settings put global private_dns_mode opportunistic\n")
        }

        sb.append("\necho \"Done! All changes are non-destructive and reversible.\"\n")
        return sb.toString()
    }

    /**
     * Generates a tailored PowerShell script (.ps1) for Windows PCs (matching Domains of Shame desktop style).
     */
    fun generateAdbPowerShellScript(
        detected: List<DetectedTelemetryPackage>,
        privateDnsHostname: String? = "dns.adguard-dns.com",
        restore: Boolean = false
    ): String {
        val sb = StringBuilder()
        sb.append("# Domains of Shame Android — Tailored Non-Root ADB ")
        sb.append(if (restore) "Restore" else "Telemetry Hardener & Debloat")
        sb.append(" Script (PowerShell)\n")
        sb.append("# Detected telemetry packages on this device: ").append(detected.size).append("\n\n")
        sb.append("Write-Host 'Checking connected ADB device...' -ForegroundColor Cyan\n")
        sb.append("adb devices\n\n")

        val cmds = buildHardeningCommandsForPackages(detected, includeSettings = true, restore = restore)
        for (cmd in cmds) {
            sb.append("Write-Host '-> ").append(cmd).append("' -ForegroundColor Gray\n")
            sb.append("adb shell \"").append(cmd).append("\"\n")
        }

        if (!restore && !privateDnsHostname.isNullOrBlank()) {
            sb.append("\n# Configure Private DNS (DNS-over-TLS)\n")
            sb.append("adb shell settings put global private_dns_mode hostname\n")
            sb.append("adb shell settings put global private_dns_specifier ").append(privateDnsHostname).append("\n")
        } else if (restore) {
            sb.append("\nadb shell settings put global private_dns_mode opportunistic\n")
        }

        sb.append("\nWrite-Host 'Done! All changes are non-destructive and reversible.' -ForegroundColor Green\n")
        return sb.toString()
    }
}
