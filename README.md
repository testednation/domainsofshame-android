<p align="center">
  <img src="app/src/main/assets/icon.png" alt="Domains of Shame Android" width="112" height="112" />
</p>

<h1 align="center">Domains of Shame for Android <code>v1.0.0</code></h1>

<p align="center">
  Native Kotlin + Jetpack Compose Android telemetry auditor, DEX-safe APK binary patcher &amp; v1/v2 re-signer, zero-root local VPN DNS sinkhole, and universal OEM telemetry hardener — powered by the full <strong>Domains of Shame v2.3.0</strong> database (<strong>944 rules</strong> / <strong>906 DNS-safe domains</strong> / <strong>45 categories</strong> + <strong>101 allowlist rules</strong>).
</p>

<p align="center">
  <img src="screenshots/domainsofshame-android.png" alt="Domains of Shame Android UI Showcase" width="960" />
</p>

## What it does (Every Layer of Android Telemetry)

| Capability | Works Without Root? | Root / ADB Enhanced | What It Scans & Patches |
|---|---|---|---|
| **Deep APK Telemetry Scanner** | Yes (`QUERY_ALL_PACKAGES`) | — | Audits every installed user & system app (including split APKs) and external `.apk` files across `classes*.dex`, native ELF `lib/<abi>/*.so`, `assets/*`, `res/raw/*`, and binary `AndroidManifest.xml` (AXML). Detects known `domains.yml` endpoints, heuristic unknown trackers, **65+ Android tracker SDKs** (Firebase, Crashlytics, AdMob, Meta, AppsFlyer, Adjust, Branch, FingerprintJS, Quantum Metric, Radar.io, Glance, InMobi, Pangle, ByteDance, etc.), tracking permissions, and background telemetry services/receivers. |
| **On-Device APK Binary Patcher & Signer** | Yes | Direct overwrite w/ LSPosed/CorePatch | Neutralizes matched telemetry endpoints in-place across DEX, native `.so`, and config files with exact byte-length preservation (**RFC 2606 `.invalid`** DEX-safe default or desktop-parity **`0.0.0.0...`** loopback), strictly preserves DEX `string_ids` UTF-16 sort order, recalculates DEX **SHA-1 + Adler-32**, saves `.apk.bak` backups, 4B/4KB ZipAligns, and signs on-device with pure-Kotlin **JAR (v1) + APK Signature Scheme v2** (verified by official Android SDK `apksigner verify`). |
| **Local VPN DNS Sinkhole & Live Monitor** | Yes (`VpnService`) | — | Lightweight DNS-only TUN interceptor (`10.111.222.2/32`) that leaves normal data traffic untouched while sinkholing all 906+ known & heuristically discovered telemetry domains to `0.0.0.0` / `::` locally in `<1 ms`, logging live queries and saving new `[DISCOVERED]` domains straight to `domains.yml`. |
| **Android System Hardener & OEM Debloater** | Yes (exports tailored ADB `.sh` / `.ps1` + system shortcuts) | 1-click `su` execution + Magisk `/etc/hosts` | Detects **65+ OEM, carrier, and adware telemetry packages** across Motorola/Lenovo, InMobi/Glance, Meta/Aura stubs, Qualcomm/MediaTek, Samsung, Xiaomi/MIUI, OnePlus/Oppo/ColorOS, Google AdServices, and high-telemetry background hogs; hardens 8 Android OS telemetry settings (`upload_log_pref`, `send_action_app_error`, `captive_portal_mode`, `wifi_scan_always_enabled`, `ble_scan_always_enabled`, `ad_id_opt_out`, etc.) with 100% reversible restore scripts. |
| **Live Editable Blocklist Database** | Yes | Syncs to `/etc/hosts` | Browse/search/toggle all 45 categories from `domains.yml`, manage custom block & allowlist rules, and export `domains.yml`, `hosts`, `adguard.txt`, or flat `blocklist.txt`. |

## Architecture

- **`app/src/main/assets/domains.yml`** — Full bundled Domains of Shame v2.3.0 blocklist (944 blocked rules across 45 categories + 101 `allowed:` safety rules).
- **`data/DomainsDatabase.kt`** — YAML parser, allowlist-first matcher, DNS subdomain matcher, heuristic telemetry discovery engine, YAML appender (`discovered_android_telemetry:`), and `hosts` / `adguard.txt` / `blocklist.txt` exporters.
- **`data/AndroidTrackerSignatures.kt`** — 65+ Android tracker SDK DEX/component signatures + tracking permission database.
- **`scanner/BinaryTelemetryScanner.kt` & `scanner/ApkTelemetryScanner.kt`** — Multi-layer ASCII URL, bare DEX/ELF hostname, UTF-16LE URL, DEX class descriptor, and binary AXML manifest scanner with Shame Score (`0–100`) and Grade (`A+`–`F`).
- **`patcher/DexOrderSafePatcher.kt`** — In-place domain neutralization that reads DEX `string_ids` neighbors (`prev < patched < next`) so ART / `dex2oat` never rejects modified DEX files, then recomputes DEX SHA-1 and Adler-32.
- **`patcher/ApkSigner.kt` & `patcher/ApkTelemetryPatcher.kt`** — Zero-dependency pure-Kotlin 4-byte/4KB ZipAligner + RSA-2048 X.509 v3 cert generator + JAR (v1) & APK Signature Scheme v2 signer with `.apk.bak` backup creation.
- **`vpn/DnsPacketCodec.kt` & `vpn/DnsSinkholeVpnService.kt`** — Pure-Kotlin IPv4/UDP/RFC 1035 DNS packet parser, `0.0.0.0`/`::`/`NXDOMAIN` sinkhole responder, and protected upstream DNS forwarder.
- **`hardener/AndroidSystemHardener.kt`** — Universal Android OEM bloatware detector, OS telemetry settings hardener, Magisk/system `/etc/hosts` manager, Root (`su`) runner, and tailored non-root ADB `.sh` / `.ps1` script generator.

## Building from Source

Requires **JDK 21** and **Android SDK 35** (`compileSdk = 35`, `minSdk = 26`).

```bash
# Run full unit test suite (includes official Android SDK apksigner verify on a live-patched APK)
./gradlew testDebugUnitTest

# Build Debug & Release APKs
./gradlew assembleDebug assembleRelease
```

## Upstream Project

Companion Android port of [**Domains of Shame**](https://gitlab.com/ibay770/domainsofshame) (`v2.3.0`).
