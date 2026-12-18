package io.ioservices.rdpio

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Checks GitHub Releases for a newer signed Android APK, downloads and
 * verifies it (SHA-256 + package identity + versionCode), and hands it to
 * Android's native [PackageInstaller] for a clean in-place update.
 */
object Updater {
    const val REPO = "IOServicesLabs/RDPiO"
    private const val LATEST_URL = "https://api.github.com/repos/$REPO/releases/latest"
    private const val APK_NAME = "rdpio-android.apk"
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 30_000
    private const val MAX_APK_BYTES = 128L * 1024 * 1024

    data class Release(
        val version: String,
        val apkUrl: String,
        val sha256Url: String?,
        val size: Long,
        val pageUrl: String,
    )

    /** Remove leftover cached APKs from previous runs. */
    fun cleanup(context: Context) {
        File(context.cacheDir, "update.apk").delete()
        File(context.cacheDir, "update.apk.part").delete()
    }

    /**
     * Query GitHub's latest release. Returns a [Release] only when its version
     * is newer than [currentVersion] and it carries an `.apk` asset.
     */
    fun check(currentVersion: String): Release? {
        val conn = openHttps(LATEST_URL, currentVersion, "application/vnd.github+json")
        val body = try {
            val code = conn.responseCode
            if (code != 200) throw IllegalStateException("GitHub returned HTTP $code")
            conn.inputStream.bufferedReader().use { it.readText() }
        } finally {
            conn.disconnect()
        }
        val json = JSONObject(body)
        val tag = json.optString("tag_name", "").trim()
        val remoteVer = tag.removePrefix("v")
        if (remoteVer.isEmpty() || !isNewer(remoteVer, currentVersion)) return null

        val assets = json.optJSONArray("assets") ?: return null
        var apkUrl: String? = null
        var apkName: String? = null
        var apkSize = 0L
        val shaMap = HashMap<String, String>()
        for (i in 0 until assets.length()) {
            val a = assets.optJSONObject(i) ?: continue
            val name = a.optString("name", "")
            val url = a.optString("browser_download_url", "")
            if (!isAllowedDownloadUrl(url)) continue
            if (name.endsWith(".sha256", ignoreCase = true)) {
                shaMap[name.lowercase()] = url
            } else if (name.equals(APK_NAME, ignoreCase = true) || (apkUrl == null && name.endsWith(".apk", ignoreCase = true))) {
                apkUrl = url
                apkName = name
                apkSize = a.optLong("size", 0L)
            }
        }
        val resolvedApkUrl = apkUrl ?: return null
        val shaUrl = apkName?.let { shaMap["${it.lowercase()}.sha256"] }
        val pageUrl = json.optString("html_url", "https://github.com/$REPO/releases/latest")
        return Release(remoteVer, resolvedApkUrl, shaUrl, apkSize, pageUrl)
    }

    /**
     * Download [release], verify SHA-256 (when published) and package identity,
     * and commit it to [PackageInstaller]. Call from a background thread.
     */
    fun downloadAndInstall(
        context: Context,
        currentVersion: String,
        release: Release,
        onProgress: (Int) -> Unit,
        onStatus: (String) -> Unit,
        onResult: (Result<Unit>) -> Unit,
    ) {
        val appCtx = context.applicationContext
        val part = File(appCtx.cacheDir, "update.apk.part")
        val apk = File(appCtx.cacheDir, "update.apk")
        try {
            val expectedSha = release.sha256Url?.let { fetchSha256(it, currentVersion) }
            onProgress(0)
            val conn = openFollowingRedirects(release.apkUrl, currentVersion)
            val actualSha = try {
                val total = conn.contentLengthLong.takeIf { it > 0 } ?: release.size
                if (total > MAX_APK_BYTES) throw IllegalStateException("APK exceeds size limit")
                val digest = MessageDigest.getInstance("SHA-256")
                var received = 0L
                var lastPct = -1
                conn.inputStream.use { input ->
                    FileOutputStream(part).use { out ->
                        val buf = ByteArray(64 * 1024)
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            received += n
                            if (received > MAX_APK_BYTES) throw IllegalStateException("APK exceeds size limit")
                            digest.update(buf, 0, n)
                            out.write(buf, 0, n)
                            if (total > 0) {
                                val pct = ((received * 100L) / total).toInt().coerceIn(0, 100)
                                if (pct != lastPct) {
                                    lastPct = pct
                                    onProgress(pct)
                                }
                            }
                        }
                    }
                }
                digest.digest().joinToString("") { "%02x".format(it) }
            } finally {
                conn.disconnect()
            }

            if (expectedSha != null && !actualSha.equals(expectedSha, ignoreCase = true)) {
                part.delete()
                throw IllegalStateException("Downloaded APK checksum mismatch")
            }
            if (apk.exists()) apk.delete()
            if (!part.renameTo(apk)) {
                part.copyTo(apk, overwrite = true)
                part.delete()
            }

            // Verify this APK is actually our package and not a downgrade.
            val pm = appCtx.packageManager
            val archive = if (Build.VERSION.SDK_INT >= 33) {
                pm.getPackageArchiveInfo(apk.path, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apk.path, 0)
            } ?: throw IllegalStateException("Downloaded file is not a valid APK")
            if (archive.packageName != appCtx.packageName) {
                apk.delete()
                throw IllegalStateException("APK package (${archive.packageName}) does not match rdpio")
            }
            val installed = if (Build.VERSION.SDK_INT >= 33) {
                pm.getPackageInfo(appCtx.packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(appCtx.packageName, 0)
            }
            if (archive.longVersionCode < installed.longVersionCode) {
                apk.delete()
                throw IllegalStateException("Downloaded APK is older than the installed version")
            }

            onStatus("Installing…")
            commitToPackageInstaller(appCtx, apk, onResult)
        } catch (t: Throwable) {
            part.delete()
            apk.delete()
            onResult(Result.failure(t))
        }
    }

    private fun commitToPackageInstaller(
        appCtx: Context,
        apk: File,
        onResult: (Result<Unit>) -> Unit,
    ) {
        val installer = appCtx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(appCtx.packageName)
            setSize(apk.length())
            if (Build.VERSION.SDK_INT >= 31) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
        }
        val sessionId = installer.createSession(params)
        val action = "${appCtx.packageName}.INSTALL_UPDATE.$sessionId"

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) {
                val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
                when (status) {
                    PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                        val confirm = if (Build.VERSION.SDK_INT >= 33) {
                            intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                        } else {
                            @Suppress("DEPRECATION")
                            intent.getParcelableExtra(Intent.EXTRA_INTENT)
                        }
                        if (confirm != null) {
                            confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            appCtx.startActivity(confirm)
                        } else {
                            unregisterSafely(appCtx, this)
                            apk.delete()
                            onResult(Result.failure(IllegalStateException("Missing system install confirmation")))
                        }
                    }
                    PackageInstaller.STATUS_SUCCESS -> {
                        unregisterSafely(appCtx, this)
                        apk.delete()
                        onResult(Result.success(Unit))
                    }
                    PackageInstaller.STATUS_FAILURE_ABORTED -> {
                        unregisterSafely(appCtx, this)
                        apk.delete()
                        onResult(Result.failure(CancelledException()))
                    }
                    PackageInstaller.STATUS_FAILURE_CONFLICT -> {
                        unregisterSafely(appCtx, this)
                        apk.delete()
                        onResult(
                            Result.failure(
                                IllegalStateException(
                                    "Install conflict: the installed app was signed with a different key. Uninstall it once, then install the new APK."
                                )
                            )
                        )
                    }
                    else -> {
                        unregisterSafely(appCtx, this)
                        apk.delete()
                        val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty().ifBlank { "Install failed (code $status)" }
                        onResult(Result.failure(IllegalStateException(msg)))
                    }
                }
            }
        }

        val filter = IntentFilter(action)
        if (Build.VERSION.SDK_INT >= 33) {
            appCtx.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            appCtx.registerReceiver(receiver, filter)
        }

        try {
            installer.openSession(sessionId).use { session ->
                session.openWrite("rdpio-update.apk", 0, apk.length()).use { out ->
                    FileInputStream(apk).use { input -> input.copyTo(out, 64 * 1024) }
                    session.fsync(out)
                }
                val callbackIntent = Intent(action).setPackage(appCtx.packageName)
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
                val pending = PendingIntent.getBroadcast(appCtx, sessionId, callbackIntent, flags)
                session.commit(pending.intentSender)
            }
        } catch (t: Throwable) {
            unregisterSafely(appCtx, receiver)
            runCatching { installer.abandonSession(sessionId) }
            apk.delete()
            onResult(Result.failure(t))
        }
    }

    class CancelledException : Exception("Cancelled")

    private fun unregisterSafely(ctx: Context, receiver: BroadcastReceiver) {
        runCatching { ctx.unregisterReceiver(receiver) }
    }

    private fun fetchSha256(url: String, currentVersion: String): String? {
        val conn = openFollowingRedirects(url, currentVersion)
        val text = try {
            if (conn.responseCode != 200) return null
            conn.inputStream.bufferedReader().use { it.readText() }.trim()
        } finally {
            conn.disconnect()
        }
        val token = text.split(Regex("\\s+")).firstOrNull()?.trim() ?: return null
        return token.takeIf { it.length == 64 && it.all { c -> c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F' } }
    }

    private fun openHttps(urlStr: String, currentVersion: String, accept: String? = null): HttpURLConnection {
        val u = URL(urlStr)
        if (!u.protocol.equals("https", ignoreCase = true)) throw IllegalArgumentException("HTTPS required")
        return (u.openConnection() as HttpURLConnection).apply {
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            instanceFollowRedirects = false
            setRequestProperty("User-Agent", "rdpio-android/$currentVersion (+https://github.com/$REPO)")
            if (accept != null) setRequestProperty("Accept", accept)
        }
    }

    private fun openFollowingRedirects(startUrl: String, currentVersion: String): HttpURLConnection {
        var url = startUrl
        repeat(5) {
            val conn = openHttps(url, currentVersion)
            val code = conn.responseCode
            if (code in 301..303 || code == 307 || code == 308) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (loc.isNullOrBlank() || !loc.startsWith("https://", ignoreCase = true)) {
                    throw IllegalStateException("Invalid redirect")
                }
                url = loc
            } else if (code == 200) {
                return conn
            } else {
                conn.disconnect()
                throw IllegalStateException("Download returned HTTP $code")
            }
        }
        throw IllegalStateException("Too many redirects")
    }

    private fun isAllowedDownloadUrl(url: String): Boolean =
        url.startsWith("https://github.com/$REPO/", ignoreCase = true) ||
            url.startsWith("https://objects.githubusercontent.com/", ignoreCase = true)

    /** Compare dotted numeric versions (`0.4.10` > `0.4.6`). */
    internal fun isNewer(remote: String, current: String): Boolean {
        val r = parseVersion(remote) ?: return false
        val c = parseVersion(current) ?: return false
        val len = maxOf(r.size, c.size)
        for (i in 0 until len) {
            val rv = r.getOrElse(i) { 0 }
            val cv = c.getOrElse(i) { 0 }
            if (rv != cv) return rv > cv
        }
        return false
    }

    private fun parseVersion(v: String): List<Int>? {
        val clean = v.trim().removePrefix("v").substringBefore('-').substringBefore('+')
        if (clean.isEmpty()) return null
        val parts = clean.split('.')
        val out = ArrayList<Int>(parts.size)
        for (p in parts) {
            out.add(p.toIntOrNull() ?: return null)
        }
        return out
    }
}
