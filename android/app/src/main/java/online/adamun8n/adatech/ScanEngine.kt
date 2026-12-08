package online.adamun8n.adatech

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import kotlin.math.ln

/**
 * On Android every app is sandboxed, so this cannot watch the whole filesystem
 * or inspect other apps the way the Windows/Linux/macOS build does. It focuses
 * on what an Android app legitimately can check:
 *   - files the user can share with it (Downloads and media),
 *   - installed-app reputation (sideload source + risky permission combinations),
 *   - a known-bad SHA-256 blocklist (bundled + refreshed from the Adatech server).
 */
object ScanEngine {

    enum class Verdict { CLEAN, SUSPICIOUS, MALICIOUS }

    data class FileResult(
        val name: String,
        val path: String,
        val verdict: Verdict,
        val detail: String,
    )

    data class AppResult(
        val label: String,
        val packageName: String,
        val verdict: Verdict,
        val detail: String,
    )

    // Known-bad SHA-256 hashes (lowercase hex). Includes the EICAR anti-malware
    // test file so the scanner is verifiably working.
    private val bundledBad = setOf(
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", // EICAR
    )

    @Volatile
    private var remoteBad: Set<String> = emptySet()

    private fun badHashes(): Set<String> = bundledBad + remoteBad

    private const val MAX_FILE_BYTES = 64L * 1024 * 1024 // skip hashing huge files

    fun sha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    /** Shannon entropy of the first 4 KiB, used as a weak packed/encrypted hint. */
    private fun entropyHint(file: File): Double {
        val bytes = ByteArray(4096)
        val n = file.inputStream().use { it.read(bytes) }
        if (n < 512) return 0.0
        val counts = IntArray(256)
        for (i in 0 until n) counts[bytes[i].toInt() and 0xFF]++
        var e = 0.0
        for (c in counts) if (c > 0) {
            val p = c.toDouble() / n
            e -= p * (ln(p) / ln(2.0))
        }
        return e
    }

    private val RISKY_EXTS = setOf("apk", "exe", "dll", "scr", "js", "jar", "bat", "cmd", "vbs", "ps1")

    private fun ext(name: String): String =
        name.substringAfterLast('.', "").lowercase()

    fun scanFile(file: File): FileResult {
        val name = file.name
        try {
            if (!file.isFile || file.length() == 0L) {
                return FileResult(name, file.path, Verdict.CLEAN, "empty or not a file")
            }
            if (file.length() <= MAX_FILE_BYTES) {
                val hash = sha256(file)
                if (hash in badHashes()) {
                    return FileResult(name, file.path, Verdict.MALICIOUS, "matches a known-malware signature")
                }
            }
            val e = ext(name)
            if (e == "apk") {
                val ent = entropyHint(file)
                if (ent > 7.95) {
                    return FileResult(name, file.path, Verdict.SUSPICIOUS, "installer with unusually high entropy")
                }
                return FileResult(name, file.path, Verdict.CLEAN, "installer, no signature match")
            }
            if (e in RISKY_EXTS) {
                return FileResult(name, file.path, Verdict.SUSPICIOUS, "executable file type ($e)")
            }
            return FileResult(name, file.path, Verdict.CLEAN, "no signature match")
        } catch (t: Throwable) {
            return FileResult(name, file.path, Verdict.CLEAN, "skipped: ${t.message}")
        }
    }

    /** Candidate folders this app can usually read for a quick scan. */
    private fun scanRoots(ctx: Context): List<File> {
        val roots = mutableListOf<File>()
        @Suppress("DEPRECATION")
        roots += Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        ctx.getExternalFilesDir(null)?.let { roots += it }
        ctx.externalCacheDir?.let { roots += it }
        return roots.filter { it.exists() && it.canRead() }
    }

    suspend fun quickScan(
        ctx: Context,
        onProgress: (String) -> Unit = {},
    ): List<FileResult> = withContext(Dispatchers.IO) {
        val results = mutableListOf<FileResult>()
        var scanned = 0
        for (root in scanRoots(ctx)) {
            root.walkTopDown()
                .onEnter { it.canRead() }
                .filter { it.isFile }
                .take(5000)
                .forEach { f ->
                    scanned++
                    onProgress("Scanning ${f.name}")
                    val r = scanFile(f)
                    if (r.verdict != Verdict.CLEAN) results += r
                }
        }
        onProgress("Scanned $scanned files")
        results
    }

    private val RISKY_PERMS = setOf(
        "android.permission.SEND_SMS",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.READ_CONTACTS",
    )

    private val TRUSTED_INSTALLERS = setOf(
        "com.android.vending",        // Google Play
        "com.google.android.feedback",
        "com.amazon.venezia",         // Amazon Appstore
        "com.sec.android.app.samsungapps",
    )

    suspend fun scanInstalledApps(ctx: Context): List<AppResult> = withContext(Dispatchers.IO) {
        val pm = ctx.packageManager
        val out = mutableListOf<AppResult>()
        val pkgs = try {
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        } catch (t: Throwable) {
            emptyList()
        }
        for (p in pkgs) {
            val appInfo = p.applicationInfo ?: continue
            // Skip system apps.
            if ((appInfo.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) continue
            val label = pm.getApplicationLabel(appInfo).toString()
            val perms = p.requestedPermissions?.toSet() ?: emptySet()
            val risky = perms.intersect(RISKY_PERMS)

            val installer = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                    pm.getInstallSourceInfo(p.packageName).installingPackageName
                else @Suppress("DEPRECATION") pm.getInstallerPackageName(p.packageName)
            } catch (t: Throwable) {
                null
            }
            val sideloaded = installer == null || installer !in TRUSTED_INSTALLERS

            val notes = mutableListOf<String>()
            var verdict = Verdict.CLEAN
            if (risky.size >= 3) {
                verdict = Verdict.SUSPICIOUS
                notes += "requests ${risky.size} high-risk permissions"
            }
            if (sideloaded) {
                if (verdict == Verdict.CLEAN) verdict = Verdict.SUSPICIOUS
                notes += "installed from outside a trusted store"
            }
            if (verdict != Verdict.CLEAN) {
                out += AppResult(label, p.packageName, verdict, notes.joinToString("; "))
            }
        }
        out.sortedByDescending { it.verdict }
    }

    /** Refreshes the remote SHA-256 blocklist from the Adatech backend. */
    suspend fun refreshSignatures(): Int = withContext(Dispatchers.IO) {
        try {
            val url = URL(LicenseClient.BASE_URL + "?data=android_hashes")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 8000
                readTimeout = 8000
                requestMethod = "GET"
            }
            if (conn.responseCode != 200) return@withContext 0
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            // Accept either a JSON array of hashes or newline-separated hex.
            val hashes = Regex("[a-fA-F0-9]{64}").findAll(body).map { it.value.lowercase() }.toSet()
            remoteBad = hashes
            hashes.size
        } catch (t: Throwable) {
            0
        }
    }
}
