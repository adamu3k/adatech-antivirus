package online.adamun8n.adatech

import android.annotation.SuppressLint
import android.content.Context
import android.provider.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import android.util.Base64

/**
 * Talks to the same Adatech license backend as the desktop apps and verifies the
 * server's RSA signature locally with the embedded public key, so a key is only
 * accepted if the server really issued it for this device.
 */
object LicenseClient {

    const val BASE_URL = "https://antivirus.adamun8n.online/"

    // Same RSA-2048 public key embedded in the desktop build (src/license.rs).
    private const val PUBLIC_KEY_B64 =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzjD07sfzwTE9hfO6q1ov" +
        "xucdg5+oVuiceyZyYnufKWhfj6MFZ3str8eL2Z+4QMpayU1OmdzhSeFLbG+ml45Y" +
        "YDDoFH2Ito2SEa35OXHwHMrOpAnhx+ygCg82KrKYl7R0347vyd99WWaezqLH0yXu" +
        "L/fUF4LvZH6WDIjoKXmut4SoUpThdIMjktU4lj5/WQ6gCbcv9x4hM0DZoCBNi14v" +
        "ynUF/UMtFJljh2EwmrdVfTe2+/q1jecgp1BqoJ5g5xog7r2i6zA9wFCqSXf5uw8W" +
        "d/X+k4aZF3U45+4TDbfuEMlBsAGk+C7Y1h0a8+kEAPdVcFw9YbVoX4NgZJk6iuPv" +
        "6QIDAQAB"

    data class ActivationResult(
        val ok: Boolean,
        val plan: String? = null,
        val expires: String? = null,
        val error: String? = null,
    )

    @SuppressLint("HardwareIds")
    fun deviceId(ctx: Context): String {
        val androidId = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ANDROID_ID) ?: "unknown"
        // Hash so the raw ANDROID_ID never leaves the device verbatim.
        val md = java.security.MessageDigest.getInstance("SHA-256")
        return md.digest(("adatech:" + androidId).toByteArray()).joinToString("") { "%02x".format(it) }.take(32)
    }

    fun deviceName(): String = (android.os.Build.MANUFACTURER + " " + android.os.Build.MODEL).trim()

    private fun verifySignature(payload: String, sigB64: String): Boolean {
        return try {
            val keyBytes = Base64.decode(PUBLIC_KEY_B64, Base64.DEFAULT)
            val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(keyBytes))
            val sig = Signature.getInstance("SHA256withRSA")
            sig.initVerify(key)
            sig.update(payload.toByteArray(Charsets.UTF_8))
            sig.verify(Base64.decode(sigB64, Base64.DEFAULT))
        } catch (t: Throwable) {
            false
        }
    }

    suspend fun activate(ctx: Context, key: String): ActivationResult = withContext(Dispatchers.IO) {
        try {
            val device = deviceId(ctx)
            val body = JSONObject()
                .put("action", "activate")
                .put("key", key.trim())
                .put("device", device)
                .put("device_name", deviceName())
                .put("app_version", "1.0.0-android")
                .toString()

            val conn = (URL(BASE_URL).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 10000
                readTimeout = 10000
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val text = (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            val json = JSONObject(text)

            if (!json.optBoolean("ok", false)) {
                return@withContext ActivationResult(false, error = json.optString("error", "Activation refused"))
            }
            val payload = json.optString("payload", "")
            val sig = json.optString("sig", "")
            if (payload.isEmpty() || sig.isEmpty() || !verifySignature(payload, sig)) {
                return@withContext ActivationResult(false, error = "License signature could not be verified")
            }
            val lp = JSONObject(payload)
            if (lp.optString("device") != device) {
                return@withContext ActivationResult(false, error = "License is registered to a different device")
            }
            // Cache the verified license locally.
            ctx.getSharedPreferences("adatech", Context.MODE_PRIVATE).edit()
                .putString("license_payload", payload)
                .putString("license_sig", sig)
                .putString("license_key", key.trim())
                .apply()

            ActivationResult(true, plan = lp.optString("plan", lp.optString("tier", "")), expires = lp.optString("expires", null))
        } catch (t: Throwable) {
            ActivationResult(false, error = t.message ?: "Network error")
        }
    }

    fun cachedPlan(ctx: Context): String? {
        val p = ctx.getSharedPreferences("adatech", Context.MODE_PRIVATE)
        val payload = p.getString("license_payload", null) ?: return null
        return try {
            JSONObject(payload).let { it.optString("plan", it.optString("tier", null)) }
        } catch (t: Throwable) {
            null
        }
    }
}
