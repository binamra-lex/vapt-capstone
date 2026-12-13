package com.novapay.mobile

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

/**
 * Talks to the NovaPay backend (webapp/app.py's /api/* routes).
 *
 * VULN-20: Hardcoded API base URL AND a hardcoded "client secret" shipped in
 * the compiled APK (CWE-798 Use of Hard-coded Credentials / OWASP Mobile Top
 * 10 M10:2024). Anyone can pull these out of the APK with a decompiler
 * (jadx, apktool) in minutes — a string like this should never be assumed
 * secret just because it's "only in the client".
 *
 * VULN-21: No certificate pinning (CWE-295 Improper Certificate Validation /
 * OWASP Mobile Top 10 M5:2024 Insufficient Cryptography / "Insecure
 * Communication"). This OkHttpClient uses whatever the OS trusts, so
 * installing a proxy's CA on the test device (exactly how you'd set up Burp
 * Suite) silently lets anyone intercept and modify every request/response —
 * there's no pin forcing the app to only trust NovaPay's real certificate.
 */
object ApiClient {

    // VULN-20: these should come from a secrets manager / backend config,
    // not be baked into client-side source at all.
    private const val BASE_URL = "http://10.0.2.2:5000"  // host machine, from the Android emulator
    private const val CLIENT_SECRET = "novapay-mobile-client-secret-v1"

    private val client = OkHttpClient.Builder().build()  // no CertificatePinner configured — VULN-21

    fun login(username: String, password: String): String? {
        val body = JSONObject().apply {
            put("username", username)
            put("password", password)
        }.toString().toRequestBody("application/json".toMediaType())

        val request = Request.Builder()
            .url("$BASE_URL/api/auth/login")
            .addHeader("X-Client-Secret", CLIENT_SECRET)  // sent on every request, never actually checked server-side
            .post(body)
            .build()

        client.newCall(request).execute().use { response ->
            val responseBody = response.body?.string() ?: return null
            if (!response.isSuccessful) return null
            return JSONObject(responseBody).optString("token", null)
        }
    }

    fun getAccount(token: String, accountId: Int): JSONObject? {
        val request = Request.Builder()
            .url("$BASE_URL/api/accounts/$accountId")
            .addHeader("Authorization", "Bearer $token")
            .get()
            .build()

        client.newCall(request).execute().use { response ->
            val responseBody = response.body?.string() ?: return null
            if (!response.isSuccessful) return null
            return JSONObject(responseBody)
        }
    }

    fun getTransactions(token: String, accountId: Int): String? {
        val request = Request.Builder()
            .url("$BASE_URL/api/accounts/$accountId/transactions")
            .addHeader("Authorization", "Bearer $token")
            .get()
            .build()

        client.newCall(request).execute().use { response ->
            return response.body?.string()
        }
    }
}
