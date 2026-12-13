package com.novapay.mobile

import android.content.Context
import android.content.SharedPreferences
import android.util.Log

/**
 * VULN-18: Insecure local storage of sensitive data (CWE-312 Cleartext
 * Storage of Sensitive Information / OWASP Mobile Top 10 M9:2024 Insecure
 * Data Storage).
 *
 * Despite the class name, this writes the auth token AND the user's raw
 * password to a plain, unencrypted SharedPreferences file
 * (/data/data/com.novapay.mobile/shared_prefs/novapay_prefs.xml on the
 * device). On a rooted device, or via the `adb backup` path enabled by
 * VULN-17, this file is trivially readable as plaintext XML — no
 * decryption needed. The fix is Android's EncryptedSharedPreferences
 * (from androidx.security:security-crypto), or not persisting the raw
 * password locally at all.
 *
 * VULN-18b: on top of the storage issue, the password is also written to
 * logcat (CWE-532 Insertion of Sensitive Information into Log File) —
 * `adb logcat` on a USB-debugging-enabled device shows it in plaintext
 * without needing filesystem access at all.
 */
object InsecureStorage {

    private const val PREFS_NAME = "novapay_prefs"

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun saveSession(context: Context, username: String, password: String, token: String) {
        Log.d("NovaPayAuth", "Caching credentials for $username, password=$password")  // VULN-18b

        prefs(context).edit()
            .putString("username", username)
            .putString("password", password)  // VULN-18: raw password, not even hashed, stored on-device
            .putString("auth_token", token)
            .apply()
    }

    fun getToken(context: Context): String? = prefs(context).getString("auth_token", null)

    fun getStoredPassword(context: Context): String? = prefs(context).getString("password", null)

    fun clearSession(context: Context) {
        prefs(context).edit().clear().apply()
    }
}
