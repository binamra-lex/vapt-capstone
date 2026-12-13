# NovaPay Mobile

An Android app (Kotlin) that talks to the same NovaPay API from `webapp/`,
carrying 5 intentional mobile-specific vulnerabilities, mapped to the
OWASP Mobile Top 10 (2024).

## Important: unlike every other part of this project, this has NOT been
## compiled or run

Everything else in this capstone (the web app, the API, the legacy TCP
service, the FTP server) was actually started up and exploited during
development — see `docs/vulnerabilities.md` for real command output proving
each bug works. This mobile app is the one exception: building and running
an Android app needs the Android SDK and an emulator (or a real device),
which weren't available in the environment this was built in — it also
needs to download Google's Maven packages, which that environment's network
couldn't reach either.

The code follows standard, well-documented Android/Kotlin APIs correctly,
but you should build and run it yourself in Android Studio to confirm it
behaves as described before relying on it — don't take it on faith just
because everything else in this repo was proven to work.

## Setup

1. Install [Android Studio](https://developer.android.com/studio)
2. Open the `mobile-app/` folder as a project
3. Let Gradle sync (it'll download the dependencies listed in `app/build.gradle`)
4. Run `webapp/app.py` first (see the main README) — the app expects it at
   `http://10.0.2.2:5000`, which is how the Android emulator reaches your
   host machine's `localhost`
5. Run the app on an emulator (Run ▸ Run 'app')

## The 5 vulnerabilities

| ID | Title | File | OWASP Mobile Top 10 (2024) |
|---|---|---|---|
| VULN-17 | `allowBackup="true"` lets `adb backup` extract private app data | `AndroidManifest.xml` | M8 Security Misconfiguration |
| VULN-18 | Auth token AND raw password stored in plaintext SharedPreferences | `InsecureStorage.kt` | M9 Insecure Data Storage |
| VULN-18b | Password written to logcat in plaintext | `InsecureStorage.kt` | M9 Insecure Data Storage |
| VULN-19 | Exported activity trusts Intent extras with no caller/token validation | `AccountDetailActivity.kt` + manifest | M8 Security Misconfiguration |
| VULN-20 | Hardcoded API URL + "client secret" baked into the APK | `ApiClient.kt` | M10 Insufficient Cryptography / Hardcoded secrets |
| VULN-21 | No certificate pinning — traffic interceptable via a proxy like Burp Suite | `ApiClient.kt` | M5 Insufficient Cryptography / Insecure Communication |

## How you'd actually demonstrate each one (for your report / interview)

```bash
# VULN-17 + VULN-18: pull the app's private data off a USB-debugging-enabled
# device/emulator, no root required, and read the plaintext password back out
adb backup -f novapay.ab com.novapay.mobile
# (then use a tool like "Android Backup Extractor" to unpack novapay.ab and
# open shared_prefs/novapay_prefs.xml — the password is right there)

# VULN-18b: watch the password go by in plaintext while logging in
adb logcat | grep NovaPayAuth

# VULN-19: launch the exported activity directly, as a malicious app would,
# with an account_id that isn't yours — no legitimate login needed, only a
# valid token (which VULN-18b just showed you how to get)
adb shell am start -n com.novapay.mobile/.AccountDetailActivity \
  --ei account_id 3 --es auth_token "<a captured token>"

# VULN-21: install Burp Suite's CA certificate on the emulator, point the
# emulator's proxy at Burp, and watch every request/response in plaintext —
# nothing in the app stops this
```

## Remediation summary

- Set `android:allowBackup="false"`, or use `android:fullBackupContent` to explicitly exclude sensitive files
- Use `EncryptedSharedPreferences` (androidx.security:security-crypto) for any token/credential storage; never store raw passwords at all
- Never log credentials or tokens, even at debug level
- Set `android:exported="false"` on any activity not meant for other apps, and validate the caller + any token on activities that must stay exported
- Move secrets out of the client entirely; a "client secret" baked into an APK isn't a secret
- Implement certificate pinning (e.g. OkHttp's `CertificatePinner`) for all API traffic
