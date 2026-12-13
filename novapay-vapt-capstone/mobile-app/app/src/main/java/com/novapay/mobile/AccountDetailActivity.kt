package com.novapay.mobile

import android.os.Bundle
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

/**
 * VULN-19 (see AndroidManifest.xml for the declaration): this activity is
 * exported and trusts whatever account_id and auth_token arrive in the
 * Intent extras, with no check on which app sent that Intent and no check
 * that auth_token is even valid before using it.
 *
 * A malicious app installed on the same device can launch this directly:
 *
 *     Intent intent = new Intent();
 *     intent.setClassName("com.novapay.mobile", "com.novapay.mobile.AccountDetailActivity");
 *     intent.putExtra("account_id", 3);          // someone else's account
 *     intent.putExtra("auth_token", stolenToken); // e.g. pulled from logcat per VULN-18b
 *     startActivity(intent);
 *
 * ...and read account details NovaPay intended to be reachable only through
 * its own authenticated in-app flow.
 */
class AccountDetailActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_account_detail)

        val accountId = intent.getIntExtra("account_id", -1)
        val token = intent.getStringExtra("auth_token") ?: return

        val transactionsJson = ApiClient.getTransactions(token, accountId)
        findViewById<TextView>(R.id.transactionsText).text = transactionsJson ?: "No data"
    }
}
