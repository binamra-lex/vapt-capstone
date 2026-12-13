package com.novapay.mobile

import android.content.Intent
import android.os.Bundle
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class DashboardActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_dashboard)

        val token = InsecureStorage.getToken(this) ?: return
        val accountId = 1  // in the real flow this comes back from login; hardcoded here for the demo

        val account = ApiClient.getAccount(token, accountId)
        findViewById<TextView>(R.id.balanceText).text =
            "Balance: $${account?.optDouble("balance", 0.0)}"

        findViewById<TextView>(R.id.viewDetailsLink).setOnClickListener {
            // Launches AccountDetailActivity, which is itself exported (VULN-19) —
            // meaning another app on the device could trigger this same intent
            // with a DIFFERENT account_id and get data it has no business seeing.
            val intent = Intent(this, AccountDetailActivity::class.java)
            intent.putExtra("account_id", accountId)
            intent.putExtra("auth_token", token)
            startActivity(intent)
        }
    }
}
