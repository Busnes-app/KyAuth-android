package org.kysecurity.authenticator.signon

import android.accounts.AccountManager
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.authenticator.pairing.PairedAccount

@RunWith(AndroidJUnit4::class)
class KyIdentityAccountSyncTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()
    private val am = AccountManager.get(context)
    private val a = PairedAccount("https://a.example", "d1", "Pixel", username = "alice", userId = "u1", canSignOn = true, id = "p1")
    private val b = PairedAccount("https://b.example", "d2", "Pixel", userId = "u2", canSignOn = true, id = "p2")

    private fun names() = am.getAccountsByType(KyIdentityAccount.TYPE).map { it.name }.toSet()

    @Before @After fun reset() = KyIdentityAccount.remove(context)

    @Test fun eachSignOnPairingGetsItsOwnAccount() {
        assertTrue(KyIdentityAccount.sync(context, listOf(a, b, b.copy(id = "p3", serverUrl = "https://c.example", canSignOn = false))))
        assertEquals(setOf("alice@a.example", "u2@b.example"), names())
        val account = KyIdentityAccount.of(context, b)!!
        assertEquals("https://b.example", am.getUserData(account, KyIdentityAccount.KEY_SERVER_URL))
        assertEquals("d2", am.getUserData(account, KyIdentityAccount.KEY_DEVICE_ID))
        assertEquals("u2", am.getUserData(account, KyIdentityAccount.KEY_USER_ID))
    }

    @Test fun removingAPairingRemovesOnlyItsAccount() {
        KyIdentityAccount.sync(context, listOf(a, b))
        KyIdentityAccount.sync(context, listOf(b))
        assertEquals(setOf("u2@b.example"), names())
    }

    @Test fun theSingleServerAccountIsRenamed() {
        am.addAccountExplicitly(android.accounts.Account("alice", KyIdentityAccount.TYPE), null, null)
        KyIdentityAccount.sync(context, listOf(a))
        assertEquals(setOf("alice@a.example"), names())
    }

    @Test fun unverifiedConsumerPackagesReceiveNoVisibility() {
        assertTrue(KyIdentityAccount.sync(context, listOf(a)))
        val account = KyIdentityAccount.of(context, a)!!
        for (pkg in TrustedConsumers.PINS.keys) {
            if (!TrustedConsumers.isTrustedPackage(context, pkg)) {
                assertEquals(
                    "unverified $pkg must be hidden",
                    AccountManager.VISIBILITY_NOT_VISIBLE,
                    am.getAccountVisibility(account, pkg),
                )
            }
        }
        // refreshVisibility updates existing accounts and does not recreate removed accounts.
        KyIdentityAccount.refreshVisibility(context)
        am.removeAccountExplicitly(account)
        KyIdentityAccount.refreshVisibility(context)
        assertTrue(names().isEmpty())
    }
}
