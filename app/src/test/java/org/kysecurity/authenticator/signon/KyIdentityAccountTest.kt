package org.kysecurity.authenticator.signon

import android.accounts.AccountManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.kysecurity.authenticator.pairing.PairedAccount

class KyIdentityAccountTest {
    private val a = PairedAccount("https://ID.example.com:443/", "d1", "Pixel", username = "alice", userId = "u1", canSignOn = true, id = "p1")
    private val b = PairedAccount("https://other.example:8443", "d2", "Pixel", userId = "u2", canSignOn = true, id = "p2")

    @Test
    fun nameIsUserAtServer() {
        assertEquals("alice@id.example.com", KyIdentityAccount.name(a))
        assertEquals("u2@other.example:8443", KyIdentityAccount.name(b)) // no username: the user id
        assertNull(KyIdentityAccount.name(b.copy(userId = null)))
    }

    @Test
    fun accountResolvesToItsOwnPairingOnly() {
        val pairings = listOf(a, b)
        assertEquals("p1", KyIdentityAccount.pairing(pairings, "alice@id.example.com")?.id)
        assertEquals("p2", KyIdentityAccount.pairing(pairings, "u2@other.example:8443")?.id)
        // The pre-multi-server name, a bare username, names no pairing.
        assertNull(KyIdentityAccount.pairing(pairings, "alice"))
        assertNull(KyIdentityAccount.pairing(pairings, null))
    }

    @Test
    fun usernameWithAtSignStaysUnambiguous() {
        val mail = a.copy(username = "alice@mail.example")
        assertEquals("alice@mail.example@id.example.com", KyIdentityAccount.name(mail))
        assertNull(KyIdentityAccount.pairing(listOf(mail), "alice@mail.example"))
    }

    @Test
    fun visibilityGrantedOnlyToSignatureVerifiedPackages() {
        val vis = KyIdentityAccount.visibilityFor(TrustedConsumers.PINS.keys) { pkg ->
            pkg == "org.kysecurity.mail"
        }
        assertEquals(AccountManager.VISIBILITY_VISIBLE, vis["org.kysecurity.mail"])
        for (pkg in TrustedConsumers.PINS.keys - "org.kysecurity.mail") {
            assertEquals("unverified $pkg must not be visible", AccountManager.VISIBILITY_NOT_VISIBLE, vis[pkg])
        }
    }
}
