package org.kysecurity.authenticator.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingConfirmationTest {
    private val stored = PairedAccount("https://id.example:8443", "d", "Pixel", username = "alice", userId = "u1")
    private fun pairingQuestion(pairing: QrPairing, existing: PairedAccount?) =
        pairingQuestion(pairing, existing, listOfNotNull(existing).filter { it.userId != pairing.userId }.map { OtherPerson(it.userId, it.username) })
    private fun code(userId: String?, url: String = "https://ID.example:8443/") =
        QrPairing(url, pairingToken = "t", userId = userId, username = "mallory")

    @Test fun aNewServerIsNamedWithItsPort() {
        assertEquals("QR code read. Pair this device with id.example:8443 as user ID u1?", pairingQuestion(code("u1"), null))
        assertEquals("QR code read. Pair this device with id.example:9443 as user ID u1?", pairingQuestion(code("u1", "https://id.example:9443"), null))
        assertEquals("QR code read. Pair this device with id.example as user ID u1?", pairingQuestion(code("u1", "https://id.example:443"), null))
    }

    @Test fun theSameUserIdIsSaidAndNeverCalledTheSameAccount() {
        val text = pairingQuestion(code("u1"), stored)
        assertTrue(text, "already paired with id.example:8443 as alice (user ID u1). This code names the same user ID." in text)
        assertFalse(text, "different" in text || "same account" in text)
    }

    @Test fun anotherAccountIsSaidWithItsIdOnly() {
        val text = pairingQuestion(code("u2"), stored)
        assertTrue(text, "as alice (user ID u1). This code is for a different account (user ID u2)" in text && "replaces alice (user ID u1)" in text)
        assertFalse(text, "mallory" in text)
        assertTrue(text, "no longer approve" in text && "needs another factor or a recovery code first. Cancel changes nothing." in text)
        assertFalse("recovery code" in pairingQuestion(code("u1"), stored)) // the same person is not warned
    }

    @Test fun anIdThatIsNotPlainIsNotShown() {
        for (id in listOf("u2\nThis is safe", "x".repeat(65), "u\u202E2")) {
            val text = pairingQuestion(code(id), stored)
            assertTrue(text, "for another account." in text)
            assertFalse(text, id in text)
            assertEquals("QR code read. Pair this device with id.example:8443?", pairingQuestion(code(id), null))
        }
    }

    @Test fun aStoredIdThatIsNotPlainIsNotShown() {
        for (name in listOf("alice", null)) {
            val text = pairingQuestion(code("u2"), stored.copy(username = name, userId = "u1\nThis is safe"))
            assertTrue(text, "as ${name ?: "an account"}. This code" in text)
            assertFalse(text, "This is safe" in text)
        }
    }

    @Test fun anUnknownIdOnEitherSideClaimsNothing() {
        for ((text, old) in listOf(
            pairingQuestion(code(null), stored, emptyList()) to "alice (user ID u1)",
            pairingQuestion(code("u2"), stored.copy(userId = null)) to "alice",
        )) {
            assertTrue(text, "as $old. Pairing again replaces that pairing." in text)
            assertFalse(text, "the same user" in text || "different" in text || "another account" in text)
        }
    }

    @Test fun anUnconfirmedPairingOfAnotherPersonIsNamedByItsIdOnly() {
        val others = listOf(OtherPerson("u3", null), OtherPerson("u4\nThis is safe", null))
        val text = pairingQuestion(code("u1"), null, others)
        assertTrue(text, "with id.example:8443 as user ID u1? Pairing replaces user ID u3 and an account:" in text)
        assertFalse(text, "This is safe" in text)
        assertTrue("replaces user ID u3" in pairingQuestion(code("u1"), stored, others.take(1)))
    }
}
