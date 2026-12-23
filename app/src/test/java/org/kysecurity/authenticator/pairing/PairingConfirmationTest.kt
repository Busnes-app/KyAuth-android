package org.kysecurity.authenticator.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingConfirmationTest {
    private val stored = PairedAccount("https://id.example:8443", "d", "Pixel", username = "alice", userId = "u1")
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
        assertTrue(text, "as alice (user ID u1). This code is for a different account (user ID u2)" in text && "replaces alice" in text)
        assertFalse(text, "mallory" in text)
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
            pairingQuestion(code(null), stored) to "alice (user ID u1)",
            pairingQuestion(code("u2"), stored.copy(userId = null)) to "alice",
        )) {
            assertTrue(text, "as $old. Pairing again replaces that pairing." in text)
            assertFalse(text, "the same" in text || "different" in text || "another" in text)
        }
    }
}
