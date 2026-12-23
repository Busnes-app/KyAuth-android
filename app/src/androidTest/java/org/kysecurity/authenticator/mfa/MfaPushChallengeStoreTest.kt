package org.kysecurity.authenticator.mfa

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MfaPushChallengeStoreTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val store = MfaPushChallengeStore(context)

    private fun challenge(id: String, pairingId: String) = MfaChallenge(
        challengeId = id, matchDigits = "42", decoyDigits = listOf("17"), serverUrl = "https://example.test",
        purpose = "login", expiresAtEpochMs = System.currentTimeMillis() + 60_000, pairingId = pairingId, deviceId = "dev", sealedToKey = "k2",
    )

    @Before @After fun reset() = store.clearAll()

    @Test fun eachPairingKeepsItsOwnRequest() {
        val first = challenge("a", "p1")
        store.save(first)
        store.save(challenge("b", "p2"))
        assertEquals(first, store.load("p1")) // every field, so the check knows which device and key it was for
        assertEquals("b", store.load("p2")?.challengeId)
        store.clear("p1", "a")
        assertNull(store.load("p1"))
        assertEquals("b", store.load("p2")?.challengeId)
        store.clear("p2", "a") // another pairing's challenge id never clears this one
        assertEquals("b", store.load("p2")?.challengeId)
    }

    @Test fun aRequestFiledUnderAnotherPairingIsDropped() {
        context.getSharedPreferences("mfa_push_challenge", Context.MODE_PRIVATE).edit()
            .putString("challenge/p1", "{\"challengeId\":\"x\",\"decoyDigits\":[],\"serverUrl\":\"https://example.test\"," +
                "\"purpose\":\"login\",\"expiresAtEpochMs\":${System.currentTimeMillis() + 60_000},\"pairingId\":\"p2\",\"deviceId\":\"dev\"}")
            .commit()
        assertNull(store.load("p1"))
    }

    /** Stored by an older version. The pairing may have been replaced since, so it is nobody's. */
    @Test fun aRequestWithoutADeviceIsDropped() {
        val preferences = context.getSharedPreferences("mfa_push_challenge", Context.MODE_PRIVATE)
        for (device in listOf("", ",\"deviceId\":\"\"")) {
            preferences.edit()
                .putString("challenge/p1", "{\"challengeId\":\"x\",\"decoyDigits\":[],\"serverUrl\":\"https://example.test\"," +
                    "\"purpose\":\"login\",\"expiresAtEpochMs\":${System.currentTimeMillis() + 60_000},\"pairingId\":\"p1\"$device}")
                .commit()
            assertNull(store.load("p1"))
            assertFalse(preferences.contains("challenge/p1"))
        }
    }
}
