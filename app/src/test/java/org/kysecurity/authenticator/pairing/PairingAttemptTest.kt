package org.kysecurity.authenticator.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.IOException

/** A re-pair against a fake Keystore. A process death is a copy of what is stored at that moment, read by a new [Phone]. */
class PairingAttemptTest {
    private class Phone(
        val pairingPrefs: InMemoryPrefs = InMemoryPrefs(),
        val pushPrefs: InMemoryPrefs = InMemoryPrefs(),
        val keystore: LinkedHashMap<String, String> = LinkedHashMap(),
    ) : DeviceKeys {
        val store = PairingStore { pairingPrefs }
        var onDelete: (String) -> Boolean = { true }
        var onGenerated: () -> Unit = {}
        var failGeneration = false

        fun push() = PushStore({ pushPrefs }, store, { String(it) }, { it.toByteArray() })
        fun attempt() = PairingAttempt(store, push(), this)
        fun died() = Phone(pairingPrefs.copy(), pushPrefs.copy(), LinkedHashMap(keystore))
        fun started() = apply { attempt().cleanUp() }

        override fun regenerate(keyId: String, challenge: ByteArray): GeneratedDeviceKey {
            keystore.remove(keyId)
            if (failGeneration) throw IllegalStateException("no key")
            return GeneratedDeviceKey("pub-${++made}", emptyList()).also {
                keystore[keyId] = it.publicKeyBase64
                onGenerated()
            }
        }

        override fun deleteKey(keyId: String): Boolean = onDelete(keyId).also { if (it) keystore.remove(keyId) }

        fun pair(url: String, deviceId: String, register: (GeneratedDeviceKey) -> Unit = {}): PairedAccount =
            attempt().run(store.idFor(url), url, PushCredential(PushCredential.FCM, "token"), ByteArray(32)) { key, _ ->
                register(key)
                PairedAccount(url, deviceId, "Pixel", userId = "u")
            }

        /** Everything [url]'s pairing needs to keep working: entry, device key, push keys and registration. */
        fun working(url: String): List<Any?> {
            val paired = store.accounts().single { it.serverUrl == url }
            val push = push()
            return listOf(paired, keystore[paired.keyId], push.fcmKeys(paired.id)?.encode(), push.registered(paired.id))
                .onEach { assertNotNull(it) }
        }
    }

    private companion object {
        const val A = "https://a.example"
        const val B = "https://b.example"
        var made = 0
    }

    private val phone = Phone()
    private lateinit var oldA: List<Any?>
    private lateinit var oldB: List<Any?>

    @Before fun pairTwoServers() {
        phone.pair(A, "dev-a")
        phone.pair(B, "dev-b")
        oldA = phone.working(A)
        oldB = phone.working(B)
        assertEquals(PairedAccount.LEGACY_ID, phone.store.accounts().first().keyId)
    }

    /** Both pairings as they were, and no key or staged push state left over. */
    private fun assertNothingChanged(phone: Phone) {
        assertEquals(oldA, phone.working(A))
        assertEquals(oldB, phone.working(B))
        assertNoLeftovers(phone)
    }

    private fun assertNoLeftovers(phone: Phone) {
        assertEquals(phone.store.accounts().map { it.keyId }.toSet(), phone.keystore.keys)
        assertTrue(phone.pushPrefs.all.keys.toString(), phone.pushPrefs.all.keys.none { "/next" in it })
    }

    private fun assertARepaired(phone: Phone) {
        val newA = phone.working(A)
        for (part in 1..3) assertNotEquals(oldA[part], newA[part]) // device key, push keys, registration
        assertEquals(PairedAccount.LEGACY_ID, (newA[0] as PairedAccount).id) // so its UnifiedPush instance stays
        assertEquals(oldB, phone.working(B))
        assertNoLeftovers(phone)
    }

    @Test fun aRePairReplacesTheKeyOnlyAfterSaving() {
        phone.pair(A, "dev-a") {
            assertEquals(oldA, phone.working(A)) // while the server is asked
            assertEquals(3, phone.keystore.size)
        }
        assertARepaired(phone)
        phone.pair(A, "dev-a")
        assertNoLeftovers(phone)
    }

    @Test fun aFailedRegistrationKeepsTheOldPairing() {
        for (failure in listOf(IOException("timeout"), IllegalStateException("HTTP 503"), IllegalStateException(REPLY_UNVERIFIED), IllegalStateException(OTHER_ACCOUNT))) {
            assertEquals(failure, assertThrows(failure.javaClass) { phone.pair(A, "dev-a") { throw failure } })
            assertNothingChanged(phone)
        }
    }

    @Test fun aFailedKeyGenerationKeepsTheOldPairing() {
        phone.failGeneration = true
        assertThrows(IllegalStateException::class.java) { phone.pair(A, "dev-a") }
        assertNothingChanged(phone)
    }

    @Test fun aFailedSaveKeepsTheOldPairing() {
        assertThrows(IllegalStateException::class.java) { phone.pair(A, "dev-a") { phone.pairingPrefs.failingCommits = 1 } }
        assertNothingChanged(phone)
    }

    @Test fun deathAfterKeyCreationKeepsTheOldPairing() {
        lateinit var dead: Phone
        phone.onGenerated = { dead = phone.died() }
        phone.pair(A, "dev-a")
        assertOldPairingSurvives(dead)
    }

    @Test fun deathAfterRegistrationKeepsTheOldPairing() {
        lateinit var dead: Phone
        phone.pair(A, "dev-a") { dead = phone.died() } // the server's answer is in, nothing is saved
        assertOldPairingSurvives(dead)
    }

    private fun assertOldPairingSurvives(dead: Phone) {
        assertEquals(3, dead.keystore.size)
        assertEquals(oldA, dead.working(A)) // a push can arrive before KyAuth is opened
        assertNothingChanged(dead.started())
    }

    @Test fun deathBetweenTheServersAnswerAndTheSaveIsToldUntilARePairSucceeds() {
        lateinit var dead: Phone
        val id = PairedAccount.LEGACY_ID
        phone.pair(A, "dev-a") { dead = phone.died() }
        assertFalse(phone.store.rePairUnconfirmed(id)) // this one was saved
        assertOldPairingSurvives(dead)
        assertTrue(dead.store.rePairUnconfirmed(id))
        assertEquals(listOf(id), dead.store.accounts().map { it.id }.filter(dead.store::rePairUnconfirmed)) // only that pairing
        dead.failGeneration = true
        assertThrows(IllegalStateException::class.java) { dead.pair(A, "dev-a") }
        assertTrue(dead.died().started().store.rePairUnconfirmed(id))
        dead.failGeneration = false
        dead.pair(A, "dev-a")
        assertFalse(dead.died().store.rePairUnconfirmed(id))
        assertARepaired(dead)
    }

    @Test fun anAttemptTheServerNeverSawIsNotUnconfirmed() {
        lateinit var dead: Phone
        phone.onGenerated = { dead = phone.died() }
        phone.pair(A, "dev-a")
        assertFalse(dead.store.rePairUnconfirmed(PairedAccount.LEGACY_ID))
        phone.onGenerated = {}
        phone.pair("https://c.example", "dev-c") { dead = phone.died() } // a first pairing has nothing to warn about
        assertTrue(dead.store.accounts().none { dead.store.rePairUnconfirmed(it.id) })
    }

    @Test fun aFailureStaysUnconfirmedUntilTheUserClosedItsMessage() {
        val id = PairedAccount.LEGACY_ID
        assertThrows(IOException::class.java) { phone.pair(A, "dev-a") { throw IOException("timeout") } }
        assertTrue(phone.store.rePairUnconfirmed(id))
        phone.store.rePairSettled(id)
        assertFalse(phone.died().store.rePairUnconfirmed(id))
    }

    @Test fun aFailedSaveKeepsARePairUnconfirmed() {
        assertThrows(IllegalStateException::class.java) { phone.pair(A, "dev-a") { phone.pairingPrefs.failingCommits = 1 } }
        assertTrue(phone.store.rePairUnconfirmed(PairedAccount.LEGACY_ID))
    }

    @Test fun unpairForgetsTheUnconfirmedRePairAndLeavesNoKey() {
        phone.onDelete = { false }
        phone.pair(A, "dev-a")
        assertThrows(IOException::class.java) { phone.pair(A, "dev-a") { throw IOException("timeout") } }
        val id = PairedAccount.LEGACY_ID
        phone.store.remove(id) // its own key could not be deleted either
        phone.onDelete = { true }
        phone.attempt().cleanUp()
        assertFalse(phone.store.rePairUnconfirmed(id))
        assertEquals(oldB, phone.working(B))
        assertNoLeftovers(phone)
    }

    @Test fun deathAfterSavingKeepsTheNewPairing() {
        lateinit var dead: Phone
        // The first key deleted after the save is the old one: its push state is already adopted.
        phone.onDelete = { dead = phone.died(); true }
        phone.pair(A, "dev-a")
        assertEquals(3, dead.keystore.size)
        assertARepaired(dead.started())
    }

    @Test fun deathRightAfterSavingStillOpensTheNewPairingsPushes() {
        lateinit var staged: InMemoryPrefs
        phone.pair(A, "dev-a") { staged = phone.pushPrefs.copy() }
        val dead = Phone(phone.pairingPrefs.copy(), staged, LinkedHashMap(phone.keystore))
        assertEquals(phone.push().fcmKeys(PairedAccount.LEGACY_ID)?.encode(), dead.push().fcmKeys(PairedAccount.LEGACY_ID)?.encode())
        assertARepaired(dead)
    }

    @Test fun aKeyThatCouldNotBeDeletedIsRetriedAtTheNextStart() {
        phone.onDelete = { false }
        phone.pair(A, "dev-a")
        assertEquals(3, phone.keystore.size)
        assertARepaired(phone.died().started())
    }

    @Test fun cleanUpNeverDeletesAStoredPairingsKey() {
        phone.pairingPrefs.edit().putString("unused_keys", """["default","gone"]""").commit()
        assertNothingChanged(phone.started())
    }

    @Test fun aFirstPairingThatFailsLeavesNothing() {
        assertThrows(IOException::class.java) { phone.pair("https://c.example", "dev-c") { throw IOException("timeout") } }
        assertNothingChanged(phone)
    }

    @Test fun anIdAnotherServerTookSinceIsRefused() {
        val fresh = Phone()
        val confirmed = fresh.store.idFor(A) // A's dialog is open while B's pairing finishes
        fresh.pair(B, "dev-b")
        val b = fresh.working(B)
        assertThrows(IllegalStateException::class.java) {
            fresh.attempt().run(confirmed, A, PushCredential(PushCredential.FCM, "token"), ByteArray(32)) { _, _ -> error("asked A") }
        }.let { assertTrue(it.message, "changed" in it.message!!) }
        assertEquals(b, fresh.working(B))
        assertNull(fresh.store.accounts().find { it.serverUrl == A })
    }
}
