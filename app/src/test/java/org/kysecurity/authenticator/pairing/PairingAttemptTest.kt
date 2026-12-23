package org.kysecurity.authenticator.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.IOException

/** Pairings on a [Phone] with a fake Keystore. */
class PairingAttemptTest {
    private companion object {
        const val A = "https://a.example"
        const val B = "https://b.example"
        const val C = "https://c.example"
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

    @Test fun aRefusedRegistrationKeepsTheOldPairingAndDropsTheNewKey() {
        val refusal = PairingRefused("invalid or expired pairing token")
        assertEquals(refusal, assertThrows(PairingRefused::class.java) { phone.pair(A, "dev-a") { throw refusal } })
        assertNothingChanged(phone)
        assertThrows(PairingRefused::class.java) { phone.pair(C, "dev-c") { throw refusal } } // a first pairing
        assertNothingChanged(phone)
    }

    /** The old pairings as they were, and beside them one key for each of [attempts], with its push keys. */
    private fun assertPending(phone: Phone, url: String, vararg attempts: String) {
        assertEquals(oldA, phone.working(A))
        assertEquals(oldB, phone.working(B))
        val pending = phone.store.pending()
        assertEquals(attempts.toList(), pending.map { phone.keystore.getValue(it.keyId) }) // newest first
        assertTrue(pending.all { it.serverUrl == url && it.userId == "u" })
        assertEquals(attempts.size, pending.mapNotNull { phone.push().pendingFcmKeys(it.id, it.keyId)?.p256dh }.toSet().size)
        assertEquals((phone.store.accounts().map { it.keyId } + pending.map { it.keyId }).toSet(), phone.keystore.keys)
    }

    @Test fun anUnclearRegistrationKeepsTheOldPairingAndTheNewKey() {
        val attempts = mutableListOf<String>()
        for (failure in listOf(IOException("timeout"), IllegalStateException("HTTP 503"), IllegalStateException(REPLY_UNVERIFIED), IllegalStateException(OTHER_ACCOUNT))) {
            val thrown = assertThrows(PairingUnclear::class.java) {
                phone.pair(A, "dev-a") { attempts.add(0, it.publicKeyBase64); throw failure }
            }
            assertEquals(failure, thrown.cause)
            assertPending(phone, A, *attempts.toTypedArray())
            assertPending(phone.died().started(), A, *attempts.toTypedArray())
        }
        assertEquals(setOf("dev-a"), phone.store.pending().map { it.deviceId }.toSet()) // the same user keeps its device ID
    }

    @Test fun aFailedKeyGenerationKeepsTheOldPairing() {
        phone.failGeneration = true
        assertThrows(IllegalStateException::class.java) { phone.pair(A, "dev-a") }
        assertNothingChanged(phone)
    }

    @Test fun aFailedSaveKeepsTheOldPairing() {
        lateinit var key: String
        assertThrows(PairingUnclear::class.java) { phone.pair(A, "dev-a") { key = it.publicKeyBase64; phone.pairingPrefs.failingCommits = 1 } }
        assertPending(phone, A, key) // the server has switched to it
    }

    @Test fun anAttemptThatCannotBeStoredAsksNoServer() {
        phone.onGenerated = { phone.pairingPrefs.failingCommits = 1 }
        val thrown = assertThrows(IllegalStateException::class.java) { phone.pair(A, "dev-a") { error("asked") } }
        assertFalse(thrown.toString(), thrown is PairingUnclear || thrown.message == "asked")
        assertNothingChanged(phone)
    }

    @Test fun deathAfterKeyCreationKeepsTheOldPairing() {
        lateinit var dead: Phone
        phone.onGenerated = { dead = phone.died() }
        phone.pair(A, "dev-a")
        assertOldPairingSurvives(dead)
    }

    @Test fun deathWhileTheServerIsAskedKeepsBothKeys() {
        lateinit var dead: Phone
        lateinit var key: String
        phone.pair(A, "dev-a") { key = it.publicKeyBase64; dead = phone.died() } // the server's answer may be in; nothing is saved
        assertPending(dead, A, key)
        assertPending(dead.started(), A, key)
        assertPending(dead.died().started(), A, key)
        assertEquals(emptyList<PendingPairing>(), phone.store.pending()) // this one was saved
    }

    private fun assertOldPairingSurvives(dead: Phone) {
        assertEquals(3, dead.keystore.size)
        assertEquals(oldA, dead.working(A)) // a push can arrive before KyAuth is opened
        assertNothingChanged(dead.started())
    }

    @Test fun aNewCodesAnswerReplacesEverythingBefore() {
        repeat(2) { assertThrows(PairingUnclear::class.java) { phone.pair(A, "dev-a") { throw IOException("timeout") } } }
        phone.pair(A, "dev-a")
        assertEquals(emptyList<PendingPairing>(), phone.store.pending())
        assertARepaired(phone)
    }

    @Test fun aRefusedNewCodeKeepsAnEarlierPendingKey() {
        lateinit var key: String
        assertThrows(PairingUnclear::class.java) { phone.pair(A, "dev-a") { key = it.publicKeyBase64; throw IOException("timeout") } }
        assertThrows(PairingRefused::class.java) { phone.pair(A, "dev-a") { throw PairingRefused("expired") } }
        assertPending(phone, A, key)
    }

    @Test fun anAttemptTheServerNeverSawIsNotPending() {
        lateinit var dead: Phone
        phone.onGenerated = { dead = phone.died() }
        phone.pair(A, "dev-a")
        assertEquals(emptyList<PendingPairing>(), dead.store.pending())
    }

    @Test fun theCodeIsNeverStored() {
        lateinit var dead: Phone
        phone.pair(A, "dev-a") { dead = phone.died() }
        val stored = dead.pairingPrefs.all.toString() + dead.pushPrefs.all
        assertTrue(stored, "pending_pairings" in stored && Phone.PIN !in stored)
    }

    @Test fun unpairRemovesTheUnconfirmedRePairAndLeavesNoKey() {
        phone.onDelete = { false }
        phone.pair(A, "dev-a")
        assertThrows(PairingUnclear::class.java) { phone.pair(A, "dev-a") { throw IOException("timeout") } }
        phone.store.remove(PairedAccount.LEGACY_ID) // its own key could not be deleted either
        phone.onDelete = { true }
        phone.attempt().cleanUp()
        assertEquals(emptyList<PendingPairing>(), phone.store.pending())
        assertEquals(oldB, phone.working(B))
        assertNoLeftovers(phone)
    }

    @Test fun aPendingFirstPairingKeepsItsIdAndKeyFromOtherServers() {
        val fresh = Phone()
        lateinit var key: String
        assertThrows(PairingUnclear::class.java) { fresh.pair(A, "dev-a") { key = it.publicKeyBase64; throw IOException("timeout") } }
        val restarted = fresh.died().started()
        restarted.pair(B, "dev-b")
        val pending = restarted.store.pending().single()
        assertEquals(PairedAccount.LEGACY_ID, pending.id)
        assertNull(pending.deviceId) // only its server can name it
        assertNotEquals(pending.id, restarted.store.accounts().single().id)
        assertEquals(key, restarted.keystore[pending.keyId])
        assertEquals(pending.id, restarted.store.idFor(A))
        assertNotEquals(pending.keyId, restarted.store.stageKey(pending.id)) // a new attempt keeps the pending key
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

    @Test fun cleanUpNeverDeletesAPendingPairingsKey() {
        lateinit var key: String
        assertThrows(PairingUnclear::class.java) { phone.pair(A, "dev-a") { key = it.publicKeyBase64; throw IOException("timeout") } }
        phone.pairingPrefs.edit().putString("unused_keys", """["${phone.store.pending().single().keyId}"]""").commit()
        assertPending(phone.started(), A, key)
    }

    @Test fun anotherPersonsPairingIsReplacedOnlyIfAgreed() {
        val alice = listOf(OtherPerson("u", null))
        assertEquals(alice, phone.store.others("$A/", "v"))
        assertEquals(emptyList<OtherPerson>(), phone.store.others(A, "u")) // the same person
        assertEquals(emptyList<OtherPerson>(), phone.store.others(C, "v")) // no pairing there
        for (agreed in listOf(emptyList(), listOf(OtherPerson("w", null)))) {
            assertThrows(IllegalStateException::class.java) { phone.pair(A, "dev-v", "v", agreed) { error("asked A") } }
                .let { assertTrue(it.message, "changed" in it.message!!) }
            assertNothingChanged(phone)
            assertEquals(emptyList<PendingPairing>(), phone.store.pending())
        }
        phone.pair(A, "dev-v", "v", alice)
        assertEquals("v", phone.store.accounts().single { it.serverUrl == A }.userId)
        assertEquals(oldB, phone.working(B))
        assertNoLeftovers(phone)
    }

    @Test fun anotherPersonsUnconfirmedPairingCountsToo() {
        val fresh = Phone()
        assertThrows(PairingUnclear::class.java) { fresh.pair(A, "dev-v", "v") { throw IOException("timeout") } }
        assertEquals(listOf(OtherPerson("v", null)), fresh.store.others(A, "u"))
        assertThrows(IllegalStateException::class.java) { fresh.pair(A, "dev-a", "u", emptyList()) { error("asked A") } }
        assertEquals("v", fresh.store.pending().single().userId)
        assertEquals(1, fresh.keystore.size)
        assertEquals(emptyList<OtherPerson>(), fresh.store.others(A, "v"))
    }

    @Test fun aPairingWithoutAUserMayBeAnotherPersons() {
        phone.store.save(phone.store.accounts().first().copy(userId = null, username = "alice"))
        assertEquals(listOf(OtherPerson(null, "alice")), phone.store.others(A, "u"))
    }

    @Test fun anIdAnotherServerTookSinceIsRefused() {
        val fresh = Phone()
        val confirmed = fresh.store.idFor(A) // A's dialog is open while B's pairing finishes
        fresh.pair(B, "dev-b")
        val b = fresh.working(B)
        assertThrows(IllegalStateException::class.java) {
            fresh.attempt().run(confirmed, Phone.code(A), "Pixel", Phone.TOKEN, ByteArray(32)) { _, _ -> error("asked A") }
        }.let { assertTrue(it.message, "changed" in it.message!!) }
        assertEquals(b, fresh.working(B))
        assertNull(fresh.store.accounts().find { it.serverUrl == A })
    }
}
