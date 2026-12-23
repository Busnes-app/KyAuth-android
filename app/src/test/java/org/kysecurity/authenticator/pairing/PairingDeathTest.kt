package org.kysecurity.authenticator.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.authenticator.BuildConfig
import org.kysecurity.authenticator.pairing.PairingCheck.Outcome
import java.io.IOException

/**
 * Stops the app after every single write of a pairing, a check or a removal, starts it again, and
 * lets the person settle what is still pending. Each time the phone must end up with exactly the key
 * its server holds, and must ask to reconnect unless the server has the address the phone thinks.
 */
class PairingDeathTest {
    private companion object {
        const val A = "https://a.example"
        const val ID = PairedAccount.LEGACY_ID
        val ELSEWHERE = PushCredential(PushCredential.FCM, "another-address")
    }

    /** What the server has for a user's device here. */
    private data class Device(val id: String, val key: String, val address: PushCredential)

    private var phone = Phone()
    /** User to device. */
    private var server = mapOf<String, Device>()

    /** The app may stop here; [dieEverywhere] says what then. */
    private var mayDie: () -> Unit = {}

    private fun offered() = phone.store.pending().first().let { phone.push().pendingCredential(it.id, it.keyId)!! }

    /** [arrived]: the server took the request; [answered]: the phone heard so. */
    private fun register(userId: String = "u", arrived: Boolean = true, answered: Boolean = arrived) {
        val attempt = {
            phone.pair(A, "dev-$userId", userId) {
                if (arrived) server = server + (userId to Device("dev-$userId", it.publicKeyBase64, offered()))
                mayDie() // the server has taken the key, or not, and the phone knows nothing
                if (!answered) throw IOException("timeout")
            }
        }
        if (answered) attempt() else assertThrows(PairingUnclear::class.java) { attempt() }
    }

    /** A sealed request names the device, as after a first pairing or another person's. */
    private fun learn(phone: Phone, userId: String) = phone.store.learnDeviceId(ID, userId, "dev-$userId")

    /** The person taps "Check again". With [replayed] the server knows the key but took no address. */
    private fun check(phone: Phone, userId: String = "u", replayed: Boolean = false): Outcome {
        lateinit var outcome: Outcome
        val questions = phone.check().questions(ID, "dev-$userId")
        phone.check().run(questions, { question, done ->
            val device = server[userId]
            done(when {
                device == null || device.key != phone.keystore[question.account.keyId] -> KeyAnswer.NOT_HELD
                replayed -> KeyAnswer.REPLAYED.also { server = server + (userId to device.copy(address = ELSEWHERE)) }
                else -> KeyAnswer.HELD.also { server = server + (userId to device.copy(address = question.credential!!)) }
            }.also { mayDie() })
        }, phone.check().replaced(questions)) { outcome = it }
        return outcome
    }

    /** Runs [act] and goes on from every state it could have been stopped in, the finished one included. */
    private fun dieEverywhere(name: String, act: () -> Unit): Int {
        val deaths = mutableListOf<Pair<Phone, Map<String, Device>>>()
        val now: () -> Unit = { deaths += phone.died() to server }
        now()
        mayDie = now
        phone.pairingPrefs.onCommit = now
        phone.pushPrefs.onCommit = now
        phone.onGenerated = now
        phone.onDelete = { now(); true }
        act()
        now()
        mayDie = {}
        deaths.forEachIndexed { step, (dead, known) ->
            val again = dead.died().started().died().started() // before settling changes this one
            server = known
            val where = "$name, step $step of ${deaths.size}"
            assertSettles(where, dead.started())
            server = known
            assertSettles("$where, stopped again", again)
        }
        return deaths.size
    }

    private fun assertSettles(where: String, phone: Phone) {
        assertNoStrayKeys(where, phone)
        while (phone.store.pending().isNotEmpty()) {
            val attempt = phone.store.pending().first()
            if (attempt.deviceId == null && server[attempt.userId] == null) {
                phone.store.dropPending(listOf(attempt.keyId)) // no request ever comes: the person removes it
                phone.started()
            } else {
                learn(phone, attempt.userId)
                val outcome = check(phone, attempt.userId)
                assertTrue("$where: $outcome", outcome is Outcome.Confirmed || (outcome is Outcome.NotPaired && !outcome.kept))
            }
        }
        assertNoStrayKeys(where, phone)
        val push = phone.push()
        for (account in phone.store.accounts()) {
            val device = server.getValue(account.userId!!)
            assertEquals(where, device.key, phone.keystore[account.keyId])
            assertEquals(where, device.id, account.deviceId)
            assertTrue("$where: silent", push.refreshPending(ID) || push.registered(ID) == device.address)
            if (device.address != ELSEWHERE) assertEquals(where, device.address.p256dh, push.fcmKeys(ID)!!.p256dh)
        }
        assertTrue(where, server.isEmpty() || phone.store.accounts().isNotEmpty())
    }

    private fun assertNoStrayKeys(where: String, phone: Phone) {
        val pending = phone.store.pending()
        assertEquals(where, (phone.store.accounts().map { it.keyId } + pending.map { it.keyId }).toSet(), phone.keystore.keys.toSet())
        for (attempt in pending) assertNotNull(where, phone.push().pendingFcmKeys(attempt.id, attempt.keyId))
        assertEquals(where, pending.size, phone.pushPrefs.all.keys.count { "/next/" in it && it.endsWith("/fcm_keys") })
    }

    private fun fresh(prepare: () -> Unit = {}) {
        phone = Phone()
        server = emptyMap()
        prepare()
    }

    @Test fun duringAPairing() {
        for (prepare in listOf<() -> Unit>({}, { register() }, { register("v") }, { register(); register(answered = false) })) {
            fresh(prepare)
            assertTrue(dieEverywhere("answered") { register() } > 5) // so the hooks are in place
            assertEquals("u", phone.store.accounts().single().userId)
            assertEquals(!BuildConfig.HAS_FCM, phone.push().refreshPending(ID)) // the fake address is FCM's
            fresh(prepare)
            dieEverywhere("answer lost") { register(answered = false) }
            fresh(prepare)
            dieEverywhere("never arrived") { register(arrived = false) }
            fresh(prepare)
            dieEverywhere("refused") {
                assertThrows(PairingRefused::class.java) { phone.pair(A, "dev-u") { throw PairingRefused("expired") } }
            }
        }
    }

    @Test fun duringACheck() {
        for (replayed in listOf(false, true)) for (arrived in listOf(true, false)) {
            val name = "replayed $replayed, arrived $arrived"
            fresh { register(); register(arrived = arrived, answered = false) }
            dieEverywhere("paired again, $name") { assertTrue(check(phone, replayed = replayed) is Outcome.Confirmed) }
            assertEquals(replayed || !BuildConfig.HAS_FCM, phone.push().refreshPending(ID))
            fresh { register(arrived = arrived, answered = false); learn(phone, "u") }
            dieEverywhere("first pairing, $name") { check(phone, replayed = replayed) }
            fresh { register(); register("v", arrived = arrived, answered = false); learn(phone, "v") }
            dieEverywhere("another person, $name") { check(phone, "v", replayed) }
            assertEquals(if (arrived) "v" else "u", phone.store.accounts().single().userId)
        }
    }

    /** The case the reconnect depends on: the key is saved as the pairing's, and nothing after it happened. */
    @Test fun aDeathRightAfterAReplayedCheckStillAsksToReconnect() {
        fresh { register(); register(answered = false) }
        val key = server.getValue("u").key
        lateinit var dead: Phone
        phone.pairingPrefs.onCommit = {
            phone.pairingPrefs.onCommit = {}
            dead = phone.died()
        }
        assertTrue(check(phone, replayed = true) is Outcome.Confirmed)
        val restarted = dead.started()
        assertEquals(key, restarted.keystore[restarted.store.accounts().single().keyId])
        assertEquals(emptyList<PendingPairing>(), restarted.store.pending())
        assertTrue(restarted.push().refreshPending(ID))
        assertTrue(restarted.died().started().push().refreshPending(ID))
        // Reconnecting ends it.
        restarted.push().markRegistered(ID, restarted.push().currentCredential(ID)!!)
        assertEquals(!BuildConfig.HAS_FCM, restarted.died().started().push().refreshPending(ID))
    }

    @Test fun whileThePersonRemovesAPendingPairing() {
        fresh { register(); register("v", arrived = false, answered = false) }
        dieEverywhere("removed") {
            phone.store.dropPending(phone.store.pending().map { it.keyId })
            phone.attempt().cleanUp()
        }
        assertEquals("u", phone.store.accounts().single().userId)
        assertFalse(phone.pushPrefs.all.keys.any { "/next/" in it })
    }
}
