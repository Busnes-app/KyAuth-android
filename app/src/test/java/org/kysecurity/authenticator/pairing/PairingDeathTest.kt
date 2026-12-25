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
 * lets the person settle what is still pending. Then again with each write failing in turn, alone and
 * with every later one, as on a full disk, and a stop at every point of that. Each time the phone must end up with exactly the key
 * its server holds, and must ask to reconnect unless the server has the address the phone thinks.
 */
class PairingDeathTest {
    private companion object {
        const val A = "https://a.example"
        const val ID = PairedAccount.LEGACY_ID
        val ELSEWHERE = PushCredential(PushCredential.FCM, "another-address")
    }

    /** What the server has for a user's device here. */
    private data class Device(val id: String, val key: String, val address: PushCredential, val identifier: String)

    private var phone = Phone()
    /** User to device. */
    private var server = mapOf<String, Device>()

    /** The app may stop here; [dieEverywhere] says what then. */
    private var mayDie: () -> Unit = {}

    private fun offered() = phone.store.pending().first().let { phone.push().pendingCredential(it.id, it.keyId)!! }

    /** [arrived]: the server took the request; [answered]: the phone heard so. */
    private fun register(userId: String = "u", arrived: Boolean = true, answered: Boolean = arrived) {
        val attempt = {
            val identifier = phone.store.deviceIdentifier(A)
            phone.pair(A, "dev-$userId", userId) {
                if (arrived) server = server + (userId to Device("dev-$userId", it.publicKeyBase64, offered(), identifier))
                mayDie() // the server has taken the key, or not, and the phone knows nothing
                if (!answered) throw IOException("timeout")
            }
        }
        when {
            failing -> runCatching(attempt)
            answered -> attempt()
            else -> assertThrows(PairingUnclear::class.java) { attempt() }
        }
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

    /** A write fails in this run, so [act]s may end in any way. */
    private var failing = false

    /**
     * Runs [act] after [prepare] and goes on from every state it could have been stopped in, the
     * finished one included: first with every write reaching the file, then with failing ones.
     * Ends as after the first run.
     */
    private fun dieEverywhere(name: String, prepare: () -> Unit, act: () -> Unit): Int {
        val writes = run("$name, all written", prepare, { true }, act)
        val (finished, known) = phone to server
        failing = true
        for (bad in 1..writes) {
            run("$name, write $bad fails", prepare, { it != bad }, act)
            run("$name, writes from $bad on fail", prepare, { it < bad }, act)
        }
        failing = false
        phone = finished
        server = known
        return writes
    }

    /** Returns how many writes there were; [reachesFile] says which of them are saved. */
    private fun run(name: String, prepare: () -> Unit, reachesFile: (Int) -> Boolean, act: () -> Unit): Int {
        fresh(prepare)
        var writes = 0
        for (prefs in listOf(phone.pairingPrefs, phone.pushPrefs)) prefs.reachesFile = { reachesFile(++writes) }
        val deaths = mutableListOf<Pair<Phone, Map<String, Device>>>()
        val now: () -> Unit = { deaths += phone.died() to server }
        now()
        mayDie = now
        phone.pairingPrefs.onCommit = now
        phone.pushPrefs.onCommit = now
        phone.onGenerated = now
        phone.onDelete = { now(); true }
        if (failing) runCatching(act) else act()
        now()
        val made = writes
        val end = server
        mayDie = {}
        for (prefs in listOf(phone.pairingPrefs, phone.pushPrefs)) {
            prefs.reachesFile = { true }
            prefs.onCommit = {}
        }
        phone.onGenerated = {}
        phone.onDelete = { true }
        deaths.forEachIndexed { step, (dead, known) ->
            val again = dead.died().started().died().started() // before settling changes this one
            server = known
            val where = "$name, step $step of ${deaths.size}"
            assertSettles(where, dead.started())
            server = known
            assertSettles("$where, stopped again", again)
        }
        if (failing) { // or it is never stopped, and writes work again
            server = end
            assertSettles("$name, goes on", phone.started())
        }
        return made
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
            assertEquals("$where: this phone would be listed twice", device.identifier, phone.store.deviceIdentifier(A))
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
            assertTrue(dieEverywhere("answered", prepare) { register() } > 5) // so the hooks are in place
            assertEquals("u", phone.store.accounts().single().userId)
            assertEquals(!BuildConfig.HAS_FCM, phone.push().refreshPending(ID)) // the fake address is FCM's
            dieEverywhere("answer lost", prepare) { register(answered = false) }
            dieEverywhere("never arrived", prepare) { register(arrived = false) }
            dieEverywhere("refused", prepare) {
                val attempt = { phone.pair(A, "dev-u") { throw PairingRefused("expired") } }
                if (failing) attempt() else assertThrows(PairingRefused::class.java) { attempt() }
            }
        }
    }

    @Test fun duringACheck() {
        for (replayed in listOf(false, true)) for (arrived in listOf(true, false)) {
            val name = "replayed $replayed, arrived $arrived"
            dieEverywhere("paired again, $name", { register(); register(arrived = arrived, answered = false) }) {
                val outcome = check(phone, replayed = replayed)
                assertTrue(failing || outcome is Outcome.Confirmed)
            }
            assertEquals(replayed || !BuildConfig.HAS_FCM, phone.push().refreshPending(ID))
            dieEverywhere("first pairing, $name", { register(arrived = arrived, answered = false); learn(phone, "u") }) {
                check(phone, replayed = replayed)
            }
            dieEverywhere("another person, $name", { register(); register("v", arrived = arrived, answered = false); learn(phone, "v") }) {
                check(phone, "v", replayed)
            }
            assertEquals(if (arrived) "v" else "u", phone.store.accounts().single().userId)
        }
    }

    /** The old key is the server's, and "must reconnect" could not be stored: the pending pairing is the only sign left, so it stays. */
    @Test fun aReplayedCheckThatCannotBeStoredDropsNothing() {
        for (arrived in listOf(false, true)) {
            fresh { register(); register(arrived = arrived, answered = false) }
            val pending = phone.store.pending()
            phone.pushPrefs.failingCommits = 1
            assertEquals(Outcome.Unclear, check(phone, replayed = true))
            assertEquals(pending, phone.store.pending())
            val restarted = phone.died().started()
            assertEquals(pending, restarted.store.pending())
            assertTrue(check(restarted) is Outcome.Confirmed)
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

    /** Stopped anywhere, an unpair leaves the whole pairing or nothing of it: never a pairing without its key. */
    @Test fun duringAnUnpair() {
        val writes = unpairing { true }
        assertTrue(writes >= 3) // so the hooks are in place
        for (bad in 1..writes) {
            unpairing { it != bad }
            unpairing { it < bad }
        }
    }

    private fun unpairing(reachesFile: (Int) -> Boolean): Int {
        fresh { register() }
        val whole = phone.working(A)
        var writes = 0
        val deaths = mutableListOf(phone.died())
        val now: () -> Unit = { deaths += phone.died() }
        for (prefs in listOf(phone.pairingPrefs, phone.pushPrefs)) {
            prefs.reachesFile = { reachesFile(++writes) }
            prefs.onCommit = now
        }
        phone.onDelete = { now(); true }
        val done = runCatching { phone.unpair(ID) }.isSuccess
        phone.onDelete = { true }
        assertEquals(done, phone.store.accounts().isEmpty())
        for ((step, dead) in (deaths + phone.died()).withIndex()) {
            val again = dead.started()
            if (again.store.accounts().isNotEmpty()) {
                assertEquals("step $step", whole, again.working(A))
            } else {
                assertTrue("step $step", again.keystore.isEmpty())
                assertTrue("step $step: ${again.pushPrefs.all.keys}", again.push().ids().isEmpty())
            }
        }
        return writes
    }

    @Test fun whileThePersonRemovesAPendingPairing() {
        dieEverywhere("removed", { register(); register("v", arrived = false, answered = false) }) {
            phone.store.dropPending(phone.store.pending().map { it.keyId })
            phone.attempt().cleanUp()
        }
        assertEquals("u", phone.store.accounts().single().userId)
        assertFalse(phone.pushPrefs.all.keys.any { "/next/" in it })
    }

    /** Stopped anywhere, the removal of a first pairing still ends its push registration. A refused one keeps it for the next try. */
    @Test fun whileThePersonRemovesAnUnconfirmedFirstPairing() {
        val endpoint = PushCredential(PushCredential.UNIFIED_PUSH, "https://push.example/1", "p", "a")
        fresh {
            phone.push().endpointChanged(ID, paired = false, endpoint = endpoint)
            assertThrows(PairingRefused::class.java) { phone.pair(A, "dev-u") { throw PairingRefused("expired") } }
            assertEquals(setOf(ID), phone.died().started().push().ids().toSet())
            register(arrived = false, answered = false)
        }
        val deaths = mutableListOf<Phone>()
        for (prefs in listOf(phone.pairingPrefs, phone.pushPrefs)) prefs.onCommit = { deaths += phone.died() }
        phone.store.dropPending(phone.store.pending().map { it.keyId })
        phone.started()
        assertTrue(deaths.size >= 2) // so the hooks are in place
        for ((step, dead) in (deaths + phone).withIndex()) {
            val again = dead.started()
            assertEquals("step $step", emptyList<PendingPairing>(), again.store.pending())
            assertTrue("step $step: ${again.pushPrefs.all.keys}", again.push().ids().isEmpty())
        }
    }
}
