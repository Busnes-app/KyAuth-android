package org.kysecurity.authenticator.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.authenticator.BuildConfig
import org.kysecurity.authenticator.R
import org.kysecurity.authenticator.mfa.IncomingPush
import org.kysecurity.authenticator.mfa.PushVectors
import org.kysecurity.authenticator.pairing.PairingCheck.Outcome
import org.w3c.dom.Element
import java.io.File
import java.io.IOException
import javax.xml.parsers.DocumentBuilderFactory

/** Settling pairings whose answers were lost, against a server that knows one key for each device. */
class PairingCheckTest {
    private companion object {
        const val A = "https://a.example"
        const val B = "https://b.example"
        const val ID = PairedAccount.LEGACY_ID
    }

    private var phone = Phone()
    /** Device ID to the public key the server holds for it. */
    private val server = mutableMapOf<String, String>()
    private val asked = mutableListOf<String>()

    /** Pairs, and both answers get lost; [arrived]: the server took the request. Returns the new public key. */
    private fun unclear(arrived: String? = null, url: String = A, userId: String = "u"): String {
        lateinit var key: String
        assertThrows(PairingUnclear::class.java) {
            phone.pair(url, "unused", userId) {
                key = it.publicKeyBase64
                if (arrived != null) server[arrived] = key
                throw IOException("timeout")
            }
        }
        return key
    }

    private fun paired(url: String = A, deviceId: String = "dev-a", userId: String = "u"): PairedAccount =
        phone.pair(url, deviceId, userId) { server[deviceId] = it.publicKeyBase64 }

    private fun restart() { phone = phone.died().started() }

    /** The server's answer to [question]'s key. */
    private fun answer(question: PairingCheck.Question): KeyAnswer {
        val key = phone.keystore.getValue(question.account.keyId)
        asked += key
        assertNotNull(question.credential?.p256dh) // never unsealed
        return if (server[question.account.deviceId] == key) KeyAnswer.HELD else KeyAnswer.NOT_HELD
    }

    private fun check(
        deviceId: String? = "dev-a", first: String? = null, agreed: List<OtherPerson>? = null, answer: (PairingCheck.Question) -> KeyAnswer = ::answer,
    ): Outcome {
        lateinit var outcome: Outcome
        val questions = phone.check().questions(ID, deviceId, first)
        phone.check().run(questions, { question, done -> done(answer(question)) }, agreed ?: phone.check().replaced(questions)) { outcome = it }
        return outcome
    }

    private fun stored(): List<Any?> = listOf(phone.pairingPrefs.all.toString(), phone.pushPrefs.all.toString(), phone.keystore.toMap())

    private fun assertOneKey(key: String) {
        val account = phone.store.accounts().single()
        assertEquals(key, phone.keystore[account.keyId])
        assertEquals(1, phone.keystore.size)
        assertEquals(emptyList<PendingPairing>(), phone.store.pending())
        assertTrue(phone.pushPrefs.all.keys.none { "/next/" in it })
        assertEquals(emptyList<PairingCheck.Question>(), phone.check().questions(ID, account.deviceId))
    }

    @Test fun bothAnswersLostAndTheServerHoldsTheNewKey() {
        paired()
        val key = unclear(arrived = "dev-a")
        val offered = phone.push().pendingFcmKeys(ID, phone.store.pending().single().keyId)!!.p256dh
        restart()
        val account = (check() as Outcome.Confirmed).account
        assertEquals(listOf(key), asked) // the new key is asked first
        assertOneKey(key)
        assertEquals(account, phone.store.accounts().single())
        assertEquals("dev-a", account.deviceId)
        assertFalse(account.canSignOn) // only the lost answer said
        assertEquals(offered, phone.push().fcmKeys(ID)!!.p256dh) // so its sealed requests open
        assertEquals(offered, phone.push().registered(ID)!!.p256dh)
        assertEquals(!BuildConfig.HAS_FCM, phone.push().refreshPending(ID)) // the fake address is FCM's
        val before = stored()
        restart()
        assertEquals(before, stored())
    }

    @Test fun theFirstRequestNeverArrivedAndTheServerHoldsTheOldKey() {
        val old = paired()
        val working = phone.working(A)
        unclear()
        restart()
        assertEquals(old, (check() as Outcome.Confirmed).account)
        assertEquals(2, asked.size)
        assertEquals(working, phone.working(A))
        assertOneKey(server.getValue("dev-a"))
    }

    @Test fun anUnclearAnswerDeletesNoKey() {
        paired()
        unclear(arrived = "dev-a")
        unclear()
        val before = stored()
        for ((said, outcome) in listOf(
            KeyAnswer.UNKNOWN to Outcome.Unclear, KeyAnswer.CLOCK_WRONG to Outcome.ClockWrong,
            KeyAnswer.CANCELLED to Outcome.Cancelled, KeyAnswer.KEY_GONE to Outcome.KeyGone,
        )) {
            assertEquals(outcome, check { said })
            var first = true // also after a key was refused
            assertEquals(outcome, check { if (first) KeyAnswer.NOT_HELD.also { first = false } else said })
            restart()
            assertEquals(before, stored())
        }
        val refused = check { KeyAnswer.NOT_HELD } as Outcome.NotPaired
        assertTrue(refused.kept)
        restart()
        assertEquals(before, stored())
        // The next contact still settles it.
        assertTrue(check() is Outcome.Confirmed)
    }

    @Test fun severalUnclearAttemptsAreAskedNewestFirst() {
        paired()
        val second = unclear(arrived = "dev-a")
        val third = unclear()
        assertTrue(check() is Outcome.Confirmed)
        assertEquals(listOf(third, second), asked)
        assertOneKey(second)
    }

    @Test fun theKeyARequestWasSealedToIsAskedFirst() {
        val old = paired()
        unclear()
        assertTrue(check(first = old.keyId) is Outcome.Confirmed)
        assertEquals(listOf(server.getValue("dev-a")), asked)
    }

    @Test fun aReplayedRequestConfirmsTheKeyButNotTheAddress() {
        paired()
        val key = unclear(arrived = "dev-a")
        assertTrue(check { if (answer(it) == KeyAnswer.HELD) KeyAnswer.REPLAYED else KeyAnswer.NOT_HELD } is Outcome.Confirmed)
        assertOneKey(key)
        assertTrue(phone.push().refreshPending(ID))
    }

    @Test fun aConfirmedPairingThatCannotBeSavedStaysPending() {
        paired()
        unclear(arrived = "dev-a")
        val before = stored()
        phone.pairingPrefs.failingCommits = 1
        assertEquals(Outcome.Unclear, check())
        assertEquals(before, stored())
    }

    /** Runs a check whose answer [said] comes after [meanwhile]: it must change nothing. */
    private fun assertLateAnswerDropped(said: KeyAnswer, deviceId: String = "dev-a", meanwhile: () -> Unit) {
        lateinit var after: List<Any?>
        assertEquals(said.name, Outcome.Unclear, check(deviceId) { said.also { meanwhile(); after = stored() } })
        assertEquals(said.name, after, stored())
    }

    @Test fun aLateAnswerNeverBringsBackARemovedPairing() {
        for (said in listOf(KeyAnswer.HELD, KeyAnswer.REPLAYED, KeyAnswer.NOT_HELD)) {
            phone = Phone()
            paired()
            unclear(arrived = "dev-a")
            assertLateAnswerDropped(said) { phone.store.remove(ID) }
            assertEquals(emptyList<PairedAccount>(), phone.store.accounts())
            assertEquals(emptyList<PendingPairing>(), phone.store.pending())
        }
    }

    @Test fun aLateAnswerNeverTouchesAPairingBegunMeanwhile() {
        for (said in listOf(KeyAnswer.HELD, KeyAnswer.REPLAYED, KeyAnswer.NOT_HELD)) {
            // Unclear too, on the same server.
            phone = Phone()
            paired()
            unclear(arrived = "dev-a")
            lateinit var key: String
            assertLateAnswerDropped(said) { key = unclear(arrived = "dev-a") }
            assertTrue(key in phone.keystore.values)
            assertTrue(check() is Outcome.Confirmed) // asked afresh
            assertOneKey(key)
            // Answered, on the same server.
            unclear()
            assertLateAnswerDropped(said) { paired() }
            assertOneKey(server.getValue("dev-a"))
            // A first pairing, whose refusal would delete it.
            phone = Phone()
            unclear(userId = "user-1")
            usePinnedPushKeys()
            receive(sealed)
            assertLateAnswerDropped(said, "dev-1") { unclear(userId = "user-1") }
            assertEquals(2, phone.keystore.size)
        }
    }

    @Test fun aRegistrationThatBeginsDuringThePromptGoesOnUntouched() {
        for (said in listOf(KeyAnswer.HELD, KeyAnswer.REPLAYED, KeyAnswer.NOT_HELD)) for (beforeItIsSent in listOf(true, false)) {
            phone = Phone()
            paired()
            unclear(arrived = "dev-a")
            lateinit var answer: (KeyAnswer) -> Unit
            var outcome: Outcome? = null
            val check = phone.check()
            check.run(check.questions(ID, "dev-a"), { _, done -> answer = done }) { outcome = it } // the prompt is open
            assertTrue(check.undisturbed())
            fun promptEnds() {
                assertFalse(check.undisturbed())
                val before = stored()
                answer(said)
                assertEquals(Outcome.Unclear, outcome)
                assertEquals(before, stored())
            }
            phone.onGenerated = { if (beforeItIsSent) promptEnds() }
            phone.pair(A, "dev-a") {
                server["dev-a"] = it.publicKeyBase64
                if (!beforeItIsSent) promptEnds()
            }
            assertNotNull(outcome)
            assertOneKey(server.getValue("dev-a"))
        }
    }

    /** Only KyIdentity's own answer form decides: a proxy's or portal's page with the same status deletes nothing. */
    @Test fun anAnswerThatIsNotTheServersDeletesNothing() {
        val bodies = listOf("", "<html>Sign in to the network</html>", "{}", "[]", "null", """{"error":"unknown"}""", """{"error":null}""",
            """{"message":"device_authentication_failed"}""", """{"error":["replayed_request"]}""")
        for (first in listOf(false, true)) {
            phone = Phone()
            if (!first) paired(deviceId = "dev-1", userId = "user-1")
            unclear(userId = "user-1")
            if (first) { usePinnedPushKeys(); receive(sealed) }
            val before = stored()
            for (status in listOf(200, 400, 401, 403, 404, 409, 410, 422, 429, 500)) for (body in bodies) {
                val said = KeyAnswer.of(ServerHttp.Response(status, body))
                assertEquals("$status $body", Outcome.Unclear, check("dev-1") { said })
                assertEquals("$status $body", before, stored())
            }
        }
    }

    // ---- First pairing: the server's sealed message (device dev-1, user user-1) names the device ID.

    private val sealed = mapOf("type" to "mfa_challenge", "kyauth" to PushVectors.SERVER_SEALED)
    private val fields = mapOf("deviceId" to "dev-1", "deviceUserId" to "user-1", "challengeId" to "ch-1", "purpose" to "login")

    /** The push keys the server of KyIdentity's pinned message sealed to, as this phone's newest attempt. */
    private fun usePinnedPushKeys() = phone.store.pending().first().let {
        phone.pushPrefs.edit().putString("${it.id}/next/${it.keyId}/fcm_keys", PushVectors.keys.encode()).commit()
    }

    /** What the FCM service does with [data], as far as learning goes. */
    private fun receive(data: Map<String, String>): PairedAccount? {
        val push = phone.push()
        val (pending, fields) = IncomingPush.pendingFcmRoute(data, phone.store.pending()) { push.pendingFcmKeys(it.id, it.keyId) } ?: return null
        return IncomingPush.pendingDevice(fields, listOf(pending))?.also { phone.store.learnDeviceId(it.id, it.userId!!, it.deviceId) }
    }

    @Test fun aSealedRequestCompletesAFirstPairing() {
        val key = unclear(arrived = "dev-1", userId = "user-1")
        usePinnedPushKeys()
        restart()
        assertEquals(key, phone.keystore[phone.store.pending().single().keyId])
        assertEquals(emptyList<PairingCheck.Question>(), phone.check().questions(ID, null)) // nothing to ask with yet
        assertEquals("dev-1", receive(sealed)!!.deviceId)
        restart()
        val account = (check("dev-1") as Outcome.Confirmed).account
        assertOneKey(key)
        assertEquals("user-1" to "dev-1", account.userId to account.deviceId)
        // The same request is now one for the stored pairing.
        val opened = IncomingPush.fcmRoute(sealed, phone.store.accounts(), phone.push()::fcmKeys) { false }!!
        assertEquals("ch-1", IncomingPush.challenge(opened.second, account, 1_791_331_140_000L)!!.challengeId)
    }

    @Test fun onlyAMessageSealedToThePendingKeysForItsUserNamesTheDevice() {
        unclear(arrived = "dev-1", userId = "user-1")
        val before = stored()
        assertNull(receive(fields)) // not sealed
        assertNull(receive(sealed)) // sealed to other keys
        assertEquals(before, stored())
        phone = Phone()
        unclear(arrived = "dev-1", userId = "user-2")
        usePinnedPushKeys()
        val other = stored()
        assertNull(receive(sealed)) // for another user
        assertEquals(other, stored())
        val pending = phone.store.pending()
        assertNull(IncomingPush.pendingDevice(fields - "deviceId" + ("deviceUserId" to "user-2"), pending))
        assertNull(IncomingPush.pendingDevice(fields - "deviceUserId", pending))
    }

    @Test fun aRefusalUnderTheLearnedDeviceIdRemovesAFirstPairing() {
        unclear(arrived = "dev-1", userId = "user-1")
        usePinnedPushKeys()
        receive(sealed)
        for (said in listOf(KeyAnswer.UNKNOWN, KeyAnswer.CLOCK_WRONG, KeyAnswer.CANCELLED, KeyAnswer.KEY_GONE)) {
            check("dev-1") { said }
            restart()
            assertEquals(1, phone.store.pending().size)
        }
        server.clear()
        assertFalse((check("dev-1") as Outcome.NotPaired).kept)
        assertEquals(emptyList<PendingPairing>(), phone.store.pending())
        assertEquals(emptyMap<String, String>(), phone.keystore)
    }

    @Test fun aNewCodesAnswerOrThePersonRemovesAFirstPairing() {
        unclear(userId = "user-1")
        val key = phone.pair(A, "dev-1", "user-1").let { phone.keystore.getValue(it.keyId) }
        assertOneKey(key)
        phone = Phone()
        unclear(userId = "user-1")
        phone.store.dropPending(phone.store.pending().map { it.keyId })
        phone.started()
        assertEquals(emptyMap<String, String>(), phone.keystore)
    }

    // ---- Another account on the same server is another device there.

    @Test fun anotherAccountsPendingPairingNeverAsksUnderTheOldDevice() {
        val old = paired(userId = "user-0")
        val working = phone.working(A)
        val key = unclear(arrived = "dev-1", userId = "user-1")
        usePinnedPushKeys()
        assertNull(phone.store.pending().single().deviceId)
        assertEquals(emptyList<PairingCheck.Question>(), phone.check().questions(ID, "dev-a")) // the old pairing just works
        receive(sealed)
        assertEquals(working, phone.working(A))
        assertEquals(emptyList<PairingCheck.Question>(), phone.check().questions(ID, "dev-a"))
        val account = (check("dev-1") as Outcome.Confirmed).account
        assertEquals("user-1", account.userId)
        assertFalse(old.keyId in phone.keystore)
        assertOneKey(key)
    }

    @Test fun aLateConfirmationReplacesAnotherPersonOnlyIfAgreed() {
        paired(userId = "user-0")
        val key = unclear(arrived = "dev-1", userId = "user-1")
        usePinnedPushKeys()
        receive(sealed)
        val questions = phone.check().questions(ID, "dev-1")
        assertEquals(listOf(OtherPerson("user-0", null)), phone.check().replaced(questions))
        val before = stored()
        for (agreed in listOf(emptyList(), listOf(OtherPerson("user-2", null)))) {
            assertEquals(Outcome.Cancelled, check("dev-1", agreed = agreed) { error("asked") })
            assertEquals(before, stored())
        }
        assertTrue(check("dev-1") is Outcome.Confirmed)
        assertOneKey(key)
        // The same person is never asked.
        unclear(arrived = "dev-1", userId = "user-1")
        assertEquals(emptyList<OtherPerson>(), phone.check().replaced(phone.check().questions(ID, "dev-1")))
        assertTrue(check("dev-1", agreed = emptyList()) is Outcome.Confirmed)
    }

    @Test fun anotherAccountsPendingPairingGoesWithoutTheOldOne() {
        paired(userId = "user-0")
        val working = phone.working(A)
        unclear(userId = "user-1")
        usePinnedPushKeys()
        receive(sealed)
        assertFalse((check("dev-1") as Outcome.NotPaired).kept)
        assertEquals(working, phone.working(A))
        assertOneKey(server.getValue("dev-a"))
        // And the other way round: unpairing the old account keeps the pending one.
        val key = unclear(arrived = "dev-1", userId = "user-1")
        phone.store.remove(ID)
        phone.started()
        assertEquals(listOf(key), phone.keystore.values.toList())
        assertEquals(key, phone.keystore[phone.store.pending().single().keyId])
    }

    @Test fun aServerThatRemovedTheDeviceNamesANewOne() {
        paired(userId = "user-1", deviceId = "dev-old")
        server.clear()
        val key = unclear(arrived = "dev-1", userId = "user-1")
        usePinnedPushKeys()
        assertTrue((check("dev-old") as Outcome.NotPaired).kept)
        receive(sealed)
        assertTrue(check("dev-1") is Outcome.Confirmed)
        assertOneKey(key)
    }

    /** A string as in the resources, by its ID in [R.string]. */
    private fun text(id: Int): String {
        val name = R.string::class.java.fields.single { it.type == Int::class.javaPrimitiveType && it.getInt(null) == id }.name
        val nodes = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File("src/main/res/values/strings.xml")).getElementsByTagName("string")
        return (0 until nodes.length).map { nodes.item(it) as Element }.single { it.getAttribute("name") == name }.textContent
    }

    /** The ends of a check that leave open which key the server holds. */
    private val unsettled = mapOf(
        KeyAnswer.UNKNOWN to R.string.check_unclear, KeyAnswer.CLOCK_WRONG to R.string.check_clock_wrong, KeyAnswer.KEY_GONE to R.string.check_key_gone,
    )

    @Test fun anOldAndAPendingPairingAreToldApartByWhatTheServerSaid() {
        paired()
        unclear()
        for ((said, message) in unsettled) {
            var first = true
            for (outcome in listOf(check { said }, check { if (first) KeyAnswer.NOT_HELD.also { first = false } else said })) {
                assertEquals("$said", "Not confirmed yet" to message, outcome.notice())
                // The old one may still work: nobody may read that the server refused it.
                assertEquals("$said", R.string.unpair_unclear, outcome.unpairQuestion())
            }
        }
        val refused = check { KeyAnswer.NOT_HELD }
        assertEquals("Not confirmed yet" to R.string.check_not_paired_kept, refused.notice())
        assertEquals(R.string.unpair_refused, refused.unpairQuestion())
        assertNull(check { KeyAnswer.CANCELLED }.notice())
        assertNull(check { KeyAnswer.HELD }.notice())

        assertTrue("confirmed neither" in text(R.string.unpair_refused))
        assertFalse("neither" in text(R.string.unpair_unclear))
        assertTrue("The old or the new one may still work" in text(R.string.unpair_unclear))
        for (id in listOf(R.string.unpair_refused, R.string.unpair_unclear)) assertTrue("unpairing removes both" in text(id))
    }

    @Test fun oneUnconfirmedPairingIsNeverToldAsTwo() {
        unclear(userId = "user-1")
        usePinnedPushKeys()
        receive(sealed)
        for ((said, message) in unsettled) assertEquals("$said", "Not confirmed yet" to message, check("dev-1") { said }.notice())
        assertEquals("Not paired" to R.string.check_not_paired, check("dev-1") { KeyAnswer.NOT_HELD }.notice())
        for (id in unsettled.values + R.string.check_not_paired) {
            assertFalse(text(id), Regex("""\b(both|neither|old|new pairing|new one|one of)\b""").containsMatchIn(text(id)))
        }
    }

    @Test fun oneStoredPairingIsNeverAskedAbout() {
        paired()
        assertEquals(emptyList<PairingCheck.Question>(), phone.check().questions(ID, "dev-a"))
        // Another account's pending pairing does not change that, and its refusal says that the stored one stays.
        unclear(userId = "user-1")
        usePinnedPushKeys()
        receive(sealed)
        assertEquals(emptyList<PairingCheck.Question>(), phone.check().questions(ID, "dev-a"))
        assertEquals("New pairing removed" to R.string.check_not_paired_other, check("dev-1") { KeyAnswer.NOT_HELD }.notice())
        assertTrue("existing pairing was kept" in text(R.string.check_not_paired_other))
    }

    @Test fun aCheckLeavesOtherServersAlone() {
        paired(B, "dev-b") // takes the id "default"
        val working = phone.working(B)
        paired()
        val id = phone.store.idFor(A)
        unclear(arrived = "dev-a")
        lateinit var outcome: Outcome
        phone.check().run(phone.check().questions(id, "dev-a"), { question, done -> done(answer(question)) }) { outcome = it }
        assertTrue(outcome is Outcome.Confirmed)
        assertEquals(working, phone.working(B))
        assertEquals(2, phone.keystore.size)
    }

    @Test fun onlyTheServersOwnAnswersCount() {
        fun of(status: Int, body: String = "") = KeyAnswer.of(ServerHttp.Response(status, body))
        assertEquals(KeyAnswer.HELD, of(204))
        assertEquals(KeyAnswer.REPLAYED, of(409, """{"error":"replayed_request"}"""))
        assertEquals(KeyAnswer.NOT_HELD, of(401, """{"error":"device_authentication_failed"}"""))
        assertEquals(KeyAnswer.CLOCK_WRONG, of(400, """{"error":"stale_request","error_description":"x"}"""))
        for (other in listOf(
            of(200, "<html>"), of(200), of(302), of(400, """{"error":"invalid_request"}"""), of(401), of(401, "<html>"),
            of(401, """{"error":"unauthorized"}"""), of(403, """{"error":"device_authentication_failed"}"""), of(409),
            of(429, """{"error":"rate_limit_exceeded"}"""), of(500, """{"error":"internal_error"}"""), of(503),
        )) assertEquals(KeyAnswer.UNKNOWN, other)
    }
}
