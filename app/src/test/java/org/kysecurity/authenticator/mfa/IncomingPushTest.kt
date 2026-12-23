package org.kysecurity.authenticator.mfa

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PendingPairing

class IncomingPushTest {
    private val account = PairedAccount("https://id.example.com", "d-456", "Pixel", "alice", "u-123")
    private val now = 1_000_000L
    private val valid = mapOf(
        "type" to "mfa_challenge",
        "title" to "Sign-in request",
        "body" to "Approve?",
        "challengeId" to "ch-1",
        "deviceId" to "d-456",
        "deviceUserId" to "u-123",
        "purpose" to "login",
        "expiresAtEpochMs" to (now + 60_000).toString(),
        "devicePlatform" to "android",
    )

    // Every transport must reach the same parser: FCM hands a map, UnifiedPush a JSON body.
    private val transports: List<(Map<String, String>) -> Map<String, String>?> = listOf(
        { it },
        { IncomingPush.jsonData(JSONObject(it).toString().toByteArray()) },
    )

    private fun accepted(data: Map<String, String>) = transports.map { decode ->
        decode(data)?.let { IncomingPush.challenge(it, account, now) }
    }

    @Test
    fun acceptsValidChallengeOnEveryTransport() {
        accepted(valid).forEach { assertEquals("ch-1", it?.challengeId) }
    }

    @Test
    fun refusesOtherDeviceUserOrExpiredOnEveryTransport() {
        listOf(
            valid + ("deviceId" to "d-other"),
            valid + ("deviceUserId" to "u-other"),
            valid + ("expiresAtEpochMs" to (now - 1).toString()),
        ).forEach { data -> accepted(data).forEach { assertNull(it) } }
    }

    @Test
    fun refusesUnifiedPushBodyThatIsNotAFlatStringObject() {
        assertNull(IncomingPush.jsonData("""{"challengeId":1}""".toByteArray()))
        assertNull(IncomingPush.jsonData("""{"a":{"b":"c"}}""".toByteArray()))
        assertNull(IncomingPush.jsonData("not json".toByteArray()))
    }

    // ---- Which pairing may answer a stored request.

    private val pending = PendingPairing(account.id, "k2", account.serverUrl, "u-789", null, "Pixel", deviceId = "d-789")
    private fun request(deviceId: String, pairingId: String = account.id) = MfaChallenge(
        "ch-1", decoyDigits = emptyList(), serverUrl = account.serverUrl, purpose = "login", expiresAtEpochMs = now, pairingId = pairingId, deviceId = deviceId,
    )

    @Test
    fun aRequestIsAnsweredOnlyByTheDeviceItNames() {
        assertEquals(account, IncomingPush.answering(request("d-456"), listOf(account), listOf(pending)))
        assertEquals(pending.paired(), IncomingPush.answering(request("d-789"), listOf(account), listOf(pending)))
        assertNull(IncomingPush.answering(request("d-789"), listOf(account), emptyList())) // its pending pairing was removed
        assertNull(IncomingPush.answering(request("d-789"), listOf(account), listOf(pending.copy(deviceId = null))))
        assertNull(IncomingPush.answering(request("d-456"), emptyList(), listOf(pending)))
        assertNull(IncomingPush.answering(request("d-456", "p2"), listOf(account), listOf(pending)))
        assertNull(IncomingPush.answering(request("d-789", "p2"), listOf(account), listOf(pending)))
    }

    @Test
    fun aRequestAnOlderVersionStoredGoesOnlyToItsStoredPairing() {
        val other = account.copy(id = "p2", deviceId = "d-2")
        assertEquals(account, IncomingPush.answering(request(""), listOf(other, account), listOf(pending)))
        assertNull(IncomingPush.answering(request(""), listOf(other), listOf(pending)))
        assertNull(IncomingPush.answering(request(""), emptyList(), listOf(pending)))
    }
}
