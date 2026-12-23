package org.kysecurity.authenticator.pairing

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.URI

/** One registration whose answer may be lost, against scripted answers. */
class PairingRetryTest {
    private class Sent(val url: URI, val body: ByteArray, val headers: Map<String, String>)

    private val sent = mutableListOf<Sent>()
    private var now = 5_000L
    private var pauses = 0
    private val token = QrPairing(serverUrl = "https://id.example.com", pairingToken = "secret-token", userId = "u1")
    private val pin = QrPairing(serverUrl = "https://id.example.com", pinCode = "123456", userId = "u1")

    private val lost: (Sent) -> ServerHttp.Response = { throw SocketTimeoutException("timeout") }
    private fun answers(status: Int, body: String = ""): (Sent) -> ServerHttp.Response = { ServerHttp.Response(status, body) }
    private val refused = answers(400, """{"error":"registration_failed","error_description":"invalid or expired pairing token"}""")

    /** The real server's answer; the retry's has no push token. */
    private fun paired(pairing: QrPairing): (Sent) -> ServerHttp.Response = { request ->
        val body = """{"success":true,"deviceId":"d1","device":{"userId":"u1","canSignOn":true}}""".toByteArray()
        val proof = pairing.pairingToken?.let { PairingProof.replyProof(PairingProof.key(it), "https://id.example.com", request.body, body) }
        ServerHttp.Response(200, body, proof?.let { mapOf(PairingProof.HEADER.lowercase() to listOf(it)) } ?: emptyMap())
    }

    private fun register(pairing: QrPairing, vararg answers: (Sent) -> ServerHttp.Response, takesMs: Long = 0): PairedAccount {
        sent.clear()
        pauses = 0
        val client = PairingClient(
            send = { url, body, headers ->
                val request = Sent(url, body.copyOf(), headers.toMap()).also(sent::add)
                now += takesMs
                answers[sent.size - 1](request)
            },
            elapsedMs = { now },
            pause = { pauses++ },
        )
        return client.register(pairing, "Pixel", "install-1", PushCredential(PushCredential.FCM, "t").withKeys(PushKeys.generate()), "pub-1", listOf("cert"))
    }

    private fun unclear(vararg answers: (Sent) -> ServerHttp.Response, takesMs: Long = 0): Exception =
        assertThrows(Exception::class.java) { register(pin, *answers, takesMs = takesMs) }.also { assertFalse(it.toString(), it is PairingRefused) }

    @Test fun aLostAnswerIsAskedForOnceMoreWithTheSameBytes() {
        for (pairing in listOf(token, pin)) {
            for (first in listOf(lost, answers(502), answers(503, "<html>"), answers(504))) {
                val account = register(pairing, first, paired(pairing))
                assertEquals("d1", account.deviceId)
                assertTrue(account.canSignOn)
                assertEquals(2, sent.size)
                assertEquals(1, pauses)
                assertArrayEquals(sent[0].body, sent[1].body) // code, key, identifier and push keys included
                assertEquals(sent[0].headers, sent[1].headers)
                assertEquals(sent[0].url, sent[1].url)
            }
        }
        val body = JSONObject(String(sent[1].body))
        assertEquals(listOf("pub-1", "install-1", "123456"), listOf("publicKey", "deviceIdentifier", "pinCode").map(body::getString))
        assertTrue(body.has("pushP256dh") && body.has("pushAuth")) // also over FCM
    }

    @Test fun theRetrysProofIsCheckedToo() {
        val other = token.copy(pairingToken = "another-token")
        val thrown = assertThrows(IllegalStateException::class.java) { register(token, lost, paired(other)) }
        assertEquals(REPLY_UNVERIFIED, thrown.message)
        assertFalse(thrown is PairingRefused)
    }

    @Test fun anAnswerIsNeverAskedForAgain() {
        register(pin, paired(pin))
        assertEquals(1, sent.size)
        assertThrows(PairingRefused::class.java) { register(pin, refused) }
        assertEquals(1, sent.size)
        assertThrows(PairingRefused::class.java) { register(pin, answers(400, """{"error":"invalid_request"}""")) }
        assertEquals(1, sent.size)
    }

    @Test fun onlyTheServersOwnRefusalIsOne() {
        val portal = "<html><title>Sign in to the network</title></html>"
        for (answer in listOf(
            answers(400, portal), answers(403, portal), answers(404), answers(408), answers(400, """{"message":"no"}"""),
            answers(400, """{"error":"something_else"}"""), answers(400, """{"error":{"code":"registration_failed"}}"""),
            answers(429, """{"error":"rate_limit_exceeded","error_description":"Too many requests"}"""),
            answers(408, """{"error":"registration_failed"}"""), answers(408, """{"error":"invalid_request"}"""),
            answers(429, """{"error":"registration_failed"}"""), answers(429, """{"error":"invalid_request"}"""),
            answers(302), answers(500, """{"error":"internal_error"}"""), answers(200, portal), answers(200, """{"success":false}"""),
        )) {
            unclear(answer)
            assertEquals(1, sent.size)
        }
    }

    @Test fun anUnclearRetryIsTheLastRequest() {
        for (second in listOf(lost, refused, answers(429, """{"error":"rate_limit_exceeded"}"""), answers(500), answers(503))) {
            unclear(lost, second)
            assertEquals(2, sent.size)
        }
    }

    @Test fun noRetryLaterThan90SecondsAfterTheFirstRequest() {
        assertTrue(unclear(lost, paired(pin), takesMs = 90_001) is IOException)
        assertEquals(1, sent.size)
        unclear(answers(503), paired(pin), takesMs = 90_001)
        assertEquals(1, sent.size)
        register(pin, lost, paired(pin), takesMs = 90_000)
        assertEquals(2, sent.size)
    }

    /** Setting the phone's time moves only the wall clock, which the client must not read. */
    @Test fun theDeadlineUsesOnlyTheMonotonicClock() {
        val source = File("src/main/java/org/kysecurity/authenticator/pairing/PairingClient.kt").readText()
        assertTrue("SystemClock::elapsedRealtime" in source)
        for (wall in listOf("currentTimeMillis", "Instant", "java.util.Date", "Calendar", "uptimeMillis", "nanoTime")) assertFalse(wall, wall in source)
    }

    @Test fun aRequestThatCannotBeBuiltIsNotSent() {
        assertThrows(PairingRefused::class.java) { register(token.copy(registrationUrl = "https://evil.example/register"), paired(token)) }
        assertThrows(PairingRefused::class.java) { register(token.copy(userId = null), paired(token)) }
        assertEquals(0, sent.size)
    }
}
