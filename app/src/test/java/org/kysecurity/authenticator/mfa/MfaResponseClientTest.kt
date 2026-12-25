package org.kysecurity.authenticator.mfa

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MfaResponseClientTest {
    private val client = MfaResponseClient()

    @Test
    fun parseResponse_acceptsKyIdentitySuccessField() {
        val result = client.parseResponse(200, JSONObject("""{"success":true}"""), "ch-1")

        assertTrue((result as MfaResponseResult.Success).approved)
    }

    @Test
    fun parseResponse_acceptsKyIdentityDeniedFieldAsHandledResponse() {
        val result = client.parseResponse(200, JSONObject("""{"success":false}"""), "ch-1")

        assertEquals(false, (result as MfaResponseResult.Success).approved)
    }

    @Test
    fun parseResponse_keepsServerErrorMessage() {
        val result = client.parseResponse(
            400,
            JSONObject("""{"error_description":"Challenge could not be answered"}"""),
            "ch-1",
        )

        assertEquals("Challenge could not be answered", (result as MfaResponseResult.Error).message)
    }

    @Test
    fun parseResponse_treatsA2xxWithoutADecisionAsAProtocolError() {
        val result = client.parseResponse(200, JSONObject("{}"), "ch-1")

        assertEquals("Server did not report a decision", (result as MfaResponseResult.Error).message)
    }

    @Test
    fun parseResponse_rejectsAnAnswerForADifferentChallenge() {
        val result = client.parseResponse(
            200,
            JSONObject("""{"challengeId":"ch-other","approved":true}"""),
            "ch-1",
        )

        assertEquals("Server answered a different challenge", (result as MfaResponseResult.Error).message)
    }

    @Test
    fun parseResponse_acceptsAMatchingChallengeId() {
        val result = client.parseResponse(
            200,
            JSONObject("""{"challengeId":"ch-1","approved":true,"deviceId":"dev-9"}"""),
            "ch-1",
        )

        assertEquals("dev-9", (result as MfaResponseResult.Success).deviceId)
        assertTrue(result.approved)
    }

    // KyIdentity's one answer for a request that is gone, expired, withdrawn or answered already.
    @Test
    fun parseResponse_knowsARequestThatEnded() {
        val body = JSONObject("""{"error":"challenge_error","error_description":"Challenge could not be answered"}""")
        assertEquals(MfaResponseResult.Ended, client.parseResponse(400, body, "ch-1"))
        for ((status, other) in listOf(502 to body, 400 to JSONObject("""{"error":"invalid_request"}"""), 400 to JSONObject("{}"))) {
            assertTrue("$status $other", client.parseResponse(status, other, "ch-1") is MfaResponseResult.Error)
        }
    }
}
