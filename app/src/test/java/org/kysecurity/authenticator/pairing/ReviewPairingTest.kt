package org.kysecurity.authenticator.pairing

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.authenticator.BuildConfig
import java.net.URI

class ReviewPairingTest {
    private val validCode = "KR-23456-789AB-CDEFG-HJKMN"
    private val prodOrigin = "https://id.krotri.app"
    private val demoOrigin = "https://id.demo.krotri.app"
    private val demoPairUrl = "https://id.demo.krotri.app/review/pair"
    private val futureExpiry = System.currentTimeMillis() / 1_000 + 90

    @Test
    fun reviewCodeNormalizationAccepts100PlusBitsAndCrockfordLookalikes() {
        assertEquals(validCode, ReviewCode.normalize(validCode))
        assertEquals(
            "KR-11011-00000-23456-789AB",
            ReviewCode.normalize("  kr-ilO1l 00000-23456 789ab  "),
        )
        // 125 bits (25 symbols)
        assertEquals(
            "KR-23456-789AB-CDEFG-HJKMN-PQRST",
            ReviewCode.normalize("KR-23456789ABCDEFGHJKMNPQRST"),
        )
    }

    @Test
    fun reviewCodeNormalizationRejectsShortInvalidOrNonPrefixedInputs() {
        // 19 symbols = 95 bits (< 100 bits)
        assertNull(ReviewCode.normalize("KR-23456-789AB-CDEFG-HJKM"))
        // 'U' is not in Crockford base32
        assertNull(ReviewCode.normalize("KR-23456-789AB-CDEFG-HJKMU"))
        // Missing prefix
        assertNull(ReviewCode.normalize("23456-789AB-CDEFG-HJKMN"))
        assertNull(ReviewCode.normalize("123456"))
        assertNull(ReviewCode.normalize(""))
        // Oversized (> 64 symbols)
        assertNull(ReviewCode.normalize("KR-" + "2".repeat(65)))
    }

    @Test
    fun reviewCodeRoutesOnlyToDemoOriginNeverProductionOrUserServer() {
        val route = ManualPairingRouter.route(
            rawServerUrl = "https://evil.example",
            rawCode = "kr-23456 789ab cdefg hjkmn",
            rawUserId = "",
            missingRequiredMessage = "required",
            builtInServerUrl = prodOrigin,
            reviewPairUrl = demoPairUrl,
            reviewOrigin = demoOrigin,
        )
        assertTrue(route is ManualPairingRoute.Review)
        val review = route as ManualPairingRoute.Review
        assertEquals(validCode, review.canonicalCode)
        assertEquals(URI(demoPairUrl), review.endpoint)
        assertEquals(demoOrigin, review.expectedOrigin)
    }

    @Test
    fun malformedReviewCodeFailsClosedLocallyAndNeverLeaksToProduction() {
        val route = ManualPairingRouter.route(
            rawServerUrl = "",
            rawCode = "KR-SHORT",
            rawUserId = "user-1",
            missingRequiredMessage = "required",
            builtInServerUrl = prodOrigin,
            reviewPairUrl = demoPairUrl,
            reviewOrigin = demoOrigin,
        )
        assertTrue(route is ManualPairingRoute.Rejected)
        assertEquals(ManualPairingRouter.INVALID_REVIEW_CODE, (route as ManualPairingRoute.Rejected).message)
    }

    @Test
    fun normalPinAndTokenNeverRouteToDemoOrigin() {
        val pinRoute = ManualPairingRouter.route(
            rawServerUrl = demoOrigin,
            rawCode = "123456",
            rawUserId = "user-1",
            missingRequiredMessage = "required",
            builtInServerUrl = prodOrigin,
            reviewPairUrl = demoPairUrl,
            reviewOrigin = demoOrigin,
        )
        assertTrue(pinRoute is ManualPairingRoute.Normal)
        assertEquals(prodOrigin, (pinRoute as ManualPairingRoute.Normal).pairing.serverUrl)
        assertEquals("123456", pinRoute.pairing.pinCode)

        val tokenRoute = ManualPairingRouter.route(
            rawServerUrl = demoOrigin,
            rawCode = "plain-pairing-token-not-kr",
            rawUserId = "user-1",
            missingRequiredMessage = "required",
            builtInServerUrl = prodOrigin,
            reviewPairUrl = demoPairUrl,
            reviewOrigin = demoOrigin,
        )
        assertTrue(tokenRoute is ManualPairingRoute.Normal)
        assertEquals(prodOrigin, (tokenRoute as ManualPairingRoute.Normal).pairing.serverUrl)
        assertEquals("plain-pairing-token-not-kr", tokenRoute.pairing.pairingToken)

        // Even with no built-in server URL, a normal code targeting the demo origin is refused.
        val blocked = ManualPairingRouter.route(
            rawServerUrl = demoOrigin,
            rawCode = "123456",
            rawUserId = "user-1",
            missingRequiredMessage = "required",
            builtInServerUrl = "",
            reviewPairUrl = demoPairUrl,
            reviewOrigin = demoOrigin,
        )
        assertTrue(blocked is ManualPairingRoute.Rejected)
    }

    @Test
    fun kyFlavorLeavesManualPairingUnchangedAndNeverUsesDemoOrigin() {
        val route = ManualPairingRouter.route(
            rawServerUrl = "https://auth.example.com",
            rawCode = validCode,
            rawUserId = "user-1",
            missingRequiredMessage = "required",
            builtInServerUrl = "",
            reviewPairUrl = "",
            reviewOrigin = "",
        )
        assertTrue(route is ManualPairingRoute.Normal)
        assertEquals("https://auth.example.com", (route as ManualPairingRoute.Normal).pairing.serverUrl)
    }

    @Test
    fun currentFlavorBuildConfigRoutingMatchesContract() {
        val route = ManualPairingRouter.route(
            rawServerUrl = "https://auth.example.com",
            rawCode = validCode,
            rawUserId = null,
            missingRequiredMessage = "required",
        )
        if (BuildConfig.BRAND_PROFILE == "krotri") {
            assertTrue(route is ManualPairingRoute.Review)
            assertEquals(URI(demoPairUrl), (route as ManualPairingRoute.Review).endpoint)
        } else {
            assertTrue(route is ManualPairingRoute.Normal)
            assertEquals("https://auth.example.com", (route as ManualPairingRoute.Normal).pairing.serverUrl)
        }
    }

    @Test
    fun exchangeSendsCodeOnlyToDemoEndpointAndValidatesPayload() {
        val sentUrls = mutableListOf<URI>()
        var sentBody = ""
        val client = ReviewPairingClient { url, method, contentType, body, _ ->
            sentUrls += url
            assertEquals("POST", method)
            assertEquals("application/json", contentType)
            sentBody = String(body, Charsets.UTF_8)
            ServerHttp.Response(200, validReviewResponse(demoOrigin, demoOrigin, null))
        }

        val route = ManualPairingRoute.Review(validCode, URI(demoPairUrl), demoOrigin)
        val pairing = client.exchange(route)

        assertEquals(listOf(URI(demoPairUrl)), sentUrls)
        val reqJson = JSONObject(sentBody)
        assertEquals(validCode, reqJson.getString("code"))
        assertEquals("kyauth", reqJson.getString("app"))

        assertEquals(demoOrigin, pairing.serverUrl)
        assertEquals("tok-demo-123", pairing.pairingToken)
        assertEquals("uid-tester01", pairing.userId)
        assertEquals("tester01", pairing.username)
    }

    @Test
    fun exchangeRefusesPayloadNamingAnotherOrigin() {
        val client = ReviewPairingClient { _, _, _, _, _ -> error("should not send") }
        val badCases = listOf(
            // Top-level origin wrong
            validReviewResponse("https://id.krotri.app", demoOrigin, null),
            validReviewResponse("https://evil.example", demoOrigin, null),
            validReviewResponse("http://id.demo.krotri.app", demoOrigin, null),
            validReviewResponse("https://id.demo.krotri.app:8443", demoOrigin, null),
            validReviewResponse("https://id.demo.krotri.app/extra", demoOrigin, null),
            // Payload serverUrl wrong
            validReviewResponse(demoOrigin, "https://id.krotri.app", null),
            validReviewResponse(demoOrigin, "https://evil.example", null),
            validReviewResponse(demoOrigin, "http://id.demo.krotri.app", null),
            validReviewResponse(demoOrigin, "https://id.demo.krotri.app:8443", null),
            validReviewResponse(demoOrigin, "https://id.demo.krotri.app/extra", null),
            // Payload registrationUrl on another origin
            validReviewResponse(demoOrigin, demoOrigin, "https://id.krotri.app/api/notifications/native/register"),
            validReviewResponse(demoOrigin, demoOrigin, "https://evil.example/register"),
            validReviewResponse(demoOrigin, demoOrigin, "http://id.demo.krotri.app/api/notifications/native/register"),
        )
        for ((index, body) in badCases.withIndex()) {
            val failed = runCatching { client.parseAndVerify(body, demoOrigin) }.isFailure
            assertTrue("bad case #$index must be refused: $body", failed)
        }
    }

    @Test
    fun exchangeRefusesNonOkResponseWithoutEchoingCode() {
        val client = ReviewPairingClient { _, _, _, _, _ ->
            ServerHttp.Response(404, """{"error":"not_found"}""")
        }
        val err = runCatching {
            client.exchange(ManualPairingRoute.Review(validCode, URI(demoPairUrl), demoOrigin))
        }.exceptionOrNull()
        assertTrue(err is IllegalStateException)
        assertFalse(err!!.message.orEmpty().contains(validCode))
    }

    @Test
    fun exchangeRefusesEndpointOnDifferentOriginBeforeSending() {
        var called = false
        val client = ReviewPairingClient { _, _, _, _, _ ->
            called = true
            ServerHttp.Response(200, validReviewResponse(demoOrigin, demoOrigin, null))
        }
        val err = runCatching {
            client.exchange(ManualPairingRoute.Review(validCode, URI("https://id.krotri.app/review/pair"), demoOrigin))
        }.exceptionOrNull()
        assertTrue(err is IllegalArgumentException)
        assertFalse("review code must never be sent to another origin", called)
    }

    private fun validReviewResponse(topOrigin: String, payloadServerUrl: String, registrationUrl: String?): String {
        val inner = JSONObject()
            .put("type", "kyidentity_device_pairing")
            .put("serverUrl", payloadServerUrl)
            .put("pairingToken", "tok-demo-123")
            .put("userId", "uid-tester01")
            .put("username", "tester01")
            .put("expiresAt", futureExpiry)
        if (registrationUrl != null) inner.put("registrationUrl", registrationUrl)
        return JSONObject()
            .put("app", "kyauth")
            .put("origin", topOrigin)
            .put("payload", inner.toString())
            .toString()
    }
}
