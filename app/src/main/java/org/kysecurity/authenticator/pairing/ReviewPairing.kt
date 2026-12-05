package org.kysecurity.authenticator.pairing

import org.json.JSONObject
import org.kysecurity.authenticator.BuildConfig
import java.net.URI

/**
 * Store-review pairing codes: `KR-` prefix followed by 100+ bits of Crockford base32
 * (at least 20 symbols, 5 bits each). Normalized to canonical `KR-XXXXX-...` groups.
 */
object ReviewCode {
    const val PREFIX = "KR-"
    const val MIN_SYMBOLS = 20 // 100 bits
    const val MAX_SYMBOLS = 64
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /** True when user input begins with the reserved review-code prefix (case-insensitive). */
    fun hasPrefix(raw: String): Boolean = raw.trim().startsWith(PREFIX, ignoreCase = true)

    /**
     * Normalizes a review code (trim, uppercase, Crockford lookalikes `I/L -> 1`, `O -> 0`,
     * hyphens/spaces stripped after `KR-`). Returns canonical `KR-XXXXX-...` or null if invalid
     * or under 100 bits.
     */
    fun normalize(raw: String): String? {
        val trimmed = raw.trim().uppercase()
        if (!trimmed.startsWith(PREFIX)) return null
        val rest = trimmed.substring(PREFIX.length)
            .replace(Regex("[-\\s]"), "")
            .replace('I', '1')
            .replace('L', '1')
            .replace('O', '0')
        if (rest.length !in MIN_SYMBOLS..MAX_SYMBOLS) return null
        if (rest.any { it !in ALPHABET }) return null
        return PREFIX + rest.chunked(5).joinToString("-")
    }
}

sealed class ManualPairingRoute {
    data class Review(
        val canonicalCode: String,
        val endpoint: URI,
        val expectedOrigin: String,
    ) : ManualPairingRoute()

    data class Normal(val pairing: QrPairing) : ManualPairingRoute()

    data class Rejected(val message: String) : ManualPairingRoute()
}

/**
 * Separates review codes from normal pairing codes so that:
 * - A review code is routed ONLY to the compiled-in demo review endpoint, never to production or any
 *   user-supplied server (and a malformed `KR-` code fails closed locally).
 * - A normal pairing token or PIN is NEVER routed to the demo origin.
 */
object ManualPairingRouter {
    internal const val INVALID_REVIEW_CODE = "Invalid pairing code"
    internal const val NORMAL_CODE_FOR_DEMO_REFUSED = "A review code is required for this server"

    fun route(
        rawServerUrl: String,
        rawCode: String,
        rawUserId: String?,
        missingRequiredMessage: String,
        builtInServerUrl: String = BuildConfig.IDENTITY_SERVER,
        reviewPairUrl: String = BuildConfig.REVIEW_PAIR_URL,
        reviewOrigin: String = BuildConfig.REVIEW_ORIGIN,
    ): ManualPairingRoute {
        val code = rawCode.trim()
        val userId = rawUserId?.trim()?.ifBlank { null }

        if (reviewPairUrl.isNotBlank() && ReviewCode.hasPrefix(code)) {
            val canonical = ReviewCode.normalize(code)
                ?: return ManualPairingRoute.Rejected(INVALID_REVIEW_CODE)
            val endpoint = runCatching { URI(reviewPairUrl.trim()) }.getOrNull()
                ?: return ManualPairingRoute.Rejected(INVALID_REVIEW_CODE)
            val expected = runCatching { URI(reviewOrigin.trim()) }.getOrNull()
                ?: return ManualPairingRoute.Rejected(INVALID_REVIEW_CODE)
            if (!endpoint.scheme.equals("https", ignoreCase = true) ||
                endpoint.userInfo != null ||
                endpoint.query != null ||
                endpoint.fragment != null ||
                !PairingEndpoint.sameOrigin(endpoint, expected)
            ) {
                return ManualPairingRoute.Rejected(INVALID_REVIEW_CODE)
            }
            return ManualPairingRoute.Review(
                canonicalCode = canonical,
                endpoint = endpoint,
                expectedOrigin = reviewOrigin.trim().trimEnd('/'),
            )
        }

        val serverUrl = builtInServerUrl.ifEmpty { rawServerUrl.trim() }
        if (serverUrl.isBlank() || code.isBlank()) {
            return ManualPairingRoute.Rejected(missingRequiredMessage)
        }
        if (reviewOrigin.isNotBlank()) {
            val serverUri = runCatching { URI(serverUrl) }.getOrNull()
            val demoUri = runCatching { URI(reviewOrigin.trim()) }.getOrNull()
            if (serverUri != null && demoUri != null && PairingEndpoint.sameOrigin(serverUri, demoUri)) {
                return ManualPairingRoute.Rejected(NORMAL_CODE_FOR_DEMO_REFUSED)
            }
        }

        val pairing = if (code.length == 6 && code.all { it.isDigit() } && userId != null) {
            QrPairing(serverUrl = serverUrl, pinCode = code, userId = userId)
        } else {
            QrPairing(serverUrl = serverUrl, pairingToken = code, userId = userId)
        }
        return ManualPairingRoute.Normal(pairing)
    }
}

/**
 * Exchanges a store-review code at the compiled-in demo `/review/pair` endpoint and validates that
 * the returned pairing payload names the exact same demo origin before handing it to normal pairing.
 */
class ReviewPairingClient(
    private val send: (URI, String, String, ByteArray, Map<String, String>) -> ServerHttp.Response = ServerHttp::send,
) {
    fun exchange(route: ManualPairingRoute.Review): QrPairing {
        val canonical = ReviewCode.normalize(route.canonicalCode)
            ?: throw IllegalArgumentException(ManualPairingRouter.INVALID_REVIEW_CODE)
        val expectedOrigin = PairingEndpoint.requireExactOrigin(route.expectedOrigin, route.expectedOrigin, "Review origin")
        val endpoint = route.endpoint
        require(
            endpoint.scheme.equals("https", ignoreCase = true) &&
                endpoint.host != null &&
                endpoint.userInfo == null &&
                endpoint.query == null &&
                endpoint.fragment == null &&
                PairingEndpoint.sameOrigin(endpoint, URI(expectedOrigin)),
        ) {
            "Review endpoint must match $expectedOrigin"
        }

        val request = JSONObject()
            .put("code", canonical)
            .put("app", "kyauth")
            .toString()
            .toByteArray(Charsets.UTF_8)

        val reply = send(endpoint, "POST", "application/json", request, emptyMap())
        if (!reply.ok) {
            throw IllegalStateException("Pairing code was not recognized or has expired.")
        }
        return parseAndVerify(reply.body, expectedOrigin)
    }

    internal fun parseAndVerify(body: String, expectedOrigin: String): QrPairing {
        val normalizedExpected = PairingEndpoint.requireExactOrigin(expectedOrigin, expectedOrigin, "Review origin")
        val json = runCatching { JSONObject(body) }.getOrNull()
            ?: throw IllegalStateException("The server returned an invalid pairing response.")

        val returnedOrigin = json.optString("origin").trim()
        require(returnedOrigin.isNotBlank()) { "Pairing response is missing its origin" }
        PairingEndpoint.requireExactOrigin(returnedOrigin, normalizedExpected, "Pairing origin")

        val payload = json.optString("payload").trim()
        require(payload.isNotBlank()) { "Pairing response is missing its payload" }

        // Reuse the standard QR pairing parser (schema, expiry, and registrationUrl same-origin check).
        val pairing = QrPairingParser.parse(payload)
        PairingEndpoint.requireExactOrigin(pairing.serverUrl, normalizedExpected, "Pairing server URL")
        PairingEndpoint.validatedRegistrationUrl(pairing.serverUrl, pairing.registrationUrl)
        require(!pairing.pairingToken.isNullOrBlank() && !pairing.userId.isNullOrBlank()) {
            "Pairing response is missing token credentials"
        }
        return pairing
    }
}
