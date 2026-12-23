package org.kysecurity.authenticator.pairing

import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.authenticator.BuildConfig
import org.kysecurity.authenticator.mfa.MfaMessage
import java.io.IOException
import java.net.URI

private val LEVELS = setOf("none", "tee", "strongbox")
internal const val REPLY_UNVERIFIED = "The server's pairing reply could not be verified."
internal const val OTHER_ACCOUNT = "The server did not confirm the account you were shown."
internal const val NEEDS_USER_ID = "Pairing with a token needs the user ID. Scan the QR code, or enter the user ID."

/** KyIdentity's own refusals of a registration. Any other 4xx may come from a proxy or a portal, so it settles nothing. */
private val REFUSALS = setOf("registration_failed", "invalid_request")

/** Never a refusal, whatever the body says: the server may still take the request, or have taken it. */
private val NOT_REFUSED = setOf(408, 429)

/** The server, or something before it, says that it gave no answer. */
private val NO_ANSWER = setOf(502, 503, 504)
private const val RETRY_WITHIN_MS = 90_000L
private const val RETRY_PAUSE_MS = 2_000L

/** [elapsedMs] only runs forward, also while the phone sleeps: setting its clock moves no deadline. */
class PairingClient(
    private val send: (URI, ByteArray, Map<String, String>) -> ServerHttp.Response =
        { url, body, headers -> ServerHttp.send(url, "POST", "application/json", body, headers) },
    private val elapsedMs: () -> Long = SystemClock::elapsedRealtime,
    private val pause: () -> Unit = { Thread.sleep(RETRY_PAUSE_MS) },
) {
    /**
     * Registers this phone. If no answer comes, sends the exact same request once more, at most 90
     * seconds after the first: KyIdentity then answers as it did the first time. Throws
     * [PairingRefused] when the server certainly did not pair this phone; after anything else thrown,
     * it may have.
     */
    fun register(
        pairing: QrPairing,
        deviceName: String,
        deviceIdentifier: String,
        push: PushCredential? = null,
        publicKeyBase64: String,
        attestationChain: List<String> = emptyList(),
    ): PairedAccount {
        val endpoint: URI
        val request: ByteArray
        val headers: Map<String, String>
        try {
            require(deviceName.isNotBlank()) { "Device name is required" }
            require(deviceIdentifier.isNotBlank()) { "Device identifier is required" }
            require(publicKeyBase64.isNotBlank()) { "Device public key is required" }
            endpoint = PairingEndpoint.validatedRegistrationUrl(pairing.serverUrl, pairing.registrationUrl)
            request = registrationRequestJson(pairing, deviceName, deviceIdentifier, push, publicKeyBase64, attestationChain)
                .toByteArray(Charsets.UTF_8)
            headers = proofHeaders(pairing, request)
        } catch (e: Exception) {
            throw PairingRefused(e.message ?: "Pairing failed", e) // nothing was sent
        }

        val firstSentAt = elapsedMs()
        val first = try {
            Result.success(send(endpoint, request, headers))
        } catch (e: IOException) {
            Result.failure(e)
        }
        first.onSuccess {
            if (it.status in 400..499 && it.status !in NOT_REFUSED && it.errorCode in REFUSALS) throw PairingRefused(it.error("Pairing failed"))
        }
        val answered = first.getOrNull()?.takeUnless { it.status in NO_ANSWER }
        val reply = answered ?: run {
            pause()
            if (elapsedMs() - firstSentAt > RETRY_WITHIN_MS) first.getOrThrow() else send(endpoint, request, headers)
        }
        return accept(pairing, request, reply, deviceName, attestationChain)
    }

    /** The proof header for a QR/token pairing over the exact [request] bytes; none for PIN pairing. */
    internal fun proofHeaders(pairing: QrPairing, request: ByteArray): Map<String, String> {
        val token = pairing.pairingToken?.takeIf { it.isNotBlank() } ?: return emptyMap()
        require(!pairing.userId.isNullOrBlank()) { NEEDS_USER_ID }
        return mapOf(PairingProof.HEADER to PairingProof.requestProof(PairingProof.key(token), MfaMessage.origin(pairing.serverUrl), request))
    }

    /** Verifies a token pairing's reply over its exact bytes before anything is parsed. */
    internal fun accept(
        pairing: QrPairing,
        request: ByteArray,
        reply: ServerHttp.Response,
        deviceName: String,
        attestationChain: List<String> = emptyList(),
    ): PairedAccount {
        if (!reply.ok) throw IllegalStateException(reply.error("Pairing failed"))
        val token = pairing.pairingToken?.takeIf { it.isNotBlank() }
        if (token != null && !PairingProof.replyVerified(
                PairingProof.key(token), MfaMessage.origin(pairing.serverUrl), request, reply.bytes,
                reply.singleHeader(PairingProof.HEADER),
            )
        ) {
            throw IllegalStateException(REPLY_UNVERIFIED)
        }
        val body = reply.body
        if (!JSONObject(body.ifBlank { "{}" }).optBoolean("success")) throw IllegalStateException(reply.error("Pairing failed"))
        return parseRegistration(body, pairing, deviceName, attestationChain)
    }

    internal fun parseRegistration(
        body: String,
        pairing: QrPairing,
        deviceName: String,
        attestationChain: List<String> = emptyList(),
        leafLevel: (String) -> Int? = AttestationReason::leafSecurityLevel,
    ): PairedAccount {
        val response = JSONObject(body.ifBlank { "{}" })
        val deviceId = response.optString("deviceId")
        require(deviceId.isNotBlank()) { "${BuildConfig.IDENTITY_NAME} did not return a device ID" }
        val respDevice = response.optJSONObject("device")
        // The person agreed to this user ID, so the server must name exactly that one.
        val userId = requireNotNull(pairing.userId?.takeIf { it.isNotBlank() }) { NEEDS_USER_ID }
        check(respDevice != null && respDevice.opt("userId") == userId) { OTHER_ACCOUNT }
        val level = respDevice.optString("attestedLevel").takeIf { it in LEVELS } ?: "none"
        val reported = respDevice.has("attestedLevel") && !respDevice.isNull("attestedLevel")
        val boot = respDevice.optString("bootState").takeIf { it.isNotBlank() } ?: "unknown"
        return PairedAccount(
            serverUrl = pairing.serverUrl.trimEnd('/'),
            deviceId = deviceId,
            deviceName = deviceName.trim(),
            username = pairing.username,
            userId = userId,
            canSignOn = respDevice.optBoolean("canSignOn", false),
            attestedLevel = level,
            bootState = boot,
            attestationReason = AttestationReason.classify(level, reported, attestationChain, leafLevel),
        )
    }

    internal fun registrationRequestJson(
        pairing: QrPairing,
        deviceName: String,
        deviceIdentifier: String,
        push: PushCredential?,
        publicKeyBase64: String,
        attestationChain: List<String> = emptyList(),
    ): String = JSONObject().apply {
        // A token pairing proves the token in a header instead (PairingProof); only PIN pairing sends its secret.
        if (pairing.pairingToken.isNullOrBlank() && !pairing.pinCode.isNullOrBlank()) {
            put("pinCode", pairing.pinCode)
        }
        if (!pairing.userId.isNullOrBlank()) {
            put("userId", pairing.userId)
        }
        put("deviceName", deviceName.trim())
        put("deviceIdentifier", deviceIdentifier.trim())
        put("platform", "android")
        put("publicKey", publicKeyBase64)
        if (push != null) {
            put("pushToken", push.token.trim())
            put("pushTransport", push.transport)
            push.p256dh?.let { put("pushP256dh", it) }
            push.auth?.let { put("pushAuth", it) }
        }
        if (attestationChain.isNotEmpty()) put("attestation", JSONArray(attestationChain))
    }.toString()
}
