package org.kysecurity.authenticator.mfa

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.authenticator.BuildConfig
import org.kysecurity.authenticator.pairing.PairedAccount

/** A request for this phone whose expiry does not fit its clock: past already, or further ahead than a server sets it. */
class ClockMismatch : IllegalArgumentException("The request's expiry does not fit this phone's clock")

object MfaPushChallengeParser {
    const val MAX_EXPIRES_AFTER_MS = 10 * 60 * 1000L
    const val MAX_DECOYS = 3

    private val DIGITS = Regex("\\d{2}")

    /**
     * Parses an FCM data message into a challenge.
     *
     * [paired] is the only server a response may be sent to, and the push must name this device and
     * its account: a push for another device or user, or one naming its own server, is refused.
     * Missing or unknown purpose, and an expiry that is absent, past or more than
     * [MAX_EXPIRES_AFTER_MS] ahead, are refused rather than defaulted or clamped. The last two throw
     * [ClockMismatch], and only once everything else in the push was right.
     */
    fun parse(data: Map<String, String>, paired: PairedAccount?, nowMs: Long = System.currentTimeMillis()): MfaChallenge {
        require(paired != null && paired.serverUrl.isNotBlank() && paired.deviceId.isNotBlank()) { "${BuildConfig.BRAND_NAME} is not paired with a server" }
        val userId = paired.userId
        require(!userId.isNullOrBlank()) { "This pairing has no account; pair ${BuildConfig.BRAND_NAME} again" }
        require(firstOrNull(data, "deviceId") == paired.deviceId) { "Push is for another device" }
        require(firstOrNull(data, "deviceUserId") == userId) { "Push is for another account" }
        val serverUrl = paired.serverUrl.trim()

        val challengeId = first(data, "challengeId", "challenge_id", "id")
        val matchDigits = firstOrNull(data, "matchDigits", "match_digits", "match").orEmpty()
        require(matchDigits.isBlank() || DIGITS.matches(matchDigits)) { "Malformed match digits" }

        val decoys = parseDecoys(firstOrNull(data, "decoyDigits", "decoy_digits", "decoys"))
            .filter { DIGITS.matches(it) }
            .distinct()
            .filter { it != matchDigits }
            .take(MAX_DECOYS)

        val purpose = firstOrNull(data, "purpose")
        require(purpose != null && purpose in MfaMessage.PUSH_PURPOSES) { "Unknown push purpose" }
        val expiresAt = firstOrNull(data, "expiresAtEpochMs")?.toLongOrNull()
        require(expiresAt != null) { "Challenge has no expiry" }

        val challenge = MfaChallenge(
            challengeId = challengeId,
            matchDigits = matchDigits,
            decoyDigits = decoys,
            serverUrl = serverUrl,
            username = firstOrNull(data, "username", "user"),
            purpose = purpose,
            expiresAtEpochMs = expiresAt,
            pairingId = paired.id,
            deviceId = paired.deviceId,
        )
        if (expiresAt <= nowMs || expiresAt > nowMs + MAX_EXPIRES_AFTER_MS) throw ClockMismatch()
        return challenge
    }

    private fun first(data: Map<String, String>, vararg keys: String): String =
        firstOrNull(data, *keys) ?: error("MFA push payload missing ${keys.first()}")

    private fun firstOrNull(data: Map<String, String>, vararg keys: String): String? =
        keys.firstNotNullOfOrNull { key -> data[key]?.trim()?.takeIf { it.isNotBlank() } }

    private fun parseDecoys(raw: String?): List<String> {
        if (raw.isNullOrBlank()) return emptyList()
        return if (raw.trim().startsWith("[")) {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { array.optString(it).trim().takeIf { value -> value.isNotBlank() } }
        } else {
            raw.split(',', '|', ' ').mapNotNull { it.trim().takeIf { value -> value.isNotBlank() } }
        }
    }
}

/** One pending request per pairing, under key `challenge/{pairingId}`. */
class MfaPushChallengeStore(context: Context) {
    private val appContext = context.applicationContext ?: context
    private val preferences: SharedPreferences get() = appContext.getSharedPreferences("mfa_push_challenge", Context.MODE_PRIVATE)

    // Every read-modify-write holds LOCK, shared by all instances: a push saved while an answer
    // completes must not be cleared by the answer's compare-then-clear.
    fun save(challenge: MfaChallenge) = synchronized(LOCK) {
        preferences.edit().putString(key(challenge.pairingId), encode(challenge)).remove(CLOCK_NOTICE).apply()
    }

    /** Whether a request could not be shown because of this phone's clock. Ends with the next one that can, or when the person closes it. */
    var clockNotice: Boolean
        get() = synchronized(LOCK) { preferences.getBoolean(CLOCK_NOTICE, false) }
        set(value) = synchronized(LOCK) { preferences.edit().putBoolean(CLOCK_NOTICE, value).apply() }

    /** [pairingId]'s request, unless it expired or was stored for another pairing. */
    fun load(pairingId: String): MfaChallenge? = synchronized(LOCK) {
        val value = preferences.getString(key(pairingId), null) ?: return null
        val challenge = runCatching { decode(value) }.getOrNull()?.takeIf { it.pairingId == pairingId }
        if (challenge == null || isExpired(challenge)) {
            clear(pairingId)
            return null
        }
        challenge
    }

    fun isExpired(challenge: MfaChallenge, nowMs: Long = System.currentTimeMillis()): Boolean =
        nowMs >= challenge.expiresAtEpochMs

    fun secondsRemaining(challenge: MfaChallenge, nowMs: Long = System.currentTimeMillis()): Long =
        maxOf(0, (challenge.expiresAtEpochMs - nowMs + 999) / 1_000)

    fun clear(pairingId: String) = synchronized(LOCK) {
        preferences.edit().remove(key(pairingId)).apply()
    }

    fun clearAll() = synchronized(LOCK) {
        preferences.edit().clear().apply()
    }

    /** Clears [pairingId]'s request only if it is [challengeId]: a newer one must survive a late answer. */
    fun clear(pairingId: String, challengeId: String) = synchronized(LOCK) {
        if (load(pairingId)?.challengeId == challengeId) clear(pairingId)
    }

    /** Calls [onChange] on the main thread whenever the stored request changes. Keep the result: the framework holds it weakly. */
    fun observe(onChange: () -> Unit): SharedPreferences.OnSharedPreferenceChangeListener =
        SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> onChange() }
            .also { preferences.registerOnSharedPreferenceChangeListener(it) }

    fun stopObserving(listener: SharedPreferences.OnSharedPreferenceChangeListener) =
        preferences.unregisterOnSharedPreferenceChangeListener(listener)

    private companion object {
        val LOCK = Any()
        const val CLOCK_NOTICE = "clock_notice"
        fun key(pairingId: String) = "challenge/$pairingId"
    }

    private fun encode(challenge: MfaChallenge): String = JSONObject()
        .put("challengeId", challenge.challengeId)
        .put("matchDigits", challenge.matchDigits)
        .put("decoyDigits", JSONArray(challenge.decoyDigits))
        .put("serverUrl", challenge.serverUrl)
        .put("username", challenge.username)
        .put("purpose", challenge.purpose)
        .put("expiresAtEpochMs", challenge.expiresAtEpochMs)
        .put("pairingId", challenge.pairingId)
        .put("deviceId", challenge.deviceId)
        .put("sealedToKey", challenge.sealedToKey)
        .toString()

    private fun decode(value: String): MfaChallenge {
        val json = JSONObject(value)
        val decoys = json.optJSONArray("decoyDigits")
        return MfaChallenge(
            challengeId = json.getString("challengeId"),
            matchDigits = json.optString("matchDigits"),
            decoyDigits = if (decoys == null) emptyList() else (0 until decoys.length()).map { decoys.getString(it) },
            serverUrl = json.getString("serverUrl"),
            username = json.optString("username").takeIf { it.isNotBlank() },
            purpose = json.getString("purpose"),
            expiresAtEpochMs = json.getLong("expiresAtEpochMs"),
            pairingId = json.getString("pairingId"),
            deviceId = json.optString("deviceId"),
            sealedToKey = json.optString("sealedToKey").takeIf { it.isNotBlank() },
        )
    }
}
