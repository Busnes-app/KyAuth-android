package org.kysecurity.authenticator.pairing

import org.json.JSONArray
import org.json.JSONObject

/**
 * A registration that was sent, or was about to be, and whose outcome this phone doesn't know: its
 * server may hold this key. Kept with its key and push keys until the server says which key it holds
 * ([PairingCheck]), a later pairing gets its answer, or the person removes it. Never holds the code.
 */
data class PendingPairing(
    /** The pairing id this becomes: its server's stored pairing's, else one no other server uses. */
    val id: String,
    val keyId: String,
    val serverUrl: String,
    /** From the code the person agreed to. */
    val userId: String,
    val username: String?,
    val deviceName: String,
    /** The stored pairing's for the same user, or from a message sealed to the pending push keys; null until then. */
    val deviceId: String? = null,
) {
    /**
     * The pairing this is once its server confirms the key, or null while its device ID is unknown.
     * What only the lost answer said (sign-on, attested level) counts as off until the next pairing.
     */
    fun paired(): PairedAccount? = deviceId?.let {
        PairedAccount(serverUrl, it, deviceName, username, userId, id = id, repairedKeyId = keyId.takeIf { key -> key != id })
    }

    internal companion object {
        fun encode(pending: List<PendingPairing>): String = JSONArray(pending.map {
            JSONObject()
                .put("id", it.id)
                .put("keyId", it.keyId)
                .put("serverUrl", it.serverUrl)
                .put("userId", it.userId)
                .put("username", it.username)
                .put("deviceName", it.deviceName)
                .put("deviceId", it.deviceId)
        }).toString()

        /** Unreadable entries are skipped; a missing value is an empty list. */
        fun decode(value: String?): List<PendingPairing> {
            val array = runCatching { JSONArray(value ?: return emptyList()) }.getOrElse { return emptyList() }
            return (0 until array.length()).mapNotNull { i ->
                runCatching {
                    val json = array.getJSONObject(i)
                    fun optional(key: String) = json.optString(key).takeIf { !json.isNull(key) && it.isNotEmpty() }
                    PendingPairing(
                        id = json.getString("id"),
                        keyId = json.getString("keyId"),
                        serverUrl = json.getString("serverUrl"),
                        userId = json.getString("userId"),
                        username = optional("username"),
                        deviceName = json.getString("deviceName"),
                        deviceId = optional("deviceId"),
                    )
                }.getOrNull()
            }
        }
    }
}
