package org.kysecurity.authenticator.pairing

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.authenticator.mfa.MfaMessage
import java.util.UUID

data class PairedAccount(
    val serverUrl: String,
    val deviceId: String,
    val deviceName: String,
    val username: String? = null,
    val userId: String? = null,
    val canSignOn: Boolean = false,
    /** `none`, `tee` or `strongbox`, as KyIdentity graded the pairing's attestation chain. */
    val attestedLevel: String = "none",
    val bootState: String = "unknown",
    /** An [AttestationReason] value; empty for attested or legacy accounts. */
    val attestationReason: String = "",
    /** Local pairing id; names this pairing's push state and first device key. Never sent to a server. */
    val id: String = LEGACY_ID,
    /** The device key a re-pair made, or null while the pairing still uses its first one. Read [keyId]. */
    val repairedKeyId: String? = null,
) {
    /** Names this pairing's device key (`DeviceSigningKey.alias`). */
    val keyId: String get() = repairedKeyId ?: id

    fun sameServer(other: PairedAccount) = MfaMessage.origin(serverUrl) == MfaMessage.origin(other.serverUrl)

    companion object {
        /** The pairing made before KyAuth held several: it keeps the frozen device key alias. */
        const val LEGACY_ID = "default"
    }
}

/** KyIdentity pairings, at most one per server origin (prefs `pairing_store`, key `pairings`). */
class PairingStore internal constructor(private val prefsProvider: () -> SharedPreferences) {
    constructor(context: Context) : this(provider(context))

    // Resolved on each use so a long-lived holder can never outlive Android's SharedPreferences cache entry.
    private val preferences: SharedPreferences get() = prefsProvider()

    /**
     * This phone's identifier at [serverUrl]. Stable per server, because KyIdentity upserts a device
     * by (user, identifier) and a re-pair must replace its row; different per server, so servers
     * cannot link the phone by it. Kept across unpair, like the pairing's server-side row.
     */
    fun deviceIdentifier(serverUrl: String): String = synchronized(LOCK) {
        migrate()
        val ids = JSONObject(preferences.getString(IDENTIFIERS, null) ?: "{}")
        val origin = MfaMessage.origin(serverUrl)
        ids.optString(origin).ifBlank { null } ?: UUID.randomUUID().toString().also {
            preferences.edit().putString(IDENTIFIERS, ids.put(origin, it).toString()).commit()
        }
    }

    fun accounts(): List<PairedAccount> = synchronized(LOCK) {
        migrate()
        decode(preferences.getString(PAIRINGS, null))
    }

    /** The first pairing. KyAuth pairs with one server at a time until the server list lands. */
    fun account(): PairedAccount? = accounts().firstOrNull()

    /** The id a pairing with [serverUrl] uses: its server's existing pairing's, so a re-pair replaces it. */
    fun idFor(serverUrl: String): String = synchronized(LOCK) {
        val origin = MfaMessage.origin(serverUrl)
        accounts().firstOrNull { MfaMessage.origin(it.serverUrl) == origin }?.id ?: newId()
    }

    /**
     * The id the next pairing with a new server takes, stable until it is saved: its UnifiedPush
     * instance is registered before the QR is scanned. `default` while no pairing holds it, so a
     * phone with one pairing keeps the frozen key alias and the connector's first instance.
     */
    fun newId(): String = synchronized(LOCK) {
        if (accounts().none { it.id == PairedAccount.LEGACY_ID }) return PairedAccount.LEGACY_ID
        preferences.getString(NEXT_ID, null) ?: UUID.randomUUID().toString().also {
            preferences.edit().putString(NEXT_ID, it).commit()
        }
    }

    /**
     * True when [id]'s push credentials were last offered to a server other than [serverUrl]: a
     * failed or interrupted attempt, or a removed pairing. Reusing them would let the two servers
     * link the phone, so the caller retires them before [stage].
     */
    fun stagedElsewhere(id: String, serverUrl: String): Boolean = synchronized(LOCK) {
        staged().optString(id).let { it.isNotEmpty() && it != MfaMessage.origin(serverUrl) }
    }

    /**
     * Records that [id]'s push credentials are about to be offered to [serverUrl], or were offered to
     * a server nobody knows (null): then every server finds them [stagedElsewhere].
     */
    fun stage(id: String, serverUrl: String?): Unit = synchronized(LOCK) {
        val origin = serverUrl?.let(MfaMessage::origin) ?: UNKNOWN_ORIGIN
        preferences.edit().putString(STAGED, staged().put(id, origin).toString()).commit()
    }

    private fun staged() = JSONObject(preferences.getString(STAGED, null) ?: "{}")

    /**
     * Saves [account], replacing any pairing with its id or server. One commit makes its key live and
     * the replaced pairing's unused. Throws, with the old pairing still stored, when that commit fails.
     */
    fun save(account: PairedAccount): Unit = synchronized(LOCK) {
        val before = accounts()
        val after = replacing(before, account)
        val previous = listOf(PAIRINGS, UNUSED_KEYS, NEXT_ID, UNCONFIRMED).associateWith { preferences.getString(it, null) }
        val live = after.map { it.keyId }
        val edit = preferences.edit()
            .putString(PAIRINGS, encode(after))
            .putString(UNUSED_KEYS, JSONArray((unusedKeys() + before.map { it.keyId }).distinct() - live.toSet()).toString())
            .putString(UNCONFIRMED, JSONArray(strings(UNCONFIRMED) - account.id).toString())
        if (previous[NEXT_ID] == account.id) edit.remove(NEXT_ID)
        if (!edit.commit()) {
            // A failed commit still changed the prefs in memory; the file has the old pairing.
            preferences.edit().apply { previous.forEach { (key, value) -> putString(key, value) } }.commit()
            throw IllegalStateException("The pairing could not be saved on this phone.")
        }
    }

    /**
     * Names the device key the next pairing under [id] creates: a separate one while [id] holds a
     * pairing, whose key must keep working. Recorded as unused before it exists, until [save] makes
     * it live, so [deleteUnusedKeys] finds it whatever happens in between.
     */
    fun stageKey(id: String): String = synchronized(LOCK) {
        val keyId = if (accounts().any { it.id == id }) UUID.randomUUID().toString() else id
        check(writeUnusedKeys((unusedKeys() + keyId).distinct())) { "The pairing could not be saved on this phone." }
        keyId
    }

    /**
     * Records, before the server is asked, that a re-pair of [id] may replace its key there. Still set
     * when nobody saw how that ended, because the process died: the stored key may no longer work.
     * [save], [remove] and [rePairSettled] end it. Nothing to record while [id] holds no pairing.
     */
    fun rePairSent(id: String): Unit = synchronized(LOCK) {
        if (accounts().none { it.id == id }) return
        check(write(UNCONFIRMED, (strings(UNCONFIRMED) + id).distinct())) { "The pairing could not be saved on this phone." }
    }

    fun rePairUnconfirmed(id: String): Boolean = synchronized(LOCK) { id in strings(UNCONFIRMED) }

    /** The user was told how the re-pair of [id] failed. */
    fun rePairSettled(id: String): Unit = synchronized(LOCK) { write(UNCONFIRMED, strings(UNCONFIRMED) - id) }

    /** Deletes the keys of unfinished and replaced pairings, never a stored pairing's. Not for use during a pairing. */
    fun deleteUnusedKeys(delete: (keyId: String) -> Boolean): Unit = synchronized(LOCK) {
        val unused = unusedKeys().ifEmpty { return }
        val live = accounts().map { it.keyId }
        writeUnusedKeys(unused.filterNot { it in live || delete(it) })
    }

    private fun unusedKeys() = strings(UNUSED_KEYS)

    private fun writeUnusedKeys(keyIds: List<String>) = write(UNUSED_KEYS, keyIds)

    private fun strings(key: String): List<String> =
        JSONArray(preferences.getString(key, null) ?: "[]").let { values -> List(values.length(), values::getString) }

    private fun write(key: String, values: List<String>) =
        preferences.edit().putString(key, JSONArray(values).toString()).commit()

    /** Removes [id]; [deleteUnusedKeys] deletes its key if the caller could not. Its push credentials stay staged to its server, so another server never reuses them. */
    fun remove(id: String): Unit = synchronized(LOCK) {
        val (removed, kept) = accounts().partition { it.id == id }
        removed.forEach { stage(it.id, it.serverUrl) }
        preferences.edit()
            .putString(PAIRINGS, encode(kept))
            .putString(UNUSED_KEYS, JSONArray((unusedKeys() + removed.map { it.keyId }).distinct()).toString())
            .putString(UNCONFIRMED, JSONArray(strings(UNCONFIRMED) - id).toString())
            .commit()
    }

    /** Removes every pairing. Callers have unregistered every push instance first (`SecurityWipe.clearPush`). */
    fun clear(): Unit = synchronized(LOCK) {
        preferences.edit().remove(PAIRINGS).remove(STAGED).remove(UNCONFIRMED).apply { LEGACY_KEYS.forEach { remove(it) } }
            .commit()
    }

    /**
     * Moves a single-pairing store into the list, in one commit. A flat key next to a list means an
     * older build ran after a downgrade and rewrote the shared push state and the frozen key, so the
     * list is obsolete: the older build's pairing, if it still has one, replaces it. After the commit
     * the dropped pairings' keys are deleted and their push credentials stay staged to their servers,
     * as [remove] leaves them.
     */
    private fun migrate() {
        if (LEGACY_KEYS.none { preferences.contains(it) }) return
        val legacy = legacy(preferences.all)
        val listed = decode(preferences.getString(PAIRINGS, null))
        val edit = preferences.edit().remove(PAIRINGS).remove(UNCONFIRMED).apply { LEGACY_KEYS.forEach { remove(it) } }
        if (legacy != null) {
            edit.putString(PAIRINGS, encode(listOf(legacy)))
            preferences.getString("installation_id", null)?.let { id ->
                val ids = JSONObject(preferences.getString(IDENTIFIERS, null) ?: "{}")
                edit.putString(IDENTIFIERS, ids.put(MfaMessage.origin(legacy.serverUrl), id).toString())
            }
        }
        edit.commit()
        listed.forEach {
            if (it.id != legacy?.id) stage(it.id, it.serverUrl)
            if (it.keyId != legacy?.keyId) DeviceSigningKey.deleteKey(it.keyId)
        }
    }

    internal companion object {
        private fun provider(context: Context): () -> SharedPreferences {
            val appContext = context.applicationContext ?: context
            return { appContext.getSharedPreferences("pairing_store", Context.MODE_PRIVATE) }
        }

        // Every read-modify-write holds LOCK, shared by all instances: services and the activity write from different threads.
        private val LOCK = Any()
        private const val PAIRINGS = "pairings"
        private const val IDENTIFIERS = "installation_ids"
        private const val NEXT_ID = "next_id"
        private const val STAGED = "staged_origins"
        private const val UNUSED_KEYS = "unused_keys"
        private const val UNCONFIRMED = "unconfirmed_re_pairs"
        private const val UNKNOWN_ORIGIN = "unknown"
        private val LEGACY_KEYS = listOf(
            "server_url", "device_id", "device_name", "username", "user_id", "can_sign_on",
            "attested_level", "boot_state", "attestation_reason", "installation_id",
        )

        fun replacing(accounts: List<PairedAccount>, account: PairedAccount) =
            accounts.filterNot { it.id == account.id || it.sameServer(account) } + account

        /** The single pairing older builds stored as flat keys, or null when it was incomplete. */
        fun legacy(prefs: Map<String, *>): PairedAccount? {
            fun string(key: String) = (prefs[key] as? String)?.takeIf { it.isNotEmpty() }
            return PairedAccount(
                serverUrl = string("server_url") ?: return null,
                deviceId = string("device_id") ?: return null,
                deviceName = string("device_name") ?: return null,
                username = string("username"),
                userId = string("user_id"),
                canSignOn = prefs["can_sign_on"] as? Boolean ?: false,
                attestedLevel = string("attested_level") ?: "none",
                bootState = string("boot_state") ?: "unknown",
                attestationReason = string("attestation_reason") ?: "",
            )
        }

        fun encode(accounts: List<PairedAccount>): String = JSONArray(accounts.map {
            JSONObject()
                .put("id", it.id)
                .put("serverUrl", it.serverUrl)
                .put("deviceId", it.deviceId)
                .put("deviceName", it.deviceName)
                .put("username", it.username)
                .put("userId", it.userId)
                .put("canSignOn", it.canSignOn)
                .put("attestedLevel", it.attestedLevel)
                .put("bootState", it.bootState)
                .put("attestationReason", it.attestationReason)
                .put("keyId", it.repairedKeyId)
        }).toString()

        /** Unreadable entries are skipped; a missing value is an empty list. */
        fun decode(value: String?): List<PairedAccount> {
            val array = runCatching { JSONArray(value ?: return emptyList()) }.getOrElse { return emptyList() }
            return (0 until array.length()).mapNotNull { i ->
                runCatching {
                    val json = array.getJSONObject(i)
                    fun optional(key: String) = json.optString(key).takeIf { !json.isNull(key) && it.isNotEmpty() }
                    PairedAccount(
                        id = json.getString("id"),
                        serverUrl = json.getString("serverUrl"),
                        deviceId = json.getString("deviceId"),
                        deviceName = json.getString("deviceName"),
                        username = optional("username"),
                        userId = optional("userId"),
                        canSignOn = json.optBoolean("canSignOn", false),
                        attestedLevel = optional("attestedLevel") ?: "none",
                        bootState = optional("bootState") ?: "unknown",
                        attestationReason = optional("attestationReason") ?: "",
                        repairedKeyId = optional("keyId"),
                    )
                }.getOrNull()
            }
        }
    }
}
