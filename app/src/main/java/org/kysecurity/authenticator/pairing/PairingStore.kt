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

    /** Nothing was paired again in between: the same server, user, device and key. */
    fun sameDevice(other: PairedAccount) =
        id == other.id && sameServer(other) && userId == other.userId && deviceId == other.deviceId && keyId == other.keyId

    companion object {
        /** The pairing made before KyAuth held several: it keeps the frozen device key alias. */
        const val LEGACY_ID = "default"
    }
}

/** Someone whose pairing a new one on the same server ends. [username] is null for an unconfirmed one: its code may carry any name. */
data class OtherPerson(val userId: String?, val username: String?)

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

    /** The id a pairing with [serverUrl] uses: its server's existing or pending pairing's, so a re-pair replaces it. */
    fun idFor(serverUrl: String): String = synchronized(LOCK) {
        val origin = MfaMessage.origin(serverUrl)
        accounts().firstOrNull { MfaMessage.origin(it.serverUrl) == origin }?.id
            ?: pending().firstOrNull { MfaMessage.origin(it.serverUrl) == origin }?.id
            ?: newId()
    }

    /**
     * The id the next pairing with a new server takes, stable until it is saved: its UnifiedPush
     * instance is registered before the QR is scanned. `default` while no pairing, stored or pending, holds it, so a
     * phone with one pairing keeps the frozen key alias and the connector's first instance.
     */
    fun newId(): String = synchronized(LOCK) {
        val held = accounts().map { it.id } + pending().map { it.id }
        if (PairedAccount.LEGACY_ID !in held) return PairedAccount.LEGACY_ID
        preferences.getString(NEXT_ID, null)?.takeIf { it !in held } ?: UUID.randomUUID().toString().also {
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
     * Saves [account], replacing any pairing with its id or server, and its pending ones that
     * [settled] names: all of them once the server answered a registration. One commit makes its key
     * live and the replaced ones unused. Throws, with everything as it was, when that commit fails.
     */
    fun save(account: PairedAccount, settled: (PendingPairing) -> Boolean = { true }): Unit = synchronized(LOCK) {
        val (dropped, kept) = pending().partition { it.id == account.id && (it.keyId == account.keyId || settled(it)) }
        store(replacing(accounts(), account), kept, dropped.map { it.keyId }, takenId = account.id)
    }

    /** Pairings whose outcome is unknown, newest first. */
    fun pending(): List<PendingPairing> = synchronized(LOCK) {
        migrate()
        PendingPairing.decode(preferences.getString(PENDING, null))
    }

    /**
     * The people other than [userId] who approve sign-ins at [serverUrl] with this phone, or may with a
     * [pending] pairing. A stored pairing that doesn't know its user counts as another person's.
     */
    fun others(serverUrl: String, userId: String, pending: Boolean = true): List<OtherPerson> = synchronized(LOCK) {
        val origin = MfaMessage.origin(serverUrl)
        val stored = accounts().filter { MfaMessage.origin(it.serverUrl) == origin }.map { OtherPerson(it.userId, it.username) }
        val waiting = if (pending) pending().filter { MfaMessage.origin(it.serverUrl) == origin }.map { OtherPerson(it.userId, null) } else emptyList()
        (stored + waiting).filter { it.userId != userId }.distinctBy { it.userId }
    }

    fun pending(id: String): List<PendingPairing> = pending().filter { it.id == id }

    /**
     * Records, before the server is asked, that it may hold [attempt]'s key from now on. Its device ID
     * is known when this phone has one for the same user there: KyIdentity keeps it when that user pairs
     * again, and gives another user a new one. Throws, with nothing changed, when it could not be stored.
     */
    fun addPending(attempt: PendingPairing): Unit = synchronized(LOCK) {
        val pending = pending()
        val deviceId = accounts().firstOrNull { it.id == attempt.id && it.userId == attempt.userId }?.deviceId
            ?: pending.firstOrNull { it.id == attempt.id && it.userId == attempt.userId }?.deviceId
        store(accounts(), listOf(attempt.copy(deviceId = deviceId)) + pending, emptyList(), takenId = attempt.id)
    }

    /**
     * Ends the pending pairings with [keyIds]; [deleteUnusedKeys] deletes their keys, and [finishRemovals] ends the
     * rest for an id nothing uses any more, unless the person will [tryAgain] with the push address chosen for it.
     * Throws, with nothing changed, when that could not be stored.
     */
    fun dropPending(keyIds: Collection<String>, tryAgain: Boolean = false): Unit = synchronized(LOCK) {
        val paired = accounts()
        val (dropped, kept) = pending().partition { it.keyId in keyIds }
        val gone = if (tryAgain) emptySet() else dropped.map { it.id }.toSet() - (paired.map { it.id } + kept.map { it.id }).toSet()
        store(paired, kept, keyIds, removed = gone)
    }

    /**
     * [userId]'s device ID at pairing [id]'s server, as a message sealed to a pending pairing's push keys
     * names it. It replaces the stored pairing's: the server gives a new one if it had removed the device.
     */
    fun learnDeviceId(id: String, userId: String, deviceId: String): Unit = synchronized(LOCK) {
        store(accounts(), pending().map { if (it.id == id && it.userId == userId) it.copy(deviceId = deviceId) else it }, emptyList())
    }

    /** One commit for [paired], [pending] and the keys neither uses any more, or an exception with everything as it was. */
    private fun store(paired: List<PairedAccount>, pending: List<PendingPairing>, unused: Collection<String>, takenId: String? = null, removed: Collection<String> = emptyList()) {
        val previous = listOf(PAIRINGS, PENDING, UNUSED_KEYS, NEXT_ID, REMOVED).associateWith { preferences.getString(it, null) }
        val live = paired.map { it.keyId } + pending.map { it.keyId }
        val edit = preferences.edit()
            .putString(PAIRINGS, encode(paired))
            .putString(PENDING, PendingPairing.encode(pending))
            .putString(UNUSED_KEYS, JSONArray((unusedKeys() + accounts().map { it.keyId } + unused).distinct() - live.toSet()).toString())
        if (removed.isNotEmpty()) edit.putString(REMOVED, JSONArray((removals() + removed).distinct()).toString())
        if (takenId != null && previous[NEXT_ID] == takenId) edit.remove(NEXT_ID)
        if (!edit.commit()) {
            // A failed commit still changed the prefs in memory; the file has the old state.
            preferences.edit().apply { previous.forEach { (key, value) -> putString(key, value) } }.commit()
            throw IllegalStateException(NOT_SAVED)
        }
    }

    /**
     * Names the device key the next pairing under [id] creates: a separate one while [id] holds a
     * pairing, stored or pending, whose key must keep working. Recorded as unused before it exists,
     * until [addPending], so [deleteUnusedKeys] finds it whatever happens in between.
     */
    fun stageKey(id: String): String = synchronized(LOCK) {
        val held = accounts().any { it.id == id } || pending(id).isNotEmpty()
        val keyId = if (held) UUID.randomUUID().toString() else id
        check(writeUnusedKeys((unusedKeys() + keyId).distinct())) { NOT_SAVED }
        keyId
    }

    /** Deletes the keys of unfinished and replaced pairings, never a stored or pending pairing's. Not for use during a pairing. */
    fun deleteUnusedKeys(delete: (keyId: String) -> Boolean): Unit = synchronized(LOCK) {
        val unused = unusedKeys().ifEmpty { return }
        val live = accounts().map { it.keyId } + pending().map { it.keyId }
        writeUnusedKeys(unused.filterNot { it in live || delete(it) })
    }

    /** Every pairing and every key on record. A registration changes it before it creates anything. */
    fun state(): Any = synchronized(LOCK) { Triple(accounts(), pending(), unusedKeys()) }

    private fun unusedKeys(): List<String> =
        JSONArray(preferences.getString(UNUSED_KEYS, null) ?: "[]").let { values -> List(values.length(), values::getString) }

    private fun writeUnusedKeys(keyIds: List<String>) =
        preferences.edit().putString(UNUSED_KEYS, JSONArray(keyIds).toString()).commit()

    /**
     * Removes [id] with the pending pairings of its device; one for another device there stays. One commit,
     * before anything else is deleted: [deleteUnusedKeys] then deletes the keys and [finishRemovals] ends the
     * rest, also after a stop in between. Throws, with the pairing as it was, when that commit fails. Its push
     * credentials stay staged to its server, so another server never reuses them.
     */
    fun remove(id: String): Unit = synchronized(LOCK) {
        val (removed, kept) = accounts().partition { it.id == id }
        removed.forEach { stage(it.id, it.serverUrl) }
        val (dropped, waiting) = pending().partition { p -> p.id == id && removed.any { it.deviceId == p.deviceId } }
        store(kept, waiting, dropped.map { it.keyId }, removed = removed.map { it.id })
    }

    /** Calls [finish] for each removed pairing until it once came to its end. */
    fun finishRemovals(finish: (id: String) -> Unit) {
        val ids = removals().ifEmpty { return }
        ids.forEach(finish) // without LOCK: it reads PushStore, whose own lock is taken before this one
        synchronized(LOCK) { preferences.edit().putString(REMOVED, JSONArray(removals() - ids.toSet()).toString()).commit() }
    }

    private fun removals(): List<String> =
        JSONArray(preferences.getString(REMOVED, null) ?: "[]").let { values -> List(values.length(), values::getString) }

    /** Removes every pairing. Callers have unregistered every push instance first (`SecurityWipe.clearPush`). */
    fun clear(): Unit = synchronized(LOCK) {
        preferences.edit().remove(PAIRINGS).remove(STAGED).remove(PENDING).remove(REMOVED).apply { LEGACY_KEYS.forEach { remove(it) } }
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
        val edit = preferences.edit().remove(PAIRINGS).apply { LEGACY_KEYS.forEach { remove(it) } }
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
        private const val REMOVED = "removed_pairings"
        private const val PENDING = "pending_pairings"
        private const val NOT_SAVED = "The change could not be saved on this phone."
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
